package com.securechat.p2p.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.io.File
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Sella y dessella los 16 bytes de entropía maestra en Android Keystore (StrongBox / TEE)
 * protegido por BiometricPrompt. Nunca persiste entropía en claro en disco ni SharedPreferences.
 */
object StrongBoxVault {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "p2p_secure_chat_strongbox_v1"
    private const val SEALED_FILE_NAME = "vault_sealed.bin"
    private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128

    fun hasSealedIdentity(context: Context): Boolean {
        val file = File(context.filesDir, SEALED_FILE_NAME)
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        return file.exists() && ks.containsAlias(KEY_ALIAS)
    }

    private fun getOrCreateHardwareKey(context: Context): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (ks.containsAlias(KEY_ALIAS)) {
            return ks.getKey(KEY_ALIAS, null) as SecretKey
        }

        val hasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

        return try {
            generateKeyInternal(useStrongBox = hasStrongBox)
        } catch (_: StrongBoxUnavailableException) {
            generateKeyInternal(useStrongBox = false)
        }
    }

    private fun generateKeyInternal(useStrongBox: Boolean): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            )
        }
        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    /**
     * Sella los 16 bytes de entropía con StrongBox + BiometricPrompt.
     * Limpia el arreglo `entropy` con ceros inmediatamente después de cifrar.
     */
    fun sealEntropyWithBiometric(
        activity: FragmentActivity,
        entropy: ByteArray,
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        try {
            val secretKey = getOrCreateHardwareKey(activity)
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, secretKey)
            }

            authenticateWithPrompt(
                activity = activity,
                title = "Sellar identidad en hardware",
                subtitle = "Protege tu bóveda con StrongBox",
                cipher = cipher,
                onAuthenticated = { authedCipher ->
                    try {
                        val iv = authedCipher.iv
                        val encrypted = authedCipher.doFinal(entropy)
                        val outFile = File(activity.filesDir, SEALED_FILE_NAME)
                        outFile.outputStream().use { fos ->
                            fos.write(iv.size)
                            fos.write(iv)
                            fos.write(encrypted)
                        }
                        onSuccess()
                    } catch (e: Exception) {
                        onError(e.message ?: "Error al sellar entropía")
                    } finally {
                        Arrays.fill(entropy, 0.toByte())
                    }
                },
                onError = { err ->
                    Arrays.fill(entropy, 0.toByte())
                    onError(err)
                }
            )
        } catch (e: Exception) {
            Arrays.fill(entropy, 0.toByte())
            onError(e.message ?: "Error inicializando StrongBox")
        }
    }

    /**
     * Dessella los 16 bytes de entropía en RAM para pasarlos a Rust.
     * El llamador debe limpiar el ByteArray retornado con `Arrays.fill(bytes, 0)` tras pasarlo a Rust.
     */
    fun unsealEntropyWithBiometric(
        activity: FragmentActivity,
        onSuccess: (ByteArray) -> Unit,
        onError: (String) -> Unit
    ) {
        try {
            val inFile = File(activity.filesDir, SEALED_FILE_NAME)
            if (!inFile.exists()) {
                onError("No existe identidad sellada")
                return
            }
            val raw = inFile.readBytes()
            val ivLen = raw[0].toInt() and 0xFF
            val iv = raw.copyOfRange(1, 1 + ivLen)
            val ciphertext = raw.copyOfRange(1 + ivLen, raw.size)

            val secretKey = getOrCreateHardwareKey(activity)
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            }

            authenticateWithPrompt(
                activity = activity,
                title = "Desbloquear bóveda real",
                subtitle = "Verificación criptográfica por hardware",
                cipher = cipher,
                onAuthenticated = { authedCipher ->
                    try {
                        val plaintext = authedCipher.doFinal(ciphertext)
                        onSuccess(plaintext)
                    } catch (e: Exception) {
                        onError(e.message ?: "Fallo al dessellar")
                    }
                },
                onError = onError
            )
        } catch (e: Exception) {
            onError(e.message ?: "Error dessellando StrongBox")
        }
    }

    /**
     * Autodestrucción silenciosa: elimina la clave de StrongBox, sobrescribe archivos y borra SQLCipher.
     */
    fun destroyVault(context: Context) {
        try {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        } catch (_: Exception) {
        }

        val sealedFile = File(context.filesDir, SEALED_FILE_NAME)
        if (sealedFile.exists()) {
            val len = sealedFile.length().toInt().coerceAtLeast(64)
            sealedFile.writeBytes(ByteArray(len))
            sealedFile.delete()
        }

        val dbFile = context.getDatabasePath("vault_contacts.db")
        if (dbFile.exists()) {
            val len = dbFile.length().toInt().coerceAtMost(1024 * 1024).coerceAtLeast(64)
            dbFile.writeBytes(ByteArray(len))
            dbFile.delete()
        }
        File(context.filesDir, "deadman_heartbeat.dat").delete()
    }

    private fun authenticateWithPrompt(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        cipher: Cipher,
        onAuthenticated: (Cipher) -> Unit,
        onError: (String) -> Unit
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher != null) {
                        onAuthenticated(authedCipher)
                    } else {
                        onError("CryptoObject nulo")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }

                override fun onAuthenticationFailed() {
                    // Se permite reintentar según política del sistema
                }
            }
        )

        val authenticators = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        }

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(authenticators)
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }
}
