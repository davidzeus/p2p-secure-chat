package com.securechat.p2p.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.securechat.p2p.security.SecureClipboard
import uniffi.p2p_secure_chat_core.GeneratedAccount
import uniffi.p2p_secure_chat_core.SecureChatCore

/**
 * Onboarding cero-login:
 * - Crear cuenta: genera 16 bytes OsRng en Rust y muestra las 12 palabras BIP-39 en español UNA ÚNICA VEZ.
 * - Recuperar cuenta: restaura identidad desde las 12 palabras.
 */
@Composable
fun OnboardingScreen(
    core: SecureChatCore,
    onSealAndFinish: (entropy: ByteArray, sqlCipherKeyHex: String, peerId: String) -> Unit
) {
    val context = LocalContext.current
    var modeRecover by remember { mutableStateOf(false) }
    var generatedAccount by remember { mutableStateOf<GeneratedAccount?>(null) }
    var recoveryInput by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    Scaffold { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(20.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Text(
                text = "Identidad Criptográfica Local",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = "Cero servidores centrales, cero teléfono o correo. Tu identidad nace de 16 bytes aleatorios sellados en StrongBox.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(onClick = {
                    modeRecover = false
                    errorMsg = null
                }) { Text("Nueva cuenta") }

                OutlinedButton(onClick = {
                    modeRecover = true
                    generatedAccount = null
                    errorMsg = null
                }) { Text("Recuperar (12 palabras)") }
            }

            if (!modeRecover) {
                val acc = generatedAccount
                if (acc == null) {
                    Button(
                        onClick = {
                            try {
                                generatedAccount = core.createNewAccount()
                                errorMsg = null
                            } catch (e: Exception) {
                                errorMsg = e.message
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Generar semilla BIP-39 (Español)")
                    }
                } else {
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(16.dp)) {
                            Text(
                                text = "AVISO ÚNICO: Estas 12 palabras NO volverán a mostrarse jamás. Si las pierdes y pierdes el teléfono, la cuenta es irrecuperable.",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onErrorContainer
                            )
                            Spacer(modifier = Modifier.height(12.dp))
                            Text(
                                text = acc.mnemonicSpanish12,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                            TextButton(onClick = {
                                SecureClipboard.copySensitive(context, "Semilla", acc.mnemonicSpanish12)
                            }) {
                                Text("Copiar (se borrará en 20s)")
                            }
                        }
                    }

                    Button(
                        onClick = {
                            val entropy = acc.entropyBytes
                            val sqlKey = acc.sqlcipherKeyHex
                            val peerId = acc.peerId
                            generatedAccount = null // Eliminar palabras de memoria UI inmediatamente
                            onSealAndFinish(entropy, sqlKey, peerId)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Ya las guardé — Sellar en StrongBox")
                    }
                }
            } else {
                OutlinedTextField(
                    value = recoveryInput,
                    onValueChange = { recoveryInput = it },
                    label = { Text("Ingresa tus 12 palabras en español") },
                    minLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        try {
                            val recovered = core.recoverFromMnemonic(recoveryInput)
                            recoveryInput = ""
                            onSealAndFinish(
                                recovered.entropyBytes,
                                recovered.sqlcipherKeyHex,
                                recovered.peerId
                            )
                        } catch (e: Exception) {
                            errorMsg = e.message ?: "Frase inválida"
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Recuperar y sellar en StrongBox")
                }
            }

            errorMsg?.let { err ->
                Text(
                    text = err,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}
