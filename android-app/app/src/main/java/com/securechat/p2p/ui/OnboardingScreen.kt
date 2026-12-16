package com.securechat.p2p.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.securechat.p2p.security.SecureClipboard
import uniffi.p2p_secure_chat_core.GeneratedAccount
import uniffi.p2p_secure_chat_core.SecureChatCore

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

    Scaffold(containerColor = MaterialTheme.colorScheme.background) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 20.dp, vertical = 24.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "Identidad Local",
                    style = MaterialTheme.typography.headlineSmall
                )
                Text(
                    text = "Cero login y cero servidores centrales. Tu clave nace de 16 bytes aleatorios sellados en hardware StrongBox.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = !modeRecover,
                    onClick = { modeRecover = false; errorMsg = null },
                    shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2)
                ) { Text("Nueva cuenta") }
                SegmentedButton(
                    selected = modeRecover,
                    onClick = { modeRecover = true; generatedAccount = null; errorMsg = null },
                    shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2)
                ) { Text("Recuperar") }
            }

            if (!modeRecover) {
                val acc = generatedAccount
                if (acc == null) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Button(
                        onClick = {
                            try {
                                generatedAccount = core.createNewAccount()
                                errorMsg = null
                            } catch (e: Exception) {
                                errorMsg = e.message
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp)
                    ) {
                        Text("Generar semilla BIP-39")
                    }
                } else {
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "Estas 12 palabras se muestran UNA SOLA VEZ. Anótalas en papel; si las pierdes y pierdes el teléfono, la cuenta es irrecuperable.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.padding(14.dp)
                        )
                    }

                    val words = remember(acc.mnemonicSpanish12) {
                        acc.mnemonicSpanish12.trim().split(Regex("\\s+"))
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        for (row in 0 until (words.size + 1) / 2) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                val leftIdx = row * 2
                                val rightIdx = leftIdx + 1
                                WordChip(
                                    index = leftIdx + 1,
                                    word = words.getOrElse(leftIdx) { "" },
                                    modifier = Modifier.weight(1f)
                                )
                                if (rightIdx < words.size) {
                                    WordChip(
                                        index = rightIdx + 1,
                                        word = words[rightIdx],
                                        modifier = Modifier.weight(1f)
                                    )
                                } else {
                                    Spacer(modifier = Modifier.weight(1f))
                                }
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        TextButton(onClick = {
                            SecureClipboard.copySensitive(context, "Semilla", acc.mnemonicSpanish12)
                        }) {
                            Text("Copiar (se borra en 20s)")
                        }
                    }

                    Button(
                        onClick = {
                            val entropy = acc.entropyBytes
                            val sqlKey = acc.sqlcipherKeyHex
                            val peerId = acc.peerId
                            generatedAccount = null
                            onSealAndFinish(entropy, sqlKey, peerId)
                        },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp)
                    ) {
                        Text("Ya las guardé — Sellar en StrongBox")
                    }
                }
            } else {
                OutlinedTextField(
                    value = recoveryInput,
                    onValueChange = { recoveryInput = it },
                    label = { Text("12 palabras en español") },
                    placeholder = { Text("palabra1 palabra2 ...") },
                    minLines = 3,
                    shape = RoundedCornerShape(12.dp),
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
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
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

@Composable
private fun WordChip(index: Int, word: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        color = MaterialTheme.colorScheme.surfaceVariant,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = "$index.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = word,
                style = MaterialTheme.typography.bodyMedium,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Medium
            )
        }
    }
}
