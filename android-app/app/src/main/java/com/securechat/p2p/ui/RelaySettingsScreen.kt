package com.securechat.p2p.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.securechat.p2p.data.RelayNodeEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import uniffi.p2p_secure_chat_core.SecureChatCore

/**
 * Permite configurar el Relé Hogar por defecto (ej. servidor Docker propio wss://...)
 * o agregar nodos comunitarios pegando/escaneando su JSON de `/node-info`.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RelaySettingsScreen(
    core: SecureChatCore,
    relays: List<RelayNodeEntity>,
    onSaveRelay: (RelayNodeEntity) -> Unit,
    onBack: () -> Unit
) {
    var urlInput by remember { mutableStateOf("wss://brum.agnux.net.ar/ws") }
    var pubHexInput by remember { mutableStateOf("f861fb3702c95c3717a69e7f5019b3066beb27efeee6c58751d037ec41e25f74") }
    var isHomeDefault by remember { mutableStateOf(true) }
    var nodeInfoJsonInput by remember { mutableStateOf("") }
    var probeStatus by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Relés Hogar y Nodos Cebolla") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Volver")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it.trim() },
                label = { Text("URL WebSocket TLS (wss://...)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = pubHexInput,
                onValueChange = { pubHexInput = it.trim() },
                label = { Text("Clave pública X25519 del nodo (64 hex)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = isHomeDefault,
                    onCheckedChange = { isHomeDefault = it }
                )
                Text("Establecer como Relé Hogar por defecto")
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        if ((urlInput.startsWith("wss://") || urlInput.startsWith("ws://")) && pubHexInput.length == 64) {
                            onSaveRelay(RelayNodeEntity(urlInput, pubHexInput, isHomeDefault))
                            probeStatus = "Nodo guardado en SQLCipher."
                        } else {
                            probeStatus = "Requiere URL wss:// (o ws:// en LAN) y clave X25519 de 64 hex."
                        }
                    }
                ) {
                    Text("Guardar nodo")
                }

                OutlinedButton(
                    onClick = {
                        scope.launch {
                            probeStatus = "Probando conexión..."
                            val ok = withContext(Dispatchers.IO) {
                                core.checkRelayOnline(urlInput)
                            }
                            probeStatus = if (ok) "Nodo ONLINE" else "Nodo inaccesible"
                        }
                    }
                ) {
                    Text("Probar wss://")
                }
            }

            OutlinedTextField(
                value = nodeInfoJsonInput,
                onValueChange = { raw ->
                    nodeInfoJsonInput = raw
                    runCatching {
                        val obj = JSONObject(raw)
                        urlInput = obj.optString("ws_url").ifEmpty { obj.getString("url") }
                        pubHexInput = obj.getString("x25519_pub_hex")
                    }
                },
                label = { Text("Importar JSON de /node-info (o QR)") },
                modifier = Modifier.fillMaxWidth()
            )

            probeStatus?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
            }

            Spacer(modifier = Modifier.height(8.dp))
            Text("Nodos configurados (${relays.size}):", style = MaterialTheme.typography.titleSmall)

            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(relays) { relay ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text(
                                text = if (relay.isHomeDefault) "[HOGAR] ${relay.url}" else relay.url,
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Text(
                                text = "X25519: ${relay.x25519PubHex.take(16)}...",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    }
}
