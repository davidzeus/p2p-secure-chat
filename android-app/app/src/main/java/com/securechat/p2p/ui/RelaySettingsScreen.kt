package com.securechat.p2p.ui

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.securechat.p2p.data.RelayNodeEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import uniffi.p2p_secure_chat_core.SecureChatCore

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
    var probeStatus by remember { mutableStateOf<Pair<Boolean, String>?>(null) }
    val scope = rememberCoroutineScope()

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                ),
                title = { Text("Relés y Nodos Cebolla") },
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
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceVariant,
                shape = RoundedCornerShape(16.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = { urlInput = it.trim() },
                        label = { Text("URL WebSocket (wss://)") },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = pubHexInput,
                        onValueChange = { pubHexInput = it.trim() },
                        label = { Text("Clave X25519 (64 hex)") },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = isHomeDefault, onCheckedChange = { isHomeDefault = it })
                        Text("Relé Hogar por defecto", style = MaterialTheme.typography.bodyMedium)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                if ((urlInput.startsWith("wss://") || urlInput.startsWith("ws://")) && pubHexInput.length == 64) {
                                    onSaveRelay(RelayNodeEntity(urlInput, pubHexInput, isHomeDefault))
                                    probeStatus = true to "Nodo guardado en SQLCipher"
                                } else {
                                    probeStatus = false to "Requiere wss:// (o ws:// LAN) y X25519 de 64 hex"
                                }
                            },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text("Guardar") }

                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    probeStatus = true to "Conectando..."
                                    val ok = withContext(Dispatchers.IO) { core.checkRelayOnline(urlInput) }
                                    probeStatus = if (ok) true to "ONLINE" else false to "OFFLINE / Inaccesible"
                                }
                            },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text("Probar wss://") }
                    }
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
                label = { Text("Importar JSON de /node-info") },
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            )

            probeStatus?.let { (ok, msg) ->
                Surface(
                    color = if (ok) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer,
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.labelLarge,
                        color = if (ok) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(4.dp))
            Text("Nodos configurados (${relays.size})", style = MaterialTheme.typography.titleSmall)

            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(relays) { relay ->
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(relay.url, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                                if (relay.isHomeDefault) {
                                    Surface(
                                        color = MaterialTheme.colorScheme.primaryContainer,
                                        shape = RoundedCornerShape(8.dp)
                                    ) {
                                        Text(
                                            text = "HOGAR",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                                        )
                                    }
                                }
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "X25519: ${relay.x25519PubHex.take(18)}...",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    }
}
