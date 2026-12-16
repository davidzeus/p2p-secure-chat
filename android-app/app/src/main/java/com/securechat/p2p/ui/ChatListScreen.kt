package com.securechat.p2p.ui

import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.securechat.p2p.data.VerifiedContactEntity

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatListScreen(
    myPeerId: String,
    contacts: List<VerifiedContactEntity>,
    alwaysHideIp: Boolean,
    onToggleHideIp: (Boolean) -> Unit,
    onOpenChat: (String) -> Unit,
    onOpenQrExchange: () -> Unit,
    onOpenRelaySettings: () -> Unit,
    onLockNow: () -> Unit
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Bóveda Real")
                        Text(
                            text = "ID: ${myPeerId.take(12)}...",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                actions = {
                    IconButton(onClick = onOpenRelaySettings) {
                        Icon(Icons.Default.Settings, contentDescription = "Relés")
                    }
                    IconButton(onClick = onLockNow) {
                        Icon(Icons.Default.Lock, contentDescription = "Bloquear y quemar RAM")
                    }
                }
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = onOpenQrExchange) {
                Icon(Icons.Default.QrCode2, contentDescription = "Intercambio QR")
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Ocultar IP siempre (Solo Cebolla 1024B)", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = if (alwaysHideIp) "Nivel 2 activo: Cebolla 1..3 saltos" else "Nivel 1 P2P Noise_IK + Failover Cebolla",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(checked = alwaysHideIp, onCheckedChange = onToggleHideIp)
                }
            }

            if (contacts.isEmpty()) {
                Spacer(modifier = Modifier.height(32.dp))
                Text(
                    text = "Sin contactos verificados. Toca el botón QR para agregar un contacto en persona.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(contacts, key = { it.peerId }) { contact ->
                        Card(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onOpenChat(contact.peerId) }
                        ) {
                            Column(modifier = Modifier.padding(14.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(contact.alias, style = MaterialTheme.typography.titleMedium)
                                    Text(
                                        text = "Cód: ${contact.safetyCode6}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                }
                                Text(
                                    text = "Relés: ${contact.homeRelays.size} | Ratchet ML-KEM-768 + X25519",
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
}
