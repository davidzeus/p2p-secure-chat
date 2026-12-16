package com.securechat.p2p.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.securechat.p2p.data.VerifiedContactEntity
import com.securechat.p2p.security.AntiLookObserver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.p2p_secure_chat_core.SecureChatCore
import uniffi.p2p_secure_chat_core.TransportMode
import uniffi.p2p_secure_chat_core.VolatileMessageView

/**
 * Sala de chat 100% volátil en RAM integrada con AntiLookObserver (CameraX + ML Kit Face Detection).
 * Si se detecta >1 rostro o 0 rostros, oculta instantáneamente los mensajes.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatRoomScreen(
    core: SecureChatCore,
    contact: VerifiedContactEntity,
    onRatchetUpdated: (peerId: String, newRatchetJson: String) -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()

    var messages by remember { mutableStateOf<List<VolatileMessageView>>(emptyList()) }
    var draft by remember { mutableStateOf("") }
    var transportLabel by remember { mutableStateOf("Listo (P2P / Cebolla 1024B)") }
    var hideForAntiLook by remember { mutableStateOf(false) }
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPermission = granted
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    // Antimiradas 100% local en RAM
    DisposableEffect(lifecycleOwner, hasCameraPermission) {
        val observer = if (hasCameraPermission) {
            AntiLookObserver(context) { shouldHide, _ ->
                hideForAntiLook = shouldHide
            }.also { it.start(lifecycleOwner) }
        } else {
            null
        }
        onDispose {
            observer?.stop()
            core.burnAll()
        }
    }

    // Reloj monotónico de autodestrucción mientras el chat está abierto y visible
    LaunchedEffect(contact.peerId) {
        while (true) {
            val current = core.getVolatileMessages(contact.peerId)
            current.forEach { msg ->
                if (!hideForAntiLook) {
                    core.markMessageVisible(msg.id)
                }
            }
            messages = current
            delay(1000L)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(contact.alias)
                        Text(
                            text = transportLabel,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Volver")
                    }
                }
            )
        }
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    items(messages, key = { it.id }) { msg ->
                        AntiCameraSlitMessage(
                            message = msg,
                            safetyCode6 = contact.safetyCode6,
                            onPauseTimer = { core.pauseMessageTimer(msg.id) },
                            onResumeTimer = { core.resumeMessageTimer(msg.id) }
                        )
                    }
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = draft,
                        onValueChange = { draft = it },
                        placeholder = { Text("Mensaje volátil (padding 512B)...") },
                        modifier = Modifier.weight(1f),
                        singleLine = true
                    )
                    IconButton(
                        onClick = {
                            val text = draft.trim()
                            if (text.isNotEmpty()) {
                                draft = ""
                                scope.launch {
                                    runCatching {
                                        withContext(Dispatchers.IO) {
                                            core.sendSecureMessage(contact.peerId, text, 15uL)
                                        }
                                    }.onSuccess { outcome ->
                                        onRatchetUpdated(contact.peerId, outcome.updatedRatchetJson)
                                        transportLabel = when (val t = outcome.transport) {
                                            TransportMode.P2pNoiseIk -> "Enviado vía P2P Noise_IK"
                                            is TransportMode.Onion -> "Cebolla ${t.hops} salto(s)"
                                        }
                                    }.onFailure { err ->
                                        transportLabel = "Error envío: ${err.message}"
                                    }
                                }
                            }
                        }
                    ) {
                        Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "Enviar")
                    }
                }
            }

            // Cortina antimiradas si hay >1 rostro o 0 rostros mirando la pantalla
            if (hideForAntiLook) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color.Black),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "Protección Antimiradas Activa\n(Solo 1 rostro autorizado frente a la pantalla)",
                        color = Color.White,
                        style = MaterialTheme.typography.titleMedium
                    )
                }
            }
        }
    }
}
