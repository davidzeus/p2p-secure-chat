package com.securechat.p2p.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import uniffi.p2p_secure_chat_core.VolatileMessageView

/**
 * Lectura por Ranura Táctil + Hold-to-Read + Marca de agua forense (Canary Pattern).
 * - El texto permanece oculto bajo una máscara y solo revela una franja estrecha (~56dp)
 *   bajo el dedo del usuario mientras desliza verticalmente (anti-foto externa).
 * - Mantener presionado pausa la cuenta regresiva normal, respetando siempre el hard_ttl.
 */
@Composable
fun AntiCameraSlitMessage(
    message: VolatileMessageView,
    safetyCode6: String,
    onPauseTimer: () -> Unit,
    onResumeTimer: () -> Unit,
    modifier: Modifier = Modifier
) {
    var fingerY by remember { mutableFloatStateOf(-1f) }
    var isHolding by remember { mutableStateOf(false) }
    var boxSize by remember { mutableStateOf(IntSize.Zero) }
    val slitHalfHeightPx = with(LocalDensity.current) { 28.dp.toPx() }

    val bubbleColor = if (message.isOutgoing) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        MaterialTheme.colorScheme.surfaceVariant
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(bubbleColor)
            .padding(10.dp)
    ) {
        Row(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = if (message.isOutgoing) "Tú" else "Contacto",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.weight(1f)
            )
            Text(
                text = if (message.isPaused) {
                    "PAUSA (techo ${message.hardRemainingSecs}s)"
                } else {
                    "${message.remainingSecs}s"
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 6.dp)
                .onSizeChanged { boxSize = it }
                .pointerInput(message.id) {
                    awaitEachGesture {
                        val down = awaitFirstDown(requireUnconsumed = false)
                        isHolding = true
                        fingerY = down.position.y
                        onPauseTimer()
                        do {
                            val event = awaitPointerEvent()
                            val change = event.changes.firstOrNull()
                            if (change != null) {
                                fingerY = change.position.y
                                change.consume()
                            }
                        } while (event.changes.any { it.pressed })
                        isHolding = false
                        fingerY = -1f
                        onResumeTimer()
                    }
                }
        ) {
            // Texto real + marca de agua forense sutil (Canary Pattern)
            Box(modifier = Modifier.fillMaxWidth().padding(8.dp)) {
                CanaryWatermarkCanvas(
                    safetyCode6 = safetyCode6,
                    modifier = Modifier.matchParentSize()
                )
                Text(
                    text = message.content,
                    style = MaterialTheme.typography.bodyLarge
                )
            }

            // Máscara opaca que solo deja abierta la ranura de 1-2 líneas bajo el dedo
            Canvas(modifier = Modifier.matchParentSize()) {
                val w = size.width
                val h = size.height
                if (!isHolding || fingerY < 0f) {
                    drawRect(color = Color(0xFF141418))
                } else {
                    val topSlit = (fingerY - slitHalfHeightPx).coerceIn(0f, h)
                    val bottomSlit = (fingerY + slitHalfHeightPx).coerceIn(0f, h)
                    if (topSlit > 0f) {
                        clipRect(left = 0f, top = 0f, right = w, bottom = topSlit) {
                            drawRect(color = Color(0xFF141418))
                        }
                    }
                    if (bottomSlit < h) {
                        clipRect(left = 0f, top = bottomSlit, right = w, bottom = h) {
                            drawRect(color = Color(0xFF141418))
                        }
                    }
                }
            }
        }

        if (!isHolding) {
            Text(
                text = "Mantén pulsado y desliza para leer por ranura",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp)
            )
        }
    }
}

@Composable
private fun CanaryWatermarkCanvas(
    safetyCode6: String,
    modifier: Modifier = Modifier
) {
    val seed = safetyCode6.hashCode()
    Canvas(modifier = modifier) {
        val stepX = 32f
        val stepY = 24f
        var row = 0
        var y = 6f
        while (y < size.height) {
            var x = if (row % 2 == 0) 6f else 18f
            while (x < size.width) {
                val bit = ((seed shr ((row + x.toInt()) % 16)) and 1) == 1
                if (bit) {
                    drawLine(
                        color = Color.White.copy(alpha = 0.045f),
                        start = Offset(x, y),
                        end = Offset(x + 8f, y + 6f),
                        strokeWidth = 1.5f
                    )
                }
                x += stepX
            }
            y += stepY
            row++
        }
    }
}
