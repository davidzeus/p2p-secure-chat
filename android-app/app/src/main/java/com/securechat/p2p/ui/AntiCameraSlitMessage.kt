package com.securechat.p2p.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import uniffi.p2p_secure_chat_core.VolatileMessageView

/**
 * Lectura por Ranura Táctil + Hold-to-Read + Marca de agua forense (Canary Pattern).
 */
@Composable
fun AntiCameraSlitMessage(
    message: VolatileMessageView,
    safetyCode6: String,
    slitMaskEnabled: Boolean = true,
    onPauseTimer: () -> Unit,
    onResumeTimer: () -> Unit,
    modifier: Modifier = Modifier
) {
    var fingerY by remember { mutableFloatStateOf(-1f) }
    var isHolding by remember { mutableStateOf(false) }
    val slitHalfHeightPx = with(LocalDensity.current) { 28.dp.toPx() }

    val bubbleColor = if (message.isOutgoing) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        MaterialTheme.colorScheme.surfaceVariant
    }
    val maskColor = MaterialTheme.colorScheme.background
    val accentColor = MaterialTheme.colorScheme.primary

    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = if (message.isOutgoing) Arrangement.End else Arrangement.Start
    ) {
        Surface(
            color = bubbleColor,
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            modifier = Modifier.widthIn(min = 180.dp, max = 310.dp)
        ) {
            Column(modifier = Modifier.padding(12.dp)) {
                LinearProgressIndicator(
                    progress = { (message.remainingSecs.toFloat() / 15f).coerceIn(0f, 1f) },
                    color = if (message.remainingSecs <= 5uL) MaterialTheme.colorScheme.error else accentColor,
                    trackColor = MaterialTheme.colorScheme.outline,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(3.dp)
                        .clip(RoundedCornerShape(2.dp))
                )

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (message.isOutgoing) "Tú" else "Contacto",
                        style = MaterialTheme.typography.labelSmall,
                        color = accentColor,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        text = if (message.isPaused) {
                            "PAUSA · ${message.hardRemainingSecs}s"
                        } else {
                            "${message.remainingSecs}s"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 8.dp)
                        .clip(RoundedCornerShape(10.dp))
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
                    Box(modifier = Modifier.fillMaxWidth().padding(10.dp)) {
                        CanaryWatermarkCanvas(
                            safetyCode6 = safetyCode6,
                            tint = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.045f),
                            modifier = Modifier.matchParentSize()
                        )
                        Text(
                            text = message.content,
                            style = MaterialTheme.typography.bodyLarge
                        )
                    }

                    if (slitMaskEnabled) {
                        Canvas(modifier = Modifier.matchParentSize()) {
                            val w = size.width
                            val h = size.height
                            if (!isHolding || fingerY < 0f) {
                                drawRect(color = maskColor)
                            } else {
                                val topSlit = (fingerY - slitHalfHeightPx).coerceIn(0f, h)
                                val bottomSlit = (fingerY + slitHalfHeightPx).coerceIn(0f, h)
                                if (topSlit > 0f) {
                                    clipRect(left = 0f, top = 0f, right = w, bottom = topSlit) {
                                        drawRect(color = maskColor)
                                    }
                                }
                                if (bottomSlit < h) {
                                    clipRect(left = 0f, top = bottomSlit, right = w, bottom = h) {
                                        drawRect(color = maskColor)
                                    }
                                }
                                // Guías sutiles de ranura
                                drawLine(
                                    color = accentColor.copy(alpha = 0.35f),
                                    start = Offset(0f, topSlit),
                                    end = Offset(w, topSlit),
                                    strokeWidth = 1.5f
                                )
                                drawLine(
                                    color = accentColor.copy(alpha = 0.35f),
                                    start = Offset(0f, bottomSlit),
                                    end = Offset(w, bottomSlit),
                                    strokeWidth = 1.5f
                                )
                            }
                        }
                    }
                }

                if (slitMaskEnabled && !isHolding) {
                    Text(
                        text = "Mantén pulsado y desliza para leer",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 6.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun CanaryWatermarkCanvas(
    safetyCode6: String,
    tint: Color,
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
                        color = tint,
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
