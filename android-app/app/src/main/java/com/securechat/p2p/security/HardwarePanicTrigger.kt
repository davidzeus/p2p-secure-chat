package com.securechat.p2p.security

import android.view.KeyEvent

/**
 * Gatillo físico silencioso: detecta 5 pulsaciones rápidas consecutivas de los botones
 * de volumen (en <= 2.5 segundos) y ejecuta la autodestrucción total sin mostrar alertas.
 */
class HardwarePanicTrigger(
    private val requiredPresses: Int = 5,
    private val windowMs: Long = 2500L,
    private val onPanicTriggered: () -> Unit
) {
    private val timestamps = ArrayDeque<Long>()

    fun onKeyDown(keyCode: Int): Boolean {
        if (keyCode != KeyEvent.KEYCODE_VOLUME_UP && keyCode != KeyEvent.KEYCODE_VOLUME_DOWN) {
            return false
        }
        val now = System.currentTimeMillis()
        timestamps.addLast(now)
        while (timestamps.isNotEmpty() && now - timestamps.first() > windowMs) {
            timestamps.removeFirst()
        }
        if (timestamps.size >= requiredPresses) {
            timestamps.clear()
            onPanicTriggered()
            return true
        }
        return false
    }
}
