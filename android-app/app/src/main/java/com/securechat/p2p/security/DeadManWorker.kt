package com.securechat.p2p.security

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Dead Man's Switch: destruye silenciosamente la clave de StrongBox y la BD SQLCipher
 * si la bóveda real no se ha desbloqueado dentro del plazo configurado (ej. 12h o 24h).
 */
class DeadManWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val heartbeatFile = File(applicationContext.filesDir, HEARTBEAT_FILE)
        val configFile = File(applicationContext.filesDir, TIMEOUT_FILE)
        if (!heartbeatFile.exists()) return Result.success()

        val lastSeenMs = heartbeatFile.readText().trim().toLongOrNull() ?: return Result.success()
        val timeoutHours = configFile.takeIf { it.exists() }?.readText()?.trim()?.toLongOrNull()
            ?: DEFAULT_TIMEOUT_HOURS

        val elapsedMs = System.currentTimeMillis() - lastSeenMs
        val maxMs = TimeUnit.HOURS.toMillis(timeoutHours)

        if (elapsedMs >= maxMs) {
            StrongBoxVault.destroyVault(applicationContext)
        }
        return Result.success()
    }

    companion object {
        private const val WORK_NAME = "dead_man_switch_check"
        private const val HEARTBEAT_FILE = "deadman_heartbeat.dat"
        private const val TIMEOUT_FILE = "deadman_timeout_hours.dat"
        const val DEFAULT_TIMEOUT_HOURS = 24L

        fun schedule(context: Context, timeoutHours: Long = DEFAULT_TIMEOUT_HOURS) {
            File(context.filesDir, TIMEOUT_FILE).writeText(timeoutHours.toString())
            recordRealVaultUnlock(context)

            val request = PeriodicWorkRequestBuilder<DeadManWorker>(1, TimeUnit.HOURS)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                request
            )
        }

        fun recordRealVaultUnlock(context: Context) {
            File(context.filesDir, HEARTBEAT_FILE).writeText(System.currentTimeMillis().toString())
        }
    }
}
