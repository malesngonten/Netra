package com.example.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.example.WaspadaNetApp
import com.example.data.model.RuleTargetType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class AlertActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext as? WaspadaNetApp ?: return
        val pendingResult = goAsync()

        when (intent.action) {
            ACTION_STOP_MONITORING -> {
                PacketMonitorVpnService.stop(context)
                FloatingOverlayService.stop(context)
                pendingResult.finish()
            }

            ACTION_BLOCK_TARGET, ACTION_ALLOW_TARGET -> {
                val isBlock = intent.action == ACTION_BLOCK_TARGET
                val logId = intent.getLongExtra(ThreatAlertManager.EXTRA_LOG_ID, -1L)
                val targetValue = intent.getStringExtra(ThreatAlertManager.EXTRA_TARGET_VALUE).orEmpty()
                val targetTypeStr = intent.getStringExtra(ThreatAlertManager.EXTRA_TARGET_TYPE).orEmpty()
                val displayName = intent.getStringExtra(ThreatAlertManager.EXTRA_DISPLAY_NAME).orEmpty()
                val reason = intent.getStringExtra(ThreatAlertManager.EXTRA_REASON).orEmpty()
                val notifId = intent.getIntExtra(ThreatAlertManager.EXTRA_NOTIF_ID, -1)

                val targetType = runCatching { RuleTargetType.valueOf(targetTypeStr) }
                    .getOrDefault(RuleTargetType.DOMAIN)

                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        if (targetValue.isNotBlank()) {
                            app.telemetryRepository.resolvePendingThreat(
                                logId = logId,
                                target = targetValue,
                                targetType = targetType,
                                displayName = displayName.ifBlank { targetValue },
                                block = isBlock,
                                reason = if (isBlock) "Diblokir via notifikasi: $reason" else "Diizinkan via notifikasi",
                            )
                        }
                        if (notifId > 0) {
                            app.alertManager.cancel(notifId)
                        }
                    } finally {
                        pendingResult.finish()
                    }
                }
            }

            else -> pendingResult.finish()
        }
    }

    companion object {
        const val ACTION_BLOCK_TARGET = "com.example.action.BLOCK_TARGET"
        const val ACTION_ALLOW_TARGET = "com.example.action.ALLOW_TARGET"
        const val ACTION_STOP_MONITORING = "com.example.action.STOP_MONITORING"
    }
}
