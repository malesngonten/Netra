package com.example.service

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.example.MainActivity
import com.example.R
import com.example.data.model.ThreatLevel
import com.example.network.NetworkFormatters
import java.util.concurrent.atomic.AtomicInteger

class ThreatAlertManager(private val context: Context) {

    private val manager =
        context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    private val nextAlertId = AtomicInteger(2000)

    fun ensureChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val monitorChannel = NotificationChannel(
                CHANNEL_MONITOR,
                context.getString(R.string.channel_monitor_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = context.getString(R.string.channel_monitor_desc)
                setShowBadge(false)
            }
            val threatChannel = NotificationChannel(
                CHANNEL_THREAT,
                context.getString(R.string.channel_threat_name),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = context.getString(R.string.channel_threat_desc)
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 220, 120, 220)
                setShowBadge(true)
            }
            manager.createNotificationChannel(monitorChannel)
            manager.createNotificationChannel(threatChannel)
        }
    }

    fun buildMonitorNotification(
        title: String = context.getString(R.string.notif_monitor_title),
        rxBps: Long = 0L,
        txBps: Long = 0L,
        threatsCount: Int = 0,
    ): Notification {
        ensureChannels()
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            context,
            100,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopIntent = Intent(context, AlertActionReceiver::class.java).apply {
            action = AlertActionReceiver.ACTION_STOP_MONITORING
        }
        val stopPending = PendingIntent.getBroadcast(
            context,
            101,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val speedLine = "↓ ${NetworkFormatters.formatSpeedCompact(rxBps)}  •  ↑ ${NetworkFormatters.formatSpeedCompact(txBps)}"
        val detail = if (threatsCount > 0) "$speedLine  •  $threatsCount ancaman" else "$speedLine  •  Aman"

        return NotificationCompat.Builder(context, CHANNEL_MONITOR)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title)
            .setContentText(detail)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPending)
            .addAction(0, context.getString(R.string.notif_stop), stopPending)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()
    }

    fun updateMonitorNotification(rxBps: Long, txBps: Long, threatsCount: Int) {
        if (!canPostNotifications()) return
        manager.notify(
            NOTIF_ID_VPN,
            buildMonitorNotification(rxBps = rxBps, txBps = txBps, threatsCount = threatsCount)
        )
    }

    fun sendThreatAlert(
        logId: Long,
        appName: String,
        packageName: String,
        target: String,
        targetType: String,
        destinationPort: Int,
        threatLevel: ThreatLevel,
        reason: String,
        autoBlocked: Boolean,
        withSoundVibration: Boolean,
    ) {
        if (!canPostNotifications()) return
        ensureChannels()

        val notifId = nextAlertId.incrementAndGet()
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_NAV_TAB, "traffic")
        }
        val openPending = PendingIntent.getActivity(
            context,
            notifId,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val blockIntent = Intent(context, AlertActionReceiver::class.java).apply {
            action = AlertActionReceiver.ACTION_BLOCK_TARGET
            putExtra(EXTRA_LOG_ID, logId)
            putExtra(EXTRA_TARGET_VALUE, target)
            putExtra(EXTRA_TARGET_TYPE, targetType)
            putExtra(EXTRA_DISPLAY_NAME, "$appName ($target)")
            putExtra(EXTRA_PACKAGE_NAME, packageName)
            putExtra(EXTRA_REASON, reason)
            putExtra(EXTRA_NOTIF_ID, notifId)
        }
        val allowIntent = Intent(context, AlertActionReceiver::class.java).apply {
            action = AlertActionReceiver.ACTION_ALLOW_TARGET
            putExtra(EXTRA_LOG_ID, logId)
            putExtra(EXTRA_TARGET_VALUE, target)
            putExtra(EXTRA_TARGET_TYPE, targetType)
            putExtra(EXTRA_DISPLAY_NAME, "$appName ($target)")
            putExtra(EXTRA_PACKAGE_NAME, packageName)
            putExtra(EXTRA_REASON, reason)
            putExtra(EXTRA_NOTIF_ID, notifId)
        }

        val blockPending = PendingIntent.getBroadcast(
            context,
            notifId + 10000,
            blockIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val allowPending = PendingIntent.getBroadcast(
            context,
            notifId + 20000,
            allowIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val titlePrefix = if (autoBlocked) "Diblokir Otomatis" else "Peringatan ${threatLevel.labelId}"
        val contentText = "$appName → $target:$destinationPort"
        val bigText = buildString {
            append("Aplikasi: ").append(appName).append('\n')
            append("Tujuan: ").append(target).append(':').append(destinationPort).append('\n')
            append("Indikasi: ").append(reason)
        }

        val builder = NotificationCompat.Builder(context, CHANNEL_THREAT)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("$titlePrefix: Aktivitas Mencurigakan")
            .setContentText(contentText)
            .setStyle(NotificationCompat.BigTextStyle().bigText(bigText))
            .setContentIntent(openPending)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)

        if (!withSoundVibration) {
            builder.setSilent(true)
        }

        if (autoBlocked) {
            builder.addAction(0, context.getString(R.string.notif_allow), allowPending)
        } else {
            builder.addAction(0, context.getString(R.string.notif_block_now), blockPending)
            builder.addAction(0, context.getString(R.string.notif_allow), allowPending)
        }

        manager.notify(notifId, builder.build())
    }

    fun sendUpdateAvailableNotification(versionTag: String, title: String) {
        if (!canPostNotifications()) return
        ensureChannels()
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_NAV_TAB, "settings")
        }
        val openPending = PendingIntent.getActivity(
            context,
            NOTIF_ID_UPDATE,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notif = NotificationCompat.Builder(context, CHANNEL_THREAT)
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentTitle("Pembaruan Netra Tersedia ($versionTag)")
            .setContentText(title)
            .setContentIntent(openPending)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .build()
        manager.notify(NOTIF_ID_UPDATE, notif)
    }

    fun cancel(notifId: Int) {
        manager.cancel(notifId)
    }

    private fun canPostNotifications(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    companion object {
        const val CHANNEL_MONITOR = "monitor_service_channel"
        const val CHANNEL_THREAT = "threat_alert_channel"
        const val NOTIF_ID_VPN = 1001
        const val NOTIF_ID_OVERLAY = 1002
        const val NOTIF_ID_UPDATE = 1003

        const val EXTRA_LOG_ID = "extra_log_id"
        const val EXTRA_TARGET_VALUE = "extra_target_value"
        const val EXTRA_TARGET_TYPE = "extra_target_type"
        const val EXTRA_DISPLAY_NAME = "extra_display_name"
        const val EXTRA_PACKAGE_NAME = "extra_package_name"
        const val EXTRA_REASON = "extra_reason"
        const val EXTRA_NOTIF_ID = "extra_notif_id"
        const val EXTRA_NAV_TAB = "extra_nav_tab"
    }
}
