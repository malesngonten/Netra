package com.example.network

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object NetworkFormatters {

    fun formatSpeed(bytesPerSecond: Long): String {
        val bps = bytesPerSecond.coerceAtLeast(0L)
        return when {
            bps < 1024L -> "$bps B/s"
            bps < 1024L * 1024L -> String.format(Locale.US, "%.1f KB/s", bps / 1024.0)
            else -> String.format(Locale.US, "%.2f MB/s", bps / (1024.0 * 1024.0))
        }
    }

    fun formatSpeedCompact(bytesPerSecond: Long): String {
        val bps = bytesPerSecond.coerceAtLeast(0L)
        return when {
            bps < 1024L -> "${bps}B/s"
            bps < 1024L * 1024L -> "${bps / 1024L}KB/s"
            else -> String.format(Locale.US, "%.1fMB/s", bps / (1024.0 * 1024.0))
        }
    }

    fun formatBytes(bytes: Long): String {
        val b = bytes.coerceAtLeast(0L)
        return when {
            b < 1024L -> "$b B"
            b < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", b / 1024.0)
            b < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1f MB", b / (1024.0 * 1024.0))
            else -> String.format(Locale.US, "%.2f GB", b / (1024.0 * 1024.0 * 1024.0))
        }
    }

    fun formatTime(timestampMs: Long): String {
        val sdf = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
        return sdf.format(Date(timestampMs))
    }

    fun formatDateTime(timestampMs: Long): String {
        val sdf = SimpleDateFormat("dd MMM, HH:mm:ss", Locale.getDefault())
        return sdf.format(Date(timestampMs))
    }
}
