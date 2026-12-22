package com.example.network

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

data class ResolvedApp(
    val uid: Int,
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
)

class AppInfoResolver(private val context: Context) {

    private val pm: PackageManager = context.packageManager
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val uidCache = ConcurrentHashMap<Int, ResolvedApp>()
    private val dnsToAppCache = ConcurrentHashMap<String, ResolvedApp>()

    fun resolveByUid(uid: Int): ResolvedApp {
        if (uid <= 0) {
            return ResolvedApp(uid = uid, packageName = "system.unknown", appName = "Sistem / Tidak Dikenal", isSystemApp = true)
        }
        uidCache[uid]?.let { return it }
        val resolved = runCatching {
            val packages = pm.getPackagesForUid(uid)
            val pkg = packages?.firstOrNull()
            if (pkg != null) {
                val info = pm.getApplicationInfo(pkg, 0)
                val label = pm.getApplicationLabel(info).toString()
                val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                ResolvedApp(uid = uid, packageName = pkg, appName = label, isSystemApp = isSystem)
            } else {
                ResolvedApp(uid = uid, packageName = "uid.$uid", appName = "Proses UID $uid", isSystemApp = true)
            }
        }.getOrElse {
            ResolvedApp(uid = uid, packageName = "uid.$uid", appName = "Proses UID $uid", isSystemApp = true)
        }
        uidCache[uid] = resolved
        return resolved
    }

    fun resolveConnectionOwner(
        protocolNumber: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
        domainHint: String? = null,
    ): ResolvedApp {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val uid = runCatching {
                val local = InetSocketAddress(srcIp, srcPort)
                val remote = InetSocketAddress(dstIp, dstPort)
                connectivityManager.getConnectionOwnerUid(protocolNumber, local, remote)
            }.getOrDefault(Process.INVALID_UID)
            if (uid != Process.INVALID_UID && uid > 0) {
                val app = resolveByUid(uid)
                if (!domainHint.isNullOrBlank()) {
                    dnsToAppCache[domainHint.lowercase()] = app
                }
                return app
            }
        }
        if (!domainHint.isNullOrBlank()) {
            dnsToAppCache[domainHint.lowercase()]?.let { return it }
        }
        return ResolvedApp(
            uid = -1,
            packageName = "unknown.network",
            appName = "Aplikasi Lain / Sistem",
            isSystemApp = false,
        )
    }

    fun getInstalledInternetApps(): List<ResolvedApp> {
        return runCatching {
            val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledApplications(0)
            }
            apps.filter { it.packageName != context.packageName }
                .map { info ->
                    val label = runCatching { pm.getApplicationLabel(info).toString() }
                        .getOrDefault(info.packageName)
                    val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    ResolvedApp(
                        uid = info.uid,
                        packageName = info.packageName,
                        appName = label,
                        isSystemApp = isSystem,
                    )
                }
                .distinctBy { it.packageName }
                .sortedBy { it.appName.lowercase() }
        }.getOrDefault(emptyList())
    }

    fun hasUsageStatsPermission(): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    /**
     * Reads real per-app historical Rx/Tx bytes over the last 24 hours via NetworkStatsManager.
     * Requires PACKAGE_USAGE_STATS permission granted by user.
     */
    fun queryNetworkUsageLast24h(): Map<Int, Pair<Long, Long>> {
        if (!hasUsageStatsPermission()) return emptyMap()
        val nsm = context.getSystemService(Context.NETWORK_STATS_SERVICE) as? NetworkStatsManager
            ?: return emptyMap()
        val end = System.currentTimeMillis()
        val start = end - 24L * 60L * 60L * 1000L
        val totals = HashMap<Int, Pair<Long, Long>>()

        fun accumulate(@Suppress("DEPRECATION") type: Int) {
            runCatching {
                val stats: NetworkStats = nsm.querySummary(type, null, start, end)
                val bucket = NetworkStats.Bucket()
                while (stats.hasNextBucket()) {
                    stats.getNextBucket(bucket)
                    val prev = totals[bucket.uid] ?: (0L to 0L)
                    totals[bucket.uid] = (prev.first + bucket.rxBytes) to (prev.second + bucket.txBytes)
                }
                stats.close()
            }
        }

        @Suppress("DEPRECATION")
        accumulate(ConnectivityManager.TYPE_WIFI)
        @Suppress("DEPRECATION")
        accumulate(ConnectivityManager.TYPE_MOBILE)
        return totals
    }
}
