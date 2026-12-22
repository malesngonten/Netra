package com.example.data

import android.content.Context
import android.net.TrafficStats
import com.example.data.local.AppDatabase
import com.example.data.local.FirewallRuleEntity
import com.example.data.local.TrafficLogEntity
import com.example.data.model.ActionTaken
import com.example.data.model.ActivePendingThreat
import com.example.data.model.AppTrafficInfo
import com.example.data.model.MonitorSettings
import com.example.data.model.RuleAction
import com.example.data.model.RuleTargetType
import com.example.data.model.SpeedSample
import com.example.data.model.ThreatLevel
import com.example.data.preferences.SettingsRepository
import com.example.network.AppInfoResolver
import com.example.network.ResolvedApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class LiveTelemetryRepository(
    context: Context,
    private val database: AppDatabase,
    val settingsRepository: SettingsRepository,
) {
    val appResolver = AppInfoResolver(context)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val trafficDao = database.trafficLogDao()
    private val ruleDao = database.firewallRuleDao()

    val recentLogsFlow: Flow<List<TrafficLogEntity>> = trafficDao.observeRecentLogs(300)
    val suspiciousLogsFlow: Flow<List<TrafficLogEntity>> = trafficDao.observeSuspiciousLogs()
    val allRulesFlow: Flow<List<FirewallRuleEntity>> = ruleDao.observeAllRules()
    val threatCountFlow: Flow<Int> = trafficDao.observeThreatCount()
    val blockedCountFlow: Flow<Int> = trafficDao.observeBlockedCount()
    val pendingCountFlow: Flow<Int> = trafficDao.observePendingCount()

    fun observeLogsForApp(packageName: String): Flow<List<TrafficLogEntity>> =
        trafficDao.observeLogsForApp(packageName)

    private val _isVpnRunning = MutableStateFlow(false)
    val isVpnRunning: StateFlow<Boolean> = _isVpnRunning.asStateFlow()

    private val _isOverlayRunning = MutableStateFlow(false)
    val isOverlayRunning: StateFlow<Boolean> = _isOverlayRunning.asStateFlow()

    private val _currentDownloadBps = MutableStateFlow(0L)
    val currentDownloadBps: StateFlow<Long> = _currentDownloadBps.asStateFlow()

    private val _currentUploadBps = MutableStateFlow(0L)
    val currentUploadBps: StateFlow<Long> = _currentUploadBps.asStateFlow()

    private val _sessionRxBytes = MutableStateFlow(0L)
    val sessionRxBytes: StateFlow<Long> = _sessionRxBytes.asStateFlow()

    private val _sessionTxBytes = MutableStateFlow(0L)
    val sessionTxBytes: StateFlow<Long> = _sessionTxBytes.asStateFlow()

    private val _peakDownloadBps = MutableStateFlow(0L)
    val peakDownloadBps: StateFlow<Long> = _peakDownloadBps.asStateFlow()

    private val _peakUploadBps = MutableStateFlow(0L)
    val peakUploadBps: StateFlow<Long> = _peakUploadBps.asStateFlow()

    private val _speedHistory = MutableStateFlow<List<SpeedSample>>(emptyList())
    val speedHistory: StateFlow<List<SpeedSample>> = _speedHistory.asStateFlow()

    private val _appTrafficList = MutableStateFlow<List<AppTrafficInfo>>(emptyList())
    val appTrafficList: StateFlow<List<AppTrafficInfo>> = _appTrafficList.asStateFlow()

    private val _activePendingThreat = MutableStateFlow<ActivePendingThreat?>(null)
    val activePendingThreat: StateFlow<ActivePendingThreat?> = _activePendingThreat.asStateFlow()

    private val _latestDomainPreview = MutableStateFlow<String>("Menunggu lalu lintas...")
    val latestDomainPreview: StateFlow<String> = _latestDomainPreview.asStateFlow()

    private val _latestAppPreview = MutableStateFlow<String>("Siaga")
    val latestAppPreview: StateFlow<String> = _latestAppPreview.asStateFlow()

    private val _hasUsagePermission = MutableStateFlow(appResolver.hasUsageStatsPermission())
    val hasUsagePermission: StateFlow<Boolean> = _hasUsagePermission.asStateFlow()

    private val _currentSettings = MutableStateFlow(MonitorSettings())
    val currentSettings: StateFlow<MonitorSettings> = _currentSettings.asStateFlow()

    // In-memory O(1) firewall rule caches for the VPN hot path
    private val blockedApps = ConcurrentHashMap.newKeySet<String>()
    private val allowedApps = ConcurrentHashMap.newKeySet<String>()
    private val blockedDomains = ConcurrentHashMap.newKeySet<String>()
    private val allowedDomains = ConcurrentHashMap.newKeySet<String>()
    private val blockedIps = ConcurrentHashMap.newKeySet<String>()
    private val allowedIps = ConcurrentHashMap.newKeySet<String>()

    // Live VPN per-app counters
    private class LiveAppAccumulator(
        val app: ResolvedApp,
        val rxBytes: AtomicLong = AtomicLong(0L),
        val txBytes: AtomicLong = AtomicLong(0L),
        val recentRxDelta: AtomicLong = AtomicLong(0L),
        val recentTxDelta: AtomicLong = AtomicLong(0L),
        val connections: AtomicLong = AtomicLong(0L),
        val suspicious: AtomicLong = AtomicLong(0L),
        val blocked: AtomicLong = AtomicLong(0L),
        val lastActiveMs: AtomicLong = AtomicLong(0L),
        val domains: MutableList<String> = mutableListOf(),
    )

    private val liveAppMap = ConcurrentHashMap<String, LiveAppAccumulator>()
    private val threatFlagThisSecond = AtomicBoolean(false)
    private var samplerJob: Job? = null
    private var installedAppsCache: List<ResolvedApp> = emptyList()
    private var historicalUsageCache: Map<Int, Pair<Long, Long>> = emptyMap()
    private var lastHistoricalRefreshMs = 0L

    init {
        scope.launch {
            settingsRepository.settingsFlow.collect { _currentSettings.value = it }
        }
        scope.launch {
            ruleDao.observeAllRules().collect { rules ->
                refreshRuleCaches(rules)
                publishAppTrafficSnapshot()
            }
        }
        startBandwidthSampler()
    }

    private fun refreshRuleCaches(rules: List<FirewallRuleEntity>) {
        blockedApps.clear()
        allowedApps.clear()
        blockedDomains.clear()
        allowedDomains.clear()
        blockedIps.clear()
        allowedIps.clear()
        rules.forEach { r ->
            val value = r.targetValue.lowercase()
            when (runCatching { RuleTargetType.valueOf(r.targetType) }.getOrNull()) {
                RuleTargetType.APP -> if (r.ruleAction == RuleAction.BLOCK.name) blockedApps.add(value) else allowedApps.add(value)
                RuleTargetType.DOMAIN -> if (r.ruleAction == RuleAction.BLOCK.name) blockedDomains.add(value) else allowedDomains.add(value)
                RuleTargetType.IP -> if (r.ruleAction == RuleAction.BLOCK.name) blockedIps.add(value) else allowedIps.add(value)
                null -> Unit
            }
        }
    }

    private fun startBandwidthSampler() {
        if (samplerJob?.isActive == true) return
        samplerJob = scope.launch {
            var prevRx = TrafficStats.getTotalRxBytes().takeIf { it >= 0L } ?: 0L
            var prevTx = TrafficStats.getTotalTxBytes().takeIf { it >= 0L } ?: 0L
            var prevTime = System.currentTimeMillis()
            val history = ArrayDeque<SpeedSample>(MAX_HISTORY_POINTS + 1)

            // Seed initial flat zero baseline so chart draws immediately without waiting
            val now0 = System.currentTimeMillis()
            for (i in 29 downTo 0) {
                history.addLast(SpeedSample(now0 - i * 1000L, 0L, 0L, false))
            }
            _speedHistory.value = history.toList()

            while (isActive) {
                delay(1000L)
                val now = System.currentTimeMillis()
                val elapsedMs = (now - prevTime).coerceAtLeast(250L)

                val totalRx = TrafficStats.getTotalRxBytes().takeIf { it >= 0L } ?: prevRx
                val totalTx = TrafficStats.getTotalTxBytes().takeIf { it >= 0L } ?: prevTx

                val rawDeltaRx = (totalRx - prevRx).coerceAtLeast(0L)
                val rawDeltaTx = (totalTx - prevTx).coerceAtLeast(0L)
                prevRx = totalRx
                prevTx = totalTx
                prevTime = now

                val rxBps = (rawDeltaRx * 1000L) / elapsedMs
                val txBps = (rawDeltaTx * 1000L) / elapsedMs

                _currentDownloadBps.value = rxBps
                _currentUploadBps.value = txBps
                _sessionRxBytes.update { it + rawDeltaRx }
                _sessionTxBytes.update { it + rawDeltaTx }
                _peakDownloadBps.update { maxOf(it, rxBps) }
                _peakUploadBps.update { maxOf(it, txBps) }

                val hadThreat = threatFlagThisSecond.getAndSet(false)
                if (history.size >= MAX_HISTORY_POINTS) history.removeFirst()
                history.addLast(SpeedSample(now, rxBps, txBps, hadThreat))
                _speedHistory.value = history.toList()

                if (now - lastHistoricalRefreshMs > 8_000L || installedAppsCache.isEmpty()) {
                    refreshInstalledAppsAndStats()
                    lastHistoricalRefreshMs = now
                }
                publishAppTrafficSnapshot()
            }
        }
    }

    fun refreshPermissionState() {
        val granted = appResolver.hasUsageStatsPermission()
        _hasUsagePermission.value = granted
        if (granted) {
            scope.launch {
                refreshInstalledAppsAndStats()
                publishAppTrafficSnapshot()
            }
        }
    }

    private fun refreshInstalledAppsAndStats() {
        val hasPerm = appResolver.hasUsageStatsPermission()
        _hasUsagePermission.value = hasPerm
        if (installedAppsCache.isEmpty()) {
            installedAppsCache = appResolver.getInstalledInternetApps()
        }
        if (hasPerm) {
            historicalUsageCache = appResolver.queryNetworkUsageLast24h()
        }
    }

    private fun publishAppTrafficSnapshot() {
        val map = HashMap<String, AppTrafficInfo>()

        // Seed with installed apps + historical 24h NetworkStatsManager usage
        installedAppsCache.forEach { app ->
            val hist = historicalUsageCache[app.uid] ?: (0L to 0L)
            map[app.packageName] = AppTrafficInfo(
                packageName = app.packageName,
                appName = app.appName,
                uid = app.uid,
                rxBytes = hist.first,
                txBytes = hist.second,
                isBlocked = blockedApps.contains(app.packageName.lowercase()),
                isSystemApp = app.isSystemApp,
            )
        }

        // Overlay live VPN packet counters
        liveAppMap.values.forEach { acc ->
            val pkg = acc.app.packageName
            val liveRx = acc.recentRxDelta.getAndSet(0L)
            val liveTx = acc.recentTxDelta.getAndSet(0L)
            val base = map[pkg]
            val domainsCopy = synchronized(acc.domains) { acc.domains.toList() }
            map[pkg] = AppTrafficInfo(
                packageName = pkg,
                appName = acc.app.appName,
                uid = acc.app.uid,
                rxBytes = (base?.rxBytes ?: 0L) + acc.rxBytes.get(),
                txBytes = (base?.txBytes ?: 0L) + acc.txBytes.get(),
                liveRxBps = liveRx,
                liveTxBps = liveTx,
                connectionCount = acc.connections.get().toInt(),
                suspiciousCount = acc.suspicious.get().toInt(),
                blockedCount = acc.blocked.get().toInt(),
                isBlocked = blockedApps.contains(pkg.lowercase()),
                isSystemApp = acc.app.isSystemApp,
                lastActiveMs = acc.lastActiveMs.get(),
                recentDomains = domainsCopy.take(12),
            )
        }

        _appTrafficList.value = map.values.sortedWith(
            compareByDescending<AppTrafficInfo> { it.suspiciousCount > 0 }
                .thenByDescending { it.liveRxBps + it.liveTxBps }
                .thenByDescending { it.rxBytes + it.txBytes }
                .thenBy { it.appName.lowercase() }
        )
    }

    fun setVpnRunning(running: Boolean) {
        _isVpnRunning.value = running
    }

    fun setOverlayRunning(running: Boolean) {
        _isOverlayRunning.value = running
    }

    fun isTargetBlocked(packageName: String, domain: String, ip: String): Boolean {
        val pkg = packageName.lowercase()
        val dom = domain.lowercase()
        val ipLow = ip.lowercase()

        // Explicit ALLOW rules override blocks
        if (dom.isNotBlank() && allowedDomains.contains(dom)) return false
        if (ipLow.isNotBlank() && allowedIps.contains(ipLow)) return false
        if (allowedApps.contains(pkg)) return false

        if (blockedApps.contains(pkg)) return true
        if (dom.isNotBlank()) {
            if (blockedDomains.contains(dom)) return true
            if (blockedDomains.any { dom.endsWith(".$it") }) return true
        }
        if (ipLow.isNotBlank() && blockedIps.contains(ipLow)) return true
        return false
    }

    fun isTargetExplicitlyAllowed(packageName: String, domain: String, ip: String): Boolean {
        val pkg = packageName.lowercase()
        val dom = domain.lowercase()
        val ipLow = ip.lowercase()
        return allowedApps.contains(pkg) ||
            (dom.isNotBlank() && (allowedDomains.contains(dom) || allowedDomains.any { dom.endsWith(".$it") })) ||
            (ipLow.isNotBlank() && allowedIps.contains(ipLow))
    }

    fun recordLiveAppBytes(app: ResolvedApp, rxDelta: Long, txDelta: Long, domain: String? = null) {
        val acc = liveAppMap.getOrPut(app.packageName) { LiveAppAccumulator(app) }
        if (rxDelta > 0L) {
            acc.rxBytes.addAndGet(rxDelta)
            acc.recentRxDelta.addAndGet(rxDelta)
        }
        if (txDelta > 0L) {
            acc.txBytes.addAndGet(txDelta)
            acc.recentTxDelta.addAndGet(txDelta)
        }
        acc.lastActiveMs.set(System.currentTimeMillis())
        if (!domain.isNullOrBlank()) {
            synchronized(acc.domains) {
                acc.domains.remove(domain)
                acc.domains.add(0, domain)
                if (acc.domains.size > 20) acc.domains.removeAt(acc.domains.lastIndex)
            }
            _latestDomainPreview.value = domain
            _latestAppPreview.value = app.appName
        }
    }

    suspend fun recordTrafficEvent(
        app: ResolvedApp,
        domain: String,
        urlOrPath: String,
        destinationIp: String,
        destinationPort: Int,
        protocol: String,
        direction: String,
        bytesSent: Long,
        bytesReceived: Long,
        threatLevel: ThreatLevel,
        threatScore: Int,
        threatReason: String,
        actionTaken: ActionTaken,
    ): Long {
        val acc = liveAppMap.getOrPut(app.packageName) { LiveAppAccumulator(app) }
        acc.connections.incrementAndGet()
        if (threatLevel.severity >= ThreatLevel.MEDIUM.severity) {
            acc.suspicious.incrementAndGet()
            threatFlagThisSecond.set(true)
        }
        if (actionTaken == ActionTaken.BLOCKED) {
            acc.blocked.incrementAndGet()
        }
        recordLiveAppBytes(app, bytesReceived, bytesSent, domain.ifBlank { destinationIp })

        val id = trafficDao.insertLog(
            TrafficLogEntity(
                timestamp = System.currentTimeMillis(),
                appName = app.appName,
                packageName = app.packageName,
                appUid = app.uid,
                domain = domain,
                urlOrPath = urlOrPath,
                destinationIp = destinationIp,
                destinationPort = destinationPort,
                protocol = protocol,
                direction = direction,
                bytesSent = bytesSent,
                bytesReceived = bytesReceived,
                threatLevel = threatLevel.name,
                threatScore = threatScore,
                threatReason = threatReason,
                actionTaken = actionTaken.name,
            )
        )

        if (actionTaken == ActionTaken.PENDING_APPROVAL) {
            _activePendingThreat.value = ActivePendingThreat(
                logId = id,
                appName = app.appName,
                packageName = app.packageName,
                target = domain.ifBlank { destinationIp },
                destinationIp = destinationIp,
                destinationPort = destinationPort,
                protocol = protocol,
                threatLevel = threatLevel,
                reason = threatReason,
                timestampMs = System.currentTimeMillis(),
            )
        }
        if (id % 250L == 0L) {
            trafficDao.pruneOldLogs()
        }
        return id
    }

    suspend fun addRule(
        targetType: RuleTargetType,
        targetValue: String,
        displayName: String,
        action: RuleAction,
        reason: String,
    ) {
        val clean = targetValue.trim().lowercase()
        if (clean.isBlank()) return
        ruleDao.upsertRule(
            FirewallRuleEntity(
                targetType = targetType.name,
                targetValue = clean,
                displayName = displayName.ifBlank { targetValue },
                ruleAction = action.name,
                reason = reason,
            )
        )
        val resolvedAction = if (action == RuleAction.BLOCK) ActionTaken.BLOCKED.name else ActionTaken.ALLOWED.name
        trafficDao.resolvePendingForTarget(clean, resolvedAction)
        val pending = _activePendingThreat.value
        if (pending != null &&
            (pending.target.equals(clean, true) ||
                pending.destinationIp.equals(clean, true) ||
                pending.packageName.equals(clean, true))
        ) {
            _activePendingThreat.value = null
        }
    }

    suspend fun removeRule(ruleId: Long) {
        ruleDao.deleteRuleById(ruleId)
    }

    suspend fun toggleAppBlock(packageName: String, appName: String, shouldBlock: Boolean) {
        val clean = packageName.trim().lowercase()
        if (shouldBlock) {
            addRule(
                targetType = RuleTargetType.APP,
                targetValue = clean,
                displayName = appName,
                action = RuleAction.BLOCK,
                reason = "Diblokir manual oleh pengguna",
            )
        } else {
            ruleDao.deleteByTarget(RuleTargetType.APP.name, clean)
        }
    }

    suspend fun resolvePendingThreat(logId: Long, target: String, targetType: RuleTargetType, displayName: String, block: Boolean, reason: String) {
        val action = if (block) RuleAction.BLOCK else RuleAction.ALLOW
        addRule(targetType, target, displayName, action, reason)
        trafficDao.updateActionTaken(
            logId,
            if (block) ActionTaken.BLOCKED.name else ActionTaken.ALLOWED.name
        )
        if (_activePendingThreat.value?.logId == logId) {
            _activePendingThreat.value = null
        }
    }

    fun dismissActiveThreatBanner() {
        _activePendingThreat.value = null
    }

    suspend fun clearAllLogs() {
        trafficDao.clearAll()
        liveAppMap.clear()
        _activePendingThreat.value = null
    }

    companion object {
        const val MAX_HISTORY_POINTS = 60
    }
}
