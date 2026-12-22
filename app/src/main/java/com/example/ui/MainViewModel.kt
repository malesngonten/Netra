package com.example.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.WaspadaNetApp
import com.example.data.local.FirewallRuleEntity
import com.example.data.local.TrafficLogEntity
import com.example.data.model.ActivePendingThreat
import com.example.data.model.AppTrafficInfo
import com.example.data.model.BlockMode
import com.example.data.model.MonitorSettings
import com.example.data.model.RuleAction
import com.example.data.model.RuleTargetType
import com.example.data.model.SensitivityLevel
import com.example.data.model.SpeedSample
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as WaspadaNetApp
    private val repo = app.telemetryRepository
    private val settingsRepo = app.settingsRepository

    val isVpnRunning: StateFlow<Boolean> = repo.isVpnRunning
    val isOverlayRunning: StateFlow<Boolean> = repo.isOverlayRunning
    val currentDownloadBps: StateFlow<Long> = repo.currentDownloadBps
    val currentUploadBps: StateFlow<Long> = repo.currentUploadBps
    val sessionRxBytes: StateFlow<Long> = repo.sessionRxBytes
    val sessionTxBytes: StateFlow<Long> = repo.sessionTxBytes
    val peakDownloadBps: StateFlow<Long> = repo.peakDownloadBps
    val peakUploadBps: StateFlow<Long> = repo.peakUploadBps
    val speedHistory: StateFlow<List<SpeedSample>> = repo.speedHistory
    val appTrafficList: StateFlow<List<AppTrafficInfo>> = repo.appTrafficList
    val activePendingThreat: StateFlow<ActivePendingThreat?> = repo.activePendingThreat
    val hasUsagePermission: StateFlow<Boolean> = repo.hasUsagePermission

    val settings: StateFlow<MonitorSettings> = settingsRepo.settingsFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = MonitorSettings(),
    )

    val recentLogs: StateFlow<List<TrafficLogEntity>> = repo.recentLogsFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList(),
    )

    val firewallRules: StateFlow<List<FirewallRuleEntity>> = repo.allRulesFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList(),
    )

    val threatCount: StateFlow<Int> = repo.threatCountFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = 0,
    )

    val blockedCount: StateFlow<Int> = repo.blockedCountFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = 0,
    )

    val pendingCount: StateFlow<Int> = repo.pendingCountFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = 0,
    )

    fun observeLogsForApp(packageName: String): Flow<List<TrafficLogEntity>> =
        repo.observeLogsForApp(packageName)

    fun refreshPermissions() {
        repo.refreshPermissionState()
    }

    fun toggleAppBlock(packageName: String, appName: String, shouldBlock: Boolean) {
        viewModelScope.launch {
            repo.toggleAppBlock(packageName, appName, shouldBlock)
        }
    }

    fun addCustomRule(
        targetType: RuleTargetType,
        targetValue: String,
        displayName: String,
        action: RuleAction,
        reason: String,
    ) {
        viewModelScope.launch {
            repo.addRule(targetType, targetValue, displayName, action, reason)
        }
    }

    fun removeRule(ruleId: Long) {
        viewModelScope.launch {
            repo.removeRule(ruleId)
        }
    }

    fun resolvePendingThreat(threat: ActivePendingThreat, block: Boolean) {
        viewModelScope.launch {
            val type = if (threat.target == threat.destinationIp) {
                RuleTargetType.IP
            } else {
                RuleTargetType.DOMAIN
            }
            repo.resolvePendingThreat(
                logId = threat.logId,
                target = threat.target,
                targetType = type,
                displayName = "${threat.appName} (${threat.target})",
                block = block,
                reason = if (block) "Diblokir dari dasbor: ${threat.reason}" else "Diizinkan oleh pengguna",
            )
        }
    }

    fun resolveLogTarget(log: TrafficLogEntity, targetType: RuleTargetType, targetValue: String, block: Boolean) {
        viewModelScope.launch {
            repo.resolvePendingThreat(
                logId = log.id,
                target = targetValue,
                targetType = targetType,
                displayName = if (targetType == RuleTargetType.APP) log.appName else targetValue,
                block = block,
                reason = if (block) "Diblokir dari inspektur: ${log.threatReason}" else "Diizinkan dari inspektur",
            )
        }
    }

    fun dismissActiveThreat() {
        repo.dismissActiveThreatBanner()
    }

    fun clearLogs() {
        viewModelScope.launch {
            repo.clearAllLogs()
        }
    }

    fun setBlockMode(mode: BlockMode) = viewModelScope.launch { settingsRepo.setBlockMode(mode) }
    fun setSensitivity(level: SensitivityLevel) = viewModelScope.launch { settingsRepo.setSensitivity(level) }
    fun setUploadSpikeThreshold(kbps: Int) = viewModelScope.launch { settingsRepo.setUploadSpikeThreshold(kbps) }
    fun setInstantAlerts(enabled: Boolean) = viewModelScope.launch { settingsRepo.setInstantAlerts(enabled) }
    fun setAlertSoundVibration(enabled: Boolean) = viewModelScope.launch { settingsRepo.setAlertSoundVibration(enabled) }
    fun setMonitorDns(enabled: Boolean) = viewModelScope.launch { settingsRepo.setMonitorDns(enabled) }
    fun setMonitorTlsSni(enabled: Boolean) = viewModelScope.launch { settingsRepo.setMonitorTlsSni(enabled) }
    fun setOverlayOpacity(opacity: Float) = viewModelScope.launch { settingsRepo.setOverlayOpacity(opacity) }
    fun setOverlayCompact(compact: Boolean) = viewModelScope.launch { settingsRepo.setOverlayCompact(compact) }
    fun setAutoStartOverlay(enabled: Boolean) = viewModelScope.launch { settingsRepo.setAutoStartOverlay(enabled) }
}
