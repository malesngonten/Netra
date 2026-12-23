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
import com.example.data.model.VpnInspectMode
import com.example.service.PacketMonitorVpnService
import com.example.update.ReleaseUpdateInfo
import com.example.update.UpdateCheckResult
import com.example.update.UpdateUiState
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as WaspadaNetApp
    private val repo = app.telemetryRepository
    private val settingsRepo = app.settingsRepository
    private val updateManager = app.updateManager
    private val alertManager = app.alertManager

    private val _updateState = MutableStateFlow<UpdateUiState>(UpdateUiState.Idle)
    val updateState: StateFlow<UpdateUiState> = _updateState.asStateFlow()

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
    fun setAutoCheckUpdates(enabled: Boolean) = viewModelScope.launch { settingsRepo.setAutoCheckUpdates(enabled) }
    fun setAutoDownloadUpdates(enabled: Boolean) = viewModelScope.launch { settingsRepo.setAutoDownloadUpdates(enabled) }

    fun setVpnInspectMode(mode: VpnInspectMode) {
        viewModelScope.launch {
            settingsRepo.setVpnInspectMode(mode)
            if (isVpnRunning.value) {
                PacketMonitorVpnService.restart(app)
            }
        }
    }

    fun toggleBypassApp(packageName: String, bypass: Boolean) {
        viewModelScope.launch {
            settingsRepo.toggleBypassApp(packageName, bypass)
            if (isVpnRunning.value) {
                PacketMonitorVpnService.restart(app)
            }
        }
    }

    fun canRequestPackageInstalls(): Boolean = updateManager.canRequestPackageInstalls()
    fun buildInstallPermissionIntent() = updateManager.buildInstallPermissionIntent()

    fun autoCheckUpdatesOnLaunch() {
        viewModelScope.launch {
            val current = settingsRepo.settingsFlow.first()
            if (!current.autoCheckUpdates) return@launch
            checkForUpdates(manual = false)
        }
    }

    fun checkForUpdates(manual: Boolean = true) {
        if (_updateState.value is UpdateUiState.Checking || _updateState.value is UpdateUiState.Downloading) return
        viewModelScope.launch {
            val current = settingsRepo.settingsFlow.first()
            _updateState.value = UpdateUiState.Checking
            when (val result = updateManager.checkForUpdates(
                repo = current.githubRepo,
                lastKnownCommitSha = current.lastKnownCommitSha,
            )) {
                is UpdateCheckResult.Available -> {
                    val info = result.info
                    settingsRepo.setLastUpdateCheck(System.currentTimeMillis())
                    if (info.commitSha.isNotBlank()) {
                        settingsRepo.setLastKnownCommitSha(info.commitSha)
                    }
                    _updateState.value = UpdateUiState.UpdateAvailable(info)
                    if (!manual && current.instantAlertNotifications) {
                        alertManager.sendUpdateAvailableNotification(info.versionTag, info.title)
                    }
                    if (current.autoDownloadUpdates && info.apkDownloadUrl != null) {
                        downloadAndPrepareUpdate(info)
                    }
                }

                is UpdateCheckResult.UpToDate -> {
                    val now = System.currentTimeMillis()
                    settingsRepo.setLastUpdateCheck(now)
                    if (result.latestCommitSha.isNotBlank()) {
                        settingsRepo.setLastKnownCommitSha(result.latestCommitSha)
                    }
                    _updateState.value = UpdateUiState.UpToDate(
                        currentVersion = result.currentVersion,
                        checkedAtMs = now,
                        latestCommitSha = result.latestCommitSha,
                    )
                }

                is UpdateCheckResult.Error -> {
                    if (manual) {
                        _updateState.value = UpdateUiState.Error(result.message)
                    } else {
                        _updateState.value = UpdateUiState.Idle
                    }
                }
            }
        }
    }

    fun downloadAndPrepareUpdate(info: ReleaseUpdateInfo) {
        if (info.apkDownloadUrl == null) return
        viewModelScope.launch {
            _updateState.value = UpdateUiState.Downloading(info, 0f, 0L, info.apkSizeBytes)
            val result = updateManager.downloadApk(info) { progress, downloaded, total ->
                _updateState.value = UpdateUiState.Downloading(info, progress, downloaded, total)
            }
            result.onSuccess { file ->
                _updateState.value = UpdateUiState.ReadyToInstall(info, file)
            }.onFailure { err ->
                _updateState.value = UpdateUiState.Error(
                    err.localizedMessage ?: "Gagal mengunduh file pembaruan APK."
                )
            }
        }
    }

    fun installDownloadedUpdate(apkFile: java.io.File): Boolean {
        if (!updateManager.canRequestPackageInstalls()) {
            return false
        }
        updateManager.launchApkInstaller(apkFile).onFailure { err ->
            _updateState.value = UpdateUiState.Error(
                err.localizedMessage ?: "Tidak dapat membuka pemasang APK."
            )
        }
        return true
    }

    fun dismissUpdateBanner() {
        _updateState.value = UpdateUiState.Idle
    }
}
