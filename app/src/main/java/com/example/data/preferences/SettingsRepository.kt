package com.example.data.preferences

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.floatPreferencesKey
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.data.model.BlockMode
import com.example.data.model.MonitorSettings
import com.example.data.model.SensitivityLevel
import com.example.data.model.VpnInspectMode
import androidx.datastore.preferences.core.stringSetPreferencesKey
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.monitorDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "waspanet_settings"
)

class SettingsRepository(private val context: Context) {

    private object Keys {
        val BLOCK_MODE = stringPreferencesKey("block_mode")
        val VPN_INSPECT_MODE = stringPreferencesKey("vpn_inspect_mode")
        val BYPASSED_APPS = stringSetPreferencesKey("bypassed_apps")
        val SENSITIVITY = stringPreferencesKey("sensitivity")
        val UPLOAD_SPIKE_KBPS = intPreferencesKey("upload_spike_kbps")
        val INSTANT_ALERTS = booleanPreferencesKey("instant_alerts")
        val ALERT_SOUND_VIB = booleanPreferencesKey("alert_sound_vib")
        val MONITOR_DNS = booleanPreferencesKey("monitor_dns")
        val MONITOR_TLS_SNI = booleanPreferencesKey("monitor_tls_sni")
        val OVERLAY_OPACITY = floatPreferencesKey("overlay_opacity")
        val OVERLAY_COMPACT = booleanPreferencesKey("overlay_compact")
        val OVERLAY_ENABLED = booleanPreferencesKey("overlay_enabled")
        val AUTO_START_OVERLAY = booleanPreferencesKey("auto_start_overlay")
        val AUTO_CHECK_UPDATES = booleanPreferencesKey("auto_check_updates")
        val AUTO_DOWNLOAD_UPDATES = booleanPreferencesKey("auto_download_updates")
        val GITHUB_REPO = stringPreferencesKey("github_repo")
        val LAST_UPDATE_CHECK_MS = androidx.datastore.preferences.core.longPreferencesKey("last_update_check_ms")
        val LAST_KNOWN_COMMIT_SHA = stringPreferencesKey("last_known_commit_sha")
    }

    val settingsFlow: Flow<MonitorSettings> = context.monitorDataStore.data.map { prefs ->
        MonitorSettings(
            blockMode = prefs[Keys.BLOCK_MODE]
                ?.let { runCatching { BlockMode.valueOf(it) }.getOrNull() }
                ?: BlockMode.ASK_APPROVAL,
            vpnInspectMode = prefs[Keys.VPN_INSPECT_MODE]
                ?.let { runCatching { VpnInspectMode.valueOf(it) }.getOrNull() }
                ?: VpnInspectMode.DNS_ONLY,
            bypassedApps = prefs[Keys.BYPASSED_APPS] ?: MonitorSettings.DEFAULT_BYPASSED_APPS,
            sensitivity = prefs[Keys.SENSITIVITY]
                ?.let { runCatching { SensitivityLevel.valueOf(it) }.getOrNull() }
                ?: SensitivityLevel.BALANCED,
            uploadSpikeThresholdKbps = prefs[Keys.UPLOAD_SPIKE_KBPS] ?: 250,
            instantAlertNotifications = prefs[Keys.INSTANT_ALERTS] ?: true,
            alertSoundVibration = prefs[Keys.ALERT_SOUND_VIB] ?: true,
            monitorDnsQueries = prefs[Keys.MONITOR_DNS] ?: true,
            monitorTlsSni = prefs[Keys.MONITOR_TLS_SNI] ?: true,
            overlayOpacity = prefs[Keys.OVERLAY_OPACITY] ?: 0.92f,
            overlayCompact = prefs[Keys.OVERLAY_COMPACT] ?: false,
            overlayEnabled = prefs[Keys.OVERLAY_ENABLED] ?: false,
            autoStartOverlayWithVpn = prefs[Keys.AUTO_START_OVERLAY] ?: false,
            autoCheckUpdates = prefs[Keys.AUTO_CHECK_UPDATES] ?: true,
            autoDownloadUpdates = prefs[Keys.AUTO_DOWNLOAD_UPDATES] ?: false,
            githubRepo = prefs[Keys.GITHUB_REPO] ?: "malesngonten/Netra",
            lastUpdateCheckMs = prefs[Keys.LAST_UPDATE_CHECK_MS] ?: 0L,
            lastKnownCommitSha = prefs[Keys.LAST_KNOWN_COMMIT_SHA] ?: "",
        )
    }

    suspend fun setBlockMode(mode: BlockMode) {
        context.monitorDataStore.edit { it[Keys.BLOCK_MODE] = mode.name }
    }

    suspend fun setSensitivity(level: SensitivityLevel) {
        context.monitorDataStore.edit { it[Keys.SENSITIVITY] = level.name }
    }

    suspend fun setUploadSpikeThreshold(kbps: Int) {
        context.monitorDataStore.edit { it[Keys.UPLOAD_SPIKE_KBPS] = kbps.coerceIn(50, 5000) }
    }

    suspend fun setInstantAlerts(enabled: Boolean) {
        context.monitorDataStore.edit { it[Keys.INSTANT_ALERTS] = enabled }
    }

    suspend fun setAlertSoundVibration(enabled: Boolean) {
        context.monitorDataStore.edit { it[Keys.ALERT_SOUND_VIB] = enabled }
    }

    suspend fun setMonitorDns(enabled: Boolean) {
        context.monitorDataStore.edit { it[Keys.MONITOR_DNS] = enabled }
    }

    suspend fun setMonitorTlsSni(enabled: Boolean) {
        context.monitorDataStore.edit { it[Keys.MONITOR_TLS_SNI] = enabled }
    }

    suspend fun setOverlayOpacity(opacity: Float) {
        context.monitorDataStore.edit { it[Keys.OVERLAY_OPACITY] = opacity.coerceIn(0.45f, 1.0f) }
    }

    suspend fun setOverlayCompact(compact: Boolean) {
        context.monitorDataStore.edit { it[Keys.OVERLAY_COMPACT] = compact }
    }

    suspend fun setOverlayEnabled(enabled: Boolean) {
        context.monitorDataStore.edit { it[Keys.OVERLAY_ENABLED] = enabled }
    }

    suspend fun setAutoStartOverlay(enabled: Boolean) {
        context.monitorDataStore.edit { it[Keys.AUTO_START_OVERLAY] = enabled }
    }

    suspend fun setAutoCheckUpdates(enabled: Boolean) {
        context.monitorDataStore.edit { it[Keys.AUTO_CHECK_UPDATES] = enabled }
    }

    suspend fun setAutoDownloadUpdates(enabled: Boolean) {
        context.monitorDataStore.edit { it[Keys.AUTO_DOWNLOAD_UPDATES] = enabled }
    }

    suspend fun setLastUpdateCheck(timestampMs: Long) {
        context.monitorDataStore.edit { it[Keys.LAST_UPDATE_CHECK_MS] = timestampMs }
    }

    suspend fun setLastKnownCommitSha(sha: String) {
        context.monitorDataStore.edit { it[Keys.LAST_KNOWN_COMMIT_SHA] = sha }
    }

    suspend fun setVpnInspectMode(mode: VpnInspectMode) {
        context.monitorDataStore.edit { it[Keys.VPN_INSPECT_MODE] = mode.name }
    }

    suspend fun toggleBypassApp(packageName: String, bypass: Boolean) {
        context.monitorDataStore.edit { prefs ->
            val current = (prefs[Keys.BYPASSED_APPS] ?: MonitorSettings.DEFAULT_BYPASSED_APPS).toMutableSet()
            if (bypass) current.add(packageName) else current.remove(packageName)
            prefs[Keys.BYPASSED_APPS] = current
        }
    }
}
