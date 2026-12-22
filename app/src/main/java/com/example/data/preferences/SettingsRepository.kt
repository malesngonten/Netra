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
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.monitorDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "waspanet_settings"
)

class SettingsRepository(private val context: Context) {

    private object Keys {
        val BLOCK_MODE = stringPreferencesKey("block_mode")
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
    }

    val settingsFlow: Flow<MonitorSettings> = context.monitorDataStore.data.map { prefs ->
        MonitorSettings(
            blockMode = prefs[Keys.BLOCK_MODE]
                ?.let { runCatching { BlockMode.valueOf(it) }.getOrNull() }
                ?: BlockMode.ASK_APPROVAL,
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
}
