package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.QueryStats
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.FirewallRuleEntity
import com.example.data.model.BlockMode
import com.example.data.model.MonitorSettings
import com.example.data.model.RuleAction
import com.example.data.model.RuleTargetType
import com.example.data.model.SensitivityLevel
import com.example.data.model.VpnInspectMode
import com.example.ui.components.CyberSectionHeader
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCrimsonDark
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.CyberEmeraldDark
import com.example.ui.theme.CyberOutline
import com.example.ui.theme.CyberSurfaceHigh
import com.example.ui.theme.CyberTextMuted
import com.example.ui.theme.CyberTextSecondary
import com.example.update.ReleaseUpdateInfo
import com.example.update.UpdateUiState
import com.example.BuildConfig
import com.example.network.NetworkFormatters
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material.icons.rounded.SystemUpdate
import kotlin.math.roundToInt

@Composable
fun SettingsScreen(
    settings: MonitorSettings,
    isOverlayRunning: Boolean,
    hasOverlayPermission: Boolean,
    hasUsagePermission: Boolean,
    hasNotificationPermission: Boolean,
    hasInstallPermission: Boolean,
    updateState: UpdateUiState,
    firewallRules: List<FirewallRuleEntity>,
    onSetBlockMode: (BlockMode) -> Unit,
    onSetVpnInspectMode: (VpnInspectMode) -> Unit,
    onSetSensitivity: (SensitivityLevel) -> Unit,
    onSetUploadThreshold: (Int) -> Unit,
    onSetInstantAlerts: (Boolean) -> Unit,
    onSetAlertSoundVib: (Boolean) -> Unit,
    onSetMonitorDns: (Boolean) -> Unit,
    onSetMonitorTlsSni: (Boolean) -> Unit,
    onSetOverlayOpacity: (Float) -> Unit,
    onSetOverlayCompact: (Boolean) -> Unit,
    onSetAutoStartOverlay: (Boolean) -> Unit,
    onSetAutoCheckUpdates: (Boolean) -> Unit,
    onSetAutoDownloadUpdates: (Boolean) -> Unit,
    onCheckUpdatesNow: () -> Unit,
    onDownloadUpdate: (ReleaseUpdateInfo) -> Unit,
    onInstallUpdate: (java.io.File) -> Unit,
    onOpenGitHubRepo: (String) -> Unit,
    onRequestInstallPermission: () -> Unit,
    onToggleOverlay: () -> Unit,
    onRequestOverlayPermission: () -> Unit,
    onRequestUsagePermission: () -> Unit,
    onRequestNotificationPermission: () -> Unit,
    onAddCustomRule: (RuleTargetType, String, RuleAction) -> Unit,
    onRemoveRule: (Long) -> Unit,
    onClearLogs: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var showAddRuleDialog by remember { mutableStateOf(false) }
    var showClearConfirm by remember { mutableStateOf(false) }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 720.dp),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            item {
                Column {
                    Text(
                        text = "Aturan & Pengaturan",
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.onBackground,
                    )
                    Text(
                        text = "Atur keputusan pemblokiran, sensitivitas ancaman, widget melayang, & daftar blokir",
                        style = MaterialTheme.typography.bodySmall,
                        color = CyberTextSecondary,
                    )
                }
            }

            // VPN Compatibility Mode (Fixes Gemini / banking / QUIC issues)
            item {
                SettingsCard(title = "Mode VPN & Kompatibilitas") {
                    VpnInspectMode.entries.forEach { mode ->
                        val selected = settings.vpnInspectMode == mode
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onSetVpnInspectMode(mode) }
                                .testTag("vpn_mode_${mode.name.lowercase()}"),
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) CyberEmeraldDark.copy(alpha = 0.7f) else CyberSurfaceHigh,
                            border = BorderStroke(1.dp, if (selected) CyberEmerald else CyberOutline),
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                RadioButton(
                                    selected = selected,
                                    onClick = { onSetVpnInspectMode(mode) },
                                    colors = RadioButtonDefaults.colors(selectedColor = CyberEmerald),
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Column {
                                    Text(
                                        text = mode.label,
                                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                                        color = if (selected) CyberEmerald else MaterialTheme.colorScheme.onBackground,
                                    )
                                    Text(
                                        text = mode.description,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = CyberTextSecondary,
                                    )
                                }
                            }
                        }
                    }
                    Text(
                        text = "Aplikasi dikecualikan dari VPN (Bypass): ${settings.bypassedApps.size} aplikasi (Gemini otomatis dikecualikan). Anda bisa mengubahnya dari detail aplikasi di tab Aplikasi.",
                        style = MaterialTheme.typography.labelSmall,
                        color = CyberTextMuted,
                    )
                }
            }

            // Decision Mode: Auto-Block vs Ask Approval
            item {
                SettingsCard(title = "Keputusan Pemblokiran Ancaman") {
                    BlockMode.entries.forEach { mode ->
                        val selected = settings.blockMode == mode
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onSetBlockMode(mode) }
                                .testTag("block_mode_${mode.name.lowercase()}"),
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) CyberEmeraldDark.copy(alpha = 0.7f) else CyberSurfaceHigh,
                            border = BorderStroke(1.dp, if (selected) CyberEmerald else CyberOutline),
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                RadioButton(
                                    selected = selected,
                                    onClick = { onSetBlockMode(mode) },
                                    colors = RadioButtonDefaults.colors(selectedColor = CyberEmerald),
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Column {
                                    Text(
                                        text = mode.label,
                                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                                        color = if (selected) CyberEmerald else MaterialTheme.colorScheme.onBackground,
                                    )
                                    Text(
                                        text = mode.description,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = CyberTextSecondary,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Threat Sensitivity & Upload Spike Threshold
            item {
                SettingsCard(title = "Deteksi Ancaman & Anomali") {
                    Text(
                        text = "Sensitivitas Peringatan",
                        style = MaterialTheme.typography.bodySmall,
                        color = CyberTextSecondary,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        SensitivityLevel.entries.forEach { level ->
                            FilterChip(
                                selected = settings.sensitivity == level,
                                onClick = { onSetSensitivity(level) },
                                label = { Text(level.label, style = MaterialTheme.typography.bodySmall) },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = CyberEmeraldDark,
                                    selectedLabelColor = CyberEmerald,
                                ),
                                border = FilterChipDefaults.filterChipBorder(
                                    enabled = true,
                                    selected = settings.sensitivity == level,
                                    selectedBorderColor = CyberEmerald,
                                    borderColor = CyberOutline,
                                ),
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Ambang lonjakan upload: ${settings.uploadSpikeThresholdKbps} KB",
                        style = MaterialTheme.typography.bodySmall,
                        color = CyberTextSecondary,
                    )
                    Slider(
                        value = settings.uploadSpikeThresholdKbps.toFloat(),
                        onValueChange = { onSetUploadThreshold(it.roundToInt()) },
                        valueRange = 50f..2000f,
                        colors = SliderDefaults.colors(
                            thumbColor = CyberCyan,
                            activeTrackColor = CyberCyan,
                        ),
                    )
                    ToggleSettingRow(
                        label = "Inspeksi Kueri DNS",
                        subtitle = "Catat dan evaluasi setiap domain yang diminta aplikasi lain.",
                        checked = settings.monitorDnsQueries,
                        onCheckedChange = onSetMonitorDns,
                    )
                    ToggleSettingRow(
                        label = "Inspeksi TLS SNI (HTTPS)",
                        subtitle = "Deteksi nama host tujuan dari handshake HTTPS tanpa root.",
                        checked = settings.monitorTlsSni,
                        onCheckedChange = onSetMonitorTlsSni,
                    )
                }
            }

            // Floating Overlay Widget Settings
            item {
                SettingsCard(title = "Widget Melayang di Atas Aplikasi") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (hasOverlayPermission) "Izin Overlay Aktif" else "Izin Overlay Diperlukan",
                                style = MaterialTheme.typography.titleSmall,
                                color = if (hasOverlayPermission) CyberEmerald else CyberAmber,
                            )
                            Text(
                                text = "Tampilkan indikator kecepatan & status bahaya saat membuka aplikasi lain.",
                                style = MaterialTheme.typography.bodySmall,
                                color = CyberTextSecondary,
                            )
                        }
                        if (hasOverlayPermission) {
                            OutlinedButton(
                                onClick = onToggleOverlay,
                                border = BorderStroke(1.dp, if (isOverlayRunning) CyberCrimson else CyberEmerald),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    contentColor = if (isOverlayRunning) CyberCrimson else CyberEmerald
                                ),
                                modifier = Modifier.testTag("settings_overlay_toggle"),
                            ) {
                                Text(if (isOverlayRunning) "Tutup" else "Tampilkan")
                            }
                        } else {
                            Button(
                                onClick = onRequestOverlayPermission,
                                colors = ButtonDefaults.buttonColors(containerColor = CyberAmber),
                                modifier = Modifier.testTag("settings_overlay_permission"),
                            ) {
                                Text("Izinkan")
                            }
                        }
                    }

                    Text(
                        text = "Transparansi widget: ${(settings.overlayOpacity * 100).roundToInt()}%",
                        style = MaterialTheme.typography.bodySmall,
                        color = CyberTextSecondary,
                    )
                    Slider(
                        value = settings.overlayOpacity,
                        onValueChange = onSetOverlayOpacity,
                        valueRange = 0.45f..1.0f,
                        colors = SliderDefaults.colors(
                            thumbColor = CyberEmerald,
                            activeTrackColor = CyberEmerald,
                        ),
                    )
                    ToggleSettingRow(
                        label = "Mode Ringkas (Download saja)",
                        subtitle = "Perkecil ukuran pil melayang saat bermain gim atau menonton.",
                        checked = settings.overlayCompact,
                        onCheckedChange = onSetOverlayCompact,
                    )
                    ToggleSettingRow(
                        label = "Buka Otomatis Saat VPN Aktif",
                        subtitle = "Munculkan widget melayang otomatis ketika inspeksi dimulai.",
                        checked = settings.autoStartOverlayWithVpn,
                        onCheckedChange = onSetAutoStartOverlay,
                    )
                }
            }

            // Notifications & System Permissions
            item {
                SettingsCard(title = "Notifikasi Peringatan & Izin Sistem") {
                    ToggleSettingRow(
                        label = "Notifikasi Bahaya Instan",
                        subtitle = "Munculkan peringatan heads-up dengan tombol Blokir / Izinkan.",
                        checked = settings.instantAlertNotifications,
                        onCheckedChange = onSetInstantAlerts,
                    )
                    ToggleSettingRow(
                        label = "Suara & Getaran Darurat",
                        subtitle = "Berikan efek getar/bunyi saat aktivitas berisiko tinggi terdeteksi.",
                        checked = settings.alertSoundVibration,
                        onCheckedChange = onSetAlertSoundVib,
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Rounded.NotificationsActive, contentDescription = null, tint = if (hasNotificationPermission) CyberEmerald else CyberAmber, modifier = Modifier.size(20.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = if (hasNotificationPermission) "Izin Notifikasi: Aktif" else "Izin Notifikasi: Belum",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onBackground,
                            )
                        }
                        if (!hasNotificationPermission) {
                            TextButton(onClick = onRequestNotificationPermission) {
                                Text("Izinkan", color = CyberAmber)
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Rounded.QueryStats, contentDescription = null, tint = if (hasUsagePermission) CyberEmerald else CyberAmber, modifier = Modifier.size(20.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = if (hasUsagePermission) "Statistik Penggunaan: Aktif" else "Statistik Penggunaan: Belum",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onBackground,
                            )
                        }
                        if (!hasUsagePermission) {
                            TextButton(onClick = onRequestUsagePermission) {
                                Text("Aktifkan", color = CyberAmber)
                            }
                        }
                    }
                }
            }

            // GitHub Auto-Update Card
            item {
                SettingsCard(title = "Pembaruan Otomatis (GitHub)") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.SystemUpdate,
                            contentDescription = null,
                            tint = CyberCyan,
                            modifier = Modifier.size(22.dp),
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Versi terpasang: v${BuildConfig.VERSION_NAME}",
                                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                                color = MaterialTheme.colorScheme.onBackground,
                            )
                            Text(
                                text = "github.com/${settings.githubRepo}",
                                style = MaterialTheme.typography.labelSmall,
                                color = CyberTextMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    ToggleSettingRow(
                        label = "Cek Update Otomatis",
                        subtitle = "Periksa rilis atau push terbaru setiap aplikasi dibuka.",
                        checked = settings.autoCheckUpdates,
                        onCheckedChange = onSetAutoCheckUpdates,
                    )
                    ToggleSettingRow(
                        label = "Unduh APK Otomatis",
                        subtitle = "Otomatis mengunduh APK begitu rilis baru muncul di GitHub Releases.",
                        checked = settings.autoDownloadUpdates,
                        onCheckedChange = onSetAutoDownloadUpdates,
                    )

                    when (updateState) {
                        is UpdateUiState.Checking -> {
                            Text("Memeriksa pembaruan di GitHub...", style = MaterialTheme.typography.bodySmall, color = CyberCyan)
                            LinearProgressIndicator(color = CyberCyan, trackColor = CyberOutline, modifier = Modifier.fillMaxWidth())
                        }
                        is UpdateUiState.UpToDate -> {
                            val shaInfo = if (updateState.latestCommitSha.isNotBlank()) " • commit ${updateState.latestCommitSha.take(7)}" else ""
                            Text(
                                text = "Sudah versi terbaru (v${updateState.currentVersion})$shaInfo • Dicek ${NetworkFormatters.formatTime(updateState.checkedAtMs)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = CyberEmerald,
                            )
                        }
                        is UpdateUiState.UpdateAvailable -> {
                            val info = updateState.info
                            Surface(
                                color = CyberSurfaceHigh,
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, CyberCyan),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        text = if (info.isCommitOnlyNotice) "Push baru terdeteksi (${info.versionTag})" else "Versi baru tersedia: ${info.versionTag}",
                                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                                        color = CyberCyan,
                                    )
                                    Text(info.changelog, style = MaterialTheme.typography.bodySmall, color = CyberTextSecondary, maxLines = 4, overflow = TextOverflow.Ellipsis)
                                    if (info.apkDownloadUrl != null) {
                                        Button(
                                            onClick = { onDownloadUpdate(info) },
                                            colors = ButtonDefaults.buttonColors(containerColor = CyberCyan),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text("Unduh APK (${info.apkName ?: "update.apk"})", fontWeight = FontWeight.Bold)
                                        }
                                    } else {
                                        OutlinedButton(
                                            onClick = { onOpenGitHubRepo(info.htmlUrl) },
                                            border = BorderStroke(1.dp, CyberCyan),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text("Buka Rilis di GitHub", color = CyberCyan)
                                        }
                                    }
                                }
                            }
                        }
                        is UpdateUiState.Downloading -> {
                            Text(
                                text = "Mengunduh ${updateState.info.versionTag}... ${(updateState.progress * 100).roundToInt()}%",
                                style = MaterialTheme.typography.bodySmall,
                                color = CyberCyan,
                            )
                            LinearProgressIndicator(
                                progress = { updateState.progress },
                                color = CyberCyan,
                                trackColor = CyberOutline,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        is UpdateUiState.ReadyToInstall -> {
                            Button(
                                onClick = { onInstallUpdate(updateState.apkFile) },
                                colors = ButtonDefaults.buttonColors(containerColor = CyberEmerald),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Pasang APK ${updateState.info.versionTag} Sekarang", fontWeight = FontWeight.Bold)
                            }
                        }
                        is UpdateUiState.Error -> {
                            Text(updateState.message, style = MaterialTheme.typography.bodySmall, color = CyberAmber)
                        }
                        UpdateUiState.Idle -> {
                            if (settings.lastUpdateCheckMs > 0L) {
                                Text(
                                    text = "Terakhir dicek: ${NetworkFormatters.formatDateTime(settings.lastUpdateCheckMs)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = CyberTextMuted,
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = onCheckUpdatesNow,
                            enabled = updateState !is UpdateUiState.Checking && updateState !is UpdateUiState.Downloading,
                            colors = ButtonDefaults.buttonColors(containerColor = CyberEmerald),
                            modifier = Modifier
                                .weight(1f)
                                .testTag("check_update_button"),
                        ) {
                            Text("Cek Sekarang", maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = { onOpenGitHubRepo("https://github.com/${settings.githubRepo}") },
                            border = BorderStroke(1.dp, CyberOutline),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Buka GitHub", color = MaterialTheme.colorScheme.onBackground, maxLines = 1)
                        }
                    }

                    if (!hasInstallPermission) {
                        TextButton(onClick = onRequestInstallPermission) {
                            Text("Izinkan Pasang APK dari Sumber Tidak Dikenal", color = CyberAmber, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    Text(
                        text = "Catatan: Android mewajibkan konfirmasi 1 ketukan saat memasang APK pembaruan. Sertakan workflow GitHub Actions agar setiap push otomatis membuat APK rilis.",
                        style = MaterialTheme.typography.labelSmall,
                        color = CyberTextMuted,
                    )
                }
            }

            // Custom Firewall Blocklist / Allowlist
            item {
                CyberSectionHeader(
                    title = "Daftar Blokir & Izin (${firewallRules.size})",
                    trailing = {
                        TextButton(
                            onClick = { showAddRuleDialog = true },
                            modifier = Modifier.testTag("add_rule_button"),
                        ) {
                            Icon(Icons.Rounded.Add, contentDescription = null, tint = CyberEmerald, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Tambah", color = CyberEmerald)
                        }
                    }
                )
            }

            if (firewallRules.isEmpty()) {
                item {
                    EmptyHintCard(text = "Belum ada aturan firewall kustom. Anda bisa memblokir domain/IP tertentu secara manual atau lewat notifikasi ancaman.")
                }
            } else {
                items(firewallRules, key = { it.id }) { rule ->
                    val isBlock = rule.ruleAction == RuleAction.BLOCK.name
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surface,
                        border = BorderStroke(
                            1.dp,
                            if (isBlock) CyberCrimson.copy(alpha = 0.45f) else CyberEmerald.copy(alpha = 0.4f)
                        ),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Surface(
                                color = if (isBlock) CyberCrimsonDark else CyberEmeraldDark,
                                shape = RoundedCornerShape(8.dp),
                            ) {
                                Text(
                                    text = if (isBlock) "BLOKIR" else "IZIN",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (isBlock) CyberCrimson else CyberEmerald,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                )
                            }
                            Spacer(modifier = Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = rule.targetValue,
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.onBackground,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = "${rule.targetType} • ${rule.reason}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = CyberTextMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            IconButton(onClick = { onRemoveRule(rule.id) }) {
                                Icon(
                                    imageVector = Icons.Rounded.DeleteOutline,
                                    contentDescription = "Hapus aturan",
                                    tint = CyberTextMuted,
                                )
                            }
                        }
                    }
                }
            }

            // Clear logs button
            item {
                OutlinedButton(
                    onClick = { showClearConfirm = true },
                    border = BorderStroke(1.dp, CyberCrimson.copy(alpha = 0.5f)),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = CyberCrimson),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("clear_logs_button"),
                ) {
                    Icon(Icons.Rounded.DeleteOutline, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Bersihkan Semua Riwayat Log")
                }
            }

            item { Spacer(modifier = Modifier.height(16.dp)) }
        }
    }

    if (showAddRuleDialog) {
        var targetInput by remember { mutableStateOf("") }
        var targetType by remember { mutableStateOf(RuleTargetType.DOMAIN) }
        var action by remember { mutableStateOf(RuleAction.BLOCK) }

        AlertDialog(
            onDismissRequest = { showAddRuleDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Tambah Aturan Firewall") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(RuleTargetType.DOMAIN to "Domain", RuleTargetType.IP to "Alamat IP").forEach { (type, label) ->
                            FilterChip(
                                selected = targetType == type,
                                onClick = { targetType = type },
                                label = { Text(label) },
                            )
                        }
                    }
                    OutlinedTextField(
                        value = targetInput,
                        onValueChange = { targetInput = it },
                        label = { Text(if (targetType == RuleTargetType.DOMAIN) "Contoh: tracker.xyz" else "Contoh: 185.220.101.1") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = action == RuleAction.BLOCK,
                            onClick = { action = RuleAction.BLOCK },
                            label = { Text("Blokir") },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = CyberCrimsonDark,
                                selectedLabelColor = CyberCrimson,
                            ),
                        )
                        FilterChip(
                            selected = action == RuleAction.ALLOW,
                            onClick = { action = RuleAction.ALLOW },
                            label = { Text("Izinkan") },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = CyberEmeraldDark,
                                selectedLabelColor = CyberEmerald,
                            ),
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        if (targetInput.isNotBlank()) {
                            onAddCustomRule(targetType, targetInput.trim(), action)
                            showAddRuleDialog = false
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = CyberEmerald),
                ) {
                    Text("Simpan")
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddRuleDialog = false }) {
                    Text("Batal", color = CyberTextSecondary)
                }
            },
        )
    }

    if (showClearConfirm) {
        AlertDialog(
            onDismissRequest = { showClearConfirm = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Hapus Semua Riwayat?") },
            text = { Text("Seluruh catatan domain, URL, dan ancaman di perangkat ini akan dihapus. Aturan blokir Anda tetap tersimpan.") },
            confirmButton = {
                Button(
                    onClick = {
                        onClearLogs()
                        showClearConfirm = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = CyberCrimson),
                ) {
                    Text("Hapus")
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearConfirm = false }) {
                    Text("Batal", color = CyberTextSecondary)
                }
            },
        )
    }
}

@Composable
private fun SettingsCard(
    title: String,
    content: @Composable () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                color = MaterialTheme.colorScheme.onBackground,
            )
            content()
        }
    }
}

@Composable
private fun ToggleSettingRow(
    label: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onBackground,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = CyberTextMuted,
            )
        }
        Spacer(modifier = Modifier.width(8.dp))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = CyberEmerald,
                checkedTrackColor = CyberEmeraldDark,
            ),
        )
    }
}
