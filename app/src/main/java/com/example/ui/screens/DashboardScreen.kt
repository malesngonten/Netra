package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.TrafficLogEntity
import com.example.data.model.ActionTaken
import com.example.data.model.ActivePendingThreat
import com.example.data.model.AppTrafficInfo
import com.example.data.model.MonitorSettings
import com.example.data.model.SpeedSample
import com.example.data.model.ThreatLevel
import com.example.network.NetworkFormatters
import com.example.ui.components.ActionStatusPill
import com.example.ui.components.CyberSectionHeader
import com.example.ui.components.InstalledAppIcon
import com.example.ui.components.MetricValueCard
import com.example.ui.components.PulsingShieldBadge
import com.example.ui.components.RealTimeTrafficGraph
import com.example.ui.components.ThreatLevelPill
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
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material3.LinearProgressIndicator

@Composable
fun DashboardScreen(
    isVpnRunning: Boolean,
    isOverlayRunning: Boolean,
    hasUsagePermission: Boolean,
    downloadBps: Long,
    uploadBps: Long,
    sessionRxBytes: Long,
    sessionTxBytes: Long,
    peakDownloadBps: Long,
    peakUploadBps: Long,
    threatCount: Int,
    blockedCount: Int,
    speedHistory: List<SpeedSample>,
    topApps: List<AppTrafficInfo>,
    recentLogs: List<TrafficLogEntity>,
    activeThreat: ActivePendingThreat?,
    settings: MonitorSettings,
    updateState: UpdateUiState,
    onToggleVpn: () -> Unit,
    onToggleOverlay: () -> Unit,
    onRequestUsagePermission: () -> Unit,
    onResolveThreat: (ActivePendingThreat, Boolean) -> Unit,
    onDownloadUpdate: (ReleaseUpdateInfo) -> Unit,
    onInstallUpdate: (java.io.File) -> Unit,
    onOpenReleasePage: (String) -> Unit,
    onOpenAppsTab: () -> Unit,
    onOpenTrafficTab: () -> Unit,
    onOpenAppDetail: (AppTrafficInfo) -> Unit,
    modifier: Modifier = Modifier,
) {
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
            // Top Brand Header
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(
                            text = "Netra",
                            style = MaterialTheme.typography.headlineLarge,
                            color = MaterialTheme.colorScheme.onBackground,
                        )
                        Text(
                            text = if (isVpnRunning) {
                                "${settings.vpnInspectMode.shortLabel} aktif • ${settings.blockMode.label}"
                            } else {
                                "Bandwidth aktif • Mode siap: ${settings.vpnInspectMode.shortLabel}"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (isVpnRunning) CyberEmerald else CyberTextSecondary,
                        )
                    }
                    Surface(
                        color = if (isVpnRunning) CyberEmeraldDark else CyberSurfaceHigh,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(
                            1.dp,
                            if (isVpnRunning) CyberEmerald.copy(alpha = 0.5f) else CyberOutline
                        ),
                    ) {
                        Text(
                            text = if (isVpnRunning) "LIVE" else "SIAGA",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (isVpnRunning) CyberEmerald else CyberAmber,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        )
                    }
                }
            }

            // Instant GitHub Update Banner
            when (updateState) {
                is UpdateUiState.UpdateAvailable -> item {
                    val info = updateState.info
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("dashboard_update_banner"),
                        shape = RoundedCornerShape(16.dp),
                        color = CyberEmeraldDark.copy(alpha = 0.7f),
                        border = BorderStroke(1.dp, CyberCyan),
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Rounded.SystemUpdate, contentDescription = null, tint = CyberCyan, modifier = Modifier.size(20.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = if (info.isCommitOnlyNotice) "Push Baru di GitHub (${info.versionTag})" else "Pembaruan Tersedia (${info.versionTag})",
                                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                                    color = CyberCyan,
                                )
                            }
                            Text(
                                text = info.title,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onBackground,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                            if (info.apkDownloadUrl != null) {
                                Button(
                                    onClick = { onDownloadUpdate(info) },
                                    colors = ButtonDefaults.buttonColors(containerColor = CyberCyan),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text("Unduh & Perbarui Sekarang", fontWeight = FontWeight.Bold)
                                }
                            } else {
                                OutlinedButton(
                                    onClick = { onOpenReleasePage(info.htmlUrl) },
                                    border = BorderStroke(1.dp, CyberCyan),
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = CyberCyan),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text("Lihat Perubahan di GitHub")
                                }
                            }
                        }
                    }
                }

                is UpdateUiState.Downloading -> item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        border = BorderStroke(1.dp, CyberCyan.copy(alpha = 0.6f)),
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                text = "Mengunduh Netra ${updateState.info.versionTag}... (${(updateState.progress * 100).toInt()}%)",
                                style = MaterialTheme.typography.titleSmall,
                                color = CyberCyan,
                            )
                            LinearProgressIndicator(
                                progress = { updateState.progress },
                                color = CyberCyan,
                                trackColor = CyberOutline,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }

                is UpdateUiState.ReadyToInstall -> item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        color = CyberEmeraldDark,
                        border = BorderStroke(1.5.dp, CyberEmerald),
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                text = "APK ${updateState.info.versionTag} Siap Dipasang!",
                                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                                color = CyberEmerald,
                            )
                            Button(
                                onClick = { onInstallUpdate(updateState.apkFile) },
                                colors = ButtonDefaults.buttonColors(containerColor = CyberEmerald),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Pasang Pembaruan Sekarang", fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }

                else -> Unit
            }

            // Instant Active Threat Alert Banner
            item {
                AnimatedVisibility(
                    visible = activeThreat != null,
                    enter = fadeIn() + expandVertically(),
                    exit = fadeOut() + shrinkVertically(),
                ) {
                    activeThreat?.let { threat ->
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("active_threat_banner"),
                            shape = RoundedCornerShape(18.dp),
                            color = CyberCrimsonDark,
                            border = BorderStroke(1.5.dp, CyberCrimson),
                        ) {
                            Column(modifier = Modifier.padding(14.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        imageVector = Icons.Rounded.WarningAmber,
                                        contentDescription = "Peringatan bahaya",
                                        tint = CyberCrimson,
                                        modifier = Modifier.size(22.dp),
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(
                                        text = "Peringatan ${threat.threatLevel.labelId}!",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = CyberCrimson,
                                    )
                                }
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = "${threat.appName} mengakses ${threat.target}:${threat.destinationPort} (${threat.protocol})",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onBackground,
                                )
                                Text(
                                    text = threat.reason,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = CyberTextSecondary,
                                )
                                Spacer(modifier = Modifier.height(10.dp))
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Button(
                                        onClick = { onResolveThreat(threat, true) },
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = CyberCrimson,
                                            contentColor = MaterialTheme.colorScheme.onError,
                                        ),
                                        modifier = Modifier
                                            .weight(1f)
                                            .testTag("banner_block_button"),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.Block,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp),
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text("Blokir")
                                    }
                                    OutlinedButton(
                                        onClick = { onResolveThreat(threat, false) },
                                        border = BorderStroke(1.dp, CyberEmerald),
                                        colors = ButtonDefaults.outlinedButtonColors(contentColor = CyberEmerald),
                                        modifier = Modifier
                                            .weight(1f)
                                            .testTag("banner_allow_button"),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.CheckCircle,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp),
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text("Izinkan")
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Hero Shield Control Card
            item {
                val accent = when {
                    activeThreat != null -> CyberCrimson
                    isVpnRunning -> CyberEmerald
                    else -> CyberAmber
                }
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, accent.copy(alpha = 0.35f)),
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(
                                Brush.linearGradient(
                                    colors = listOf(accent.copy(alpha = 0.14f), MaterialTheme.colorScheme.surface)
                                )
                            )
                            .padding(16.dp)
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                PulsingShieldBadge(
                                    isActive = isVpnRunning,
                                    hasThreat = activeThreat != null,
                                )
                                Spacer(modifier = Modifier.width(14.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = when {
                                            activeThreat != null -> "Ancaman Terdeteksi"
                                            isVpnRunning -> "Proteksi VPN Lokal Aktif"
                                            else -> "Aktifkan Inspeksi Paket"
                                        },
                                        style = MaterialTheme.typography.titleLarge,
                                        color = MaterialTheme.colorScheme.onBackground,
                                    )
                                    Spacer(modifier = Modifier.height(2.dp))
                                    Text(
                                        text = if (isVpnRunning) {
                                            "Memantau domain DNS, TLS SNI, URL HTTP, & memblokir koneksi berbahaya tanpa root."
                                        } else {
                                            "Nyalakan VPN lokal untuk melihat domain/URL yang dipanggil aplikasi lain."
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = CyberTextSecondary,
                                    )
                                }
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Button(
                                    onClick = onToggleVpn,
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = if (isVpnRunning) CyberCrimsonDark else CyberEmerald,
                                        contentColor = if (isVpnRunning) CyberCrimson else MaterialTheme.colorScheme.onPrimary,
                                    ),
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(48.dp)
                                        .testTag("toggle_vpn_button"),
                                ) {
                                    Icon(
                                        imageVector = if (isVpnRunning) Icons.Rounded.Stop else Icons.Rounded.PlayArrow,
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        text = if (isVpnRunning) "Hentikan VPN" else "Mulai Inspeksi",
                                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                                        maxLines = 1,
                                    )
                                }

                                OutlinedButton(
                                    onClick = onToggleOverlay,
                                    border = BorderStroke(
                                        1.dp,
                                        if (isOverlayRunning) CyberCyan else CyberOutline
                                    ),
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        containerColor = if (isOverlayRunning) CyberCyan.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surfaceVariant,
                                        contentColor = if (isOverlayRunning) CyberCyan else MaterialTheme.colorScheme.onSurface,
                                    ),
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(48.dp)
                                        .testTag("toggle_overlay_button"),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Layers,
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        text = if (isOverlayRunning) "Tutup Widget" else "Widget Melayang",
                                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                                        maxLines = 1,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Live Download / Upload Speed Metric Cards
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    MetricValueCard(
                        label = "↓ Download Real-Time",
                        value = NetworkFormatters.formatSpeed(downloadBps),
                        subtitle = "Puncak: ${NetworkFormatters.formatSpeedCompact(peakDownloadBps)} • Sesi: ${NetworkFormatters.formatBytes(sessionRxBytes)}",
                        accentColor = CyberEmerald,
                        modifier = Modifier.weight(1f),
                    )
                    MetricValueCard(
                        label = "↑ Upload Real-Time",
                        value = NetworkFormatters.formatSpeed(uploadBps),
                        subtitle = "Puncak: ${NetworkFormatters.formatSpeedCompact(peakUploadBps)} • Sesi: ${NetworkFormatters.formatBytes(sessionTxBytes)}",
                        accentColor = CyberCyan,
                        modifier = Modifier.weight(1f),
                    )
                }
            }

            // Quick Security Counters
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    MetricValueCard(
                        label = "Ancaman Terdeteksi",
                        value = "$threatCount",
                        subtitle = if (threatCount == 0) "Tidak ada anomali" else "Perlu ditinjau",
                        accentColor = if (threatCount > 0) CyberCrimson else CyberEmerald,
                        modifier = Modifier.weight(1f),
                    )
                    MetricValueCard(
                        label = "Koneksi Diblokir",
                        value = "$blockedCount",
                        subtitle = "Mode: ${settings.blockMode.label}",
                        accentColor = CyberAmber,
                        modifier = Modifier.weight(1f),
                    )
                }
            }

            // Real-Time 60-Second Bezier Area Graph
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        CyberSectionHeader(
                            title = "Grafik Trafik Real-Time (60 dtk)",
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        RealTimeTrafficGraph(samples = speedHistory)
                    }
                }
            }

            // Optional Usage Access Prompt Card
            if (!hasUsagePermission) {
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        border = BorderStroke(1.dp, CyberAmber.copy(alpha = 0.45f)),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.NotificationsActive,
                                contentDescription = null,
                                tint = CyberAmber,
                                modifier = Modifier.size(22.dp),
                            )
                            Spacer(modifier = Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Aktifkan Statistik Data 24 Jam",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onBackground,
                                )
                                Text(
                                    text = "Izinkan Akses Penggunaan agar riwayat upload/download tiap aplikasi tampil lengkap.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = CyberTextSecondary,
                                )
                            }
                            TextButton(
                                onClick = onRequestUsagePermission,
                                modifier = Modifier.testTag("dashboard_usage_permission_button"),
                            ) {
                                Text("Izinkan", color = CyberAmber)
                            }
                        }
                    }
                }
            }

            // Top Active Apps Preview
            item {
                CyberSectionHeader(
                    title = "Aplikasi Paling Aktif",
                    trailing = {
                        TextButton(onClick = onOpenAppsTab) {
                            Text("Lihat semua", color = CyberEmerald)
                        }
                    }
                )
            }

            val previewApps = topApps.filter { (it.rxBytes + it.txBytes + it.liveRxBps + it.liveTxBps) > 0L }
                .take(4)
                .ifEmpty { topApps.take(3) }

            if (previewApps.isEmpty()) {
                item {
                    EmptyHintCard(text = "Daftar aplikasi sedang dimuat dari sistem Android...")
                }
            } else {
                items(previewApps, key = { it.packageName }) { app ->
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenAppDetail(app) },
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surface,
                        border = BorderStroke(
                            1.dp,
                            if (app.suspiciousCount > 0) CyberCrimson.copy(alpha = 0.45f)
                            else MaterialTheme.colorScheme.outlineVariant
                        ),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            InstalledAppIcon(
                                packageName = app.packageName,
                                appName = app.appName,
                                size = 40.dp,
                            )
                            Spacer(modifier = Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = app.appName,
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onBackground,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = if (app.isBlocked) "Diblokir • ${app.packageName}"
                                    else if (app.suspiciousCount > 0) "${app.suspiciousCount} aktivitas mencurigakan"
                                    else "${app.connectionCount} koneksi terpantau",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (app.isBlocked || app.suspiciousCount > 0) CyberCrimson else CyberTextMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        imageVector = Icons.Rounded.ArrowDownward,
                                        contentDescription = null,
                                        tint = CyberEmerald,
                                        modifier = Modifier.size(12.dp),
                                    )
                                    Text(
                                        text = NetworkFormatters.formatBytes(app.rxBytes),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = CyberEmerald,
                                    )
                                }
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        imageVector = Icons.Rounded.ArrowUpward,
                                        contentDescription = null,
                                        tint = CyberCyan,
                                        modifier = Modifier.size(12.dp),
                                    )
                                    Text(
                                        text = NetworkFormatters.formatBytes(app.txBytes),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = CyberCyan,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Recent Detected Domains / URLs Stream
            item {
                CyberSectionHeader(
                    title = "URL / Domain Terakhir Terdeteksi",
                    trailing = {
                        TextButton(onClick = onOpenTrafficTab) {
                            Text("Inspektor", color = CyberEmerald)
                        }
                    }
                )
            }

            val previewLogs = recentLogs.take(5)
            if (previewLogs.isEmpty()) {
                item {
                    EmptyHintCard(
                        text = if (isVpnRunning) {
                            "VPN aktif! Membuka aplikasi lain akan menampilkan domain DNS, SNI TLS, dan URL HTTP di sini secara real-time."
                        } else {
                            "Belum ada paket tertangkap. Tekan 'Mulai Inspeksi' di atas untuk menangkap domain & URL dari semua aplikasi."
                        }
                    )
                }
            } else {
                items(previewLogs, key = { it.id }) { log ->
                    val threat = runCatching { ThreatLevel.valueOf(log.threatLevel) }.getOrDefault(ThreatLevel.SAFE)
                    val action = runCatching { ActionTaken.valueOf(log.actionTaken) }.getOrDefault(ActionTaken.MONITORED)
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenTrafficTab() },
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surface,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "${log.appName} • ${log.protocol}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = CyberTextSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                Text(
                                    text = NetworkFormatters.formatTime(log.timestamp),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = CyberTextMuted,
                                )
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = log.urlOrPath.ifBlank { log.domain.ifBlank { "${log.destinationIp}:${log.destinationPort}" } },
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onBackground,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                ThreatLevelPill(level = threat)
                                ActionStatusPill(action = action)
                            }
                        }
                    }
                }
            }

            item { Spacer(modifier = Modifier.height(16.dp)) }
        }
    }
}

@Composable
fun EmptyHintCard(text: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.bodySmall,
            color = CyberTextSecondary,
            modifier = Modifier.padding(14.dp),
        )
    }
}
