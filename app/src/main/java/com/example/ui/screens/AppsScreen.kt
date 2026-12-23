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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Clear
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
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
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.data.local.TrafficLogEntity
import com.example.data.model.AppTrafficInfo
import com.example.data.model.ThreatLevel
import com.example.network.NetworkFormatters
import com.example.ui.components.InstalledAppIcon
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
import kotlinx.coroutines.flow.Flow

private enum class AppFilter(val label: String) {
    ALL("Semua"),
    USER("Pengguna"),
    SUSPICIOUS("Mencurigakan"),
    BLOCKED("Diblokir"),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppsScreen(
    apps: List<AppTrafficInfo>,
    hasUsagePermission: Boolean,
    bypassedApps: Set<String>,
    selectedApp: AppTrafficInfo?,
    onSelectApp: (AppTrafficInfo?) -> Unit,
    onToggleAppBlock: (String, String, Boolean) -> Unit,
    onToggleBypassApp: (String, Boolean) -> Unit,
    onRequestUsagePermission: () -> Unit,
    observeLogsForApp: (String) -> Flow<List<TrafficLogEntity>>,
    modifier: Modifier = Modifier,
) {
    var searchQuery by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(AppFilter.ALL) }

    val filteredApps = remember(apps, searchQuery, filter) {
        apps.filter { app ->
            val matchQuery = searchQuery.isBlank() ||
                app.appName.contains(searchQuery, ignoreCase = true) ||
                app.packageName.contains(searchQuery, ignoreCase = true)
            val matchFilter = when (filter) {
                AppFilter.ALL -> true
                AppFilter.USER -> !app.isSystemApp
                AppFilter.SUSPICIOUS -> app.suspiciousCount > 0
                AppFilter.BLOCKED -> app.isBlocked
            }
            matchQuery && matchFilter
        }
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 720.dp),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item {
                Column {
                    Text(
                        text = "Pemantauan Aplikasi",
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.onBackground,
                    )
                    Text(
                        text = "${apps.size} aplikasi terdeteksi • Urut berdasarkan anomali & trafik",
                        style = MaterialTheme.typography.bodySmall,
                        color = CyberTextSecondary,
                    )
                }
            }

            if (!hasUsagePermission) {
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        border = BorderStroke(1.dp, CyberAmber.copy(alpha = 0.5f)),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Izin Akses Penggunaan Diperlukan",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = CyberAmber,
                                )
                                Text(
                                    text = "Untuk membaca total upload/download 24 jam tiap aplikasi dari sistem Android.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = CyberTextSecondary,
                                )
                            }
                            TextButton(
                                onClick = onRequestUsagePermission,
                                modifier = Modifier.testTag("apps_usage_permission_button"),
                            ) {
                                Text("Aktifkan", color = CyberAmber)
                            }
                        }
                    }
                }
            }

            item {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("Cari nama aplikasi atau paket...", color = CyberTextMuted) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = CyberTextMuted) },
                    trailingIcon = {
                        if (searchQuery.isNotEmpty()) {
                            IconButton(onClick = { searchQuery = "" }) {
                                Icon(Icons.Rounded.Clear, contentDescription = "Hapus pencarian", tint = CyberTextMuted)
                            }
                        }
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = CyberEmerald,
                        unfocusedBorderColor = CyberOutline,
                        focusedContainerColor = MaterialTheme.colorScheme.surface,
                        unfocusedContainerColor = MaterialTheme.colorScheme.surface,
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("apps_search_input"),
                )
            }

            item {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(AppFilter.entries) { f ->
                        FilterChip(
                            selected = filter == f,
                            onClick = { filter = f },
                            label = { Text(f.label, style = MaterialTheme.typography.bodySmall) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = CyberEmeraldDark,
                                selectedLabelColor = CyberEmerald,
                            ),
                            border = FilterChipDefaults.filterChipBorder(
                                enabled = true,
                                selected = filter == f,
                                selectedBorderColor = CyberEmerald,
                                borderColor = CyberOutline,
                            ),
                        )
                    }
                }
            }

            if (filteredApps.isEmpty()) {
                item {
                    EmptyHintCard(text = "Tidak ada aplikasi yang cocok dengan filter ini.")
                }
            } else {
                items(filteredApps, key = { it.packageName }) { app ->
                    AppTrafficRow(
                        app = app,
                        onClick = { onSelectApp(app) },
                        onToggleBlock = { shouldBlock ->
                            onToggleAppBlock(app.packageName, app.appName, shouldBlock)
                        },
                    )
                }
            }

            item { Spacer(modifier = Modifier.height(16.dp)) }
        }
    }

    if (selectedApp != null) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        val appLogs by observeLogsForApp(selectedApp.packageName)
            .collectAsStateWithLifecycle(initialValue = emptyList())

        ModalBottomSheet(
            onDismissRequest = { onSelectApp(null) },
            sheetState = sheetState,
            containerColor = MaterialTheme.colorScheme.surface,
            contentColor = MaterialTheme.colorScheme.onSurface,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    InstalledAppIcon(
                        packageName = selectedApp.packageName,
                        appName = selectedApp.appName,
                        size = 48.dp,
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = selectedApp.appName,
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onBackground,
                        )
                        Text(
                            text = "${selectedApp.packageName} • UID ${selectedApp.uid}",
                            style = MaterialTheme.typography.labelSmall,
                            color = CyberTextMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Surface(
                        modifier = Modifier.weight(1f),
                        color = CyberSurfaceHigh,
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text("Download", style = MaterialTheme.typography.bodySmall, color = CyberTextSecondary)
                            Text(
                                NetworkFormatters.formatBytes(selectedApp.rxBytes),
                                style = MaterialTheme.typography.titleMedium,
                                color = CyberEmerald,
                            )
                            Text(
                                "Live: ${NetworkFormatters.formatSpeedCompact(selectedApp.liveRxBps)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = CyberTextMuted,
                            )
                        }
                    }
                    Surface(
                        modifier = Modifier.weight(1f),
                        color = CyberSurfaceHigh,
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text("Upload", style = MaterialTheme.typography.bodySmall, color = CyberTextSecondary)
                            Text(
                                NetworkFormatters.formatBytes(selectedApp.txBytes),
                                style = MaterialTheme.typography.titleMedium,
                                color = CyberCyan,
                            )
                            Text(
                                "Live: ${NetworkFormatters.formatSpeedCompact(selectedApp.liveTxBps)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = CyberTextMuted,
                            )
                        }
                    }
                }

                Button(
                    onClick = {
                        onToggleAppBlock(selectedApp.packageName, selectedApp.appName, !selectedApp.isBlocked)
                        onSelectApp(null)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (selectedApp.isBlocked) CyberEmerald else CyberCrimson,
                        contentColor = if (selectedApp.isBlocked) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onError,
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("app_detail_block_button"),
                ) {
                    Icon(
                        imageVector = if (selectedApp.isBlocked) Icons.Rounded.CheckCircle else Icons.Rounded.Block,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        if (selectedApp.isBlocked) "Buka Blokir Internet Aplikasi" else "Blokir Semua Koneksi Aplikasi",
                        fontWeight = FontWeight.Bold,
                    )
                }

                // Split-tunneling bypass toggle so sensitive apps like Gemini / banking never break
                val isBypassed = bypassedApps.contains(selectedApp.packageName)
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = CyberSurfaceHigh,
                    border = BorderStroke(1.dp, if (isBypassed) CyberCyan else CyberOutline),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Kecualikan dari VPN (Bypass)",
                                style = MaterialTheme.typography.titleSmall,
                                color = if (isBypassed) CyberCyan else MaterialTheme.colorScheme.onBackground,
                            )
                            Text(
                                text = "Aktifkan jika aplikasi ini (mis. Gemini / m-banking) gagal terhubung saat VPN menyala.",
                                style = MaterialTheme.typography.bodySmall,
                                color = CyberTextMuted,
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Switch(
                            checked = isBypassed,
                            onCheckedChange = { bypass ->
                                onToggleBypassApp(selectedApp.packageName, bypass)
                            },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = CyberCyan,
                                checkedTrackColor = CyberSurfaceHigh,
                            ),
                        )
                    }
                }

                Text(
                    text = "Domain / URL yang Diakses (${appLogs.size})",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onBackground,
                )

                if (appLogs.isEmpty()) {
                    EmptyHintCard(text = "Belum ada log URL/domain untuk aplikasi ini selama VPN aktif.")
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(240.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(appLogs, key = { it.id }) { log ->
                            val threat = runCatching { ThreatLevel.valueOf(log.threatLevel) }.getOrDefault(ThreatLevel.SAFE)
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = CyberSurfaceHigh,
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = log.urlOrPath.ifBlank { "${log.destinationIp}:${log.destinationPort}" },
                                            style = MaterialTheme.typography.labelMedium,
                                            color = MaterialTheme.colorScheme.onBackground,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = "${log.protocol} • ${log.destinationIp}:${log.destinationPort} • ${NetworkFormatters.formatTime(log.timestamp)}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = CyberTextMuted,
                                        )
                                    }
                                    Spacer(modifier = Modifier.width(8.dp))
                                    ThreatLevelPill(level = threat)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppTrafficRow(
    app: AppTrafficInfo,
    onClick: () -> Unit,
    onToggleBlock: (Boolean) -> Unit,
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onClick() }
            .testTag("app_item_${app.packageName}"),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(
            1.dp,
            when {
                app.isBlocked -> CyberCrimson.copy(alpha = 0.6f)
                app.suspiciousCount > 0 -> CyberAmber.copy(alpha = 0.5f)
                else -> MaterialTheme.colorScheme.outlineVariant
            }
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
                size = 42.dp,
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = app.appName,
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onBackground,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (app.suspiciousCount > 0) {
                        Spacer(modifier = Modifier.width(6.dp))
                        Surface(
                            color = CyberCrimsonDark,
                            shape = RoundedCornerShape(6.dp),
                        ) {
                            Text(
                                text = "${app.suspiciousCount}!",
                                style = MaterialTheme.typography.labelSmall,
                                color = CyberCrimson,
                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.height(2.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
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
                if (app.recentDomains.isNotEmpty()) {
                    Text(
                        text = app.recentDomains.first(),
                        style = MaterialTheme.typography.labelSmall,
                        color = CyberTextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            Spacer(modifier = Modifier.width(8.dp))
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Switch(
                    checked = !app.isBlocked,
                    onCheckedChange = { allowed -> onToggleBlock(!allowed) },
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = CyberEmerald,
                        checkedTrackColor = CyberEmeraldDark,
                        uncheckedThumbColor = CyberCrimson,
                        uncheckedTrackColor = CyberCrimsonDark,
                    ),
                )
                Text(
                    text = if (app.isBlocked) "Blokir" else "Aktif",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (app.isBlocked) CyberCrimson else CyberTextMuted,
                )
            }
        }
    }
}
