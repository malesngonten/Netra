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
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Clear
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Search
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
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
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
import com.example.data.local.TrafficLogEntity
import com.example.data.model.ActionTaken
import com.example.data.model.RuleTargetType
import com.example.data.model.ThreatLevel
import com.example.network.NetworkFormatters
import com.example.ui.components.ActionStatusPill
import com.example.ui.components.ThreatLevelPill
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.CyberEmeraldDark
import com.example.ui.theme.CyberOutline
import com.example.ui.theme.CyberSurfaceHigh
import com.example.ui.theme.CyberTextMuted
import com.example.ui.theme.CyberTextSecondary

private enum class TrafficFilter(val label: String) {
    ALL("Semua"),
    SUSPICIOUS("Mencurigakan"),
    BLOCKED("Diblokir"),
    DNS("DNS"),
    TLS("HTTPS/SNI"),
    HTTP("HTTP URL"),
}

@Composable
fun TrafficScreen(
    logs: List<TrafficLogEntity>,
    isVpnRunning: Boolean,
    onResolveLogTarget: (TrafficLogEntity, RuleTargetType, String, Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    var searchQuery by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(TrafficFilter.ALL) }
    var selectedLog by remember { mutableStateOf<TrafficLogEntity?>(null) }

    val filteredLogs = remember(logs, searchQuery, filter) {
        logs.filter { log ->
            val matchQuery = searchQuery.isBlank() ||
                log.domain.contains(searchQuery, true) ||
                log.urlOrPath.contains(searchQuery, true) ||
                log.destinationIp.contains(searchQuery, true) ||
                log.appName.contains(searchQuery, true) ||
                log.packageName.contains(searchQuery, true)
            val matchFilter = when (filter) {
                TrafficFilter.ALL -> true
                TrafficFilter.SUSPICIOUS -> log.threatLevel in setOf("MEDIUM", "HIGH", "CRITICAL")
                TrafficFilter.BLOCKED -> log.actionTaken == "BLOCKED"
                TrafficFilter.DNS -> log.protocol == "DNS"
                TrafficFilter.TLS -> log.protocol == "TLS"
                TrafficFilter.HTTP -> log.protocol == "HTTP"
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
                        text = "Inspektor URL & Paket",
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.onBackground,
                    )
                    Text(
                        text = "${logs.size} log tertangkap dari semua aplikasi via VPN lokal",
                        style = MaterialTheme.typography.bodySmall,
                        color = CyberTextSecondary,
                    )
                }
            }

            // Honest technical transparency note about HTTPS without root
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    border = BorderStroke(1.dp, CyberCyan.copy(alpha = 0.35f)),
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Info,
                            contentDescription = null,
                            tint = CyberCyan,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Tanpa root, Netra mendeteksi domain dari kueri DNS, nama host HTTPS dari TLS SNI, dan URL lengkap dari trafik HTTP. Isi terenkripsi HTTPS tetap terlindungi.",
                            style = MaterialTheme.typography.bodySmall,
                            color = CyberTextSecondary,
                        )
                    }
                }
            }

            item {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("Cari domain, URL, IP, atau aplikasi...", color = CyberTextMuted) },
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
                        .testTag("traffic_search_input"),
                )
            }

            item {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(TrafficFilter.entries) { f ->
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

            if (filteredLogs.isEmpty()) {
                item {
                    EmptyHintCard(
                        text = if (isVpnRunning) {
                            "Belum ada paket yang cocok dengan filter ini."
                        } else {
                            "Inspeksi VPN belum aktif. Nyalakan di tab Pantau untuk mulai menangkap domain, TLS SNI, dan URL dari aplikasi lain."
                        }
                    )
                }
            } else {
                items(filteredLogs, key = { it.id }) { log ->
                    TrafficLogCard(log = log, onClick = { selectedLog = log })
                }
            }

            item { Spacer(modifier = Modifier.height(16.dp)) }
        }
    }

    selectedLog?.let { log ->
        val threat = runCatching { ThreatLevel.valueOf(log.threatLevel) }.getOrDefault(ThreatLevel.SAFE)
        val action = runCatching { ActionTaken.valueOf(log.actionTaken) }.getOrDefault(ActionTaken.MONITORED)
        val targetDomainOrIp = log.domain.ifBlank { log.destinationIp }
        val targetType = if (log.domain.isNotBlank()) RuleTargetType.DOMAIN else RuleTargetType.IP

        AlertDialog(
            onDismissRequest = { selectedLog = null },
            containerColor = MaterialTheme.colorScheme.surface,
            title = {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Detail Paket",
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.weight(1f),
                    )
                    ThreatLevelPill(level = threat)
                }
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    DetailRow("Aplikasi", "${log.appName} (${log.packageName})")
                    DetailRow("URL / Tujuan", log.urlOrPath.ifBlank { targetDomainOrIp })
                    DetailRow("IP & Port", "${log.destinationIp}:${log.destinationPort}")
                    DetailRow("Protokol", "${log.protocol} • ${log.direction}")
                    DetailRow("Data", "↑ ${NetworkFormatters.formatBytes(log.bytesSent)} / ↓ ${NetworkFormatters.formatBytes(log.bytesReceived)}")
                    DetailRow("Waktu", NetworkFormatters.formatDateTime(log.timestamp))
                    DetailRow("Skor Risiko", "${log.threatScore}/100")
                    DetailRow("Status", action.labelId)
                    Surface(
                        color = CyberSurfaceHigh,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = log.threatReason,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (threat.severity >= ThreatLevel.MEDIUM.severity) CyberAmber else CyberTextSecondary,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Button(
                        onClick = {
                            onResolveLogTarget(log, targetType, targetDomainOrIp, true)
                            selectedLog = null
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = CyberCrimson),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("dialog_block_target_button"),
                    ) {
                        Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Blokir $targetDomainOrIp", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    OutlinedButton(
                        onClick = {
                            onResolveLogTarget(log, RuleTargetType.APP, log.packageName, true)
                            selectedLog = null
                        },
                        border = BorderStroke(1.dp, CyberAmber),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = CyberAmber),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Blokir Aplikasi (${log.appName})", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    OutlinedButton(
                        onClick = {
                            onResolveLogTarget(log, targetType, targetDomainOrIp, false)
                            selectedLog = null
                        },
                        border = BorderStroke(1.dp, CyberEmerald),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = CyberEmerald),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Rounded.CheckCircle, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Izinkan & Tandai Aman")
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { selectedLog = null }) {
                    Text("Tutup", color = CyberTextSecondary)
                }
            },
        )
    }
}

@Composable
private fun TrafficLogCard(
    log: TrafficLogEntity,
    onClick: () -> Unit,
) {
    val threat = runCatching { ThreatLevel.valueOf(log.threatLevel) }.getOrDefault(ThreatLevel.SAFE)
    val action = runCatching { ActionTaken.valueOf(log.actionTaken) }.getOrDefault(ActionTaken.MONITORED)

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onClick() },
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(
            1.dp,
            when (threat) {
                ThreatLevel.CRITICAL, ThreatLevel.HIGH -> CyberCrimson.copy(alpha = 0.55f)
                ThreatLevel.MEDIUM -> CyberAmber.copy(alpha = 0.45f)
                else -> MaterialTheme.colorScheme.outlineVariant
            }
        ),
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f),
                ) {
                    Surface(
                        color = CyberSurfaceHigh,
                        shape = RoundedCornerShape(6.dp),
                    ) {
                        Text(
                            text = log.protocol,
                            style = MaterialTheme.typography.labelSmall,
                            color = CyberCyan,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = log.appName,
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Medium),
                        color = MaterialTheme.colorScheme.onBackground,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Text(
                    text = NetworkFormatters.formatTime(log.timestamp),
                    style = MaterialTheme.typography.labelSmall,
                    color = CyberTextMuted,
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = log.urlOrPath.ifBlank { log.domain.ifBlank { "${log.destinationIp}:${log.destinationPort}" } },
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onBackground,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "${log.destinationIp}:${log.destinationPort} • ${log.threatReason}",
                style = MaterialTheme.typography.bodySmall,
                color = if (threat.severity >= ThreatLevel.MEDIUM.severity) CyberAmber else CyberTextMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                ThreatLevelPill(level = threat)
                ActionStatusPill(action = action)
                Spacer(modifier = Modifier.weight(1f))
                Text(
                    text = "Skor ${log.threatScore}",
                    style = MaterialTheme.typography.labelSmall,
                    color = CyberTextMuted,
                )
            }
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = CyberTextMuted,
            modifier = Modifier.width(88.dp),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onBackground,
            modifier = Modifier.weight(1f),
        )
    }
}
