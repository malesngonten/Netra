package com.example.data.model

enum class ThreatLevel(val severity: Int, val labelId: String) {
    SAFE(0, "Aman"),
    LOW(1, "Rendah"),
    MEDIUM(2, "Waspada"),
    HIGH(3, "Tinggi"),
    CRITICAL(4, "Kritis"),
}

enum class ActionTaken(val labelId: String) {
    ALLOWED("Diizinkan"),
    MONITORED("Dipantau"),
    PENDING_APPROVAL("Menunggu Izin"),
    BLOCKED("Diblokir"),
}

enum class RuleTargetType {
    APP,
    DOMAIN,
    IP,
}

enum class RuleAction {
    BLOCK,
    ALLOW,
}

enum class BlockMode(val label: String, val description: String) {
    ASK_APPROVAL(
        label = "Persetujuan Manual",
        description = "Kirim notifikasi darurat instan agar Anda memilih Blokir atau Izinkan."
    ),
    AUTO_BLOCK(
        label = "Blokir Otomatis",
        description = "Langsung putus koneksi berisiko tinggi/kritis dan laporkan lewat notifikasi."
    ),
}

enum class SensitivityLevel(val label: String, val alertScoreThreshold: Int) {
    LOW("Rendah", 70),
    BALANCED("Seimbang", 45),
    AGGRESSIVE("Agresif", 25),
}

enum class VpnInspectMode(val label: String, val shortLabel: String, val description: String) {
    DNS_ONLY(
        label = "DNS Saja (Aman & Stabil)",
        shortLabel = "DNS Aman",
        description = "Disarankan! Gemini, Chrome, game, & perbankan tidak terganggu sama sekali. Tetap memantau & memblokir domain berbahaya."
    ),
    FULL_INSPECTION(
        label = "Inspeksi Penuh (TLS SNI & URL)",
        shortLabel = "Penuh",
        description = "Memeriksa paket TCP/UDP untuk menangkap nama host HTTPS & URL HTTP. Kecualikan aplikasi sensitif lewat fitur Bypass."
    ),
}

data class SpeedSample(
    val timestampMs: Long,
    val downloadBps: Long,
    val uploadBps: Long,
    val hasThreat: Boolean = false,
)

data class AppTrafficInfo(
    val packageName: String,
    val appName: String,
    val uid: Int,
    val rxBytes: Long,
    val txBytes: Long,
    val liveRxBps: Long = 0L,
    val liveTxBps: Long = 0L,
    val connectionCount: Int = 0,
    val suspiciousCount: Int = 0,
    val blockedCount: Int = 0,
    val isBlocked: Boolean = false,
    val isSystemApp: Boolean = false,
    val lastActiveMs: Long = 0L,
    val recentDomains: List<String> = emptyList(),
)

data class MonitorSettings(
    val blockMode: BlockMode = BlockMode.ASK_APPROVAL,
    val vpnInspectMode: VpnInspectMode = VpnInspectMode.DNS_ONLY,
    val bypassedApps: Set<String> = DEFAULT_BYPASSED_APPS,
    val sensitivity: SensitivityLevel = SensitivityLevel.BALANCED,
    val uploadSpikeThresholdKbps: Int = 250,
    val instantAlertNotifications: Boolean = true,
    val alertSoundVibration: Boolean = true,
    val monitorDnsQueries: Boolean = true,
    val monitorTlsSni: Boolean = true,
    val overlayOpacity: Float = 0.92f,
    val overlayCompact: Boolean = false,
    val overlayEnabled: Boolean = false,
    val autoStartOverlayWithVpn: Boolean = false,
    val autoCheckUpdates: Boolean = true,
    val autoDownloadUpdates: Boolean = false,
    val githubRepo: String = "malesngonten/Netra",
    val lastUpdateCheckMs: Long = 0L,
    val lastKnownCommitSha: String = "",
) {
    companion object {
        val DEFAULT_BYPASSED_APPS = setOf(
            "com.google.android.apps.bard", // Google Gemini
        )
    }
}

data class ActivePendingThreat(
    val logId: Long,
    val appName: String,
    val packageName: String,
    val target: String,
    val destinationIp: String,
    val destinationPort: Int,
    val protocol: String,
    val threatLevel: ThreatLevel,
    val reason: String,
    val timestampMs: Long,
)
