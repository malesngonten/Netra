package com.example.network

import com.example.data.model.ThreatLevel
import kotlin.math.ln

data class ThreatAssessment(
    val level: ThreatLevel,
    val score: Int,
    val reasons: List<String>,
) {
    val reasonSummary: String
        get() = if (reasons.isEmpty()) "Lalu lintas normal" else reasons.joinToString(" • ")
}

object ThreatDetector {

    private val HIGH_RISK_PORTS = mapOf(
        4444 to "Port backdoor/Metasploit (4444)",
        1337 to "Port C2 mencurigakan (1337)",
        31337 to "Port trojan klasik (31337)",
        6667 to "Port IRC botnet (6667)",
        6668 to "Port IRC botnet (6668)",
        6697 to "Port IRC botnet TLS (6697)",
        5555 to "Port ADB remote tidak aman (5555)",
        9001 to "Port relay Tor/tunnel (9001)",
        9050 to "Port proxy SOCKS Tor (9050)",
        23 to "Port Telnet tanpa enkripsi (23)",
        22 to "Koneksi SSH keluar (22)",
        3389 to "Port Remote Desktop (3389)",
    )

    private val SUSPICIOUS_TLDS = setOf(
        ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
        ".onion", ".bit", ".pw", ".buzz", ".click", ".loan", ".zip", ".mov"
    )

    private val SUSPICIOUS_DOMAIN_KEYWORDS = listOf(
        "coinhive" to "Indikator cryptominer",
        "cryptonight" to "Indikator cryptominer",
        "xmrig" to "Indikator penambang kripto",
        "stratum" to "Pool mining kripto",
        "keylog" to "Indikator pencatat ketikan",
        "spyware" to "Indikator spyware",
        "stalker" to "Indikator stalkerware",
        "rat-" to "Indikator Remote Access Trojan",
        "c2-" to "Indikator server Command & Control",
        "exfil" to "Indikator pencurian data",
        "phish" to "Indikator phishing",
        "ngrok" to "Tunnel dinamis eksternal (sering disalahgunakan)",
        "serveo" to "Tunnel dinamis eksternal",
        "localtunnel" to "Tunnel dinamis eksternal",
        "duckdns" to "DNS dinamis rawan penyalahgunaan",
        "no-ip" to "DNS dinamis rawan penyalahgunaan",
    )

    private val SUSPICIOUS_PATH_KEYWORDS = listOf(
        "/shell" to "Akses endpoint shell jarak jauh",
        "/cmd" to "Endpoint perintah jarak jauh",
        "/exec" to "Endpoint eksekusi kode",
        "/keylog" to "Pengiriman log ketikan",
        "/gate.php" to "Pola panel botnet/stealer",
        "/panel" to "Akses panel kontrol mencurigakan",
        "/exfil" to "Potensi eksfiltrasi data",
        "/beacon" to "Sinyal beacon C2",
        "/dump" to "Pengunggahan dump data",
    )

    private val TRUSTED_SYSTEM_PORTS = setOf(53, 80, 443, 123, 853)

    fun assess(
        domain: String,
        urlOrPath: String,
        destinationIp: String,
        destinationPort: Int,
        protocol: String,
        bytesSent: Long = 0L,
        isRawIpWithoutDomain: Boolean = false,
        uploadSpikeThresholdBytes: Long = 250L * 1024L,
    ): ThreatAssessment {
        var score = 0
        val reasons = mutableListOf<String>()
        val lowerDomain = domain.lowercase()
        val lowerUrl = urlOrPath.lowercase()

        // 1. Check high-risk ports
        HIGH_RISK_PORTS[destinationPort]?.let { reason ->
            score += if (destinationPort in setOf(4444, 1337, 31337, 5555, 23)) 65 else 40
            reasons.add(reason)
        }

        // 2. Plaintext HTTP carrying sensitive paths or credentials
        if (protocol == "HTTP" && destinationPort == 80) {
            SUSPICIOUS_PATH_KEYWORDS.forEach { (kw, reason) ->
                if (lowerUrl.contains(kw)) {
                    score += 45
                    reasons.add(reason)
                }
            }
            if (lowerUrl.contains("password=") || lowerUrl.contains("token=") || lowerUrl.contains("secret=")) {
                score += 50
                reasons.add("Data sensitif dikirim tanpa enkripsi (HTTP)")
            }
        }

        // 3. Domain heuristics
        if (lowerDomain.isNotBlank()) {
            SUSPICIOUS_DOMAIN_KEYWORDS.forEach { (kw, reason) ->
                if (lowerDomain.contains(kw)) {
                    score += 50
                    reasons.add(reason)
                }
            }

            if (SUSPICIOUS_TLDS.any { lowerDomain.endsWith(it) }) {
                score += 25
                reasons.add("Ekstensi domain berisiko tinggi (${lowerDomain.substringAfterLast('.')})")
            }

            // DGA / high-entropy domain label check
            val mainLabel = lowerDomain
                .removePrefix("www.")
                .substringBefore('.')
            if (mainLabel.length >= 14) {
                val entropy = shannonEntropy(mainLabel)
                val digitRatio = mainLabel.count { it.isDigit() }.toDouble() / mainLabel.length
                if (entropy >= 3.85 || (entropy >= 3.4 && digitRatio >= 0.35)) {
                    score += 35
                    reasons.add("Nama domain acak mirip malware (DGA)")
                }
            }
        } else if (isRawIpWithoutDomain && destinationIp.isNotBlank() && !isPrivateIp(destinationIp)) {
            if (destinationPort !in TRUSTED_SYSTEM_PORTS) {
                score += 35
                reasons.add("Koneksi langsung ke IP publik tanpa domain (port $destinationPort)")
            }
        }

        // 4. Unusual upload spike
        if (bytesSent > uploadSpikeThresholdBytes && uploadSpikeThresholdBytes > 0L) {
            score += 30
            val kb = bytesSent / 1024L
            reasons.add("Lonjakan upload tidak biasa (${kb} KB)")
        }

        // 5. Unusual non-standard port with HTTPS/TLS
        if (protocol == "TLS" && destinationPort !in setOf(443, 853, 8443, 993, 995, 465, 587, 5228)) {
            score += 20
            reasons.add("Koneksi TLS pada port tidak umum ($destinationPort)")
        }

        val cappedScore = score.coerceIn(0, 100)
        val level = when {
            cappedScore >= 75 -> ThreatLevel.CRITICAL
            cappedScore >= 50 -> ThreatLevel.HIGH
            cappedScore >= 25 -> ThreatLevel.MEDIUM
            cappedScore >= 10 -> ThreatLevel.LOW
            else -> ThreatLevel.SAFE
        }
        return ThreatAssessment(
            level = level,
            score = cappedScore,
            reasons = reasons.distinct(),
        )
    }

    fun isPrivateIp(ip: String): Boolean {
        return ip.startsWith("10.") ||
            ip.startsWith("192.168.") ||
            ip.startsWith("127.") ||
            ip.startsWith("169.254.") ||
            ip == "0.0.0.0" ||
            ip == "::1" ||
            ip.startsWith("fe80:") ||
            ip.startsWith("fc00:") ||
            ip.startsWith("fd") ||
            (ip.startsWith("172.") && ip.split('.').getOrNull(1)?.toIntOrNull() in 16..31)
    }

    fun shannonEntropy(input: String): Double {
        if (input.isEmpty()) return 0.0
        val counts = IntArray(128)
        var total = 0
        for (c in input) {
            if (c.code in 0..127) {
                counts[c.code]++
                total++
            }
        }
        if (total == 0) return 0.0
        var entropy = 0.0
        for (count in counts) {
            if (count > 0) {
                val p = count.toDouble() / total
                entropy -= p * (ln(p) / ln(2.0))
            }
        }
        return entropy
    }
}
