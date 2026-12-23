package com.example.service

import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.example.WaspadaNetApp
import com.example.data.LiveTelemetryRepository
import com.example.data.model.ActionTaken
import com.example.data.model.BlockMode
import com.example.data.model.RuleAction
import com.example.data.model.RuleTargetType
import com.example.data.model.ThreatLevel
import com.example.data.model.VpnInspectMode
import com.example.network.PacketParser
import com.example.network.ParsedPacket
import com.example.network.ResolvedApp
import com.example.network.ThreatDetector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class PacketMonitorVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunnelJob: Job? = null
    private var notifJob: Job? = null
    private var cleanupJob: Job? = null
    private val isRunning = AtomicBoolean(false)

    private lateinit var repository: LiveTelemetryRepository
    private lateinit var alertManager: ThreatAlertManager

    @Volatile
    private var upstreamDnsServers: List<String> = listOf(DEFAULT_DNS_PRIMARY, DEFAULT_DNS_SECONDARY)

    @Volatile
    private var activeMode: VpnInspectMode = VpnInspectMode.DNS_ONLY

    // Dedup alerts so a single noisy host doesn't spam notifications
    private val lastAlertTimestamp = ConcurrentHashMap<String, Long>()
    // Short-lived cache mapping resolved DNS IP -> domain for SNI-less TCP inspection
    private val ipToDomainCache = ConcurrentHashMap<String, String>()
    // Active ordered TCP sessions
    private val tcpSessions = ConcurrentHashMap<String, TcpSession>()
    // Persistent UDP NAT sessions (fixes QUIC/HTTP3/WebRTC!)
    private val udpSessions = ConcurrentHashMap<String, UdpSession>()
    private val outputWriteLock = Any()

    private class TcpSession(
        val key: String,
        val clientIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val clientIp: String,
        val dstIp: String,
        val clientPort: Int,
        val dstPort: Int,
        val app: ResolvedApp,
        val serverSeq: AtomicLong = AtomicLong(System.nanoTime() and 0x7FFFFFFFL),
        val clientNextSeq: AtomicLong = AtomicLong(0L),
        val inspectedFirstPayload: AtomicBoolean = AtomicBoolean(false),
        val blocked: AtomicBoolean = AtomicBoolean(false),
        val outboundQueue: Channel<ByteArray> = Channel(capacity = 128),
        @Volatile var channel: SocketChannel? = null,
        @Volatile var domain: String = "",
        @Volatile var closed: Boolean = false,
        @Volatile var lastActiveMs: Long = System.currentTimeMillis(),
        var readerJob: Job? = null,
        var writerJob: Job? = null,
    )

    private class UdpSession(
        val key: String,
        val clientIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val dstIp: String,
        val clientPort: Int,
        val dstPort: Int,
        val socket: DatagramSocket,
        val app: ResolvedApp,
        @Volatile var domain: String = "",
        @Volatile var lastActiveMs: Long = System.currentTimeMillis(),
        @Volatile var closed: Boolean = false,
        var readerJob: Job? = null,
    )

    override fun onCreate() {
        super.onCreate()
        val app = application as WaspadaNetApp
        repository = app.telemetryRepository
        alertManager = app.alertManager
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_RESTART -> {
                stopVpn(removeForeground = false)
                startVpn()
                return START_STICKY
            }
            else -> {
                startVpn()
                return START_STICKY
            }
        }
    }

    private fun discoverUpstreamDns(): List<String> {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val discovered = runCatching {
            val active = cm?.activeNetwork
            val props = cm?.getLinkProperties(active)
            props?.dnsServers
                ?.filterIsInstance<Inet4Address>()
                ?.mapNotNull { it.hostAddress }
                ?.filter { it.isNotBlank() && it != VIRTUAL_DNS_IP && it != VPN_ADDRESS }
                .orEmpty()
        }.getOrDefault(emptyList())

        return if (discovered.isNotEmpty()) {
            (discovered + listOf(DEFAULT_DNS_PRIMARY, DEFAULT_DNS_SECONDARY)).distinct()
        } else {
            listOf(DEFAULT_DNS_PRIMARY, DEFAULT_DNS_SECONDARY)
        }
    }

    private fun startVpn() {
        if (isRunning.getAndSet(true)) return

        val settings = repository.currentSettings.value
        activeMode = settings.vpnInspectMode
        upstreamDnsServers = discoverUpstreamDns()

        val modeTitle = if (activeMode == VpnInspectMode.DNS_ONLY) {
            "Netra Aktif (Mode DNS Aman)"
        } else {
            "Netra Aktif (Inspeksi Penuh)"
        }
        val notification = alertManager.buildMonitorNotification(title = modeTitle)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                ThreatAlertManager.NOTIF_ID_VPN,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(ThreatAlertManager.NOTIF_ID_VPN, notification)
        }

        val established = runCatching {
            val builder = Builder()
                .setSession("Netra ${activeMode.shortLabel}")
                .setMtu(1500)
                .addAddress(VPN_ADDRESS, 32)
                .setBlocking(true)

            if (activeMode == VpnInspectMode.DNS_ONLY) {
                // SAFE MODE: ONLY route virtual DNS IP (10.8.0.1) through VPN!
                // Gemini, Chrome, YouTube, banking, games, & QUIC bypass the tunnel natively at 100% speed.
                builder.addDnsServer(VIRTUAL_DNS_IP)
                builder.addRoute(VIRTUAL_DNS_IP, 32)
            } else {
                // FULL INSPECTION MODE: route IPv4 through ordered TCP + persistent UDP NAT proxy
                builder.addRoute("0.0.0.0", 0)
                upstreamDnsServers.take(2).forEach { builder.addDnsServer(it) }
            }

            // Always exclude Netra itself to prevent routing loops
            runCatching { builder.addDisallowedApplication(packageName) }
            // Apply user split-tunneling bypass apps (e.g., Gemini, banking apps)
            settings.bypassedApps.forEach { bypassedPkg ->
                if (bypassedPkg.isNotBlank() && bypassedPkg != packageName) {
                    runCatching { builder.addDisallowedApplication(bypassedPkg) }
                }
            }

            builder.establish()
        }.onFailure { e ->
            Log.e(TAG, "Failed to establish VPN interface", e)
        }.getOrNull()

        if (established == null) {
            isRunning.set(false)
            repository.setVpnRunning(false)
            stopSelf()
            return
        }

        vpnInterface = established
        repository.setVpnRunning(true)

        val outStream = FileOutputStream(established.fileDescriptor)
        val inStream = FileInputStream(established.fileDescriptor)

        tunnelJob = serviceScope.launch {
            val buffer = ByteArray(32767)
            try {
                while (isActive && isRunning.get()) {
                    val length = inStream.read(buffer)
                    if (length > 0) {
                        val copy = buffer.copyOf(length)
                        handleOutboundPacket(copy, length, outStream)
                    } else if (length < 0) {
                        break
                    }
                }
            } catch (e: Exception) {
                if (isRunning.get()) {
                    Log.w(TAG, "VPN tunnel read ended: ${e.message}")
                }
            } finally {
                closeAllSessions()
            }
        }

        notifJob = serviceScope.launch {
            while (isActive && isRunning.get()) {
                delay(2000L)
                alertManager.updateMonitorNotification(
                    rxBps = repository.currentDownloadBps.value,
                    txBps = repository.currentUploadBps.value,
                    threatsCount = if (repository.activePendingThreat.value != null) 1 else 0,
                )
            }
        }

        cleanupJob = serviceScope.launch {
            while (isActive && isRunning.get()) {
                delay(15_000L)
                val now = System.currentTimeMillis()
                udpSessions.entries.toList().forEach { (k, s) ->
                    if (now - s.lastActiveMs > UDP_IDLE_TIMEOUT_MS) {
                        closeUdpSession(k)
                    }
                }
                tcpSessions.entries.toList().forEach { (k, s) ->
                    if (now - s.lastActiveMs > TCP_IDLE_TIMEOUT_MS) {
                        closeTcpSession(k)
                    }
                }
            }
        }
    }

    private fun handleOutboundPacket(
        raw: ByteArray,
        length: Int,
        outStream: FileOutputStream,
    ) {
        val parsed = PacketParser.parse(raw, length) ?: return
        if (parsed.ipVersion != 4) return

        when {
            parsed.isDns && parsed.isUdp -> handleDnsPacket(raw, parsed, outStream)
            activeMode == VpnInspectMode.FULL_INSPECTION && parsed.isUdp -> handleUdpPacket(raw, parsed, outStream)
            activeMode == VpnInspectMode.FULL_INSPECTION && parsed.isTcp -> handleTcpPacket(raw, parsed, outStream)
        }
    }

    private fun handleDnsPacket(
        raw: ByteArray,
        packet: ParsedPacket,
        outStream: FileOutputStream,
    ) {
        val settings = repository.currentSettings.value
        val domain = packet.extractedDnsDomain.orEmpty()
        val app = repository.appResolver.resolveConnectionOwner(
            protocolNumber = PacketParser.PROTO_UDP,
            srcIp = packet.srcIp,
            srcPort = packet.srcPort,
            dstIp = packet.dstIp,
            dstPort = packet.dstPort,
            domainHint = domain,
        )

        val blocked = repository.isTargetBlocked(app.packageName, domain, packet.dstIp)
        if (blocked) {
            PacketParser.buildBlockedDnsResponse(raw, packet)?.let { resp ->
                writeToTun(outStream, resp)
            }
            if (settings.monitorDnsQueries && domain.isNotBlank()) {
                serviceScope.launch {
                    repository.recordTrafficEvent(
                        app = app,
                        domain = domain,
                        urlOrPath = domain,
                        destinationIp = packet.dstIp,
                        destinationPort = packet.dstPort,
                        protocol = "DNS",
                        direction = "OUTBOUND",
                        bytesSent = packet.payloadLength.toLong(),
                        bytesReceived = 0L,
                        threatLevel = ThreatLevel.HIGH,
                        threatScore = 80,
                        threatReason = "Diblokir oleh aturan firewall Netra",
                        actionTaken = ActionTaken.BLOCKED,
                    )
                }
            }
            return
        }

        // Evaluate DNS domain threat before forwarding
        if (settings.monitorDnsQueries && domain.isNotBlank()) {
            val explicitlyAllowed = repository.isTargetExplicitlyAllowed(app.packageName, domain, packet.dstIp)
            val assessment = if (explicitlyAllowed) {
                ThreatDetector.assess("", "", "", 53, "DNS")
            } else {
                ThreatDetector.assess(
                    domain = domain,
                    urlOrPath = domain,
                    destinationIp = packet.dstIp,
                    destinationPort = packet.dstPort,
                    protocol = "DNS",
                    bytesSent = packet.payloadLength.toLong(),
                    uploadSpikeThresholdBytes = settings.uploadSpikeThresholdKbps * 1024L,
                )
            }

            if (assessment.score >= settings.sensitivity.alertScoreThreshold &&
                assessment.level.severity >= ThreatLevel.MEDIUM.severity
            ) {
                val shouldAutoBlock = settings.blockMode == BlockMode.AUTO_BLOCK &&
                    assessment.level.severity >= ThreatLevel.HIGH.severity
                if (shouldAutoBlock) {
                    PacketParser.buildBlockedDnsResponse(raw, packet)?.let { resp ->
                        writeToTun(outStream, resp)
                    }
                }
                val action = when {
                    shouldAutoBlock -> ActionTaken.BLOCKED
                    assessment.level.severity >= ThreatLevel.HIGH.severity -> ActionTaken.PENDING_APPROVAL
                    else -> ActionTaken.MONITORED
                }
                logAndMaybeAlert(
                    app = app,
                    domain = domain,
                    urlOrPath = domain,
                    ip = packet.dstIp,
                    port = 53,
                    protocol = "DNS",
                    bytesSent = packet.payloadLength.toLong(),
                    bytesReceived = 0L,
                    threatLevel = assessment.level,
                    threatScore = assessment.score,
                    reason = assessment.reasonSummary,
                    actionTaken = action,
                    autoBlocked = shouldAutoBlock,
                )
                if (shouldAutoBlock) {
                    serviceScope.launch {
                        repository.addRule(
                            targetType = RuleTargetType.DOMAIN,
                            targetValue = domain,
                            displayName = domain,
                            action = RuleAction.BLOCK,
                            reason = "Blokir otomatis: ${assessment.reasonSummary}",
                        )
                    }
                    return
                }
            } else {
                serviceScope.launch {
                    repository.recordTrafficEvent(
                        app = app,
                        domain = domain,
                        urlOrPath = domain,
                        destinationIp = packet.dstIp,
                        destinationPort = 53,
                        protocol = "DNS",
                        direction = "OUTBOUND",
                        bytesSent = packet.payloadLength.toLong(),
                        bytesReceived = 0L,
                        threatLevel = assessment.level,
                        threatScore = assessment.score,
                        threatReason = assessment.reasonSummary,
                        actionTaken = ActionTaken.MONITORED,
                    )
                }
            }
        }

        // Forward DNS query to real upstream DNS server via protected DatagramSocket
        val srcIpBytes = raw.copyOfRange(12, 16)
        val dstIpBytes = raw.copyOfRange(16, 20)
        val dnsQuery = raw.copyOfRange(packet.payloadOffset, packet.payloadOffset + packet.payloadLength)
        val candidates = if (packet.dstIp == VIRTUAL_DNS_IP || packet.dstIp.isBlank()) {
            upstreamDnsServers
        } else {
            listOf(packet.dstIp) + upstreamDnsServers
        }

        serviceScope.launch {
            var answered = false
            for (upstreamHost in candidates.take(2)) {
                if (answered) break
                runCatching {
                    DatagramSocket().use { socket ->
                        protect(socket)
                        socket.soTimeout = 3000
                        val upstream = InetAddress.getByName(upstreamHost)
                        socket.send(DatagramPacket(dnsQuery, dnsQuery.size, upstream, 53))

                        val recvBuf = ByteArray(4096)
                        val inPkt = DatagramPacket(recvBuf, recvBuf.size)
                        socket.receive(inPkt)

                        if (domain.isNotBlank()) {
                            extractDnsAnswerIps(recvBuf, inPkt.length).forEach { resolvedIp ->
                                ipToDomainCache[resolvedIp] = domain
                            }
                        }

                        // Reply with the original destination IP (e.g. 10.8.0.1 in DNS-only mode)
                        val responsePacket = PacketParser.buildIpv4UdpPacket(
                            srcIpBytes = dstIpBytes,
                            dstIpBytes = srcIpBytes,
                            srcPort = packet.dstPort,
                            dstPort = packet.srcPort,
                            payload = recvBuf,
                            payloadLength = inPkt.length,
                        )
                        writeToTun(outStream, responsePacket)
                        repository.recordLiveAppBytes(app, inPkt.length.toLong(), dnsQuery.size.toLong(), domain)
                        answered = true
                    }
                }
            }
        }
    }

    /**
     * Persistent UDP NAT session forwarding (properly preserves source ports and streams for QUIC/HTTP3).
     */
    private fun handleUdpPacket(
        raw: ByteArray,
        packet: ParsedPacket,
        outStream: FileOutputStream,
    ) {
        val key = "${packet.srcIp}:${packet.srcPort}->${packet.dstIp}:${packet.dstPort}"
        val domainHint = ipToDomainCache[packet.dstIp].orEmpty()
        val payload = raw.copyOfRange(packet.payloadOffset, packet.payloadOffset + packet.payloadLength)

        val existing = udpSessions[key]
        if (existing != null && !existing.closed) {
            existing.lastActiveMs = System.currentTimeMillis()
            serviceScope.launch {
                runCatching {
                    val addr = InetAddress.getByName(existing.dstIp)
                    existing.socket.send(DatagramPacket(payload, payload.size, addr, existing.dstPort))
                    repository.recordLiveAppBytes(existing.app, 0L, payload.size.toLong(), existing.domain)
                }
            }
            return
        }

        val app = repository.appResolver.resolveConnectionOwner(
            protocolNumber = PacketParser.PROTO_UDP,
            srcIp = packet.srcIp,
            srcPort = packet.srcPort,
            dstIp = packet.dstIp,
            dstPort = packet.dstPort,
            domainHint = domainHint,
        )
        if (repository.isTargetBlocked(app.packageName, domainHint, packet.dstIp)) return

        val srcIpBytes = raw.copyOfRange(12, 16)
        val dstIpBytes = raw.copyOfRange(16, 20)
        val socket = runCatching {
            DatagramSocket().also { s ->
                protect(s)
                s.soTimeout = 0
            }
        }.getOrNull() ?: return

        val session = UdpSession(
            key = key,
            clientIpBytes = srcIpBytes,
            dstIpBytes = dstIpBytes,
            dstIp = packet.dstIp,
            clientPort = packet.srcPort,
            dstPort = packet.dstPort,
            socket = socket,
            app = app,
            domain = domainHint,
        )
        udpSessions[key] = session

        // Continuous receive loop for bidirectional UDP / QUIC streams
        session.readerJob = serviceScope.launch {
            val recvBuf = ByteArray(4096)
            try {
                while (isActive && !session.closed && isRunning.get()) {
                    val inPkt = DatagramPacket(recvBuf, recvBuf.size)
                    socket.receive(inPkt)
                    session.lastActiveMs = System.currentTimeMillis()
                    val resp = PacketParser.buildIpv4UdpPacket(
                        srcIpBytes = session.dstIpBytes,
                        dstIpBytes = session.clientIpBytes,
                        srcPort = session.dstPort,
                        dstPort = session.clientPort,
                        payload = recvBuf,
                        payloadLength = inPkt.length,
                    )
                    writeToTun(outStream, resp)
                    repository.recordLiveAppBytes(session.app, inPkt.length.toLong(), 0L, session.domain)
                }
            } catch (_: Exception) {
                // Socket closed
            } finally {
                closeUdpSession(key)
            }
        }

        // Send initial packet
        serviceScope.launch {
            runCatching {
                val addr = InetAddress.getByName(packet.dstIp)
                socket.send(DatagramPacket(payload, payload.size, addr, packet.dstPort))
                repository.recordLiveAppBytes(app, 0L, payload.size.toLong(), domainHint)
            }.onFailure {
                closeUdpSession(key)
            }
        }
    }

    /**
     * Ordered TCP proxy using a per-session outbound Channel so TLS ClientHello and HTTP payloads
     * never arrive out-of-order.
     */
    private fun handleTcpPacket(
        raw: ByteArray,
        packet: ParsedPacket,
        outStream: FileOutputStream,
    ) {
        val key = "${packet.srcIp}:${packet.srcPort}->${packet.dstIp}:${packet.dstPort}"
        val srcIpBytes = raw.copyOfRange(12, 16)
        val dstIpBytes = raw.copyOfRange(16, 20)

        if (packet.isSyn) {
            // Deduplicate SYN retransmissions
            if (tcpSessions.containsKey(key)) return

            val domainHint = ipToDomainCache[packet.dstIp].orEmpty()
            val app = repository.appResolver.resolveConnectionOwner(
                protocolNumber = PacketParser.PROTO_TCP,
                srcIp = packet.srcIp,
                srcPort = packet.srcPort,
                dstIp = packet.dstIp,
                dstPort = packet.dstPort,
                domainHint = domainHint,
            )

            if (repository.isTargetBlocked(app.packageName, domainHint, packet.dstIp)) {
                val rst = PacketParser.buildIpv4TcpPacket(
                    srcIpBytes = dstIpBytes,
                    dstIpBytes = srcIpBytes,
                    srcPort = packet.dstPort,
                    dstPort = packet.srcPort,
                    seq = 0L,
                    ack = packet.tcpSeq + 1L,
                    flags = TCP_RST or TCP_ACK,
                )
                writeToTun(outStream, rst)
                return
            }

            val session = TcpSession(
                key = key,
                clientIpBytes = srcIpBytes,
                dstIpBytes = dstIpBytes,
                clientIp = packet.srcIp,
                dstIp = packet.dstIp,
                clientPort = packet.srcPort,
                dstPort = packet.dstPort,
                app = app,
                clientNextSeq = AtomicLong(packet.tcpSeq + 1L),
                domain = domainHint,
            )
            tcpSessions[key] = session

            serviceScope.launch {
                val ch = runCatching {
                    SocketChannel.open().also { sockCh ->
                        protect(sockCh.socket())
                        sockCh.socket().tcpNoDelay = true
                        sockCh.socket().soTimeout = 30_000
                        sockCh.configureBlocking(true)
                        sockCh.connect(InetSocketAddress(packet.dstIp, packet.dstPort))
                    }
                }.getOrNull()

                if (ch == null || session.closed) {
                    val rst = PacketParser.buildIpv4TcpPacket(
                        srcIpBytes = dstIpBytes,
                        dstIpBytes = srcIpBytes,
                        srcPort = packet.dstPort,
                        dstPort = packet.srcPort,
                        seq = 0L,
                        ack = packet.tcpSeq + 1L,
                        flags = TCP_RST or TCP_ACK,
                    )
                    writeToTun(outStream, rst)
                    closeTcpSession(key)
                    return@launch
                }

                session.channel = ch

                val synAck = PacketParser.buildIpv4TcpPacket(
                    srcIpBytes = dstIpBytes,
                    dstIpBytes = srcIpBytes,
                    srcPort = packet.dstPort,
                    dstPort = packet.srcPort,
                    seq = session.serverSeq.getAndIncrement(),
                    ack = session.clientNextSeq.get(),
                    flags = TCP_SYN or TCP_ACK,
                )
                writeToTun(outStream, synAck)

                // Dedicated sequential writer coroutine prevents out-of-order TLS corruption
                session.writerJob = serviceScope.launch {
                    try {
                        for (chunk in session.outboundQueue) {
                            if (session.closed) break
                            val buf = ByteBuffer.wrap(chunk)
                            while (buf.hasRemaining()) {
                                ch.write(buf)
                            }
                            session.lastActiveMs = System.currentTimeMillis()
                            repository.recordLiveAppBytes(
                                app = session.app,
                                rxDelta = 0L,
                                txDelta = chunk.size.toLong(),
                                domain = session.domain.ifBlank { session.dstIp },
                            )
                        }
                    } catch (_: Exception) {
                        closeTcpSession(key)
                    }
                }

                // Upstream -> client reader coroutine
                session.readerJob = serviceScope.launch {
                    val readBuf = ByteArray(1400)
                    try {
                        val input = ch.socket().getInputStream()
                        while (isActive && !session.closed && isRunning.get()) {
                            val n = input.read(readBuf)
                            if (n <= 0) break
                            session.lastActiveMs = System.currentTimeMillis()
                            val seq = session.serverSeq.getAndAdd(n.toLong())
                            val dataPkt = PacketParser.buildIpv4TcpPacket(
                                srcIpBytes = session.dstIpBytes,
                                dstIpBytes = session.clientIpBytes,
                                srcPort = session.dstPort,
                                dstPort = session.clientPort,
                                seq = seq,
                                ack = session.clientNextSeq.get(),
                                flags = TCP_PSH or TCP_ACK,
                                payload = readBuf,
                                payloadLength = n,
                            )
                            writeToTun(outStream, dataPkt)
                            repository.recordLiveAppBytes(
                                app = session.app,
                                rxDelta = n.toLong(),
                                txDelta = 0L,
                                domain = session.domain.ifBlank { session.dstIp },
                            )
                        }
                        if (!session.closed) {
                            val fin = PacketParser.buildIpv4TcpPacket(
                                srcIpBytes = session.dstIpBytes,
                                dstIpBytes = session.clientIpBytes,
                                srcPort = session.dstPort,
                                dstPort = session.clientPort,
                                seq = session.serverSeq.getAndIncrement(),
                                ack = session.clientNextSeq.get(),
                                flags = TCP_FIN or TCP_ACK,
                            )
                            writeToTun(outStream, fin)
                        }
                    } catch (_: Exception) {
                        // Upstream closed
                    } finally {
                        closeTcpSession(key)
                    }
                }
            }
            return
        }

        val session = tcpSessions[key] ?: return
        session.lastActiveMs = System.currentTimeMillis()

        if (packet.isRst || packet.isFin) {
            if (packet.isFin) {
                val ack = PacketParser.buildIpv4TcpPacket(
                    srcIpBytes = session.dstIpBytes,
                    dstIpBytes = session.clientIpBytes,
                    srcPort = session.dstPort,
                    dstPort = session.clientPort,
                    seq = session.serverSeq.get(),
                    ack = packet.tcpSeq + packet.payloadLength + 1L,
                    flags = TCP_FIN or TCP_ACK,
                )
                writeToTun(outStream, ack)
            }
            closeTcpSession(key)
            return
        }

        if (packet.payloadLength > 0) {
            val expectedSeq = session.clientNextSeq.get()
            // Ignore retransmitted already-acknowledged payload segments
            if (packet.tcpSeq < expectedSeq && expectedSeq - packet.tcpSeq < 65536L) {
                val ackPkt = PacketParser.buildIpv4TcpPacket(
                    srcIpBytes = session.dstIpBytes,
                    dstIpBytes = session.clientIpBytes,
                    srcPort = session.dstPort,
                    dstPort = session.clientPort,
                    seq = session.serverSeq.get(),
                    ack = expectedSeq,
                    flags = TCP_ACK,
                )
                writeToTun(outStream, ackPkt)
                return
            }

            val payloadBytes = raw.copyOfRange(packet.payloadOffset, packet.payloadOffset + packet.payloadLength)
            session.clientNextSeq.set(packet.tcpSeq + packet.payloadLength)

            if (session.inspectedFirstPayload.compareAndSet(false, true)) {
                val domain = packet.bestDomain.ifBlank { session.domain }
                val urlOrPath = packet.extractedHttpUrl ?: domain.ifBlank { session.dstIp }
                val protocol = when {
                    packet.extractedSni != null -> "TLS"
                    packet.extractedHttpHost != null -> "HTTP"
                    packet.dstPort == 443 -> "TLS"
                    packet.dstPort == 80 -> "HTTP"
                    else -> "TCP"
                }
                if (domain.isNotBlank()) session.domain = domain

                val settings = repository.currentSettings.value
                val explicitlyAllowed = repository.isTargetExplicitlyAllowed(
                    session.app.packageName, domain, session.dstIp
                )
                val blocked = repository.isTargetBlocked(
                    session.app.packageName, domain, session.dstIp
                )

                val assessment = if (explicitlyAllowed) {
                    ThreatDetector.assess("", "", "", packet.dstPort, protocol)
                } else {
                    ThreatDetector.assess(
                        domain = domain,
                        urlOrPath = urlOrPath,
                        destinationIp = session.dstIp,
                        destinationPort = packet.dstPort,
                        protocol = protocol,
                        bytesSent = packet.payloadLength.toLong(),
                        isRawIpWithoutDomain = domain.isBlank(),
                        uploadSpikeThresholdBytes = settings.uploadSpikeThresholdKbps * 1024L,
                    )
                }

                val shouldAutoBlock = blocked ||
                    (settings.blockMode == BlockMode.AUTO_BLOCK &&
                        assessment.score >= settings.sensitivity.alertScoreThreshold &&
                        assessment.level.severity >= ThreatLevel.HIGH.severity)

                val action = when {
                    shouldAutoBlock -> ActionTaken.BLOCKED
                    assessment.score >= settings.sensitivity.alertScoreThreshold &&
                        assessment.level.severity >= ThreatLevel.HIGH.severity -> ActionTaken.PENDING_APPROVAL
                    else -> ActionTaken.MONITORED
                }

                if (shouldAutoBlock) {
                    session.blocked.set(true)
                    val rst = PacketParser.buildIpv4TcpPacket(
                        srcIpBytes = session.dstIpBytes,
                        dstIpBytes = session.clientIpBytes,
                        srcPort = session.dstPort,
                        dstPort = session.clientPort,
                        seq = session.serverSeq.get(),
                        ack = session.clientNextSeq.get(),
                        flags = TCP_RST or TCP_ACK,
                    )
                    writeToTun(outStream, rst)
                    closeTcpSession(key)
                    if (!blocked) {
                        serviceScope.launch {
                            repository.addRule(
                                targetType = if (domain.isNotBlank()) RuleTargetType.DOMAIN else RuleTargetType.IP,
                                targetValue = domain.ifBlank { session.dstIp },
                                displayName = domain.ifBlank { session.dstIp },
                                action = RuleAction.BLOCK,
                                reason = "Blokir otomatis: ${assessment.reasonSummary}",
                            )
                        }
                    }
                }

                if (settings.monitorTlsSni || protocol != "TLS") {
                    logAndMaybeAlert(
                        app = session.app,
                        domain = domain,
                        urlOrPath = urlOrPath,
                        ip = session.dstIp,
                        port = packet.dstPort,
                        protocol = protocol,
                        bytesSent = packet.payloadLength.toLong(),
                        bytesReceived = 0L,
                        threatLevel = assessment.level,
                        threatScore = assessment.score,
                        reason = if (blocked) "Diblokir oleh aturan firewall" else assessment.reasonSummary,
                        actionTaken = action,
                        autoBlocked = shouldAutoBlock && !blocked,
                    )
                }

                if (shouldAutoBlock) return
            }

            // Enqueue in strict FIFO order for the dedicated writer coroutine
            session.outboundQueue.trySend(payloadBytes)

            val ackPkt = PacketParser.buildIpv4TcpPacket(
                srcIpBytes = session.dstIpBytes,
                dstIpBytes = session.clientIpBytes,
                srcPort = session.dstPort,
                dstPort = session.clientPort,
                seq = session.serverSeq.get(),
                ack = session.clientNextSeq.get(),
                flags = TCP_ACK,
            )
            writeToTun(outStream, ackPkt)
        }
    }

    private fun logAndMaybeAlert(
        app: ResolvedApp,
        domain: String,
        urlOrPath: String,
        ip: String,
        port: Int,
        protocol: String,
        bytesSent: Long,
        bytesReceived: Long,
        threatLevel: ThreatLevel,
        threatScore: Int,
        reason: String,
        actionTaken: ActionTaken,
        autoBlocked: Boolean,
    ) {
        val settings = repository.currentSettings.value
        serviceScope.launch {
            val logId = repository.recordTrafficEvent(
                app = app,
                domain = domain,
                urlOrPath = urlOrPath,
                destinationIp = ip,
                destinationPort = port,
                protocol = protocol,
                direction = "OUTBOUND",
                bytesSent = bytesSent,
                bytesReceived = bytesReceived,
                threatLevel = threatLevel,
                threatScore = threatScore,
                threatReason = reason,
                actionTaken = actionTaken,
            )

            val shouldNotify = settings.instantAlertNotifications &&
                threatScore >= settings.sensitivity.alertScoreThreshold &&
                threatLevel.severity >= ThreatLevel.MEDIUM.severity

            if (shouldNotify) {
                val target = domain.ifBlank { ip }
                val dedupKey = "${app.packageName}:$target:$port"
                val now = System.currentTimeMillis()
                val prev = lastAlertTimestamp[dedupKey] ?: 0L
                if (now - prev >= ALERT_COOLDOWN_MS) {
                    lastAlertTimestamp[dedupKey] = now
                    alertManager.sendThreatAlert(
                        logId = logId,
                        appName = app.appName,
                        packageName = app.packageName,
                        target = target,
                        targetType = if (domain.isNotBlank()) RuleTargetType.DOMAIN.name else RuleTargetType.IP.name,
                        destinationPort = port,
                        threatLevel = threatLevel,
                        reason = reason,
                        autoBlocked = autoBlocked,
                        withSoundVibration = settings.alertSoundVibration,
                    )
                }
            }
        }
    }

    private fun extractDnsAnswerIps(buf: ByteArray, length: Int): List<String> {
        if (length < 12) return emptyList()
        val qdCount = PacketParser.readUInt16(buf, 4)
        val anCount = PacketParser.readUInt16(buf, 6)
        if (anCount <= 0) return emptyList()
        val ips = mutableListOf<String>()
        var pos = 12
        repeat(qdCount) {
            while (pos < length) {
                val len = buf[pos].toInt() and 0xFF
                if (len == 0) {
                    pos++
                    break
                }
                if ((len and 0xC0) == 0xC0) {
                    pos += 2
                    break
                }
                pos += 1 + len
            }
            pos += 4
        }
        repeat(anCount) {
            if (pos >= length) return ips
            while (pos < length) {
                val len = buf[pos].toInt() and 0xFF
                if (len == 0) {
                    pos++
                    break
                }
                if ((len and 0xC0) == 0xC0) {
                    pos += 2
                    break
                }
                pos += 1 + len
            }
            if (pos + 10 > length) return ips
            val type = PacketParser.readUInt16(buf, pos)
            val rdLen = PacketParser.readUInt16(buf, pos + 8)
            pos += 10
            if (pos + rdLen > length) return ips
            if (type == 1 && rdLen == 4) {
                ips.add(PacketParser.formatIpv4(buf, pos))
            }
            pos += rdLen
        }
        return ips
    }

    private fun writeToTun(outStream: FileOutputStream, data: ByteArray) {
        synchronized(outputWriteLock) {
            runCatching { outStream.write(data) }
        }
    }

    private fun closeTcpSession(key: String) {
        val s = tcpSessions.remove(key) ?: return
        s.closed = true
        s.outboundQueue.close()
        s.readerJob?.cancel()
        s.writerJob?.cancel()
        runCatching { s.channel?.close() }
    }

    private fun closeUdpSession(key: String) {
        val s = udpSessions.remove(key) ?: return
        s.closed = true
        s.readerJob?.cancel()
        runCatching { s.socket.close() }
    }

    private fun closeAllSessions() {
        tcpSessions.keys.toList().forEach { closeTcpSession(it) }
        udpSessions.keys.toList().forEach { closeUdpSession(it) }
    }

    private fun stopVpn(removeForeground: Boolean = true) {
        isRunning.set(false)
        tunnelJob?.cancel()
        notifJob?.cancel()
        cleanupJob?.cancel()
        closeAllSessions()
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        repository.setVpnRunning(false)
        if (removeForeground) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    override fun onRevoke() {
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "PacketMonitorVpn"
        private const val VPN_ADDRESS = "10.8.0.2"
        private const val VIRTUAL_DNS_IP = "10.8.0.1"
        private const val DEFAULT_DNS_PRIMARY = "8.8.8.8"
        private const val DEFAULT_DNS_SECONDARY = "1.1.1.1"
        private const val ALERT_COOLDOWN_MS = 25_000L
        private const val UDP_IDLE_TIMEOUT_MS = 45_000L
        private const val TCP_IDLE_TIMEOUT_MS = 120_000L

        private const val TCP_FIN = 0x01
        private const val TCP_SYN = 0x02
        private const val TCP_RST = 0x04
        private const val TCP_PSH = 0x08
        private const val TCP_ACK = 0x10

        const val ACTION_START = "com.example.vpn.START"
        const val ACTION_STOP = "com.example.vpn.STOP"
        const val ACTION_RESTART = "com.example.vpn.RESTART"

        fun start(context: Context) {
            val intent = Intent(context, PacketMonitorVpnService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun restart(context: Context) {
            val intent = Intent(context, PacketMonitorVpnService::class.java).apply {
                action = ACTION_RESTART
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, PacketMonitorVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }
}
