package com.example.network

import java.net.InetAddress
import java.nio.charset.StandardCharsets

data class ParsedPacket(
    val ipVersion: Int,
    val protocolNumber: Int, // 6 = TCP, 17 = UDP
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val ipHeaderLength: Int,
    val transportHeaderLength: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
    val tcpFlags: Int = 0,
    val tcpSeq: Long = 0L,
    val tcpAck: Long = 0L,
    val extractedDnsDomain: String? = null,
    val extractedSni: String? = null,
    val extractedHttpHost: String? = null,
    val extractedHttpUrl: String? = null,
) {
    val isTcp: Boolean get() = protocolNumber == 6
    val isUdp: Boolean get() = protocolNumber == 17
    val isDns: Boolean get() = isUdp && (dstPort == 53 || srcPort == 53)
    val isSyn: Boolean get() = isTcp && (tcpFlags and 0x02) != 0 && (tcpFlags and 0x10) == 0
    val isAck: Boolean get() = isTcp && (tcpFlags and 0x10) != 0
    val isFin: Boolean get() = isTcp && (tcpFlags and 0x01) != 0
    val isRst: Boolean get() = isTcp && (tcpFlags and 0x04) != 0

    val bestDomain: String
        get() = extractedSni ?: extractedHttpHost ?: extractedDnsDomain ?: ""
}

object PacketParser {

    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    fun parse(buffer: ByteArray, length: Int): ParsedPacket? {
        if (length < 20) return null
        val version = (buffer[0].toInt() and 0xF0) ushr 4
        return when (version) {
            4 -> parseIpv4(buffer, length)
            6 -> parseIpv6(buffer, length)
            else -> null
        }
    }

    private fun parseIpv4(buf: ByteArray, length: Int): ParsedPacket? {
        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        val totalLen = ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
        val effectiveLen = minOf(length, if (totalLen in ihl..length) totalLen else length)
        val proto = buf[9].toInt() and 0xFF
        val srcIp = formatIpv4(buf, 12)
        val dstIp = formatIpv4(buf, 16)
        return parseTransport(buf, effectiveLen, 4, ihl, proto, srcIp, dstIp)
    }

    private fun parseIpv6(buf: ByteArray, length: Int): ParsedPacket? {
        if (length < 48) return null
        val nextHeader = buf[6].toInt() and 0xFF
        val srcIp = runCatching {
            InetAddress.getByAddress(buf.copyOfRange(8, 24)).hostAddress ?: ""
        }.getOrDefault("")
        val dstIp = runCatching {
            InetAddress.getByAddress(buf.copyOfRange(24, 40)).hostAddress ?: ""
        }.getOrDefault("")
        return parseTransport(buf, length, 6, 40, nextHeader, srcIp, dstIp)
    }

    private fun parseTransport(
        buf: ByteArray,
        length: Int,
        ipVersion: Int,
        ipHeaderLen: Int,
        proto: Int,
        srcIp: String,
        dstIp: String,
    ): ParsedPacket? {
        if (proto != PROTO_TCP && proto != PROTO_UDP) return null
        if (length < ipHeaderLen + 8) return null

        val srcPort = readUInt16(buf, ipHeaderLen)
        val dstPort = readUInt16(buf, ipHeaderLen + 2)

        return if (proto == PROTO_TCP) {
            if (length < ipHeaderLen + 20) return null
            val seq = readUInt32(buf, ipHeaderLen + 4)
            val ack = readUInt32(buf, ipHeaderLen + 8)
            val dataOffset = ((buf[ipHeaderLen + 12].toInt() and 0xF0) ushr 4) * 4
            if (dataOffset < 20 || ipHeaderLen + dataOffset > length) return null
            val flags = buf[ipHeaderLen + 13].toInt() and 0xFF
            val payloadOffset = ipHeaderLen + dataOffset
            val payloadLen = length - payloadOffset

            var sni: String? = null
            var httpHost: String? = null
            var httpUrl: String? = null
            if (payloadLen > 0) {
                sni = parseTlsSni(buf, payloadOffset, payloadLen)
                if (sni == null) {
                    val http = parseHttpRequest(buf, payloadOffset, payloadLen)
                    if (http != null) {
                        httpHost = http.first
                        httpUrl = http.second
                    }
                }
            }

            ParsedPacket(
                ipVersion = ipVersion,
                protocolNumber = proto,
                srcIp = srcIp,
                dstIp = dstIp,
                srcPort = srcPort,
                dstPort = dstPort,
                ipHeaderLength = ipHeaderLen,
                transportHeaderLength = dataOffset,
                payloadOffset = payloadOffset,
                payloadLength = payloadLen,
                tcpFlags = flags,
                tcpSeq = seq,
                tcpAck = ack,
                extractedSni = sni,
                extractedHttpHost = httpHost,
                extractedHttpUrl = httpUrl,
            )
        } else {
            val udpLen = readUInt16(buf, ipHeaderLen + 4)
            val payloadOffset = ipHeaderLen + 8
            val available = length - payloadOffset
            val payloadLen = minOf(available, maxOf(0, udpLen - 8))
            val dnsDomain = if (dstPort == 53 && payloadLen >= 12) {
                parseDnsQueryDomain(buf, payloadOffset, payloadLen)
            } else {
                null
            }
            ParsedPacket(
                ipVersion = ipVersion,
                protocolNumber = proto,
                srcIp = srcIp,
                dstIp = dstIp,
                srcPort = srcPort,
                dstPort = dstPort,
                ipHeaderLength = ipHeaderLen,
                transportHeaderLength = 8,
                payloadOffset = payloadOffset,
                payloadLength = payloadLen,
                extractedDnsDomain = dnsDomain,
            )
        }
    }

    /**
     * Parses the first question domain name from a DNS query payload.
     */
    fun parseDnsQueryDomain(buf: ByteArray, offset: Int, length: Int): String? {
        if (length < 12) return null
        val qdCount = readUInt16(buf, offset + 4)
        if (qdCount < 1) return null
        val sb = StringBuilder()
        var pos = offset + 12
        val end = offset + length
        var jumps = 0
        while (pos < end && jumps < 16) {
            val labelLen = buf[pos].toInt() and 0xFF
            if (labelLen == 0) break
            // Compression pointer
            if ((labelLen and 0xC0) == 0xC0) {
                if (pos + 1 >= end) return null
                val ptr = ((labelLen and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                pos = offset + ptr
                jumps++
                continue
            }
            pos++
            if (pos + labelLen > end) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until labelLen) {
                val c = buf[pos + i].toInt().toChar()
                if (c.code in 33..126) sb.append(c)
            }
            pos += labelLen
        }
        val domain = sb.toString().lowercase()
        return if (domain.contains('.') && domain.length in 3..253) domain else null
    }

    /**
     * Extracts the SNI hostname from a TLS ClientHello record.
     */
    fun parseTlsSni(buf: ByteArray, offset: Int, length: Int): String? {
        // Record Header: 5 bytes (type=0x16, version=0x03xx, length)
        if (length < 43) return null
        if ((buf[offset].toInt() and 0xFF) != 0x16) return null
        if ((buf[offset + 1].toInt() and 0xFF) != 0x03) return null

        val recordLen = readUInt16(buf, offset + 3)
        val recordEnd = minOf(offset + length, offset + 5 + recordLen)
        var pos = offset + 5

        // Handshake Header: type=0x01 (ClientHello)
        if (pos + 4 > recordEnd) return null
        if ((buf[pos].toInt() and 0xFF) != 0x01) return null
        pos += 4 // skip type (1) + length (3)

        // Client Version (2) + Random (32)
        pos += 34
        if (pos >= recordEnd) return null

        // Session ID
        val sessionIdLen = buf[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > recordEnd) return null

        // Cipher Suites
        val cipherSuitesLen = readUInt16(buf, pos)
        pos += 2 + cipherSuitesLen
        if (pos >= recordEnd) return null

        // Compression Methods
        val compressionLen = buf[pos].toInt() and 0xFF
        pos += 1 + compressionLen
        if (pos + 2 > recordEnd) return null

        // Extensions
        val extensionsLen = readUInt16(buf, pos)
        pos += 2
        val extEnd = minOf(recordEnd, pos + extensionsLen)

        while (pos + 4 <= extEnd) {
            val extType = readUInt16(buf, pos)
            val extLen = readUInt16(buf, pos + 2)
            pos += 4
            if (pos + extLen > extEnd) break

            // server_name extension = 0x0000
            if (extType == 0x0000 && extLen >= 5) {
                val listLen = readUInt16(buf, pos)
                var namePos = pos + 2
                val listEnd = minOf(pos + 2 + listLen, pos + extLen)
                while (namePos + 3 <= listEnd) {
                    val nameType = buf[namePos].toInt() and 0xFF
                    val nameLen = readUInt16(buf, namePos + 1)
                    namePos += 3
                    if (namePos + nameLen > listEnd) break
                    if (nameType == 0 && nameLen in 1..253) {
                        val host = String(buf, namePos, nameLen, StandardCharsets.US_ASCII)
                            .lowercase()
                            .trim()
                        if (host.contains('.') && host.all { it.code in 33..126 }) {
                            return host
                        }
                    }
                    namePos += nameLen
                }
            }
            pos += extLen
        }
        return null
    }

    /**
     * Parses plaintext HTTP requests and returns Pair(host, fullUrl).
     */
    fun parseHttpRequest(buf: ByteArray, offset: Int, length: Int): Pair<String, String>? {
        if (length < 16) return null
        val sampleLen = minOf(length, 1024)
        val text = String(buf, offset, sampleLen, StandardCharsets.ISO_8859_1)
        val firstLineEnd = text.indexOf("\r\n").takeIf { it > 0 } ?: return null
        val requestLine = text.substring(0, firstLineEnd)
        val parts = requestLine.split(' ')
        if (parts.size < 3) return null
        val method = parts[0]
        if (method !in HTTP_METHODS) return null
        val path = parts[1].ifBlank { "/" }
        if (!parts[2].startsWith("HTTP/")) return null

        val hostLine = text.lineSequence()
            .drop(1)
            .firstOrNull { it.startsWith("Host:", ignoreCase = true) }
            ?: return null
        val host = hostLine.substringAfter(':').trim().substringBefore(':').lowercase()
        if (host.isBlank()) return null
        val fullUrl = if (path.startsWith("http://") || path.startsWith("https://")) {
            path
        } else {
            "http://$host$path"
        }
        return host to fullUrl.take(240)
    }

    /**
     * Builds a real IPv4/UDP DNS NXDOMAIN response packet so blocked domains fail immediately.
     */
    fun buildBlockedDnsResponse(requestBuf: ByteArray, requestPacket: ParsedPacket): ByteArray? {
        if (requestPacket.ipVersion != 4 || !requestPacket.isUdp) return null
        val dnsOffset = requestPacket.payloadOffset
        val dnsLen = requestPacket.payloadLength
        if (dnsLen < 12) return null

        val response = ByteArray(20 + 8 + dnsLen)
        // IPv4 header
        response[0] = 0x45.toByte()
        writeUInt16(response, 2, response.size)
        response[8] = 64 // TTL
        response[9] = PROTO_UDP.toByte()
        // Swap src and dst IPs
        System.arraycopy(requestBuf, 16, response, 12, 4)
        System.arraycopy(requestBuf, 12, response, 16, 4)
        val ipChecksum = computeChecksum(response, 0, 20)
        writeUInt16(response, 10, ipChecksum)

        // UDP header (swap src/dst ports)
        writeUInt16(response, 20, requestPacket.dstPort)
        writeUInt16(response, 22, requestPacket.srcPort)
        writeUInt16(response, 24, 8 + dnsLen)
        writeUInt16(response, 26, 0) // UDP checksum optional in IPv4

        // DNS payload: copy query, set QR=1, RA=1, RCODE=3 (NXDOMAIN)
        System.arraycopy(requestBuf, dnsOffset, response, 28, dnsLen)
        response[28 + 2] = 0x81.toByte()
        response[28 + 3] = 0x83.toByte()
        // Zero AN/NS/AR counts
        response[28 + 6] = 0
        response[28 + 7] = 0
        response[28 + 8] = 0
        response[28 + 9] = 0
        response[28 + 10] = 0
        response[28 + 11] = 0
        return response
    }

    /**
     * Builds an IPv4/TCP response packet (SYN-ACK, ACK, FIN, RST, or data).
     */
    fun buildIpv4TcpPacket(
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int = 65535,
        payload: ByteArray = EMPTY_BYTES,
        payloadLength: Int = payload.size,
    ): ByteArray {
        val totalLen = 20 + 20 + payloadLength
        val out = ByteArray(totalLen)
        // IPv4 Header
        out[0] = 0x45.toByte()
        writeUInt16(out, 2, totalLen)
        out[6] = 0x40.toByte() // DF
        out[8] = 64 // TTL
        out[9] = PROTO_TCP.toByte()
        System.arraycopy(srcIpBytes, 0, out, 12, 4)
        System.arraycopy(dstIpBytes, 0, out, 16, 4)
        writeUInt16(out, 10, computeChecksum(out, 0, 20))

        // TCP Header
        writeUInt16(out, 20, srcPort)
        writeUInt16(out, 22, dstPort)
        writeUInt32(out, 24, seq)
        writeUInt32(out, 28, ack)
        out[32] = 0x50.toByte() // Data offset = 5 (20 bytes)
        out[33] = (flags and 0xFF).toByte()
        writeUInt16(out, 34, window)
        if (payloadLength > 0) {
            System.arraycopy(payload, 0, out, 40, payloadLength)
        }
        writeUInt16(out, 36, computeTcpChecksum(out, 12, 16, 20, 20 + payloadLength))
        return out
    }

    /**
     * Builds an IPv4/UDP response packet.
     */
    fun buildIpv4UdpPacket(
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        payloadLength: Int = payload.size,
    ): ByteArray {
        val totalLen = 20 + 8 + payloadLength
        val out = ByteArray(totalLen)
        out[0] = 0x45.toByte()
        writeUInt16(out, 2, totalLen)
        out[8] = 64
        out[9] = PROTO_UDP.toByte()
        System.arraycopy(srcIpBytes, 0, out, 12, 4)
        System.arraycopy(dstIpBytes, 0, out, 16, 4)
        writeUInt16(out, 10, computeChecksum(out, 0, 20))
        writeUInt16(out, 20, srcPort)
        writeUInt16(out, 22, dstPort)
        writeUInt16(out, 24, 8 + payloadLength)
        writeUInt16(out, 26, 0)
        if (payloadLength > 0) {
            System.arraycopy(payload, 0, out, 28, payloadLength)
        }
        return out
    }

    fun formatIpv4(buf: ByteArray, offset: Int): String {
        return "${buf[offset].toInt() and 0xFF}." +
            "${buf[offset + 1].toInt() and 0xFF}." +
            "${buf[offset + 2].toInt() and 0xFF}." +
            "${buf[offset + 3].toInt() and 0xFF}"
    }

    fun readUInt16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    fun readUInt32(buf: ByteArray, offset: Int): Long {
        return ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)
    }

    fun writeUInt16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }

    fun writeUInt32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }

    fun computeChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += readUInt16(buf, i)
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun computeTcpChecksum(
        buf: ByteArray,
        srcIpOffset: Int,
        dstIpOffset: Int,
        tcpOffset: Int,
        tcpLen: Int,
    ): Int {
        var sum = 0L
        sum += readUInt16(buf, srcIpOffset)
        sum += readUInt16(buf, srcIpOffset + 2)
        sum += readUInt16(buf, dstIpOffset)
        sum += readUInt16(buf, dstIpOffset + 2)
        sum += PROTO_TCP
        sum += tcpLen
        var i = tcpOffset
        val end = tcpOffset + tcpLen
        while (i + 1 < end) {
            sum += readUInt16(buf, i)
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private val EMPTY_BYTES = ByteArray(0)
    private val HTTP_METHODS = setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
}
