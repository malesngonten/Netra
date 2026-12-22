package com.example

import com.example.data.model.ThreatLevel
import com.example.network.PacketParser
import com.example.network.ThreatDetector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets

class PacketSecurityUnitTest {

    @Test
    fun parseDnsQueryDomain_extractsHostname() {
        val domainLabels = byteArrayOf(
            3, 'a'.code.toByte(), 'p'.code.toByte(), 'i'.code.toByte(),
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'x'.code.toByte(), 'y'.code.toByte(), 'z'.code.toByte(),
            0, // end of name
            0, 1, // QTYPE = A
            0, 1, // QCLASS = IN
        )
        val dnsPayload = ByteArray(12 + domainLabels.size)
        dnsPayload[0] = 0x12
        dnsPayload[1] = 0x34
        dnsPayload[5] = 0x01 // QDCOUNT = 1
        System.arraycopy(domainLabels, 0, dnsPayload, 12, domainLabels.size)

        val packet = PacketParser.buildIpv4UdpPacket(
            srcIpBytes = byteArrayOf(10, 8, 0, 2),
            dstIpBytes = byteArrayOf(8, 8, 8, 8),
            srcPort = 51234,
            dstPort = 53,
            payload = dnsPayload,
        )

        val parsed = PacketParser.parse(packet, packet.size)
        assertNotNull(parsed)
        assertEquals("api.example.xyz", parsed!!.extractedDnsDomain)
        assertTrue(parsed.isDns)

        val blocked = PacketParser.buildBlockedDnsResponse(packet, parsed)
        assertNotNull(blocked)
        assertEquals(0x83.toByte(), blocked!![28 + 3]) // NXDOMAIN rcode=3
    }

    @Test
    fun parseHttpRequest_extractsHostAndUrl() {
        val rawHttp = "POST /upload/gate.php?token=secret HTTP/1.1\r\nHost: evil.example.top\r\n\r\n"
            .toByteArray(StandardCharsets.ISO_8859_1)
        val result = PacketParser.parseHttpRequest(rawHttp, 0, rawHttp.size)
        assertNotNull(result)
        assertEquals("evil.example.top", result!!.first)
        assertEquals("http://evil.example.top/upload/gate.php?token=secret", result.second)
    }

    @Test
    fun parseTlsSni_extractsServerName() {
        val hostBytes = "secure.bank.example".toByteArray(StandardCharsets.US_ASCII)
        // Build minimal TLS ClientHello with server_name extension
        val extBodyLen = 2 + 1 + 2 + hostBytes.size
        val extLen = 4 + extBodyLen
        val clientHelloBody = ByteArray(2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extLen)
        var p = 0
        clientHelloBody[p++] = 0x03; clientHelloBody[p++] = 0x03 // TLS 1.2
        p += 32 // random
        clientHelloBody[p++] = 0 // session id len
        clientHelloBody[p++] = 0; clientHelloBody[p++] = 2 // cipher suites len
        clientHelloBody[p++] = 0x13; clientHelloBody[p++] = 0x01 // cipher suite
        clientHelloBody[p++] = 1; clientHelloBody[p++] = 0 // compression methods
        PacketParser.writeUInt16(clientHelloBody, p, extLen); p += 2
        PacketParser.writeUInt16(clientHelloBody, p, 0x0000); p += 2 // server_name
        PacketParser.writeUInt16(clientHelloBody, p, extBodyLen); p += 2
        PacketParser.writeUInt16(clientHelloBody, p, 1 + 2 + hostBytes.size); p += 2
        clientHelloBody[p++] = 0x00 // host_name
        PacketParser.writeUInt16(clientHelloBody, p, hostBytes.size); p += 2
        System.arraycopy(hostBytes, 0, clientHelloBody, p, hostBytes.size)

        val record = ByteArray(5 + 4 + clientHelloBody.size)
        record[0] = 0x16 // Handshake
        record[1] = 0x03; record[2] = 0x01
        PacketParser.writeUInt16(record, 3, 4 + clientHelloBody.size)
        record[5] = 0x01 // ClientHello
        record[6] = 0
        record[7] = ((clientHelloBody.size ushr 8) and 0xFF).toByte()
        record[8] = (clientHelloBody.size and 0xFF).toByte()
        System.arraycopy(clientHelloBody, 0, record, 9, clientHelloBody.size)

        val sni = PacketParser.parseTlsSni(record, 0, record.size)
        assertEquals("secure.bank.example", sni)
    }

    @Test
    fun threatDetector_flagsHighRiskPortAndExfil() {
        val backdoor = ThreatDetector.assess(
            domain = "",
            urlOrPath = "",
            destinationIp = "185.220.101.4",
            destinationPort = 4444,
            protocol = "TCP",
            isRawIpWithoutDomain = true,
        )
        assertTrue(backdoor.level.severity >= ThreatLevel.HIGH.severity)
        assertTrue(backdoor.score >= 70)

        val safe = ThreatDetector.assess(
            domain = "play.googleapis.com",
            urlOrPath = "play.googleapis.com",
            destinationIp = "142.250.4.100",
            destinationPort = 443,
            protocol = "TLS",
        )
        assertEquals(ThreatLevel.SAFE, safe.level)
    }
}
