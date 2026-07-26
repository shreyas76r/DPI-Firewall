package com.bunde.parser;

import com.bunde.engine.Protocol;
import com.bunde.engine.TcpFlags;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Nested;

import static org.assertj.core.api.Assertions.*;

/**
 * Unit tests for PacketParser.
 * 
 * These tests use hand-crafted byte arrays that simulate real network packets.
 * Each test constructs a minimal valid packet header and verifies that the
 * parser correctly extracts all fields.
 */
class PacketParserTest {

    // =========================================================================
    // Helper: Build a minimal IPv4 packet
    // =========================================================================

    /**
     * Build a minimal IPv4 + TCP packet with specified parameters.
     * 
     * This helper constructs a valid packet byte array:
     *   [IPv4 Header (20 bytes)] [TCP Header (20 bytes)] [Payload]
     */
    private static byte[] buildIPv4TcpPacket(
            String srcIp, String dstIp,
            int srcPort, int dstPort,
            int tcpFlags, byte[] payload) {

        int ipHeaderLen = 20;
        int tcpHeaderLen = 20;
        int totalLen = ipHeaderLen + tcpHeaderLen + (payload != null ? payload.length : 0);

        byte[] packet = new byte[totalLen];

        // ─── IPv4 Header ───
        packet[0] = 0x45;  // Version 4, IHL 5 (20 bytes)
        packet[1] = 0;     // TOS
        packet[2] = (byte) ((totalLen >> 8) & 0xFF);  // Total length (high byte)
        packet[3] = (byte) (totalLen & 0xFF);          // Total length (low byte)
        // Bytes 4-7: identification, flags, fragment offset (zeroed)
        packet[8] = 64;    // TTL = 64
        packet[9] = (byte) Protocol.TCP;  // Protocol = TCP (6)
        // Bytes 10-11: checksum (zeroed for test)

        // Source IP
        long srcIpInt = com.bunde.engine.FiveTuple.parseIp(srcIp);
        packet[12] = (byte) ((srcIpInt >> 24) & 0xFF);
        packet[13] = (byte) ((srcIpInt >> 16) & 0xFF);
        packet[14] = (byte) ((srcIpInt >> 8) & 0xFF);
        packet[15] = (byte) (srcIpInt & 0xFF);

        // Destination IP
        long dstIpInt = com.bunde.engine.FiveTuple.parseIp(dstIp);
        packet[16] = (byte) ((dstIpInt >> 24) & 0xFF);
        packet[17] = (byte) ((dstIpInt >> 16) & 0xFF);
        packet[18] = (byte) ((dstIpInt >> 8) & 0xFF);
        packet[19] = (byte) (dstIpInt & 0xFF);

        // ─── TCP Header ───
        int tcpOffset = ipHeaderLen;
        packet[tcpOffset] = (byte) ((srcPort >> 8) & 0xFF);      // Src port high
        packet[tcpOffset + 1] = (byte) (srcPort & 0xFF);          // Src port low
        packet[tcpOffset + 2] = (byte) ((dstPort >> 8) & 0xFF);  // Dst port high
        packet[tcpOffset + 3] = (byte) (dstPort & 0xFF);          // Dst port low
        // Bytes 4-7: sequence number (zeroed)
        // Bytes 8-11: ack number (zeroed)
        packet[tcpOffset + 12] = 0x50;  // Data offset = 5 (20 bytes), no flags in high nibble
        packet[tcpOffset + 13] = (byte) (tcpFlags & 0xFF);  // TCP flags

        // ─── Payload ───
        if (payload != null) {
            System.arraycopy(payload, 0, packet, ipHeaderLen + tcpHeaderLen, payload.length);
        }

        return packet;
    }

    /**
     * Build a minimal IPv4 + UDP packet.
     */
    private static byte[] buildIPv4UdpPacket(
            String srcIp, String dstIp,
            int srcPort, int dstPort,
            byte[] payload) {

        int ipHeaderLen = 20;
        int udpHeaderLen = 8;
        int payloadLen = payload != null ? payload.length : 0;
        int totalLen = ipHeaderLen + udpHeaderLen + payloadLen;

        byte[] packet = new byte[totalLen];

        // ─── IPv4 Header ───
        packet[0] = 0x45;
        packet[2] = (byte) ((totalLen >> 8) & 0xFF);
        packet[3] = (byte) (totalLen & 0xFF);
        packet[8] = 64;  // TTL
        packet[9] = (byte) Protocol.UDP;  // Protocol = UDP (17)

        long srcIpInt = com.bunde.engine.FiveTuple.parseIp(srcIp);
        packet[12] = (byte) ((srcIpInt >> 24) & 0xFF);
        packet[13] = (byte) ((srcIpInt >> 16) & 0xFF);
        packet[14] = (byte) ((srcIpInt >> 8) & 0xFF);
        packet[15] = (byte) (srcIpInt & 0xFF);

        long dstIpInt = com.bunde.engine.FiveTuple.parseIp(dstIp);
        packet[16] = (byte) ((dstIpInt >> 24) & 0xFF);
        packet[17] = (byte) ((dstIpInt >> 16) & 0xFF);
        packet[18] = (byte) ((dstIpInt >> 8) & 0xFF);
        packet[19] = (byte) (dstIpInt & 0xFF);

        // ─── UDP Header ───
        int udpOffset = ipHeaderLen;
        packet[udpOffset] = (byte) ((srcPort >> 8) & 0xFF);
        packet[udpOffset + 1] = (byte) (srcPort & 0xFF);
        packet[udpOffset + 2] = (byte) ((dstPort >> 8) & 0xFF);
        packet[udpOffset + 3] = (byte) (dstPort & 0xFF);
        int udpLen = udpHeaderLen + payloadLen;
        packet[udpOffset + 4] = (byte) ((udpLen >> 8) & 0xFF);
        packet[udpOffset + 5] = (byte) (udpLen & 0xFF);

        if (payload != null) {
            System.arraycopy(payload, 0, packet, ipHeaderLen + udpHeaderLen, payloadLen);
        }

        return packet;
    }

    // =========================================================================
    // Tests
    // =========================================================================

    @Nested
    @DisplayName("IPv4 Parsing")
    class IPv4Tests {

        @Test
        @DisplayName("Should parse a basic IPv4 + TCP SYN packet")
        void parseBasicTcpSyn() {
            byte[] packet = buildIPv4TcpPacket(
                "192.168.1.5", "142.250.80.14",
                54321, 443,
                TcpFlags.SYN, null);

            ParsedPacket parsed = PacketParser.parse(packet, packet.length);

            assertThat(parsed).isNotNull();
            assertThat(parsed.hasIp()).isTrue();
            assertThat(parsed.getIpVersion()).isEqualTo(4);
            assertThat(parsed.getSrcIp()).isEqualTo("192.168.1.5");
            assertThat(parsed.getDstIp()).isEqualTo("142.250.80.14");
            assertThat(parsed.getProtocol()).isEqualTo(Protocol.TCP);
            assertThat(parsed.getTtl()).isEqualTo(64);
            assertThat(parsed.hasTcp()).isTrue();
            assertThat(parsed.getSrcPort()).isEqualTo(54321);
            assertThat(parsed.getDstPort()).isEqualTo(443);
            assertThat(parsed.getTcpFlags() & TcpFlags.SYN).isNotZero();
            assertThat(parsed.getPayloadLength()).isEqualTo(0);
        }

        @Test
        @DisplayName("Should parse a TCP packet with payload")
        void parseTcpWithPayload() {
            byte[] payload = "Hello, World!".getBytes();
            byte[] packet = buildIPv4TcpPacket(
                "10.0.0.1", "8.8.8.8",
                12345, 80,
                TcpFlags.PSH | TcpFlags.ACK, payload);

            ParsedPacket parsed = PacketParser.parse(packet, packet.length);

            assertThat(parsed).isNotNull();
            assertThat(parsed.getSrcIp()).isEqualTo("10.0.0.1");
            assertThat(parsed.getDstIp()).isEqualTo("8.8.8.8");
            assertThat(parsed.getSrcPort()).isEqualTo(12345);
            assertThat(parsed.getDstPort()).isEqualTo(80);
            assertThat(parsed.getPayloadLength()).isEqualTo(payload.length);
        }

        @Test
        @DisplayName("Should parse a UDP packet")
        void parseUdpPacket() {
            byte[] payload = new byte[]{0x01, 0x02, 0x03};
            byte[] packet = buildIPv4UdpPacket(
                "192.168.1.100", "8.8.8.8",
                49152, 53,
                payload);

            ParsedPacket parsed = PacketParser.parse(packet, packet.length);

            assertThat(parsed).isNotNull();
            assertThat(parsed.getProtocol()).isEqualTo(Protocol.UDP);
            assertThat(parsed.hasUdp()).isTrue();
            assertThat(parsed.hasTcp()).isFalse();
            assertThat(parsed.getSrcPort()).isEqualTo(49152);
            assertThat(parsed.getDstPort()).isEqualTo(53);
            assertThat(parsed.getPayloadLength()).isEqualTo(3);
        }

        @Test
        @DisplayName("Should return null for too-short data")
        void rejectTooShort() {
            byte[] tooShort = new byte[]{0x45, 0x00};  // Only 2 bytes
            ParsedPacket parsed = PacketParser.parse(tooShort, tooShort.length);
            assertThat(parsed).isNull();
        }

        @Test
        @DisplayName("Should return null for null input")
        void rejectNull() {
            assertThat(PacketParser.parse(null, 0)).isNull();
        }
    }

    @Nested
    @DisplayName("Byte Reading Utilities")
    class ByteReadingTests {

        @Test
        @DisplayName("readUint16 should correctly read big-endian 16-bit values")
        void testReadUint16() {
            // Port 443 = 0x01BB
            byte[] data = {0x01, (byte) 0xBB};
            assertThat(PacketParser.readUint16(data, 0)).isEqualTo(443);

            // Port 80 = 0x0050
            byte[] data2 = {0x00, 0x50};
            assertThat(PacketParser.readUint16(data2, 0)).isEqualTo(80);

            // Port 65535 = 0xFFFF
            byte[] data3 = {(byte) 0xFF, (byte) 0xFF};
            assertThat(PacketParser.readUint16(data3, 0)).isEqualTo(65535);
        }

        @Test
        @DisplayName("readUint32 should correctly read big-endian 32-bit values")
        void testReadUint32() {
            // 192.168.1.5 = 0xC0A80105
            byte[] data = {(byte) 0xC0, (byte) 0xA8, 0x01, 0x05};
            assertThat(PacketParser.readUint32(data, 0)).isEqualTo(0xC0A80105L);

            // 10.0.0.1 = 0x0A000001
            byte[] data2 = {0x0A, 0x00, 0x00, 0x01};
            assertThat(PacketParser.readUint32(data2, 0)).isEqualTo(0x0A000001L);
        }
    }

    @Nested
    @DisplayName("IP Address Formatting")
    class IpFormattingTests {

        @Test
        @DisplayName("formatIPv4 should convert 32-bit int to dotted-decimal")
        void testFormatIPv4() {
            assertThat(PacketParser.formatIPv4(0xC0A80105L)).isEqualTo("192.168.1.5");
            assertThat(PacketParser.formatIPv4(0x0A000001L)).isEqualTo("10.0.0.1");
            assertThat(PacketParser.formatIPv4(0x08080808L)).isEqualTo("8.8.8.8");
            assertThat(PacketParser.formatIPv4(0xFFFFFFFFL)).isEqualTo("255.255.255.255");
            assertThat(PacketParser.formatIPv4(0x00000000L)).isEqualTo("0.0.0.0");
        }
    }
}
