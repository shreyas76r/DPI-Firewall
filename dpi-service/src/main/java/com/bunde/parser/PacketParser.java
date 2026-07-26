package com.bunde.parser;

import com.bunde.engine.Protocol;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Parses raw network packets into structured {@link ParsedPacket} objects.
 * 
 * This parser handles the following protocol layers:
 * 
 *   Layer 3 (Network):    IPv4 and IPv6
 *   Layer 4 (Transport):  TCP, UDP, ICMP, ICMPv6
 * 
 * HOW PACKET PARSING WORKS:
 * ─────────────────────────
 * A network packet is a sequence of bytes. Each protocol adds a "header"
 * at the beginning, followed by the payload (which is the next protocol's data).
 * 
 * Example of an HTTPS packet captured by WinDivert:
 * 
 *   ┌───────────────────────────────┐
 *   │ IPv4 Header (20 bytes)        │  ← We start here (WinDivert gives us IP layer)
 *   │  - Version: 4                 │
 *   │  - Protocol: 6 (TCP)         │
 *   │  - Src IP: 192.168.1.5       │
 *   │  - Dst IP: 142.250.80.14     │
 *   ├───────────────────────────────┤
 *   │ TCP Header (20-60 bytes)      │
 *   │  - Src Port: 54321           │
 *   │  - Dst Port: 443             │
 *   │  - Flags: SYN                │
 *   ├───────────────────────────────┤
 *   │ TLS Client Hello (payload)    │  ← The DPI engine inspects this part
 *   │  - Contains SNI: google.com  │
 *   └───────────────────────────────┘
 * 
 * The parser reads each header in sequence, extracts the relevant fields,
 * and determines where the next header begins.
 * 
 * BYTE ORDER (ENDIANNESS):
 * ────────────────────────
 * Network protocols use "big-endian" byte order (most significant byte first).
 * Java also uses big-endian internally, but we read from raw byte arrays,
 * so we must manually reconstruct multi-byte values.
 * 
 * Example: Port 443 is stored as bytes [0x01, 0xBB]
 *   → (0x01 << 8) | 0xBB = 0x01BB = 443
 * 
 * UNSIGNED INTEGERS:
 * ──────────────────
 * Java has no unsigned types. Network protocols use unsigned integers:
 *   - uint8  (0-255):     stored as int, masked with & 0xFF
 *   - uint16 (0-65535):   stored as int, masked with & 0xFFFF
 *   - uint32 (0-4294967295): stored as long, masked with & 0xFFFFFFFFL
 * 
 * Ported from the C++ PacketAnalyzer::PacketParser class.
 * Original: include/packet_parser.h, src/packet_parser.cpp
 */
public class PacketParser {

    private static final Logger log = LoggerFactory.getLogger(PacketParser.class);

    // =========================================================================
    // EtherType constants (used when parsing pcap files with Ethernet frames)
    // =========================================================================

    /** EtherType for IPv4 packets */
    public static final int ETHERTYPE_IPV4 = 0x0800;

    /** EtherType for IPv6 packets */
    public static final int ETHERTYPE_IPV6 = 0x86DD;

    /** EtherType for ARP packets */
    public static final int ETHERTYPE_ARP = 0x0806;

    /** Ethernet header length (fixed at 14 bytes: 6 dst MAC + 6 src MAC + 2 EtherType) */
    public static final int ETHERNET_HEADER_LEN = 14;

    // =========================================================================
    // Public API
    // =========================================================================

    /**
     * Parse a raw IP packet (no Ethernet header).
     * This is the primary method used with WinDivert, which provides
     * packets starting from the IP layer.
     * 
     * @param data   Raw packet bytes starting at the IP header
     * @param length Number of valid bytes in the data array
     * @return ParsedPacket with all extracted fields, or null if parsing failed
     */
    public static ParsedPacket parse(byte[] data, int length) {
        return parse(data, 0, length);
    }

    /**
     * Parse a raw IP packet starting at the given offset.
     * 
     * @param data   Raw packet bytes
     * @param offset Byte offset where the IP header starts
     * @param length Number of valid bytes from offset
     * @return ParsedPacket with all extracted fields, or null if parsing failed
     */
    public static ParsedPacket parse(byte[] data, int offset, int length) {
        // Sanity check: need at least 1 byte to read the IP version
        if (data == null || length < 1 || offset < 0 || offset + length > data.length) {
            return null;
        }

        ParsedPacket packet = new ParsedPacket();
        packet.setRawData(data);
        packet.setRawLength(length);

        // ─── Step 1: Determine IP version from the first nibble ───
        //
        // The first 4 bits of the IP header always contain the version number.
        // We shift right by 4 to extract just the high nibble.
        //
        //   Byte:  0100 0101  (0x45)
        //          ^^^^        → version = 4 (IPv4)
        //               ^^^^  → IHL = 5 (header length = 5 × 4 = 20 bytes)
        //
        int version = (data[offset] >> 4) & 0x0F;

        int transportOffset;
        if (version == 4) {
            // ─── Parse IPv4 header ───
            transportOffset = parseIPv4(data, offset, length, packet);
        } else if (version == 6) {
            // ─── Parse IPv6 header ───
            transportOffset = parseIPv6(data, offset, length, packet);
        } else {
            // Unknown IP version — cannot parse further
            log.trace("Unknown IP version: {}", version);
            return null;
        }

        // If IP parsing failed, return null
        if (transportOffset < 0) {
            return null;
        }

        // ─── Step 2: Parse Transport Layer based on IP protocol number ───
        int remainingLength = length - (transportOffset - offset);
        if (packet.getProtocol() == Protocol.TCP) {
            parseTCP(data, transportOffset, remainingLength, packet);
        } else if (packet.getProtocol() == Protocol.UDP) {
            parseUDP(data, transportOffset, remainingLength, packet);
        } else if (packet.getProtocol() == Protocol.ICMP || packet.getProtocol() == Protocol.ICMPv6) {
            packet.setHasIcmp(true);
            // ICMP doesn't have ports; payload starts after ICMP header (8 bytes)
            packet.setPayloadOffset(transportOffset + 8);
            packet.setPayloadLength(Math.max(0, remainingLength - 8));
        } else {
            // Unknown transport protocol — set payload to everything after IP header
            packet.setPayloadOffset(transportOffset);
            packet.setPayloadLength(Math.max(0, remainingLength));
        }

        return packet;
    }

    /**
     * Parse a raw packet that includes an Ethernet header.
     * Used when reading from pcap files (for testing/backward compatibility).
     * 
     * Ethernet frame layout:
     *   [6 bytes dst MAC] [6 bytes src MAC] [2 bytes EtherType] [payload...]
     *                                        ^^^^^^^^^^^^^^^^^^
     *                                        0x0800 = IPv4
     *                                        0x86DD = IPv6
     * 
     * @param data   Raw Ethernet frame bytes
     * @param length Number of valid bytes
     * @return ParsedPacket, or null if not an IP packet
     */
    public static ParsedPacket parseWithEthernet(byte[] data, int length) {
        // Ethernet header is 14 bytes minimum
        if (data == null || length < ETHERNET_HEADER_LEN) {
            return null;
        }

        // Read EtherType from bytes 12-13 (big-endian)
        int etherType = readUint16(data, 12);

        if (etherType == ETHERTYPE_IPV4 || etherType == ETHERTYPE_IPV6) {
            // Skip the 14-byte Ethernet header and parse the IP packet
            return parse(data, ETHERNET_HEADER_LEN, length - ETHERNET_HEADER_LEN);
        }

        // Not an IP packet (could be ARP, etc.) — we don't handle these
        return null;
    }

    // =========================================================================
    // IPv4 Parsing
    // =========================================================================

    /**
     * Parse an IPv4 header and populate the ParsedPacket.
     * 
     * IPv4 Header Layout (20-60 bytes):
     * ┌─────────────────────────────────────────────────────────┐
     * │ Offset │ Size  │ Field                                  │
     * ├────────┼───────┼────────────────────────────────────────┤
     * │   0    │ 4 bit │ Version (always 4)                     │
     * │   0    │ 4 bit │ IHL (Internet Header Length in 32-bit  │
     * │        │       │ words; multiply by 4 to get bytes)     │
     * │   1    │ 1 B   │ Type of Service / DSCP                 │
     * │   2-3  │ 2 B   │ Total Length (header + payload)        │
     * │   4-5  │ 2 B   │ Identification                        │
     * │   6-7  │ 2 B   │ Flags (3 bit) + Fragment Offset        │
     * │   8    │ 1 B   │ Time To Live (TTL)                     │
     * │   9    │ 1 B   │ Protocol (6=TCP, 17=UDP, 1=ICMP)      │
     * │ 10-11  │ 2 B   │ Header Checksum                       │
     * │ 12-15  │ 4 B   │ Source IP Address                     │
     * │ 16-19  │ 4 B   │ Destination IP Address                │
     * │ 20+    │ var   │ Options (if IHL > 5)                   │
     * └─────────────────────────────────────────────────────────┘
     * 
     * @return Byte offset where the transport layer (TCP/UDP) begins,
     *         or -1 if parsing failed
     */
    private static int parseIPv4(byte[] data, int offset, int length, ParsedPacket packet) {
        // IPv4 header minimum size is 20 bytes
        if (length < 20) {
            log.trace("IPv4 packet too short: {} bytes", length);
            return -1;
        }

        // ─── Read IHL (Internet Header Length) ───
        // The lower 4 bits of byte 0 contain the header length in 32-bit words.
        // Multiply by 4 to get the length in bytes.
        // Minimum IHL = 5 → 20 bytes (no options)
        // Maximum IHL = 15 → 60 bytes (with options)
        int ihl = (data[offset] & 0x0F);
        int headerLengthBytes = ihl * 4;

        if (headerLengthBytes < 20 || headerLengthBytes > length) {
            log.trace("Invalid IPv4 IHL: {} (header length: {} bytes, available: {})",
                ihl, headerLengthBytes, length);
            return -1;
        }

        packet.setHasIp(true);
        packet.setIpVersion(4);
        packet.setIpHeaderOffset(offset);
        packet.setIpHeaderLength(headerLengthBytes);

        // ─── Total Length (bytes 2-3) ───
        // Total length of the entire IP packet (header + payload)
        packet.setTotalLength(readUint16(data, offset + 2));

        // ─── TTL (byte 8) ───
        // How many more routers this packet can pass through
        packet.setTtl(data[offset + 8] & 0xFF);

        // ─── Protocol (byte 9) ───
        // Identifies the Layer 4 protocol encapsulated in this IP packet
        //   6  = TCP (Transmission Control Protocol)
        //   17 = UDP (User Datagram Protocol)  
        //   1  = ICMP (Internet Control Message Protocol)
        packet.setProtocol(data[offset + 9] & 0xFF);

        // ─── Source IP Address (bytes 12-15) ───
        // 4 bytes, big-endian. Example: 192.168.1.5 → [0xC0, 0xA8, 0x01, 0x05]
        long srcIp = readUint32(data, offset + 12);
        packet.setSrcIpRaw(srcIp);
        packet.setSrcIp(formatIPv4(srcIp));

        // ─── Destination IP Address (bytes 16-19) ───
        long dstIp = readUint32(data, offset + 16);
        packet.setDstIpRaw(dstIp);
        packet.setDstIp(formatIPv4(dstIp));

        // Return the offset where the transport header starts
        return offset + headerLengthBytes;
    }

    // =========================================================================
    // IPv6 Parsing
    // =========================================================================

    /**
     * Parse an IPv6 header and populate the ParsedPacket.
     * 
     * IPv6 Header Layout (always 40 bytes — fixed size, unlike IPv4):
     * ┌─────────────────────────────────────────────────────────┐
     * │ Offset │ Size  │ Field                                  │
     * ├────────┼───────┼────────────────────────────────────────┤
     * │   0    │ 4 bit │ Version (always 6)                     │
     * │   0    │ 8 bit │ Traffic Class                          │
     * │   1    │ 20bit │ Flow Label                             │
     * │   4-5  │ 2 B   │ Payload Length (excludes this header)  │
     * │   6    │ 1 B   │ Next Header (= Protocol in IPv4)      │
     * │   7    │ 1 B   │ Hop Limit (= TTL in IPv4)             │
     * │  8-23  │ 16 B  │ Source Address (128-bit)               │
     * │ 24-39  │ 16 B  │ Destination Address (128-bit)          │
     * └─────────────────────────────────────────────────────────┘
     * 
     * Key differences from IPv4:
     * - Fixed 40-byte header (no variable-length options in the base header)
     * - 128-bit addresses instead of 32-bit
     * - "Next Header" field replaces "Protocol" field (same values: 6=TCP, 17=UDP)
     * - No checksum (delegated to transport layer)
     * - Extensions are implemented as "extension headers" chained via Next Header
     * 
     * @return Byte offset where the transport layer begins, or -1 on failure
     */
    private static int parseIPv6(byte[] data, int offset, int length, ParsedPacket packet) {
        // IPv6 base header is always 40 bytes
        if (length < 40) {
            log.trace("IPv6 packet too short: {} bytes", length);
            return -1;
        }

        packet.setHasIp(true);
        packet.setIpVersion(6);
        packet.setIpHeaderOffset(offset);
        packet.setIpHeaderLength(40);  // Fixed size for IPv6 base header

        // ─── Payload Length (bytes 4-5) ───
        // This is the length of everything AFTER the 40-byte header
        int payloadLength = readUint16(data, offset + 4);
        packet.setTotalLength(payloadLength + 40);

        // ─── Next Header (byte 6) ───
        // Equivalent to IPv4's Protocol field. Identifies what follows this header.
        // If there are extension headers, this points to the first extension,
        // and the extension's "Next Header" field points to the next one, etc.
        int nextHeader = data[offset + 6] & 0xFF;
        packet.setProtocol(nextHeader);

        // ─── Hop Limit (byte 7) ───
        // Same concept as IPv4 TTL
        packet.setTtl(data[offset + 7] & 0xFF);

        // ─── Source Address (bytes 8-23) ───
        // 128-bit (16 bytes) IPv6 address
        packet.setSrcIp(formatIPv6(data, offset + 8));
        // For IPv6 we store a hash of the address for rule matching
        // (full 128-bit comparison is done via string matching)
        packet.setSrcIpRaw(readUint32(data, offset + 8) ^ readUint32(data, offset + 12)
            ^ readUint32(data, offset + 16) ^ readUint32(data, offset + 20));

        // ─── Destination Address (bytes 24-39) ───
        packet.setDstIp(formatIPv6(data, offset + 24));
        packet.setDstIpRaw(readUint32(data, offset + 24) ^ readUint32(data, offset + 28)
            ^ readUint32(data, offset + 32) ^ readUint32(data, offset + 36));

        // ─── Skip extension headers ───
        // IPv6 extension headers are chained: each one has a "Next Header" field
        // that tells us what comes after it. We need to skip past all extensions
        // to reach the actual transport header (TCP/UDP).
        int currentOffset = offset + 40;
        int remaining = length - 40;

        // Walk through extension headers until we find TCP, UDP, or ICMP
        while (remaining > 0 && isIPv6ExtensionHeader(nextHeader)) {
            if (remaining < 2) return -1;  // Need at least 2 bytes for extension header

            // Extension header layout:
            //   Byte 0: Next Header
            //   Byte 1: Header Extension Length (in 8-byte units, excluding first 8 bytes)
            int extNextHeader = data[currentOffset] & 0xFF;
            int extLength = ((data[currentOffset + 1] & 0xFF) + 1) * 8;  // Length in bytes

            currentOffset += extLength;
            remaining -= extLength;
            nextHeader = extNextHeader;
        }

        // Update protocol to the actual transport protocol (after skipping extensions)
        packet.setProtocol(nextHeader);

        return currentOffset;
    }

    /**
     * Check if the given Next Header value is an IPv6 extension header
     * (as opposed to a transport protocol like TCP/UDP/ICMP).
     */
    private static boolean isIPv6ExtensionHeader(int nextHeader) {
        return switch (nextHeader) {
            case 0,   // Hop-by-Hop Options
                 43,  // Routing
                 44,  // Fragment
                 50,  // Encapsulating Security Payload (ESP)
                 51,  // Authentication Header (AH)
                 60,  // Destination Options
                 135  // Mobility
                -> true;
            default -> false;
        };
    }

    // =========================================================================
    // TCP Parsing
    // =========================================================================

    /**
     * Parse a TCP header and populate the ParsedPacket.
     * 
     * TCP Header Layout (20-60 bytes):
     * ┌─────────────────────────────────────────────────────────┐
     * │ Offset │ Size  │ Field                                  │
     * ├────────┼───────┼────────────────────────────────────────┤
     * │  0-1   │ 2 B   │ Source Port                            │
     * │  2-3   │ 2 B   │ Destination Port                      │
     * │  4-7   │ 4 B   │ Sequence Number                       │
     * │  8-11  │ 4 B   │ Acknowledgment Number                 │
     * │  12    │ 4 bit │ Data Offset (header length in 32-bit  │
     * │        │       │ words; multiply by 4 for bytes)        │
     * │  12    │ 4 bit │ Reserved + NS flag                     │
     * │  13    │ 1 B   │ Flags (FIN, SYN, RST, PSH, ACK, URG) │
     * │ 14-15  │ 2 B   │ Window Size                           │
     * │ 16-17  │ 2 B   │ Checksum                              │
     * │ 18-19  │ 2 B   │ Urgent Pointer                        │
     * │ 20+    │ var   │ Options (if Data Offset > 5)           │
     * └─────────────────────────────────────────────────────────┘
     * 
     * The Data Offset field is critical: it tells us where the TCP payload
     * (application data) begins. Like IPv4's IHL, it's measured in 32-bit words.
     */
    private static void parseTCP(byte[] data, int offset, int length, ParsedPacket packet) {
        // TCP header minimum size is 20 bytes
        if (length < 20) {
            log.trace("TCP header too short: {} bytes", length);
            return;
        }

        packet.setHasTcp(true);

        // ─── Source Port (bytes 0-1) ───
        packet.setSrcPort(readUint16(data, offset));

        // ─── Destination Port (bytes 2-3) ───
        packet.setDstPort(readUint16(data, offset + 2));

        // ─── Sequence Number (bytes 4-7) ───
        // Used to order TCP segments and detect retransmissions
        packet.setSeqNumber(readUint32(data, offset + 4));

        // ─── Acknowledgment Number (bytes 8-11) ───
        // Tells the sender what byte we expect next
        packet.setAckNumber(readUint32(data, offset + 8));

        // ─── Data Offset (high nibble of byte 12) ───
        // Header length in 32-bit words. Multiply by 4 to get bytes.
        //   Byte:  1010 0000  (0xA0)
        //          ^^^^        → data offset = 10 → 10 * 4 = 40 bytes
        int dataOffset = ((data[offset + 12] >> 4) & 0x0F);
        int tcpHeaderLength = dataOffset * 4;

        if (tcpHeaderLength < 20 || tcpHeaderLength > length) {
            log.trace("Invalid TCP data offset: {} (header: {} bytes)", dataOffset, tcpHeaderLength);
            return;
        }

        // ─── Flags (byte 13) ───
        // Each bit is a flag: FIN(0), SYN(1), RST(2), PSH(3), ACK(4), URG(5)
        packet.setTcpFlags(data[offset + 13] & 0xFF);

        // ─── Window Size (bytes 14-15) ───
        packet.setTcpWindow(readUint16(data, offset + 14));

        // ─── Calculate payload offset and length ───
        // The payload (application data) starts right after the TCP header.
        // This is what the DPI engine will inspect for SNI, HTTP Host, etc.
        int payloadStart = offset + tcpHeaderLength;
        int payloadLen = length - tcpHeaderLength;

        packet.setPayloadOffset(payloadStart);
        packet.setPayloadLength(Math.max(0, payloadLen));
    }

    // =========================================================================
    // UDP Parsing
    // =========================================================================

    /**
     * Parse a UDP header and populate the ParsedPacket.
     * 
     * UDP Header Layout (always 8 bytes — much simpler than TCP):
     * ┌─────────────────────────────────────────────────────────┐
     * │ Offset │ Size  │ Field                                  │
     * ├────────┼───────┼────────────────────────────────────────┤
     * │  0-1   │ 2 B   │ Source Port                            │
     * │  2-3   │ 2 B   │ Destination Port                      │
     * │  4-5   │ 2 B   │ Length (header + data)                 │
     * │  6-7   │ 2 B   │ Checksum                              │
     * └─────────────────────────────────────────────────────────┘
     * 
     * UDP is a connectionless protocol — no handshake, no sequence numbers,
     * no guaranteed delivery. Used for DNS (port 53), QUIC/HTTP3 (port 443),
     * gaming, streaming, and VoIP.
     */
    private static void parseUDP(byte[] data, int offset, int length, ParsedPacket packet) {
        // UDP header is always exactly 8 bytes
        if (length < 8) {
            log.trace("UDP header too short: {} bytes", length);
            return;
        }

        packet.setHasUdp(true);

        // ─── Source Port (bytes 0-1) ───
        packet.setSrcPort(readUint16(data, offset));

        // ─── Destination Port (bytes 2-3) ───
        packet.setDstPort(readUint16(data, offset + 2));

        // ─── Payload starts after the 8-byte UDP header ───
        // Common payloads:
        //   - DNS queries/responses (port 53)
        //   - QUIC packets (port 443) — contains TLS Client Hello with SNI
        //   - DHCP, SNMP, NTP, etc.
        int payloadStart = offset + 8;
        int payloadLen = length - 8;

        packet.setPayloadOffset(payloadStart);
        packet.setPayloadLength(Math.max(0, payloadLen));
    }

    // =========================================================================
    // Byte-reading utilities
    // =========================================================================
    // 
    // Network protocols store multi-byte integers in "big-endian" (network byte
    // order), where the most significant byte comes first.
    //
    // Example: The number 443 (0x01BB) is stored as two bytes: [0x01, 0xBB]
    //   readUint16: (0x01 << 8) | 0xBB = 0x01BB = 443
    //
    // Java bytes are signed (-128 to 127), so we mask with & 0xFF to get
    // the unsigned value (0 to 255) before combining.
    // =========================================================================

    /**
     * Read a 16-bit unsigned integer (big-endian) from the byte array.
     * Used for: ports, lengths, EtherType, etc.
     */
    public static int readUint16(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8)
             | (data[offset + 1] & 0xFF);
    }

    /**
     * Read a 32-bit unsigned integer (big-endian) from the byte array.
     * Stored as long to avoid Java's signed-int issues.
     * Used for: IP addresses, sequence numbers, etc.
     */
    public static long readUint32(byte[] data, int offset) {
        return ((long)(data[offset] & 0xFF) << 24)
             | ((long)(data[offset + 1] & 0xFF) << 16)
             | ((long)(data[offset + 2] & 0xFF) << 8)
             | ((long)(data[offset + 3] & 0xFF));
    }

    /**
     * Read a 24-bit unsigned integer (big-endian) from the byte array.
     * Used in TLS for handshake length fields.
     */
    public static int readUint24(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 16)
             | ((data[offset + 1] & 0xFF) << 8)
             | (data[offset + 2] & 0xFF);
    }

    // =========================================================================
    // IP Address Formatting
    // =========================================================================

    /**
     * Convert a 32-bit IPv4 address to dotted-decimal string notation.
     * 
     * Example: 0xC0A80105 → "192.168.1.5"
     *   (0xC0A80105 >> 24) & 0xFF = 0xC0 = 192
     *   (0xC0A80105 >> 16) & 0xFF = 0xA8 = 168
     *   (0xC0A80105 >>  8) & 0xFF = 0x01 = 1
     *   (0xC0A80105 >>  0) & 0xFF = 0x05 = 5
     */
    public static String formatIPv4(long ip) {
        return String.format("%d.%d.%d.%d",
            (ip >> 24) & 0xFF,
            (ip >> 16) & 0xFF,
            (ip >> 8) & 0xFF,
            ip & 0xFF);
    }

    /**
     * Convert 16 bytes of raw data to an IPv6 address string.
     * 
     * IPv6 addresses are written as 8 groups of 4 hex digits, separated by colons.
     * Example: "2001:0db8:0000:0000:0000:0000:0000:0001"
     * 
     * This implementation uses the simplified form with zero compression (::)
     * for the longest run of consecutive zero groups.
     * Example: "2001:db8::1"
     */
    public static String formatIPv6(byte[] data, int offset) {
        // Read the 8 groups of 16-bit values
        int[] groups = new int[8];
        for (int i = 0; i < 8; i++) {
            groups[i] = readUint16(data, offset + i * 2);
        }

        // Find the longest run of consecutive zero groups for :: compression
        int bestStart = -1, bestLen = 0;
        int currentStart = -1, currentLen = 0;

        for (int i = 0; i < 8; i++) {
            if (groups[i] == 0) {
                if (currentStart == -1) {
                    currentStart = i;
                    currentLen = 1;
                } else {
                    currentLen++;
                }
                if (currentLen > bestLen) {
                    bestStart = currentStart;
                    bestLen = currentLen;
                }
            } else {
                currentStart = -1;
                currentLen = 0;
            }
        }

        // Build the string with :: compression (only if we have 2+ consecutive zeros)
        StringBuilder sb = new StringBuilder();
        if (bestLen < 2) bestStart = -1;  // Don't compress single zeros

        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLen - 1;  // Skip the zero groups
                continue;
            }
            if (i > 0 && i != bestStart && !(i == bestStart + bestLen && bestStart >= 0)) {
                if (sb.length() == 0 || sb.charAt(sb.length() - 1) != ':') {
                    sb.append(':');
                }
            }
            sb.append(Integer.toHexString(groups[i]));
        }

        return sb.toString();
    }
}
