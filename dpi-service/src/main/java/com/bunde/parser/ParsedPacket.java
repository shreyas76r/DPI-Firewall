package com.bunde.parser;

import com.bunde.capture.PacketDirection;

/**
 * ParsedPacket holds the result of parsing a raw network packet.
 * 
 * After the PacketParser processes a raw byte array, this object contains
 * all the extracted information organized by layer:
 * 
 *   Layer 3 (Network):    IP version, source/destination IP, TTL, protocol
 *   Layer 4 (Transport):  Source/destination port, TCP flags, sequence numbers
 *   Layer 7 (Payload):    Offset and length of application data
 * 
 * NOTE: WinDivert captures at the IP layer, so there is no Ethernet header.
 * However, we keep Ethernet fields for backward compatibility with pcap files.
 * 
 * This class is intentionally mutable (not a record) because the parser
 * fills it in incrementally as it processes each layer of the packet.
 * 
 * Ported from the C++ PacketAnalyzer::ParsedPacket struct.
 */
public class ParsedPacket {

    // =========================================================================
    // Raw data reference
    // =========================================================================

    /** The original raw packet bytes (reference, not copy for performance) */
    private byte[] rawData;

    /** Total length of the raw packet data */
    private int rawLength;

    /** Direction of the packet (set by the capture engine, not the parser) */
    private PacketDirection direction;

    // =========================================================================
    // Layer 3 — Network Layer (IP)
    // =========================================================================

    /** Whether an IP header was successfully parsed */
    private boolean hasIp = false;

    /** IP version: 4 for IPv4, 6 for IPv6 */
    private int ipVersion;

    /** 
     * Source IP address as a human-readable string.
     * IPv4 example: "192.168.1.5"
     * IPv6 example: "2001:db8::1"
     */
    private String srcIp = "";

    /** Destination IP address as a human-readable string */
    private String dstIp = "";

    /**
     * Source IP as a raw 32-bit integer (for fast comparisons in the rule engine).
     * Only valid for IPv4. Stored as long to avoid Java's signed-int issues.
     * Example: 192.168.1.5 → 0xC0A80105 → 3232235781
     */
    private long srcIpRaw;

    /** Destination IP as a raw 32-bit integer (IPv4 only) */
    private long dstIpRaw;

    /**
     * IP protocol number identifying the Layer 4 protocol:
     *   1  = ICMP
     *   6  = TCP
     *   17 = UDP
     *   58 = ICMPv6
     * See: https://www.iana.org/assignments/protocol-numbers
     */
    private int protocol;

    /** 
     * Time To Live (IPv4) or Hop Limit (IPv6).
     * Decremented by each router; packet is dropped when it reaches 0.
     * Useful for detecting traceroute or anomalous traffic.
     */
    private int ttl;

    /** Total length of the IP packet (header + payload), in bytes */
    private int totalLength;

    /** Byte offset where the IP header starts within rawData */
    private int ipHeaderOffset;

    /** Length of the IP header in bytes (20-60 for IPv4, always 40 for IPv6) */
    private int ipHeaderLength;

    // =========================================================================
    // Layer 4 — Transport Layer (TCP / UDP / ICMP)
    // =========================================================================

    /** Whether a TCP header was successfully parsed */
    private boolean hasTcp = false;

    /** Whether a UDP header was successfully parsed */
    private boolean hasUdp = false;

    /** Whether this is an ICMP packet */
    private boolean hasIcmp = false;

    /** 
     * Source port number (TCP or UDP).
     * Range: 0-65535. Ephemeral ports are typically 49152-65535.
     * Well-known ports: 80 (HTTP), 443 (HTTPS), 53 (DNS), 22 (SSH)
     */
    private int srcPort;

    /** Destination port number (TCP or UDP) */
    private int dstPort;

    /**
     * TCP flags bitmask. Each bit represents a flag:
     *   0x01 = FIN (connection teardown)
     *   0x02 = SYN (connection setup)
     *   0x04 = RST (connection reset)
     *   0x08 = PSH (push data immediately)
     *   0x10 = ACK (acknowledgment)
     *   0x20 = URG (urgent data)
     * 
     * Common combinations:
     *   SYN (0x02)         = Initial connection request
     *   SYN|ACK (0x12)     = Server accepts connection
     *   ACK (0x10)         = Normal data transfer
     *   FIN|ACK (0x11)     = Connection teardown
     *   RST (0x04)         = Abrupt connection termination
     */
    private int tcpFlags;

    /** TCP sequence number (used for ordering and retransmission) */
    private long seqNumber;

    /** TCP acknowledgment number */
    private long ackNumber;

    /** TCP window size (for flow control) */
    private int tcpWindow;

    // =========================================================================
    // Layer 7 — Application Payload
    // =========================================================================

    /**
     * Byte offset within rawData where the application payload starts.
     * This is after all headers (IP + TCP/UDP).
     * 
     * For TCP: payloadOffset = ipHeaderOffset + ipHeaderLength + tcpHeaderLength
     * For UDP: payloadOffset = ipHeaderOffset + ipHeaderLength + 8 (UDP header is always 8 bytes)
     */
    private int payloadOffset;

    /**
     * Length of the application payload in bytes.
     * 
     * This is the data that the DPI engine inspects:
     *   - TLS Client Hello → contains SNI (Server Name Indication)
     *   - HTTP request → contains Host header
     *   - DNS query → contains domain being resolved
     */
    private int payloadLength;

    // =========================================================================
    // Getters and Setters
    // =========================================================================

    public byte[] getRawData() { return rawData; }
    public void setRawData(byte[] rawData) { this.rawData = rawData; }

    public int getRawLength() { return rawLength; }
    public void setRawLength(int rawLength) { this.rawLength = rawLength; }

    public PacketDirection getDirection() { return direction; }
    public void setDirection(PacketDirection direction) { this.direction = direction; }

    public boolean hasIp() { return hasIp; }
    public void setHasIp(boolean hasIp) { this.hasIp = hasIp; }

    public int getIpVersion() { return ipVersion; }
    public void setIpVersion(int ipVersion) { this.ipVersion = ipVersion; }

    public String getSrcIp() { return srcIp; }
    public void setSrcIp(String srcIp) { this.srcIp = srcIp; }

    public String getDstIp() { return dstIp; }
    public void setDstIp(String dstIp) { this.dstIp = dstIp; }

    public long getSrcIpRaw() { return srcIpRaw; }
    public void setSrcIpRaw(long srcIpRaw) { this.srcIpRaw = srcIpRaw; }

    public long getDstIpRaw() { return dstIpRaw; }
    public void setDstIpRaw(long dstIpRaw) { this.dstIpRaw = dstIpRaw; }

    public int getProtocol() { return protocol; }
    public void setProtocol(int protocol) { this.protocol = protocol; }

    public int getTtl() { return ttl; }
    public void setTtl(int ttl) { this.ttl = ttl; }

    public int getTotalLength() { return totalLength; }
    public void setTotalLength(int totalLength) { this.totalLength = totalLength; }

    public int getIpHeaderOffset() { return ipHeaderOffset; }
    public void setIpHeaderOffset(int ipHeaderOffset) { this.ipHeaderOffset = ipHeaderOffset; }

    public int getIpHeaderLength() { return ipHeaderLength; }
    public void setIpHeaderLength(int ipHeaderLength) { this.ipHeaderLength = ipHeaderLength; }

    public boolean hasTcp() { return hasTcp; }
    public void setHasTcp(boolean hasTcp) { this.hasTcp = hasTcp; }

    public boolean hasUdp() { return hasUdp; }
    public void setHasUdp(boolean hasUdp) { this.hasUdp = hasUdp; }

    public boolean hasIcmp() { return hasIcmp; }
    public void setHasIcmp(boolean hasIcmp) { this.hasIcmp = hasIcmp; }

    public int getSrcPort() { return srcPort; }
    public void setSrcPort(int srcPort) { this.srcPort = srcPort; }

    public int getDstPort() { return dstPort; }
    public void setDstPort(int dstPort) { this.dstPort = dstPort; }

    public int getTcpFlags() { return tcpFlags; }
    public void setTcpFlags(int tcpFlags) { this.tcpFlags = tcpFlags; }

    public long getSeqNumber() { return seqNumber; }
    public void setSeqNumber(long seqNumber) { this.seqNumber = seqNumber; }

    public long getAckNumber() { return ackNumber; }
    public void setAckNumber(long ackNumber) { this.ackNumber = ackNumber; }

    public int getTcpWindow() { return tcpWindow; }
    public void setTcpWindow(int tcpWindow) { this.tcpWindow = tcpWindow; }

    public int getPayloadOffset() { return payloadOffset; }
    public void setPayloadOffset(int payloadOffset) { this.payloadOffset = payloadOffset; }

    public int getPayloadLength() { return payloadLength; }
    public void setPayloadLength(int payloadLength) { this.payloadLength = payloadLength; }

    // =========================================================================
    // Convenience Methods
    // =========================================================================

    /**
     * Returns a concise summary string for logging.
     * Example: "TCP 192.168.1.5:54321 -> 142.250.80.14:443 [SYN] (payload: 0 bytes)"
     */
    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();

        // Protocol
        sb.append(com.bunde.engine.Protocol.toString(protocol));
        sb.append(' ');

        // Source → Destination
        sb.append(srcIp);
        if (hasTcp || hasUdp) {
            sb.append(':').append(srcPort);
        }
        sb.append(" -> ");
        sb.append(dstIp);
        if (hasTcp || hasUdp) {
            sb.append(':').append(dstPort);
        }

        // TCP flags
        if (hasTcp) {
            sb.append(" [").append(com.bunde.engine.TcpFlags.toString(tcpFlags)).append(']');
        }

        // Payload size
        sb.append(" (payload: ").append(payloadLength).append(" bytes)");

        return sb.toString();
    }
}
