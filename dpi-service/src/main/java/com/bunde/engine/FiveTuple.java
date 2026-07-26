package com.bunde.engine;

import java.util.Objects;

/**
 * Five-Tuple: Uniquely identifies a network connection/flow.
 * 
 * Every TCP/UDP connection can be identified by exactly these 5 values.
 * Used as the key for connection tracking and load-balancing (hash-based
 * dispatch ensures the same flow always goes to the same worker thread).
 * 
 * Ported from the C++ DPI::FiveTuple struct.
 */
public final class FiveTuple {

    private final long srcIp;      // uint32 stored as long to avoid sign issues
    private final long dstIp;
    private final int srcPort;     // uint16 stored as int
    private final int dstPort;
    private final int protocol;    // TCP=6, UDP=17, ICMP=1

    public FiveTuple(long srcIp, long dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp & 0xFFFFFFFFL;
        this.dstIp = dstIp & 0xFFFFFFFFL;
        this.srcPort = srcPort & 0xFFFF;
        this.dstPort = dstPort & 0xFFFF;
        this.protocol = protocol & 0xFF;
    }

    /**
     * Create a FiveTuple from a ParsedPacket.
     */
    public static FiveTuple from(com.bunde.parser.ParsedPacket packet) {
        return new FiveTuple(
            packet.getSrcIpRaw(),
            packet.getDstIpRaw(),
            packet.getSrcPort(),
            packet.getDstPort(),
            packet.getProtocol()
        );
    }

    /**
     * Create the reverse tuple (for matching bidirectional flows).
     * A connection from A→B has the same flow as B→A.
     */
    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    /**
     * Compute a hash for load-balancing that is symmetric:
     * hash(A→B) should route to the same worker as hash(B→A).
     */
    public int symmetricHash() {
        // XOR-based symmetric hash so both directions map to same worker
        long ipXor = srcIp ^ dstIp;
        int portXor = srcPort ^ dstPort;
        int hash = Long.hashCode(ipXor);
        hash = hash * 31 + portXor;
        hash = hash * 31 + protocol;
        return hash & 0x7FFFFFFF; // Ensure non-negative
    }

    public long getSrcIp() { return srcIp; }
    public long getDstIp() { return dstIp; }
    public int getSrcPort() { return srcPort; }
    public int getDstPort() { return dstPort; }
    public int getProtocol() { return protocol; }

    public String getSrcIpString() { return ipToString(srcIp); }
    public String getDstIpString() { return ipToString(dstIp); }

    public String getProtocolString() {
        return switch (protocol) {
            case Protocol.TCP -> "TCP";
            case Protocol.UDP -> "UDP";
            case Protocol.ICMP -> "ICMP";
            case Protocol.ICMPv6 -> "ICMPv6";
            default -> "PROTO-" + protocol;
        };
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple other)) return false;
        return srcIp == other.srcIp
            && dstIp == other.dstIp
            && srcPort == other.srcPort
            && dstPort == other.dstPort
            && protocol == other.protocol;
    }

    @Override
    public int hashCode() {
        return Objects.hash(srcIp, dstIp, srcPort, dstPort, protocol);
    }

    @Override
    public String toString() {
        return String.format("%s:%d -> %s:%d [%s]",
            getSrcIpString(), srcPort, getDstIpString(), dstPort, getProtocolString());
    }

    /**
     * Convert a 32-bit integer IP address to dotted-decimal string.
     */
    public static String ipToString(long ip) {
        return String.format("%d.%d.%d.%d",
            (ip >> 24) & 0xFF,
            (ip >> 16) & 0xFF,
            (ip >> 8) & 0xFF,
            ip & 0xFF);
    }

    /**
     * Parse a dotted-decimal IP string to a 32-bit integer.
     */
    public static long parseIp(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + ip);
        }
        long result = 0;
        for (int i = 0; i < 4; i++) {
            int octet = Integer.parseInt(parts[i]);
            if (octet < 0 || octet > 255) {
                throw new IllegalArgumentException("Invalid octet in IP: " + ip);
            }
            result = (result << 8) | octet;
        }
        return result;
    }
}
