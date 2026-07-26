package com.bunde.engine;

/**
 * TCP flag bit constants.
 * Ported from the C++ PacketAnalyzer::TCPFlags namespace.
 */
public final class TcpFlags {
    private TcpFlags() {} // Utility class

    public static final int FIN = 0x01;
    public static final int SYN = 0x02;
    public static final int RST = 0x04;
    public static final int PSH = 0x08;
    public static final int ACK = 0x10;
    public static final int URG = 0x20;
    public static final int ECE = 0x40;
    public static final int CWR = 0x80;

    /**
     * Convert TCP flags bitmask to a human-readable string.
     * Example: SYN|ACK, FIN|ACK, PSH|ACK
     */
    public static String toString(int flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & SYN) != 0) sb.append("SYN|");
        if ((flags & ACK) != 0) sb.append("ACK|");
        if ((flags & FIN) != 0) sb.append("FIN|");
        if ((flags & RST) != 0) sb.append("RST|");
        if ((flags & PSH) != 0) sb.append("PSH|");
        if ((flags & URG) != 0) sb.append("URG|");
        if ((flags & ECE) != 0) sb.append("ECE|");
        if ((flags & CWR) != 0) sb.append("CWR|");

        if (sb.isEmpty()) return "NONE";
        sb.setLength(sb.length() - 1); // Remove trailing |
        return sb.toString();
    }
}
