package com.bunde.engine;

/**
 * Well-known IP protocol numbers.
 * Used throughout the parser and rule engine.
 */
public final class Protocol {
    private Protocol() {} // Utility class

    public static final int ICMP = 1;
    public static final int TCP = 6;
    public static final int UDP = 17;
    public static final int ICMPv6 = 58;

    /**
     * Convert protocol number to human-readable string.
     */
    public static String toString(int protocol) {
        return switch (protocol) {
            case ICMP -> "ICMP";
            case TCP -> "TCP";
            case UDP -> "UDP";
            case ICMPv6 -> "ICMPv6";
            default -> "PROTO-" + protocol;
        };
    }
}
