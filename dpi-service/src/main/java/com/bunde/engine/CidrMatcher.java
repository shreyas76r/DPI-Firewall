package com.bunde.engine;

import java.util.Objects;

/**
 * Matches IP addresses against CIDR (Classless Inter-Domain Routing) ranges.
 * 
 * WHAT IS CIDR?
 * ─────────────
 * CIDR notation specifies an IP address range using a base address and a
 * prefix length. The prefix length tells us how many leading bits of the
 * address define the network.
 * 
 * Examples:
 *   192.168.1.0/24 → All IPs from 192.168.1.0 to 192.168.1.255
 *                     (the first 24 bits must match: 192.168.1.xxx)
 *   10.0.0.0/8     → All IPs from 10.0.0.0 to 10.255.255.255
 *                     (the first 8 bits must match: 10.xxx.xxx.xxx)
 *   172.16.0.0/12  → All IPs from 172.16.0.0 to 172.31.255.255
 * 
 * HOW MATCHING WORKS:
 * ───────────────────
 * To check if an IP belongs to a CIDR range:
 *   1. Create a bitmask with the top 'prefix' bits set to 1 and the rest to 0
 *      Example: /24 → 0xFFFFFF00 (11111111 11111111 11111111 00000000)
 *   2. AND both the IP and the network address with this mask
 *   3. If the results are equal, the IP is in the range
 * 
 * Example: Does 192.168.1.42 belong to 192.168.1.0/24?
 *   Mask = 0xFFFFFF00
 *   192.168.1.42  AND 0xFFFFFF00 = 192.168.1.0
 *   192.168.1.0   AND 0xFFFFFF00 = 192.168.1.0
 *   → Equal! The IP is in the range. ✓
 * 
 * Example: Does 192.168.2.42 belong to 192.168.1.0/24?
 *   192.168.2.42  AND 0xFFFFFF00 = 192.168.2.0
 *   192.168.1.0   AND 0xFFFFFF00 = 192.168.1.0
 *   → Not equal! The IP is NOT in the range. ✗
 */
public class CidrMatcher {

    /**
     * The network base address as a 32-bit integer.
     * Example: 192.168.1.0 → 0xC0A80100
     */
    private final long networkAddress;

    /**
     * The subnet mask derived from the prefix length.
     * Example: /24 → 0xFFFFFF00
     */
    private final long subnetMask;

    /** The CIDR prefix length (0-32) */
    private final int prefixLength;

    /** The original CIDR string for display (e.g., "192.168.1.0/24") */
    private final String cidrString;

    /**
     * Create a CidrMatcher from a CIDR notation string.
     * 
     * @param cidr CIDR string in format "address/prefix"
     *             Examples: "192.168.1.0/24", "10.0.0.0/8", "0.0.0.0/0" (all IPs)
     * @throws IllegalArgumentException if the CIDR string is invalid
     */
    public CidrMatcher(String cidr) {
        this.cidrString = Objects.requireNonNull(cidr, "CIDR string must not be null");

        // ─── Parse the CIDR notation ───
        // Split "192.168.1.0/24" into address="192.168.1.0" and prefix="24"
        String[] parts = cidr.split("/");
        if (parts.length != 2) {
            throw new IllegalArgumentException(
                "Invalid CIDR format: '" + cidr + "'. Expected format: address/prefix (e.g., 192.168.1.0/24)");
        }

        // Parse the network address (e.g., "192.168.1.0" → 0xC0A80100)
        this.networkAddress = FiveTuple.parseIp(parts[0].trim());

        // Parse the prefix length (e.g., "24")
        this.prefixLength = Integer.parseInt(parts[1].trim());
        if (prefixLength < 0 || prefixLength > 32) {
            throw new IllegalArgumentException(
                "Invalid CIDR prefix length: " + prefixLength + ". Must be 0-32.");
        }

        // ─── Compute the subnet mask ───
        // A /24 prefix means the top 24 bits are 1 and the bottom 8 bits are 0:
        //   Binary: 11111111 11111111 11111111 00000000
        //   Hex:    0xFFFFFF00
        //
        // We start with all 1s (0xFFFFFFFFL) and shift left by (32 - prefix) bits.
        // Special case: prefix 0 means mask = 0 (match everything).
        if (prefixLength == 0) {
            this.subnetMask = 0L;
        } else {
            this.subnetMask = (0xFFFFFFFFL << (32 - prefixLength)) & 0xFFFFFFFFL;
        }
    }

    /**
     * Check if the given IP address falls within this CIDR range.
     * 
     * @param ip The IP address to check, as a 32-bit integer (stored in long)
     * @return true if the IP is in the CIDR range
     */
    public boolean matches(long ip) {
        // ─── Apply the subnet mask to both addresses and compare ───
        //
        // If the prefix is 0 (/0), this matches ALL IPs:
        //   (any_ip & 0) == (network & 0)  →  0 == 0  →  always true
        //
        // If the prefix is 32 (/32), this matches a single IP:
        //   (ip & 0xFFFFFFFF) == (network & 0xFFFFFFFF)  →  exact match
        return (ip & subnetMask) == (networkAddress & subnetMask);
    }

    /**
     * Check if the given IP address string falls within this CIDR range.
     * Convenience method that parses the IP string first.
     */
    public boolean matches(String ipStr) {
        return matches(FiveTuple.parseIp(ipStr));
    }

    public long getNetworkAddress() { return networkAddress; }
    public long getSubnetMask() { return subnetMask; }
    public int getPrefixLength() { return prefixLength; }

    @Override
    public String toString() {
        return cidrString;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof CidrMatcher other)) return false;
        return networkAddress == other.networkAddress && prefixLength == other.prefixLength;
    }

    @Override
    public int hashCode() {
        return Objects.hash(networkAddress, prefixLength);
    }
}
