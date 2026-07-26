package com.bunde.engine;

/**
 * Types of firewall rules that can be created.
 * 
 * Each rule type defines WHAT the rule matches against:
 * 
 *   BLOCK_IP:       Match a single IP address (e.g., "142.250.80.14")
 *   BLOCK_CIDR:     Match an IP range in CIDR notation (e.g., "10.0.0.0/8")
 *   BLOCK_DOMAIN:   Match a domain name or pattern (e.g., "youtube.com")
 *   BLOCK_PORT:     Match a destination port number (e.g., "443")
 *   BLOCK_PROTOCOL: Match a protocol (e.g., "TCP", "UDP", "ICMP")
 *   BLOCK_APP:      Match a classified application (e.g., "YOUTUBE", "FACEBOOK")
 * 
 *   ALLOW_* variants override BLOCK rules at the same or lower priority.
 *   This enables "block everything except..." patterns:
 *     Priority 10: ALLOW_DOMAIN "work-vpn.company.com"
 *     Priority 20: BLOCK_DOMAIN "*"  (block all domains)
 *   Result: Only work-vpn.company.com is allowed through.
 */
public enum RuleType {
    // --- Block rules (prevent traffic from flowing) ---
    BLOCK_IP,
    BLOCK_CIDR,
    BLOCK_DOMAIN,
    BLOCK_PORT,
    BLOCK_PROTOCOL,
    BLOCK_APP,

    // --- Allow rules (override block rules at lower priority) ---
    ALLOW_IP,
    ALLOW_CIDR,
    ALLOW_DOMAIN,
    ALLOW_PORT,
    ALLOW_PROTOCOL,
    ALLOW_APP;

    /**
     * Check if this rule type is a BLOCK rule (as opposed to ALLOW).
     */
    public boolean isBlock() {
        return name().startsWith("BLOCK");
    }

    /**
     * Check if this rule type is an ALLOW rule (overrides blocks).
     */
    public boolean isAllow() {
        return name().startsWith("ALLOW");
    }

    /**
     * Get a user-friendly display name.
     * Example: BLOCK_DOMAIN -> "Block Domain"
     */
    public String displayName() {
        String name = name().replace('_', ' ');
        // Title case: "BLOCK DOMAIN" -> "Block Domain"
        StringBuilder sb = new StringBuilder();
        boolean capitalizeNext = true;
        for (char c : name.toCharArray()) {
            if (c == ' ') {
                sb.append(' ');
                capitalizeNext = true;
            } else if (capitalizeNext) {
                sb.append(Character.toUpperCase(c));
                capitalizeNext = false;
            } else {
                sb.append(Character.toLowerCase(c));
            }
        }
        return sb.toString();
    }
}
