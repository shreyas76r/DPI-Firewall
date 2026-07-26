package com.bunde.engine;

import java.time.Instant;

/**
 * Represents a single firewall rule stored in the database.
 * 
 * A firewall rule defines a condition and an action:
 *   "When traffic matches [condition], do [action]."
 * 
 * EXAMPLES:
 * ---------
 *   Rule: { type=BLOCK_DOMAIN, value="youtube.com", priority=10 }
 *     -> Block all traffic to youtube.com and its subdomains
 * 
 *   Rule: { type=BLOCK_CIDR, value="10.0.0.0/8", priority=20 }
 *     -> Block all traffic to the 10.x.x.x subnet
 * 
 *   Rule: { type=ALLOW_DOMAIN, value="accounts.google.com", priority=5 }
 *     -> Allow Google accounts even if a broader rule blocks google.com
 * 
 *   Rule: { type=BLOCK_PORT, value="23", priority=50 }
 *     -> Block Telnet (port 23) connections to any server
 * 
 * PRIORITY SYSTEM:
 * ----------------
 * Rules are evaluated in priority order (lowest number = highest priority).
 * The first matching rule wins. This allows:
 * 
 *   Priority 5:  ALLOW google.com          <- This wins for google.com
 *   Priority 10: BLOCK all social media    <- This wins for facebook.com
 *   Priority 99: Default allow             <- Everything else passes
 * 
 * CATEGORIES:
 * -----------
 * Rules can be grouped into categories for the dashboard UI:
 *   "social_media", "adult", "gambling", "malware", "ads", "custom"
 * Categories are purely for organization and filtering in the UI.
 */
public class FirewallRule {

    // --- Database fields ---
    
    /** Unique ID (auto-incremented by SQLite) */
    private int id;

    /** Human-readable name for the rule (shown in the dashboard) */
    private String name;

    /** What this rule matches against (IP, domain, port, etc.) */
    private RuleType type;

    /** What to do when the rule matches (BLOCK, ALLOW, LOG) */
    private RuleAction action;

    /**
     * The value to match, interpretation depends on type:
     *   BLOCK_IP:       "142.250.80.14"
     *   BLOCK_CIDR:     "10.0.0.0/8"
     *   BLOCK_DOMAIN:   "youtube.com" (matches *.youtube.com too)
     *   BLOCK_PORT:     "443"
     *   BLOCK_PROTOCOL: "TCP" or "UDP" or "ICMP"
     *   BLOCK_APP:      "YOUTUBE" or "FACEBOOK" (AppType name)
     */
    private String value;

    /**
     * Rule priority: 0-999. Lower number = higher priority = evaluated first.
     * 
     * Suggested ranges:
     *   0-9:     Critical system rules (allow DNS, allow DHCP)
     *   10-49:   High-priority user exceptions (allow specific sites)
     *   50-99:   Standard block rules (block social media, block ads)
     *   100-199: Default/catch-all rules
     *   200-999: Low-priority monitoring/logging rules
     */
    private int priority;

    /** Whether this rule is currently active */
    private boolean enabled;

    /** Category for UI grouping (e.g., "social_media", "custom") */
    private String category;

    /** How many times this rule has matched a packet (incremented atomically) */
    private long hitCount;

    /** When this rule was created */
    private Instant createdAt;

    /** When this rule was last modified */
    private Instant updatedAt;

    // --- Constructors ---

    public FirewallRule() {
        this.enabled = true;
        this.category = "custom";
        this.priority = 100;
        this.hitCount = 0;
        this.createdAt = Instant.now();
        this.updatedAt = Instant.now();
    }

    /**
     * Builder-style constructor for creating rules in code.
     */
    public FirewallRule(String name, RuleType type, RuleAction action, String value, int priority) {
        this();
        this.name = name;
        this.type = type;
        this.action = action;
        this.value = value;
        this.priority = priority;
    }

    // --- Getters and Setters ---

    public int getId() { return id; }
    public void setId(int id) { this.id = id; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public RuleType getType() { return type; }
    public void setType(RuleType type) { this.type = type; }

    public RuleAction getAction() { return action; }
    public void setAction(RuleAction action) { this.action = action; }

    public String getValue() { return value; }
    public void setValue(String value) { this.value = value; }

    public int getPriority() { return priority; }
    public void setPriority(int priority) { this.priority = priority; }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }

    public long getHitCount() { return hitCount; }
    public void setHitCount(long hitCount) { this.hitCount = hitCount; }
    public void incrementHitCount() { this.hitCount++; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }

    @Override
    public String toString() {
        return String.format("Rule[#%d '%s' %s %s '%s' pri=%d enabled=%s hits=%d]",
            id, name, type, action, value, priority, enabled, hitCount);
    }
}
