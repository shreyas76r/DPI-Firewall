package com.bunde.engine;

/**
 * Result of evaluating a packet against the firewall rules.
 * 
 * When the RuleEngine evaluates a packet, it returns a MatchResult
 * containing the matched rule (if any) and the resulting action.
 * 
 * If no rule matches, the default action is FORWARD (allow traffic).
 * This is a "default-allow" firewall — only explicitly blocked traffic
 * is stopped. This is safer for a personal firewall (won't break things
 * if rules aren't configured yet).
 */
public class MatchResult {

    /** The rule that matched, or null if no rule matched (default allow) */
    private final FirewallRule matchedRule;

    /** The action to take: FORWARD (allow), DROP (block), or LOG_ONLY */
    private final PacketAction action;

    /** The domain that was matched (extracted from DPI), for logging */
    private final String matchedDomain;

    /**
     * Create a match result for a rule that matched.
     */
    public MatchResult(FirewallRule rule, PacketAction action, String matchedDomain) {
        this.matchedRule = rule;
        this.action = action;
        this.matchedDomain = matchedDomain;
    }

    /**
     * Create a default "no match" result (traffic is allowed).
     */
    public static MatchResult defaultAllow() {
        return new MatchResult(null, PacketAction.FORWARD, null);
    }

    /**
     * Create a result for a matched rule.
     */
    public static MatchResult fromRule(FirewallRule rule, String domain) {
        return new MatchResult(rule, rule.getAction().toPacketAction(), domain);
    }

    // --- Getters ---

    public FirewallRule getMatchedRule() { return matchedRule; }
    public PacketAction getAction() { return action; }
    public String getMatchedDomain() { return matchedDomain; }
    public boolean wasMatched() { return matchedRule != null; }
    public boolean isBlocked() { return action == PacketAction.DROP; }

    @Override
    public String toString() {
        if (matchedRule == null) {
            return "MatchResult[DEFAULT_ALLOW]";
        }
        return String.format("MatchResult[rule=#%d '%s' -> %s]",
            matchedRule.getId(), matchedRule.getName(), action);
    }
}
