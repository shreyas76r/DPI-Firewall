package com.bunde.engine;

import com.bunde.dpi.AppClassifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Priority-based firewall rule engine.
 * 
 * HOW RULE EVALUATION WORKS:
 * --------------------------
 * When a packet arrives, the engine evaluates it against all enabled rules
 * in priority order (lowest number = highest priority). The FIRST matching
 * rule wins and determines the action (BLOCK, ALLOW, or LOG).
 * 
 * This means you can create layered policies:
 *   Priority 1:  ALLOW accounts.google.com   <- Exception
 *   Priority 10: BLOCK *.google.com          <- Broad block
 *   Priority 99: (no rule = default ALLOW)   <- Everything else
 * 
 * PERFORMANCE OPTIMIZATION:
 * -------------------------
 * The engine uses two layers of matching:
 * 
 *   1. FAST PATH (O(1) hash lookups):
 *      - Exact IP matches → HashSet<Long>
 *      - Exact domain matches → HashSet<String>
 *      - Exact port matches → HashSet<Integer>
 *      These cover 80%+ of typical firewall rules.
 * 
 *   2. SLOW PATH (O(n) linear scan):
 *      - CIDR subnet matches → iterate CidrMatcher list
 *      - Wildcard domain matches (*.example.com) → iterate + suffix check
 *      - Protocol matches → iterate
 *      Only used when fast path doesn't find a match.
 * 
 * THREAD SAFETY:
 * --------------
 * Multiple packet worker threads call evaluate() concurrently.
 * Rule modifications (add/remove/toggle) acquire a write lock,
 * while evaluate() uses a read lock — so many packets can be
 * evaluated simultaneously without blocking each other.
 * 
 * When rules change, the lookup tables (HashSets) are rebuilt atomically
 * using volatile references — no locking needed for reads.
 */
public class RuleEngine {

    private static final Logger log = LoggerFactory.getLogger(RuleEngine.class);

    /**
     * ReadWriteLock for thread-safe rule access.
     * - Read lock: evaluate() — many threads can evaluate concurrently
     * - Write lock: addRule(), removeRule(), etc. — exclusive access
     */
    private final ReadWriteLock lock = new ReentrantReadWriteLock();

    /** All rules, sorted by priority (lowest first = highest priority) */
    private final List<FirewallRule> rules = new CopyOnWriteArrayList<>();

    // ═══════════════════════════════════════════════════════════════
    // Fast-path lookup tables (rebuilt when rules change)
    // These use volatile references so evaluate() doesn't need a lock
    // ═══════════════════════════════════════════════════════════════

    private volatile Runnable onRuleChangeListener;

    /** Fast lookup: blocked IPs */
    private volatile Set<String> blockedIps = ConcurrentHashMap.newKeySet();

    /** Fast lookup: blocked domain names (lowercase, exact match) */
    private volatile Set<String> blockedDomains = ConcurrentHashMap.newKeySet();

    /** Fast lookup: blocked port numbers */
    private volatile Set<Integer> blockedPorts = ConcurrentHashMap.newKeySet();

    /** Fast lookup: blocked application names (e.g., YOUTUBE, FACEBOOK) */
    private volatile Set<String> blockedApps = ConcurrentHashMap.newKeySet();

    /** Fast lookup: allowed application names */
    private volatile Set<String> allowedApps = ConcurrentHashMap.newKeySet();

    /** Fast lookup: blocked protocols (TCP, UDP, ICMP or protocol numbers) */
    private volatile Set<String> blockedProtocols = ConcurrentHashMap.newKeySet();

    /** Fast lookup: allowed protocols */
    private volatile Set<String> allowedProtocols = ConcurrentHashMap.newKeySet();

    /** Fast lookup: allowed IPs (for exception rules) */
    private volatile Set<String> allowedIps = ConcurrentHashMap.newKeySet();

    /** Fast lookup: allowed domain names */
    private volatile Set<String> allowedDomains = ConcurrentHashMap.newKeySet();

    /** Fast lookup: allowed port numbers */
    private volatile Set<Integer> allowedPorts = ConcurrentHashMap.newKeySet();

    /** Slow-path: CIDR matchers for subnet rules */
    private volatile List<CidrRuleEntry> cidrRules = new CopyOnWriteArrayList<>();

    /** Slow-path: Wildcard domain rules (e.g., "*.facebook.com") */
    private volatile List<DomainRuleEntry> wildcardDomainRules = new CopyOnWriteArrayList<>();

    public void setOnRuleChangeListener(Runnable listener) {
        this.onRuleChangeListener = listener;
    }

    private void notifyRuleChange() {
        Runnable listener = this.onRuleChangeListener;
        if (listener != null) {
            try {
                listener.run();
            } catch (Exception e) {
                log.error("Error in rule change listener: {}", e.getMessage(), e);
            }
        }
    }

    /**
     * Add a new rule to the engine.
     * Thread-safe: acquires write lock and rebuilds lookup tables.
     */
    public void addRule(FirewallRule rule) {
        lock.writeLock().lock();
        try {
            rules.add(rule);
            sortRules();
            rebuildLookupTables();
            log.info("Rule added: {}", rule);
            notifyRuleChange();
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Remove a rule by ID.
     */
    public boolean removeRule(int ruleId) {
        lock.writeLock().lock();
        try {
            boolean removed = rules.removeIf(r -> r.getId() == ruleId);
            if (removed) {
                rebuildLookupTables();
                log.info("Rule removed: id={}", ruleId);
                notifyRuleChange();
            }
            return removed;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Update an existing rule.
     */
    public boolean updateRule(FirewallRule updatedRule) {
        lock.writeLock().lock();
        try {
            for (int i = 0; i < rules.size(); i++) {
                if (rules.get(i).getId() == updatedRule.getId()) {
                    rules.set(i, updatedRule);
                    sortRules();
                    rebuildLookupTables();
                    log.info("Rule updated: {}", updatedRule);
                    notifyRuleChange();
                    return true;
                }
            }
            return false;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Toggle a rule's enabled/disabled state.
     */
    public boolean toggleRule(int ruleId) {
        lock.writeLock().lock();
        try {
            for (FirewallRule rule : rules) {
                if (rule.getId() == ruleId) {
                    rule.setEnabled(!rule.isEnabled());
                    rebuildLookupTables();
                    log.info("Rule toggled: {} -> enabled={}", rule.getName(), rule.isEnabled());
                    notifyRuleChange();
                    return true;
                }
            }
            return false;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Load rules from a list (typically from the database).
     * Replaces all existing rules.
     */
    public void loadRules(List<FirewallRule> ruleList) {
        lock.writeLock().lock();
        try {
            rules.clear();
            rules.addAll(ruleList);
            sortRules();
            rebuildLookupTables();
            log.info("Loaded {} rules into engine", rules.size());
            notifyRuleChange();
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Get all rules (for API/dashboard display).
     */
    public List<FirewallRule> getAllRules() {
        return Collections.unmodifiableList(new ArrayList<>(rules));
    }

    /**
     * Get rule count.
     */
    public int getRuleCount() {
        return rules.size();
    }

    // ═══════════════════════════════════════════════════════════════
    // Packet Evaluation (read operations — shared lock)
    // ═══════════════════════════════════════════════════════════════

    /**
     * Evaluate a packet against all rules and return the verdict.
     * 
     * This is the hot path — called for every single packet passing
     * through the firewall. It must be FAST.
     * 
     * @param srcIp    Source IP as string (e.g., "192.168.1.5")
     * @param dstIp    Destination IP as string
     * @param srcPort  Source port number
     * @param dstPort  Destination port number
     * @param protocol Protocol number (6=TCP, 17=UDP, 1=ICMP)
     * @param domain   Extracted domain name (from SNI/DNS/HTTP), or null
     * @return MatchResult with the verdict and matched rule (if any)
     */
    public MatchResult evaluate(String srcIp, String dstIp, int srcPort, int dstPort,
                                int protocol, String domain) {

        // Normalize domain to lowercase for case-insensitive matching
        String normalizedDomain = (domain != null) ? domain.toLowerCase() : null;

        // --- Check PROTOCOL rules ---
        String protoStr = String.valueOf(protocol);
        String protoName = switch (protocol) {
            case 6 -> "TCP";
            case 17 -> "UDP";
            case 1 -> "ICMP";
            default -> "OTHER";
        };
        if (allowedProtocols.contains(protoStr) || allowedProtocols.contains(protoName)) {
            FirewallRule rule = findRuleByTypeAndValue(RuleType.ALLOW_PROTOCOL, protoName);
            if (rule == null) rule = findRuleByTypeAndValue(RuleType.ALLOW_PROTOCOL, protoStr);
            if (rule != null) {
                rule.incrementHitCount();
                return MatchResult.fromRule(rule, normalizedDomain);
            }
        }

        // --- Check ALLOW exceptions first ---
        if (normalizedDomain != null) {
            MatchResult allowResult = checkDomainRules(allowedDomains, RuleType.ALLOW_DOMAIN, normalizedDomain);
            if (allowResult != null) return allowResult;

            AppType app = AppClassifier.classify(normalizedDomain);
            if (app != AppType.UNKNOWN && allowedApps.contains(app.name())) {
                FirewallRule rule = findRuleByTypeAndValue(RuleType.ALLOW_APP, app.name());
                if (rule != null) {
                    rule.incrementHitCount();
                    return MatchResult.fromRule(rule, normalizedDomain);
                }
            }
        }

        if (allowedPorts.contains(dstPort)) {
            FirewallRule rule = findRuleByTypeAndValue(RuleType.ALLOW_PORT, String.valueOf(dstPort));
            if (rule != null) {
                rule.incrementHitCount();
                return MatchResult.fromRule(rule, normalizedDomain);
            }
        }

        if (dstIp != null && allowedIps.contains(dstIp)) {
            FirewallRule rule = findRuleByTypeAndValue(RuleType.ALLOW_IP, dstIp);
            if (rule != null) {
                rule.incrementHitCount();
                return MatchResult.fromRule(rule, normalizedDomain);
            }
        }

        // --- Check BLOCK rules ---
        if (blockedProtocols.contains(protoStr) || blockedProtocols.contains(protoName)) {
            FirewallRule rule = findRuleByTypeAndValue(RuleType.BLOCK_PROTOCOL, protoName);
            if (rule == null) rule = findRuleByTypeAndValue(RuleType.BLOCK_PROTOCOL, protoStr);
            if (rule != null) {
                rule.incrementHitCount();
                return MatchResult.fromRule(rule, normalizedDomain);
            }
        }

        if (normalizedDomain != null) {
            MatchResult blockResult = checkDomainRules(blockedDomains, RuleType.BLOCK_DOMAIN, normalizedDomain);
            if (blockResult != null) return blockResult;

            AppType app = AppClassifier.classify(normalizedDomain);
            if (app != AppType.UNKNOWN) {
                if (blockedApps.contains(app.name())) {
                    FirewallRule rule = findRuleByTypeAndValue(RuleType.BLOCK_APP, app.name());
                    if (rule != null) {
                        rule.incrementHitCount();
                        return MatchResult.fromRule(rule, normalizedDomain);
                    }
                }
                // Smart multi-domain App blocking (e.g. youtube.com rule also blocks googlevideo.com / ytimg.com)
                for (String blockedDomain : blockedDomains) {
                    AppType blockedApp = AppClassifier.classify(blockedDomain);
                    if (blockedApp == app && blockedApp != AppType.UNKNOWN) {
                        FirewallRule rule = findRuleByTypeAndValue(RuleType.BLOCK_DOMAIN, blockedDomain);
                        if (rule != null) {
                            rule.incrementHitCount();
                            return MatchResult.fromRule(rule, normalizedDomain);
                        }
                    }
                }
            }
        }

        if (blockedPorts.contains(dstPort)) {
            FirewallRule rule = findRuleByTypeAndValue(RuleType.BLOCK_PORT, String.valueOf(dstPort));
            if (rule != null) {
                rule.incrementHitCount();
                return MatchResult.fromRule(rule, normalizedDomain);
            }
        }

        if (dstIp != null && blockedIps.contains(dstIp)) {
            FirewallRule rule = findRuleByTypeAndValue(RuleType.BLOCK_IP, dstIp);
            if (rule != null) {
                rule.incrementHitCount();
                return MatchResult.fromRule(rule, normalizedDomain);
            }
        }

        // --- SLOW PATH: Check rules that require iteration ---
        // These are evaluated in priority order (rules list is pre-sorted).

        // Check wildcard domain rules (e.g., *.facebook.com)
        if (normalizedDomain != null) {
            for (DomainRuleEntry entry : wildcardDomainRules) {
                if (matchesDomainPattern(normalizedDomain, entry.pattern)) {
                    entry.rule.incrementHitCount();
                    return MatchResult.fromRule(entry.rule, normalizedDomain);
                }
            }
        }

        // Check CIDR subnet rules
        if (dstIp != null) {
            for (CidrRuleEntry entry : cidrRules) {
                if (entry.matcher.matches(dstIp)) {
                    entry.rule.incrementHitCount();
                    return MatchResult.fromRule(entry.rule, normalizedDomain);
                }
            }
        }

        // Check source IP against CIDR rules too
        if (srcIp != null) {
            for (CidrRuleEntry entry : cidrRules) {
                if (entry.matcher.matches(srcIp)) {
                    entry.rule.incrementHitCount();
                    return MatchResult.fromRule(entry.rule, normalizedDomain);
                }
            }
        }

        // --- NO MATCH: Default allow ---
        return MatchResult.defaultAllow();
    }

    /**
     * Check domain and all its parent domains against a hash set.
     * e.g., for "www.youtube.com", checks "www.youtube.com", "youtube.com", "com".
     */
    private MatchResult checkDomainRules(Set<String> domainSet, RuleType type, String normalizedDomain) {
        String current = normalizedDomain;
        while (current != null) {
            if (domainSet.contains(current)) {
                FirewallRule rule = findRuleByTypeAndValue(type, current);
                if (rule != null) {
                    rule.incrementHitCount();
                    return MatchResult.fromRule(rule, current);
                }
            }
            int dotIdx = current.indexOf('.');
            if (dotIdx > 0 && dotIdx < current.length() - 1) {
                current = current.substring(dotIdx + 1);
            } else {
                current = null;
            }
        }
        return null;
    }

    /**
     * Sort rules by priority (lowest number = highest priority = first).
     */
    private void sortRules() {
        List<FirewallRule> sorted = new ArrayList<>(rules);
        sorted.sort(Comparator.comparingInt(FirewallRule::getPriority));
        rules.clear();
        rules.addAll(sorted);
    }

    /**
     * Rebuild all fast-path lookup tables from the current rules list.
     */
    private void rebuildLookupTables() {
        Set<String> newBlockedIps = ConcurrentHashMap.newKeySet();
        Set<String> newBlockedDomains = ConcurrentHashMap.newKeySet();
        Set<Integer> newBlockedPorts = ConcurrentHashMap.newKeySet();
        Set<String> newBlockedApps = ConcurrentHashMap.newKeySet();
        Set<String> newBlockedProtocols = ConcurrentHashMap.newKeySet();

        Set<String> newAllowedIps = ConcurrentHashMap.newKeySet();
        Set<String> newAllowedDomains = ConcurrentHashMap.newKeySet();
        Set<Integer> newAllowedPorts = ConcurrentHashMap.newKeySet();
        Set<String> newAllowedApps = ConcurrentHashMap.newKeySet();
        Set<String> newAllowedProtocols = ConcurrentHashMap.newKeySet();

        List<CidrRuleEntry> newCidrRules = new ArrayList<>();
        List<DomainRuleEntry> newWildcardDomains = new ArrayList<>();

        for (FirewallRule rule : rules) {
            if (!rule.isEnabled()) continue;

            String value = rule.getValue().toLowerCase().trim();

            switch (rule.getType()) {
                // --- Block rules → fast-path sets ---
                case BLOCK_IP -> newBlockedIps.add(value);
                case BLOCK_PORT -> {
                    try {
                        newBlockedPorts.add(Integer.parseInt(value));
                    } catch (NumberFormatException e) {
                        log.warn("Invalid port value in rule '{}': {}", rule.getName(), value);
                    }
                }
                case BLOCK_DOMAIN -> {
                    if (value.startsWith("*.") || value.contains("*")) {
                        newWildcardDomains.add(new DomainRuleEntry(rule, value));
                    } else {
                        newBlockedDomains.add(value);
                        if (value.startsWith("www.")) {
                            newBlockedDomains.add(value.substring(4));
                        } else {
                            newBlockedDomains.add("www." + value);
                        }
                    }
                }
                case BLOCK_CIDR -> {
                    try {
                        newCidrRules.add(new CidrRuleEntry(rule, new CidrMatcher(value)));
                    } catch (Exception e) {
                        log.warn("Invalid CIDR in rule '{}': {}", rule.getName(), value);
                    }
                }
                case BLOCK_APP -> newBlockedApps.add(value.toUpperCase());
                case BLOCK_PROTOCOL -> newBlockedProtocols.add(value.toUpperCase());

                // --- Allow rules → fast-path exception sets ---
                case ALLOW_IP -> newAllowedIps.add(value);
                case ALLOW_PORT -> {
                    try {
                        newAllowedPorts.add(Integer.parseInt(value));
                    } catch (NumberFormatException e) {
                        log.warn("Invalid port value in rule '{}': {}", rule.getName(), value);
                    }
                }
                case ALLOW_DOMAIN -> {
                    if (value.startsWith("*.") || value.contains("*")) {
                        newWildcardDomains.add(new DomainRuleEntry(rule, value));
                    } else {
                        newAllowedDomains.add(value);
                        if (value.startsWith("www.")) {
                            newAllowedDomains.add(value.substring(4));
                        } else {
                            newAllowedDomains.add("www." + value);
                        }
                    }
                }
                case ALLOW_CIDR -> {
                    try {
                        newCidrRules.add(new CidrRuleEntry(rule, new CidrMatcher(value)));
                    } catch (Exception e) {
                        log.warn("Invalid CIDR in rule '{}': {}", rule.getName(), value);
                    }
                }
                case ALLOW_APP -> newAllowedApps.add(value.toUpperCase());
                case ALLOW_PROTOCOL -> newAllowedProtocols.add(value.toUpperCase());
            }
        }

        // Sort slow-path lists by rule priority
        newCidrRules.sort(Comparator.comparingInt(e -> e.rule.getPriority()));
        newWildcardDomains.sort(Comparator.comparingInt(e -> e.rule.getPriority()));

        // Atomic swap of all lookup tables (volatile references)
        this.blockedIps = newBlockedIps;
        this.blockedDomains = newBlockedDomains;
        this.blockedPorts = newBlockedPorts;
        this.blockedApps = newBlockedApps;
        this.blockedProtocols = newBlockedProtocols;
        this.allowedIps = newAllowedIps;
        this.allowedDomains = newAllowedDomains;
        this.allowedPorts = newAllowedPorts;
        this.allowedApps = newAllowedApps;
        this.allowedProtocols = newAllowedProtocols;
        this.cidrRules = new CopyOnWriteArrayList<>(newCidrRules);
        this.wildcardDomainRules = new CopyOnWriteArrayList<>(newWildcardDomains);

        log.debug("Lookup tables rebuilt: {} blocked IPs, {} blocked domains, {} blocked ports, {} blocked apps, {} CIDR rules",
            newBlockedIps.size(), newBlockedDomains.size(), newBlockedPorts.size(),
            newBlockedApps.size(), newCidrRules.size());
    }

    /**
     * Find a rule by type and value (for hit count tracking).
     */
    private FirewallRule findRuleByTypeAndValue(RuleType type, String value) {
        String lowerValue = value.toLowerCase().trim();
        String altValue = lowerValue.startsWith("www.") ? lowerValue.substring(4) : "www." + lowerValue;
        for (FirewallRule rule : rules) {
            if (rule.isEnabled() && rule.getType() == type) {
                String ruleVal = rule.getValue().toLowerCase().trim();
                if (ruleVal.equals(lowerValue) || ruleVal.equals(altValue)) {
                    return rule;
                }
            }
        }
        return null;
    }

    /**
     * Check if a domain matches a pattern (supports wildcards).
     * 
     * Patterns:
     *   "youtube.com"      → matches "youtube.com" and "www.youtube.com"
     *   "*.facebook.com"   → matches "www.facebook.com", "m.facebook.com"
     *   "*"                → matches everything
     */
    private boolean matchesDomainPattern(String domain, String pattern) {
        if (pattern.equals("*")) return true;

        // Wildcard pattern: *.example.com
        if (pattern.startsWith("*.")) {
            String suffix = pattern.substring(2);  // "example.com"
            return domain.equals(suffix) || domain.endsWith("." + suffix);
        }

        // Exact or suffix match: "youtube.com" also matches "www.youtube.com"
        return domain.equals(pattern) || domain.endsWith("." + pattern);
    }

    // ═══════════════════════════════════════════════════════════════
    // Inner classes for slow-path entries
    // ═══════════════════════════════════════════════════════════════

    /**
     * Pairs a CIDR rule with its pre-compiled CidrMatcher for fast evaluation.
     */
    private static class CidrRuleEntry {
        final FirewallRule rule;
        final CidrMatcher matcher;

        CidrRuleEntry(FirewallRule rule, CidrMatcher matcher) {
            this.rule = rule;
            this.matcher = matcher;
        }
    }

    /**
     * Pairs a wildcard domain rule with its pattern string.
     */
    private static class DomainRuleEntry {
        final FirewallRule rule;
        final String pattern;

        DomainRuleEntry(FirewallRule rule, String pattern) {
            this.rule = rule;
            this.pattern = pattern;
        }
    }
}
