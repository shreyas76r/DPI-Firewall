package com.bunde.engine;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tracks active network connections (flows) for stateful packet inspection.
 * 
 * WHY CONNECTION TRACKING:
 * ────────────────────────
 * Without connection tracking, we would inspect every single packet independently.
 * This is wasteful because:
 * 
 *   1. Once we've identified a flow (e.g., by extracting SNI from the TLS Client Hello),
 *      we don't need to inspect every subsequent packet — we already know it's "YouTube".
 *      This is called "fast-path" or "flow cache" — subsequent packets skip DPI entirely.
 * 
 *   2. If we decide to block a connection, we need to remember that decision for ALL
 *      packets in that flow, not just the current one.
 * 
 *   3. Statistics are per-connection (bytes transferred, duration, etc.), not per-packet.
 * 
 * HOW IT WORKS:
 * ─────────────
 * Every packet is identified by its Five-Tuple (srcIP, dstIP, srcPort, dstPort, protocol).
 * The tracker maintains a hash map: FiveTuple → Connection.
 * 
 *   New packet arrives → compute FiveTuple → lookup in map:
 *     - Found:    Update existing connection stats, return cached verdict
 *     - Not found: Create new connection, perform full DPI, cache the result
 * 
 * CONNECTION LIFECYCLE:
 * ────────────────────
 *   NEW → ESTABLISHED → CLASSIFIED → CLOSED
 *    │                      │
 *    └── (if rule matches) ─┘→ BLOCKED
 * 
 * MEMORY MANAGEMENT:
 * ──────────────────
 * To prevent unbounded memory growth, stale connections (no packets seen
 * for 5+ minutes) are periodically cleaned up. A maximum connection limit
 * (default: 100,000) is enforced via LRU eviction.
 * 
 * THREAD SAFETY:
 * ──────────────
 * Each PacketWorker thread has its own ConnectionTracker instance.
 * The PacketDispatcher uses consistent hashing to ensure all packets
 * from the same flow always go to the same worker. This means no
 * cross-thread locking is needed!
 * 
 * Ported from the C++ DPI::ConnectionTracker class.
 */
public class ConnectionTracker {

    private static final Logger log = LoggerFactory.getLogger(ConnectionTracker.class);

    /** Identifier for this tracker (corresponds to the worker thread ID) */
    private final int trackerId;

    /** Maximum number of connections to track before evicting old ones */
    private final int maxConnections;

    /**
     * The connection table: maps a FiveTuple to its Connection object.
     * 
     * We use ConcurrentHashMap for safety, even though each tracker is
     * typically accessed by a single thread. This protects against
     * occasional cross-thread access for statistics gathering.
     */
    private final ConcurrentHashMap<FiveTuple, Connection> connections = new ConcurrentHashMap<>();

    // ─── Lifetime statistics ───
    private long totalConnectionsSeen = 0;
    private long classifiedCount = 0;
    private long blockedCount = 0;

    /**
     * Create a new ConnectionTracker.
     * 
     * @param trackerId       Unique ID for this tracker (usually the worker thread index)
     * @param maxConnections  Maximum connections before LRU eviction kicks in
     */
    public ConnectionTracker(int trackerId, int maxConnections) {
        this.trackerId = trackerId;
        this.maxConnections = maxConnections;
    }

    /**
     * Create with default max connections (100,000).
     */
    public ConnectionTracker(int trackerId) {
        this(trackerId, 100_000);
    }

    /**
     * Get an existing connection or create a new one for the given flow.
     * 
     * This is the primary method called by the PacketWorker for every packet:
     *   1. Compute the FiveTuple from the packet
     *   2. Look up the connection → if found, return it (fast path!)
     *   3. If not found, create a new Connection → perform DPI on it
     * 
     * @param tuple The five-tuple identifying the flow
     * @return The Connection object (existing or newly created)
     */
    public Connection getOrCreate(FiveTuple tuple) {
        // ─── Fast path: connection already exists ───
        Connection existing = connections.get(tuple);
        if (existing != null) {
            return existing;
        }

        // ─── Also check the reverse direction ───
        // A TCP connection has two directions:
        //   Client → Server (srcIP:srcPort → dstIP:dstPort)
        //   Server → Client (dstIP:dstPort → srcIP:srcPort)
        // Both should map to the same Connection object.
        FiveTuple reverse = tuple.reverse();
        existing = connections.get(reverse);
        if (existing != null) {
            // Store a reference from this direction too for future fast lookups
            Connection raced = connections.putIfAbsent(tuple, existing);
            return raced != null ? raced : existing;
        }

        // ─── Create a new connection ───
        // Check if we've hit the connection limit and need to evict
        if (connections.size() >= maxConnections) {
            evictStalest();
        }

        // putIfAbsent, not put: two capture threads can race on the first packets of a
        // flow, and the loser must not hand back a Connection that has been orphaned —
        // otherwise a BLOCKED verdict recorded on it is silently lost.
        Connection newConn = new Connection(tuple);
        Connection raced = connections.putIfAbsent(tuple, newConn);
        if (raced != null) {
            return raced;
        }
        totalConnectionsSeen++;

        log.trace("New connection [tracker-{}]: {}", trackerId, tuple);
        return newConn;
    }

    /**
     * Get an existing connection without creating a new one.
     * 
     * @param tuple The five-tuple to look up
     * @return The Connection if found, or null
     */
    public Connection get(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) return conn;

        // Check reverse direction
        return connections.get(tuple.reverse());
    }

    /**
     * Mark a connection as classified (app type identified).
     * Called after successful DPI (SNI extraction, HTTP Host detection, etc.)
     */
    public void classifyConnection(Connection conn, AppType appType, String domain) {
        conn.setAppType(appType);
        conn.setDomain(domain);
        conn.setState(ConnectionState.CLASSIFIED);
        classifiedCount++;
        log.debug("Classified [tracker-{}]: {} → {} ({})", trackerId, conn.getTuple(), appType, domain);
    }

    /**
     * Mark a connection as blocked.
     * All future packets in this flow will be dropped immediately
     * without needing to re-evaluate rules.
     */
    public void blockConnection(Connection conn) {
        conn.setState(ConnectionState.BLOCKED);
        conn.setAction(PacketAction.DROP);
        blockedCount++;
        log.debug("Blocked [tracker-{}]: {}", trackerId, conn.getTuple());
    }

    /**
     * Close a connection (TCP FIN/RST seen, or manual cleanup).
     */
    public void closeConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) {
            conn.setState(ConnectionState.CLOSED);
        }
    }

    /**
     * Remove connections that haven't seen any packets for the given timeout period.
     * Called periodically to free memory.
     * 
     * Default timeout: 300 seconds (5 minutes).
     * 
     * @param timeoutSeconds Seconds of inactivity before a connection is considered stale
     * @return Number of connections removed
     */
    public int cleanupStale(long timeoutSeconds) {
        int removed = 0;
        Iterator<Map.Entry<FiveTuple, Connection>> it = connections.entrySet().iterator();

        while (it.hasNext()) {
            Connection conn = it.next().getValue();
            if (conn.isStale(timeoutSeconds)) {
                it.remove();
                removed++;
            }
        }

        if (removed > 0) {
            log.debug("Cleaned up {} stale connections [tracker-{}]", removed, trackerId);
        }
        return removed;
    }

    /**
     * Evict the oldest connections when the table is full.
     * Removes the 10% oldest connections by lastSeen timestamp.
     */
    private void evictStalest() {
        int toRemove = maxConnections / 10;  // Evict 10% to make room
        log.warn("Connection table full [tracker-{}], evicting {} oldest entries", trackerId, toRemove);

        // Find and remove the oldest connections
        connections.entrySet().stream()
            .sorted(Comparator.comparing(e -> e.getValue().getLastSeen()))
            .limit(toRemove)
            .map(Map.Entry::getKey)
            .toList()  // Collect to avoid ConcurrentModificationException
            .forEach(connections::remove);
    }

    // =========================================================================
    // Statistics & Reporting
    // =========================================================================

    /** Get the number of currently active (tracked) connections */
    public int getActiveCount() {
        return connections.size();
    }

    /** Get total connections ever seen by this tracker */
    public long getTotalConnectionsSeen() {
        return totalConnectionsSeen;
    }

    /** Get number of connections that were successfully classified */
    public long getClassifiedCount() {
        return classifiedCount;
    }

    /** Get number of connections that were blocked */
    public long getBlockedCount() {
        return blockedCount;
    }

    /** Get the tracker ID (worker thread index) */
    public int getTrackerId() {
        return trackerId;
    }

    /**
     * Get a snapshot of all active connections for reporting.
     * Returns a copy to avoid concurrent modification issues.
     */
    public List<Connection> getAllConnections() {
        return new ArrayList<>(connections.values());
    }

    /**
     * Execute a callback for each active connection.
     * Used for generating statistics reports.
     */
    public void forEach(java.util.function.Consumer<Connection> callback) {
        connections.values().forEach(callback);
    }

    /** Clear all tracked connections (for shutdown or reset) */
    public void clear() {
        connections.clear();
        totalConnectionsSeen = 0;
        classifiedCount = 0;
        blockedCount = 0;
    }
}
