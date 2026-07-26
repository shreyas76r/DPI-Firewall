package com.bunde.stats;

import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Thread-safe statistics engine using atomic counters.
 * 
 * WHY ATOMIC COUNTERS?
 * --------------------
 * Multiple packet worker threads update stats concurrently.
 * Using synchronized/locks would create contention and slow
 * packet processing. AtomicLong uses CPU CAS (Compare-And-Swap)
 * instructions — lock-free, wait-free, and very fast.
 * 
 * The counters are read by:
 *   - The REST API (/api/stats endpoint)
 *   - The WebSocket stats broadcaster (every second)
 *   - The console status logger (every 30 seconds)
 */
public class StatisticsEngine {

    // --- Packet counters ---
    private final AtomicLong totalPackets = new AtomicLong(0);
    private final AtomicLong totalBlocked = new AtomicLong(0);
    private final AtomicLong totalAllowed = new AtomicLong(0);
    private final AtomicLong totalBytes = new AtomicLong(0);

    // --- Protocol counters ---
    private final AtomicLong tcpPackets = new AtomicLong(0);
    private final AtomicLong udpPackets = new AtomicLong(0);
    private final AtomicLong icmpPackets = new AtomicLong(0);
    private final AtomicLong otherPackets = new AtomicLong(0);

    // --- Rate calculation ---
    private volatile long lastRateCheckTime = System.nanoTime();
    private volatile long lastRateCheckPackets = 0;
    private volatile long lastRateCheckBytes = 0;
    private volatile double packetsPerSecond = 0.0;
    private volatile double bytesPerSecond = 0.0;

    // --- Connection counter ---
    private final AtomicLong activeConnections = new AtomicLong(0);

    // --- App Classification counters ---
    private final ConcurrentHashMap<String, AtomicLong> appCounters = new ConcurrentHashMap<>();

    /**
     * Record a processed packet.
     * Called by PacketWorker after DPI + rule evaluation.
     * 
     * @param bytes   Size of the packet in bytes
     * @param allowed true if the packet was allowed, false if blocked
     */
    public void recordPacket(int bytes, boolean allowed) {
        totalPackets.incrementAndGet();
        totalBytes.addAndGet(bytes);
        if (allowed) {
            totalAllowed.incrementAndGet();
        } else {
            totalBlocked.incrementAndGet();
        }
    }

    // Protocol recording methods (called by PacketWorker)
    public void recordTcp() { tcpPackets.incrementAndGet(); }
    public void recordUdp() { udpPackets.incrementAndGet(); }
    public void recordIcmp() { icmpPackets.incrementAndGet(); }
    public void recordOther() { otherPackets.incrementAndGet(); }

    public void recordApp(String appName) {
        appCounters.computeIfAbsent(appName, k -> new AtomicLong(0)).incrementAndGet();
    }

    // Connection tracking
    public void connectionOpened() { activeConnections.incrementAndGet(); }
    public void connectionClosed() { activeConnections.decrementAndGet(); }

    /**
     * Calculate packets/sec and bytes/sec.
     * Called periodically (every second) by the stats broadcaster.
     */
    public void updateRates() {
        long now = System.nanoTime();
        long currentPackets = totalPackets.get();
        long currentBytes = totalBytes.get();

        double elapsedSeconds = (now - lastRateCheckTime) / 1_000_000_000.0;
        if (elapsedSeconds > 0) {
            packetsPerSecond = (currentPackets - lastRateCheckPackets) / elapsedSeconds;
            bytesPerSecond = (currentBytes - lastRateCheckBytes) / elapsedSeconds;
        }

        lastRateCheckTime = now;
        lastRateCheckPackets = currentPackets;
        lastRateCheckBytes = currentBytes;
    }

    // --- Getters ---
    public long getTotalPackets() { return totalPackets.get(); }
    public long getTotalBlocked() { return totalBlocked.get(); }
    public long getTotalAllowed() { return totalAllowed.get(); }
    public long getTotalBytes() { return totalBytes.get(); }
    public double getPacketsPerSecond() { return Math.round(packetsPerSecond * 10.0) / 10.0; }
    public double getBytesPerSecond() { return Math.round(bytesPerSecond * 10.0) / 10.0; }
    public long getActiveConnections() { return activeConnections.get(); }
    public long getTcpPackets() { return tcpPackets.get(); }
    public long getUdpPackets() { return udpPackets.get(); }
    public long getIcmpPackets() { return icmpPackets.get(); }
    public long getOtherPackets() { return otherPackets.get(); }

    /** Get top N applications by packet count */
    public java.util.List<java.util.Map<String, Object>> getTopApps(int limit) {
        return appCounters.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue().get(), a.getValue().get()))
                .limit(limit)
                .map(e -> java.util.Map.of("app", (Object) e.getKey(), "count", (Object) e.getValue().get()))
                .toList();
    }
}
