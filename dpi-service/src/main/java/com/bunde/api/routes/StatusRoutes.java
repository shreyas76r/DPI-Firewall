package com.bunde.api.routes;

import com.bunde.stats.StatisticsEngine;
import com.google.gson.Gson;
import io.javalin.http.Context;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.management.ManagementFactory;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * REST API routes for firewall status and control.
 * 
 * Endpoints:
 *   GET  /api/status          → Current firewall status
 *   POST /api/firewall/start  → Start packet capture
 *   POST /api/firewall/stop   → Stop packet capture
 */
public class StatusRoutes {

    private static final Logger log = LoggerFactory.getLogger(StatusRoutes.class);
    private static final Gson gson = new Gson();

    private final StatisticsEngine statsEngine;

    // Firewall state (controlled by start/stop API)
    private volatile boolean firewallEnabled = true;

    public StatusRoutes(StatisticsEngine statsEngine) {
        this.statsEngine = statsEngine;
    }

    /**
     * GET /api/status
     * 
     * Returns the current firewall status including:
     *   - Whether the firewall is enabled
     *   - Uptime in human-readable format
     *   - Live counters (packets captured, blocked, forwarded)
     *   - System info (memory, threads)
     */
    public void getStatus(Context ctx) {
        Map<String, Object> status = new LinkedHashMap<>();

        // Firewall state
        status.put("enabled", firewallEnabled);
        status.put("version", "1.0.0");

        // Uptime
        long uptimeMs = ManagementFactory.getRuntimeMXBean().getUptime();
        Duration uptime = Duration.ofMillis(uptimeMs);
        status.put("uptimeMs", uptimeMs);
        status.put("uptime", formatDuration(uptime));

        // Live statistics
        if (statsEngine != null) {
            status.put("totalPackets", statsEngine.getTotalPackets());
            status.put("totalBlocked", statsEngine.getTotalBlocked());
            status.put("totalAllowed", statsEngine.getTotalAllowed());
            status.put("packetsPerSecond", statsEngine.getPacketsPerSecond());
            status.put("bytesPerSecond", statsEngine.getBytesPerSecond());
            status.put("activeConnections", statsEngine.getActiveConnections());
        }

        // System info
        Runtime runtime = Runtime.getRuntime();
        Map<String, Object> system = new LinkedHashMap<>();
        system.put("usedMemoryMB", (runtime.totalMemory() - runtime.freeMemory()) / (1024 * 1024));
        system.put("totalMemoryMB", runtime.totalMemory() / (1024 * 1024));
        system.put("maxMemoryMB", runtime.maxMemory() / (1024 * 1024));
        system.put("availableProcessors", runtime.availableProcessors());
        system.put("activeThreads", Thread.activeCount());
        status.put("system", system);

        ctx.json(status);
    }

    /**
     * POST /api/firewall/start
     * Start the packet capture engine.
     */
    public void startFirewall(Context ctx) {
        firewallEnabled = true;
        log.info("Firewall enabled via API");
        ctx.json(Map.of("status", "started", "message", "Firewall packet capture started"));
    }

    /**
     * POST /api/firewall/stop
     * Stop the packet capture engine.
     */
    public void stopFirewall(Context ctx) {
        firewallEnabled = false;
        log.info("Firewall disabled via API");
        ctx.json(Map.of("status", "stopped", "message", "Firewall packet capture stopped"));
    }

    /**
     * Check if the firewall is enabled (used by the pipeline).
     */
    public boolean isFirewallEnabled() {
        return firewallEnabled;
    }

    /**
     * Format a Duration into human-readable string like "2h 15m 30s"
     */
    private String formatDuration(Duration duration) {
        long days = duration.toDays();
        long hours = duration.toHours() % 24;
        long minutes = duration.toMinutes() % 60;
        long seconds = duration.getSeconds() % 60;

        StringBuilder sb = new StringBuilder();
        if (days > 0) sb.append(days).append("d ");
        if (hours > 0) sb.append(hours).append("h ");
        if (minutes > 0) sb.append(minutes).append("m ");
        sb.append(seconds).append("s");
        return sb.toString().trim();
    }
}
