package com.bunde.api.routes;

import com.bunde.database.LogRepository;
import com.bunde.stats.StatisticsEngine;
import io.javalin.http.Context;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * REST API routes for statistics.
 * 
 * Endpoints:
 *   GET /api/stats             -> Live statistics snapshot
 *   GET /api/stats/top-domains -> Top blocked domains
 *   GET /api/stats/top-ips     -> Top blocked IPs
 */
public class StatsRoutes {

    private final StatisticsEngine statsEngine;
    private final LogRepository logRepository;

    public StatsRoutes(StatisticsEngine statsEngine, LogRepository logRepository) {
        this.statsEngine = statsEngine;
        this.logRepository = logRepository;
    }

    /**
     * GET /api/stats
     * Returns a live statistics snapshot.
     */
    public void getStats(Context ctx) {
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("totalPackets", statsEngine.getTotalPackets());
        stats.put("totalBlocked", statsEngine.getTotalBlocked());
        stats.put("totalAllowed", statsEngine.getTotalAllowed());
        stats.put("packetsPerSecond", statsEngine.getPacketsPerSecond());
        stats.put("bytesPerSecond", statsEngine.getBytesPerSecond());
        stats.put("activeConnections", statsEngine.getActiveConnections());
        stats.put("tcpPackets", statsEngine.getTcpPackets());
        stats.put("udpPackets", statsEngine.getUdpPackets());
        stats.put("icmpPackets", statsEngine.getIcmpPackets());
        stats.put("otherPackets", statsEngine.getOtherPackets());
        ctx.json(stats);
    }

    /**
     * GET /api/stats/top-domains?limit=10
     */
    public void getTopDomains(Context ctx) {
        int limit = ctx.queryParamAsClass("limit", Integer.class).getOrDefault(10);
        ctx.json(logRepository.getTopBlockedDomains(limit));
    }

    /**
     * GET /api/stats/top-ips?limit=10
     */
    public void getTopIPs(Context ctx) {
        int limit = ctx.queryParamAsClass("limit", Integer.class).getOrDefault(10);
        ctx.json(logRepository.getTopBlockedIPs(limit));
    }

    /**
     * GET /api/stats/top-apps?limit=10
     */
    public void getTopApps(Context ctx) {
        int limit = ctx.queryParamAsClass("limit", Integer.class).getOrDefault(10);
        ctx.json(statsEngine.getTopApps(limit));
    }
}
