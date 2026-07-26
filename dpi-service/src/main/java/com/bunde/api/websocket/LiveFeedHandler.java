package com.bunde.api.websocket;

import com.google.gson.Gson;
import io.javalin.websocket.WsCloseContext;
import io.javalin.websocket.WsConnectContext;
import io.javalin.websocket.WsContext;
import io.javalin.websocket.WsErrorContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * WebSocket handler for pushing live events to the React dashboard.
 * 
 * Connected clients receive real-time updates:
 *   - STATS_UPDATE:    Live packet counters (every second)
 *   - PACKET_BLOCKED:  When a packet is blocked by a rule
 *   - RULE_CHANGED:    When rules are added/removed/toggled
 *   - STATUS_CHANGE:   When the firewall is started/stopped
 * 
 * HOW IT WORKS:
 * -------------
 * The React dashboard opens a WebSocket to ws://localhost:9876/ws.
 * This handler tracks all connected clients in a thread-safe Set.
 * When the packet pipeline blocks a packet or stats are updated,
 * it broadcasts a JSON message to ALL connected clients.
 * 
 * MESSAGE FORMAT:
 * ---------------
 *   { "type": "STATS_UPDATE", "data": { "totalPackets": 1234, ... } }
 *   { "type": "PACKET_BLOCKED", "data": { "domain": "youtube.com", "rule": "Block YouTube" } }
 */
public class LiveFeedHandler {

    private static final Logger log = LoggerFactory.getLogger(LiveFeedHandler.class);
    private static final Gson gson = new Gson();

    /** All currently connected WebSocket clients */
    private final Set<WsContext> clients = ConcurrentHashMap.newKeySet();

    // --- WebSocket lifecycle callbacks ---

    public void onConnect(WsConnectContext ctx) {
        clients.add(ctx);
        log.info("WebSocket client connected (total: {})", clients.size());
    }

    public void onClose(WsCloseContext ctx) {
        clients.remove(ctx);
        log.info("WebSocket client disconnected (total: {})", clients.size());
    }

    public void onError(WsErrorContext ctx) {
        clients.remove(ctx);
        log.warn("WebSocket error: {}", ctx.error() != null ? ctx.error().getMessage() : "unknown");
    }

    // --- Broadcast methods (called by the pipeline/engine) ---

    /**
     * Broadcast a stats update to all connected clients.
     * Called every second by the StatisticsEngine.
     */
    public void broadcastStats(Map<String, Object> stats) {
        broadcast("STATS_UPDATE", stats);
    }

    /**
     * Broadcast a live packet event (allowed or blocked).
     * Since this can be 10,000+ packets/sec, we throttle it to ~10 per second
     * per client to avoid choking the WebSocket connection and browser rendering.
     */
    private long lastLivePacketSent = 0;
    public void broadcastLivePacket(Map<String, Object> packetInfo) {
        long now = System.currentTimeMillis();
        // Only send max 10 packets per second (100ms interval) to the dashboard stream
        if (now - lastLivePacketSent > 100) {
            broadcast("LIVE_PACKET", packetInfo);
            lastLivePacketSent = now;
        }
    }

    /**
     * Broadcast a blocked packet event to all connected clients.
     * Blocked packets are NOT throttled — we want to see all of them.
     */
    public void broadcastBlockedPacket(Map<String, Object> packetInfo) {
        broadcast("PACKET_BLOCKED", packetInfo);
    }

    /**
     * Broadcast a rule change event (add/remove/toggle).
     */
    public void broadcastRuleChange(String action, Object ruleData) {
        broadcast("RULE_CHANGED", Map.of("action", action, "rule", ruleData));
    }

    /**
     * Broadcast a status change (firewall started/stopped).
     */
    public void broadcastStatusChange(boolean enabled) {
        broadcast("STATUS_CHANGE", Map.of("enabled", enabled));
    }

    /**
     * Send a typed JSON message to all connected clients.
     * 
     * Silently removes disconnected clients (stale sessions).
     * Uses a non-blocking approach — if one client is slow,
     * it doesn't block messages to other clients.
     */
    private void broadcast(String type, Object data) {
        if (clients.isEmpty()) return;

        String json = gson.toJson(Map.of("type", type, "data", data));

        // Iterate and send to each client; remove stale connections
        clients.removeIf(ctx -> {
            try {
                ctx.send(json);
                return false;  // keep this client
            } catch (Exception e) {
                return true;   // remove disconnected client
            }
        });
    }

    /** Get the number of connected WebSocket clients */
    public int getClientCount() {
        return clients.size();
    }
}
