package com.bunde.pipeline;

import com.bunde.api.websocket.LiveFeedHandler;
import com.bunde.capture.PacketDirection;
import com.bunde.dpi.AppClassifier;
import com.bunde.dpi.DnsExtractor;
import com.bunde.dpi.DomainIpMapper;
import com.bunde.dpi.HttpHostExtractor;
import com.bunde.dpi.SniExtractor;
import com.bunde.engine.*;
import com.bunde.logging.PacketLogger;
import com.bunde.parser.PacketParser;
import com.bunde.parser.ParsedPacket;
import com.bunde.stats.StatisticsEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Worker that processes a single packet through the full DPI pipeline.
 * 
 * PROCESSING STAGES:
 *   1. PARSE:    Extract IP headers, transport headers, payload offset
 *   2. DPI:      Extract domain from SNI (TLS), DNS, or HTTP Host header
 *   3. CLASSIFY: Map domain to application type (YouTube, Facebook, etc.)
 *   4. EVALUATE: Match against firewall rules (priority order)
 *   5. VERDICT:  Return ALLOW or BLOCK
 *   6. LOG:      Async-log the result (if configured)
 *   7. NOTIFY:   Push blocked events to WebSocket dashboard
 */
public class PacketWorker {

    private static final Logger log = LoggerFactory.getLogger(PacketWorker.class);

    private final RuleEngine ruleEngine;
    private final StatisticsEngine statsEngine;
    private final PacketLogger packetLogger;
    private final LiveFeedHandler liveFeedHandler;
    private final ConnectionTracker connectionTracker;

    public PacketWorker(RuleEngine ruleEngine,
                        StatisticsEngine statsEngine,
                        PacketLogger packetLogger,
                        LiveFeedHandler liveFeedHandler) {
        this.ruleEngine = ruleEngine;
        this.statsEngine = statsEngine;
        this.packetLogger = packetLogger;
        this.liveFeedHandler = liveFeedHandler;
        // Each worker has its own ConnectionTracker to avoid lock contention
        this.connectionTracker = new ConnectionTracker(10000);
    }

    public void resetConnectionTracker() {
        if (connectionTracker != null) {
            connectionTracker.clear();
        }
        DomainIpMapper.clear();
    }

    public PacketAction processPacket(byte[] data, int length, PacketDirection direction) {
        // --- Stage 1: PARSE ---
        ParsedPacket packet = PacketParser.parse(data, length);
        if (packet == null) {
            statsEngine.recordPacket(length, true);
            return PacketAction.FORWARD;
        }
        packet.setDirection(direction);

        // Forward loopback traffic (127.x.x.x / ::1) immediately to avoid breaking local services
        String srcIp = packet.getSrcIp();
        String dstIp = packet.getDstIp();
        if ((srcIp != null && (srcIp.startsWith("127.") || srcIp.equals("::1"))) ||
            (dstIp != null && (dstIp.startsWith("127.") || dstIp.equals("::1")))) {
            statsEngine.recordPacket(length, true);
            return PacketAction.FORWARD;
        }

        // --- Stage 2: CONNECTION TRACKING (Fast Path) ---
        FiveTuple tuple = FiveTuple.from(packet);
        if (tuple == null) {
            statsEngine.recordPacket(length, true);
            return PacketAction.FORWARD; // ICMP or unknown, just forward
        }

        Connection conn = connectionTracker.getOrCreate(tuple);
        if (conn.getState() == ConnectionState.NEW) {
            statsEngine.connectionOpened();
            conn.setState(ConnectionState.ESTABLISHED);
        }

        // If connection is already blocked, drop immediately (Fast Path)
        if (conn.getState() == ConnectionState.BLOCKED) {
            statsEngine.recordPacket(length, false);
            return PacketAction.DROP;
        }

        String domain = conn.getDomain();
        AppType appType = conn.getAppType();

        // --- Stage 3: DPI (Deep Packet Inspection) ---
        // Block QUIC (UDP 443) to force browser fallback to TCP TLS where SNI can be inspected
        if (packet.hasUdp() && (packet.getDstPort() == 443 || packet.getSrcPort() == 443)) {
            statsEngine.recordPacket(length, false);
            return PacketAction.DROP;
        }

        // If domain not yet known for this connection, inspect packet or check IP mapper
        if (domain == null) {
            domain = extractDomain(packet);
            if (domain != null) {
                if (packet.getDstIp() != null) DomainIpMapper.bind(packet.getDstIp(), domain);
                if (packet.getSrcIp() != null) DomainIpMapper.bind(packet.getSrcIp(), domain);
                appType = AppClassifier.classify(domain);
                connectionTracker.classifyConnection(conn, appType, domain);
                if (appType != AppType.UNKNOWN) {
                    statsEngine.recordApp(appType.name());
                }
            } else {
                // Check if IP is mapped to a previously extracted domain
                String cachedDomain = DomainIpMapper.getDomain(packet.getDstIp());
                if (cachedDomain == null) {
                    cachedDomain = DomainIpMapper.getDomain(packet.getSrcIp());
                }
                if (cachedDomain != null) {
                    domain = cachedDomain;
                    appType = AppClassifier.classify(domain);
                    connectionTracker.classifyConnection(conn, appType, domain);
                }
            }
        }

        // --- Stage 4: EVALUATE against rules ---
        // Always evaluate, but domain is now cached per-connection
        MatchResult result = ruleEngine.evaluate(
            packet.getSrcIp(),
            packet.getDstIp(),
            packet.getSrcPort(),
            packet.getDstPort(),
            packet.getProtocol(),
            domain
        );

        PacketAction verdict = result.getAction();
        boolean blocked = (verdict == PacketAction.DROP);

        if (blocked) {
            log.info("[FIREWALL BLOCK] Dropped packet to domain: {} (IP: {}) - Rule: {}",
                domain != null ? domain : "Unknown",
                packet.getDstIp(),
                result.getMatchedRule() != null ? result.getMatchedRule().getName() : "Rule");
            if (conn.getState() != ConnectionState.BLOCKED) {
                connectionTracker.blockConnection(conn);
            }
        }

        // --- Stage 5: UPDATE STATS ---
        statsEngine.recordPacket(length, !blocked);
        if (packet.getProtocol() == 6) statsEngine.recordTcp();
        else if (packet.getProtocol() == 17) statsEngine.recordUdp();
        else if (packet.getProtocol() == 1) statsEngine.recordIcmp();
        else statsEngine.recordOther();

        // --- Stage 6: LOG (async) ---
        if (blocked || packetLogger.shouldLogAllowed()) {
            packetLogger.log(
                Instant.now().toString(),
                direction.name(),
                packet.getSrcIp(),
                packet.getDstIp(),
                packet.hasTcp() || packet.hasUdp() ? packet.getSrcPort() : null,
                packet.hasTcp() || packet.hasUdp() ? packet.getDstPort() : null,
                protocolName(packet.getProtocol()),
                domain,
                blocked ? "BLOCKED" : "ALLOWED",
                result.getMatchedRule() != null ? result.getMatchedRule().getId() : null,
                result.getMatchedRule() != null ? result.getMatchedRule().getName() : null,
                result.wasMatched() ? "Matched rule: " + result.getMatchedRule().getName() : null,
                length
            );
        }

        // --- Stage 7: NOTIFY dashboard ---
        if (liveFeedHandler != null) {
            Map<String, Object> event = new LinkedHashMap<>();
            event.put("timestamp", Instant.now().toString());
            event.put("srcIp", packet.getSrcIp());
            event.put("dstIp", packet.getDstIp());
            event.put("srcPort", packet.getSrcPort());
            event.put("dstPort", packet.getDstPort());
            event.put("protocol", protocolName(packet.getProtocol()));
            event.put("domain", domain);
            event.put("ruleName", result.getMatchedRule() != null ? result.getMatchedRule().getName() : "Unknown");
            event.put("direction", direction.name());
            event.put("action", blocked ? "BLOCKED" : "ALLOWED");
            event.put("size", length);
            
            // Broadcast live stream (throttled to 10/sec)
            liveFeedHandler.broadcastLivePacket(event);
            
            // Broadcast blocked packets (unthrottled)
            if (blocked) {
                liveFeedHandler.broadcastBlockedPacket(event);
            }
        }

        return verdict;
    }

    /**
     * Try to extract a domain name from the packet using DPI.
     * 
     * Extraction priority:
     *   1. TLS SNI (HTTPS) - most common, works for all encrypted traffic
     *   2. DNS query - catches all DNS lookups
     *   3. HTTP Host header - for unencrypted HTTP (rare nowadays)
     * 
     * The DPI extractors work on rawData starting at payloadOffset.
     */
    private String extractDomain(ParsedPacket packet) {
        byte[] rawData = packet.getRawData();
        int payloadOffset = packet.getPayloadOffset();
        int payloadLength = packet.getPayloadLength();

        if (rawData == null || payloadLength <= 0) {
            return null;
        }

        // Try TLS SNI (any TCP payload containing TLS Client Hello)
        if (packet.hasTcp()) {
            Optional<String> sni = SniExtractor.extract(rawData, payloadOffset, payloadLength);
            if (sni.isPresent()) return sni.get();
        }

        // Try DNS (port 53)
        if (packet.hasUdp() && (packet.getSrcPort() == 53 || packet.getDstPort() == 53)) {
            Optional<String> dns = DnsExtractor.extractQuery(rawData, payloadOffset, payloadLength);
            if (dns.isPresent()) return dns.get();
        }

        // Try HTTP Host header (port 80)
        if (packet.hasTcp() && packet.getDstPort() == 80) {
            Optional<String> host = HttpHostExtractor.extract(rawData, payloadOffset, payloadLength);
            if (host.isPresent()) return host.get();
        }

        return null;
    }

    /** Convert protocol number to name */
    private String protocolName(int protocol) {
        return switch (protocol) {
            case 1 -> "ICMP";
            case 6 -> "TCP";
            case 17 -> "UDP";
            default -> "OTHER(" + protocol + ")";
        };
    }
}
