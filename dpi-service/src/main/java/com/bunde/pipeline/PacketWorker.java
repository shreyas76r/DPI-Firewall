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

    /** Diagnostic counter: total packets seen by this worker */
    private volatile long diagPacketCount = 0;
    private volatile long diagSniFound = 0;
    private volatile long diagTcpCount = 0;
    private volatile long diagUdpCount = 0;
    private volatile long diagTcp443Early = 0;
    private volatile long diagUdp443Early = 0;
    private volatile long diagQuicDropped = 0;
    private volatile long diagParseNull = 0;
    private volatile long diagLoopback = 0;
    private volatile long diagSniReassembled = 0;
    private volatile long diagDnsLearned = 0;
    private volatile long diagIpMapped = 0;
    private volatile long lastDiagLog = System.currentTimeMillis();

    public PacketWorker(RuleEngine ruleEngine,
                        StatisticsEngine statsEngine,
                        PacketLogger packetLogger,
                        LiveFeedHandler liveFeedHandler) {
        this.ruleEngine = ruleEngine;
        this.statsEngine = statsEngine;
        this.packetLogger = packetLogger;
        this.liveFeedHandler = liveFeedHandler;
        // Each worker has its own ConnectionTracker to avoid lock contention
        this.connectionTracker = new ConnectionTracker(0, 10000);
    }

    public void resetConnectionTracker() {
        if (connectionTracker != null) {
            connectionTracker.clear();
        }
    }

    public PacketAction processPacket(byte[] data, int length, PacketDirection direction) {
        diagPacketCount++;

        // Periodic diagnostic log every 10 seconds
        long now = System.currentTimeMillis();
        if (now - lastDiagLog > 10_000) {
            log.info("[DIAG] total={}, parseNull={}, loopback={}, tcp={}, udp={}, tcp443={}, udp443={}, "
                   + "quicDrop={}, sniFound={} (reassembled={}), dnsLearned={}, ipMapped={}",
                diagPacketCount, diagParseNull, diagLoopback, diagTcpCount, diagUdpCount,
                diagTcp443Early, diagUdp443Early, diagQuicDropped, diagSniFound,
                diagSniReassembled, diagDnsLearned, diagIpMapped);
            lastDiagLog = now;
        }

        // --- Stage 1: PARSE ---
        ParsedPacket packet = PacketParser.parse(data, length);
        if (packet == null) {
            diagParseNull++;
            statsEngine.recordPacket(length, true);
            return PacketAction.FORWARD;
        }
        packet.setDirection(direction);

        // Track protocol distribution right after parse
        if (packet.hasTcp()) {
            diagTcpCount++;
            if (packet.getDstPort() == 443 || packet.getSrcPort() == 443) {
                diagTcp443Early++;
            }
        }
        if (packet.hasUdp()) {
            diagUdpCount++;
            if (packet.getDstPort() == 443 || packet.getSrcPort() == 443) {
                diagUdp443Early++;
            }
        }

        // Forward loopback traffic (127.x.x.x / ::1) immediately to avoid breaking local services
        String srcIp = packet.getSrcIp();
        String dstIp = packet.getDstIp();
        if ((srcIp != null && (srcIp.startsWith("127.") || srcIp.equals("::1"))) ||
            (dstIp != null && (dstIp.startsWith("127.") || dstIp.equals("::1")))) {
            diagLoopback++;
            statsEngine.recordPacket(length, true);
            return PacketAction.FORWARD;
        }

        // --- Stage 2: QUIC BLOCKING ---
        // Block QUIC (UDP 443) to force browser fallback to TCP TLS where SNI can be inspected
        if (packet.hasUdp() && (packet.getDstPort() == 443 || packet.getSrcPort() == 443)) {
            diagQuicDropped++;
            statsEngine.recordPacket(length, false);
            return PacketAction.DROP;
        }

        // --- Stage 3: CONNECTION TRACKING ---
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

        // If connection is already BLOCKED, drop immediately (Fast Path)
        if (conn.getState() == ConnectionState.BLOCKED) {
            statsEngine.recordPacket(length, false);
            return PacketAction.DROP;
        }

        // --- Stage 4: DPI (Deep Packet Inspection) ---
        // Only extract domain if not yet known for this connection
        String domain = conn.getDomain();
        AppType appType = conn.getAppType();

        if (domain == null || domain.isEmpty()) {
            domain = extractDomain(packet, conn);

            if (domain == null || domain.isEmpty()) {
                // No domain in this packet. Fall back to what earlier DNS answers and
                // TLS handshakes taught us about these addresses. This is what catches
                // Encrypted Client Hello, resumed sessions and pooled HTTP/2 connections,
                // none of which repeat the hostname on the wire.
                String mapped = DomainIpMapper.getDomain(packet.getDstIp());
                if (mapped == null) mapped = DomainIpMapper.getDomain(packet.getSrcIp());
                if (mapped != null) {
                    domain = mapped;
                    diagIpMapped++;
                }
            }

            if (domain != null && !domain.isEmpty()) {
                appType = AppClassifier.classify(domain);
                connectionTracker.classifyConnection(conn, appType, domain);
                if (appType != AppType.UNKNOWN) {
                    statsEngine.recordApp(appType.name());
                }
            }
        }

        // --- Stage 5: EVALUATE against rules ---
        // Evaluate every packet, with or without a domain. Rules on IP, CIDR, port and
        // protocol match on header fields alone, so gating this on a successful domain
        // extraction would leave those rule types permanently unenforced.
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
            log.info("[FIREWALL BLOCK] {}:{} -> {}:{} domain={} rule={}",
                packet.getSrcIp(), packet.getSrcPort(),
                packet.getDstIp(), packet.getDstPort(),
                domain != null ? domain : "-",
                result.getMatchedRule() != null ? result.getMatchedRule().getName() : "Rule");
            if (conn.getState() != ConnectionState.BLOCKED) {
                connectionTracker.blockConnection(conn);
            }

            // Ask the capture layer to reset the connection, but only once per flow:
            // a blocked connection retransmits several times and one reset is enough.
            if (packet.hasTcp() && conn.claimReset()) {
                verdict = PacketAction.DROP_RESET;
            }
        }

        // --- Stage 6: UPDATE STATS ---
        statsEngine.recordPacket(length, !blocked);
        if (packet.getProtocol() == 6) statsEngine.recordTcp();
        else if (packet.getProtocol() == 17) statsEngine.recordUdp();
        else if (packet.getProtocol() == 1) statsEngine.recordIcmp();
        else statsEngine.recordOther();

        // --- Stage 7: LOG (async) ---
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

        // --- Stage 8: NOTIFY dashboard ---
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
    private String extractDomain(ParsedPacket packet, Connection conn) {
        byte[] rawData = packet.getRawData();
        int payloadOffset = packet.getPayloadOffset();
        int payloadLength = packet.getPayloadLength();

        if (rawData == null || payloadLength <= 0) {
            return null;
        }

        // --- TLS SNI, reassembled across TCP segments when needed ---
        if (packet.hasTcp()) {
            String sni = extractSni(packet, conn, rawData, payloadOffset, payloadLength);
            if (sni != null) {
                // The peer of a TLS handshake is the real content server, so it is safe
                // to remember that this address serves this hostname.
                String serverIp = packet.getDirection() == PacketDirection.OUTBOUND
                    ? packet.getDstIp() : packet.getSrcIp();
                DomainIpMapper.bind(serverIp, sni);
                log.info("Extracted TLS SNI: {} (server={})", sni, serverIp);
                return sni;
            }
        }

        // --- DNS (port 53) ---
        if (packet.hasUdp() && (packet.getSrcPort() == 53 || packet.getDstPort() == 53)) {
            // Responses tell us which addresses a hostname resolves to. Bind those, NOT
            // the resolver's own address - binding the resolver would tar every later
            // DNS lookup with whichever hostname happened to be asked for first.
            Optional<DnsExtractor.DnsAnswer> answer =
                DnsExtractor.extractResponse(rawData, payloadOffset, payloadLength);
            if (answer.isPresent()) {
                for (String ip : answer.get().getAddresses()) {
                    DomainIpMapper.bind(ip, answer.get().getDomain());
                }
                diagDnsLearned++;
                return answer.get().getDomain();
            }

            Optional<String> dns = DnsExtractor.extractQuery(rawData, payloadOffset, payloadLength);
            if (dns.isPresent()) {
                return dns.get();
            }
        }

        // --- HTTP Host header (plaintext HTTP) ---
        if (packet.hasTcp() && (packet.getDstPort() == 80 || packet.getSrcPort() == 80)) {
            Optional<String> host = HttpHostExtractor.extract(rawData, payloadOffset, payloadLength);
            if (host.isPresent()) {
                if (packet.getDirection() == PacketDirection.OUTBOUND) {
                    DomainIpMapper.bind(packet.getDstIp(), host.get());
                }
                return host.get();
            }
        }

        return null;
    }

    /**
     * Pull the SNI out of a TLS Client Hello, reassembling it if the browser split it
     * across several TCP segments.
     *
     * Chrome and Edge now offer a post-quantum key share by default, which pushes the
     * Client Hello past 1460 bytes. The hostname frequently lands in the second segment,
     * and that segment carries no TLS record header of its own - parsed alone it looks
     * like meaningless bytes. Inspecting segments in isolation therefore misses the SNI
     * for most large sites, and a firewall that never learns the hostname never blocks it.
     */
    private String extractSni(ParsedPacket packet, Connection conn,
                              byte[] rawData, int payloadOffset, int payloadLength) {

        // Fast path: the whole Client Hello arrived in one segment
        Optional<String> direct = SniExtractor.extract(rawData, payloadOffset, payloadLength);
        if (direct.isPresent()) {
            conn.finishHandshake();
            diagSniFound++;
            return direct.get();
        }

        // Only the client sends a Client Hello. Feeding server bytes into the same
        // buffer would interleave two streams and corrupt the reassembly.
        if (packet.getDirection() != PacketDirection.OUTBOUND) return null;
        if (conn.isHandshakeComplete()) return null;

        byte[] buffered = conn.appendHandshakeBytes(
            rawData, payloadOffset, payloadLength, packet.getSeqNumber());
        if (buffered == null) return null;

        Optional<String> sni = SniExtractor.extract(buffered, 0, conn.getHandshakeLength());
        if (sni.isPresent()) {
            conn.finishHandshake();
            diagSniFound++;
            diagSniReassembled++;
            return sni.get();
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
