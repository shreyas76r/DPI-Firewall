package com.bunde.engine;

import java.time.Instant;

/**
 * Represents a tracked network connection (flow).
 * 
 * Each unique 5-tuple maps to one Connection object, which tracks:
 * - Connection state (NEW → ESTABLISHED → CLASSIFIED → CLOSED)
 * - Application classification (detected via SNI/DNS/HTTP inspection)
 * - Traffic statistics (packet and byte counts)
 * - TCP handshake state
 * - The firewall verdict (FORWARD or DROP)
 * 
 * Ported from the C++ DPI::Connection struct.
 */
public class Connection {

    private final FiveTuple tuple;
    private volatile ConnectionState state = ConnectionState.NEW;
    private volatile AppType appType = AppType.UNKNOWN;
    private volatile String domain = "";       // SNI or HTTP Host or DNS query
    private volatile PacketAction action = PacketAction.FORWARD;

    // Traffic statistics
    private long packetsIn = 0;
    private long packetsOut = 0;
    private long bytesIn = 0;
    private long bytesOut = 0;

    // Timestamps
    private final Instant firstSeen;
    private volatile Instant lastSeen;

    // TCP state tracking
    private boolean synSeen = false;
    private boolean synAckSeen = false;
    private boolean finSeen = false;
    private boolean rstSeen = false;

    public Connection(FiveTuple tuple) {
        this.tuple = tuple;
        this.firstSeen = Instant.now();
        this.lastSeen = this.firstSeen;
    }

    // === State Management ===

    public FiveTuple getTuple() { return tuple; }
    public ConnectionState getState() { return state; }
    public void setState(ConnectionState state) { this.state = state; }

    public AppType getAppType() { return appType; }
    public void setAppType(AppType appType) { this.appType = appType; }

    public String getDomain() { return domain; }
    public void setDomain(String domain) { this.domain = domain; }

    public PacketAction getAction() { return action; }
    public void setAction(PacketAction action) { this.action = action; }

    // === Traffic Statistics ===

    /**
     * Update statistics with a new packet.
     * Called from a single worker thread (no synchronization needed).
     */
    public void updateStats(int packetSize, boolean isOutbound) {
        if (isOutbound) {
            packetsOut++;
            bytesOut += packetSize;
        } else {
            packetsIn++;
            bytesIn += packetSize;
        }
        lastSeen = Instant.now();
    }

    public long getPacketsIn() { return packetsIn; }
    public long getPacketsOut() { return packetsOut; }
    public long getTotalPackets() { return packetsIn + packetsOut; }
    public long getBytesIn() { return bytesIn; }
    public long getBytesOut() { return bytesOut; }
    public long getTotalBytes() { return bytesIn + bytesOut; }

    // === Timestamps ===

    public Instant getFirstSeen() { return firstSeen; }
    public Instant getLastSeen() { return lastSeen; }

    /**
     * Check if this connection has been idle longer than the given seconds.
     */
    public boolean isStale(long timeoutSeconds) {
        return Instant.now().getEpochSecond() - lastSeen.getEpochSecond() > timeoutSeconds;
    }

    // === TCP State ===

    public boolean isSynSeen() { return synSeen; }
    public void setSynSeen(boolean synSeen) { this.synSeen = synSeen; }

    public boolean isSynAckSeen() { return synAckSeen; }
    public void setSynAckSeen(boolean synAckSeen) { this.synAckSeen = synAckSeen; }

    public boolean isFinSeen() { return finSeen; }
    public void setFinSeen(boolean finSeen) { this.finSeen = finSeen; }

    public boolean isRstSeen() { return rstSeen; }
    public void setRstSeen(boolean rstSeen) { this.rstSeen = rstSeen; }

    /**
     * Update TCP connection state based on TCP flags.
     * Ported from C++ FastPathProcessor::updateTCPState.
     */
    public void updateTcpState(int tcpFlags) {
        if ((tcpFlags & TcpFlags.RST) != 0) {
            rstSeen = true;
            state = ConnectionState.CLOSED;
            return;
        }

        if ((tcpFlags & TcpFlags.SYN) != 0 && (tcpFlags & TcpFlags.ACK) == 0) {
            synSeen = true;
        } else if ((tcpFlags & TcpFlags.SYN) != 0 && (tcpFlags & TcpFlags.ACK) != 0) {
            synAckSeen = true;
            if (synSeen) {
                state = ConnectionState.ESTABLISHED;
            }
        } else if ((tcpFlags & TcpFlags.FIN) != 0) {
            finSeen = true;
            state = ConnectionState.CLOSED;
        }
    }

    @Override
    public String toString() {
        return String.format("Connection[%s, state=%s, app=%s, domain=%s, pkts=%d]",
            tuple, state, appType, domain, getTotalPackets());
    }
}
