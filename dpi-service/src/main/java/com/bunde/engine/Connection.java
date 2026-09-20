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
    private volatile String domain = null;     // SNI or HTTP Host or DNS query
    private volatile PacketAction action = PacketAction.FORWARD;

    // Traffic statistics
    private long packetsIn = 0;
    private long packetsOut = 0;
    private long bytesIn = 0;
    private long bytesOut = 0;

    // Timestamps
    private final Instant firstSeen;
    private volatile Instant lastSeen;

    // TLS Client Hello reassembly.
    // Chrome/Edge send a post-quantum key share, which pushes the Client Hello past
    // one TCP segment. The SNI extension often lands in the second segment, which has
    // no TLS record header of its own, so it cannot be parsed on its own. We buffer the
    // first few KB of the client's byte stream until the Client Hello is complete.
    private byte[] handshakeBuffer;
    private int handshakeLength = 0;
    private boolean handshakeComplete = false;
    private long handshakeNextSeq = -1L;

    /** Set once a TCP reset has been injected for this flow */
    private final java.util.concurrent.atomic.AtomicBoolean resetSent =
        new java.util.concurrent.atomic.AtomicBoolean(false);

    /** Never buffer more than this per connection (a Client Hello is far smaller) */
    public static final int MAX_HANDSHAKE_BUFFER = 8192;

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

    /**
     * Claim the right to send the single TCP reset for this connection.
     *
     * @return true for the first caller only
     */
    public boolean claimReset() {
        return resetSent.compareAndSet(false, true);
    }

    // === TLS Handshake Reassembly ===

    /**
     * Append client-to-server payload bytes to the handshake reassembly buffer.
     *
     * Called only until the Client Hello has been parsed (or the buffer fills up),
     * after which buffering stops and the connection costs no extra memory.
     *
     * @return the accumulated bytes, or null if this connection is no longer buffering
     */
    public synchronized byte[] appendHandshakeBytes(byte[] data, int offset, int length, long seq) {
        if (handshakeComplete || length <= 0) return null;

        if (handshakeBuffer == null) {
            // Only start buffering if the stream opens with a TLS handshake record (0x16).
            // Anything else (HTTP, SSH, raw data) can never contain an SNI.
            if ((data[offset] & 0xFF) != 0x16) {
                handshakeComplete = true;
                return null;
            }
            handshakeBuffer = new byte[Math.min(MAX_HANDSHAKE_BUFFER, Math.max(length * 2, 2048))];
            handshakeNextSeq = seq;
        }

        // Use TCP sequence numbers to keep the reassembled stream honest.
        // A retransmission repeats bytes we already hold: re-parse what we have
        // rather than appending them twice and corrupting the buffer.
        if (seq != handshakeNextSeq) {
            if (seqLessOrEqual(seq, handshakeNextSeq)) {
                return handshakeBuffer;   // duplicate or overlap - already covered
            }
            return null;                  // gap: a segment is missing, cannot reassemble yet
        }

        int copyLen = Math.min(length, MAX_HANDSHAKE_BUFFER - handshakeLength);
        if (copyLen <= 0) {
            // Buffer is full and we still have not found an SNI — give up on this flow
            handshakeComplete = true;
            return null;
        }

        if (handshakeLength + copyLen > handshakeBuffer.length) {
            handshakeBuffer = java.util.Arrays.copyOf(handshakeBuffer, handshakeLength + copyLen);
        }

        System.arraycopy(data, offset, handshakeBuffer, handshakeLength, copyLen);
        handshakeLength += copyLen;
        handshakeNextSeq = (handshakeNextSeq + copyLen) & 0xFFFFFFFFL;
        return handshakeBuffer;
    }

    /** Compare 32-bit TCP sequence numbers, tolerating wraparound. */
    private static boolean seqLessOrEqual(long a, long b) {
        return ((int) (a - b)) <= 0;
    }

    public synchronized int getHandshakeLength() { return handshakeLength; }

    /** Stop buffering and release the reassembly buffer. */
    public synchronized void finishHandshake() {
        handshakeComplete = true;
        handshakeBuffer = null;
        handshakeLength = 0;
        handshakeNextSeq = -1L;
    }

    public synchronized boolean isHandshakeComplete() { return handshakeComplete; }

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
