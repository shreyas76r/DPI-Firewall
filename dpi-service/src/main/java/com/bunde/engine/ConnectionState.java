package com.bunde.engine;

/**
 * State of a tracked network connection.
 * Ported from the C++ DPI::ConnectionState enum.
 */
public enum ConnectionState {
    /** Newly seen connection (first packet) */
    NEW,

    /** TCP handshake completed (SYN+SYN-ACK seen) */
    ESTABLISHED,

    /** Application has been identified via DPI */
    CLASSIFIED,

    /** Connection is blocked by a firewall rule */
    BLOCKED,

    /** Connection has been closed (FIN/RST seen or timed out) */
    CLOSED
}
