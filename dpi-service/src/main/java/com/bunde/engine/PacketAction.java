package com.bunde.engine;

/**
 * Actions that can be taken on a packet after inspection.
 * Ported from the C++ DPI::PacketAction enum.
 */
public enum PacketAction {
    /** Allow the packet — re-inject into the network stack */
    FORWARD,

    /** Block the packet — silently drop, never delivered */
    DROP,

    /**
     * Block the packet AND tear the TCP connection down with a RST.
     *
     * Returned only for the first blocked packet of a flow. Later packets on the
     * same flow return plain DROP, so one blocked connection produces one reset
     * rather than a reset per retransmission.
     */
    DROP_RESET,

    /** Packet needs further inspection (internal use) */
    INSPECT,

    /** Forward the packet but log it */
    LOG_ONLY
}
