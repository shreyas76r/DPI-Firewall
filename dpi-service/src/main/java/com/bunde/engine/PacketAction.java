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

    /** Packet needs further inspection (internal use) */
    INSPECT,

    /** Forward the packet but log it */
    LOG_ONLY
}
