package com.bunde.engine;

/**
 * Action to take when a firewall rule matches.
 * 
 *   BLOCK: Drop the packet silently. The connection will time out.
 *   ALLOW: Let the packet through (used to create exceptions to block rules).
 *   LOG:   Let the packet through but log it for monitoring.
 */
public enum RuleAction {
    BLOCK,
    ALLOW,
    LOG;

    /**
     * Convert this action to the corresponding PacketAction.
     */
    public PacketAction toPacketAction() {
        return switch (this) {
            case BLOCK -> PacketAction.DROP;
            case ALLOW -> PacketAction.FORWARD;
            case LOG -> PacketAction.LOG_ONLY;
        };
    }
}
