package com.bunde.capture;

/**
 * Direction of a network packet relative to the local machine.
 */
public enum PacketDirection {
    /** Packet coming from the network into the local machine */
    INBOUND,

    /** Packet going from the local machine to the network */
    OUTBOUND
}
