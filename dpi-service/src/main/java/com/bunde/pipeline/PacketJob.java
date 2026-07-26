package com.bunde.pipeline;

import com.bunde.capture.PacketDirection;

/**
 * A packet job is a unit of work for the packet pipeline.
 * 
 * It wraps the raw packet bytes along with metadata (direction, length)
 * and gets placed into a BlockingQueue for a worker thread to pick up.
 * 
 * The capture thread creates one PacketJob per intercepted packet
 * and enqueues it. A worker thread dequeues it, runs DPI + rules,
 * and returns the verdict (ALLOW/BLOCK).
 */
public class PacketJob {

    /** Raw packet bytes (starting at IP header, no Ethernet) */
    private final byte[] packetData;

    /** Actual length of valid data in packetData */
    private final int length;

    /** Whether this packet is inbound or outbound */
    private final PacketDirection direction;

    /** Monotonic timestamp for latency measurement (nanos) */
    private final long timestampNanos;

    public PacketJob(byte[] packetData, int length, PacketDirection direction) {
        this.packetData = packetData;
        this.length = length;
        this.direction = direction;
        this.timestampNanos = System.nanoTime();
    }

    public byte[] getPacketData() { return packetData; }
    public int getLength() { return length; }
    public PacketDirection getDirection() { return direction; }
    public long getTimestampNanos() { return timestampNanos; }

    /**
     * Calculate how long this packet has been waiting in the queue (microseconds).
     */
    public long getQueueLatencyMicros() {
        return (System.nanoTime() - timestampNanos) / 1000;
    }
}
