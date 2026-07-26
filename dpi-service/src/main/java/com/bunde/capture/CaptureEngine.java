package com.bunde.capture;

import com.bunde.engine.PacketAction;

/**
 * Interface for packet capture engines.
 * 
 * WHY AN INTERFACE?
 * ─────────────────
 * We use an interface so we can swap the capture implementation:
 *   - WinDivertCapture: Real live packet interception (production)
 *   - MockCapture:      Replay saved packets (unit testing)
 *   - PcapCapture:      Read from .pcap files (development/analysis)
 * 
 * LIFECYCLE:
 * ──────────
 *   1. create()      → constructor
 *   2. initialize()  → open the capture handle (requires admin)
 *   3. start()       → begin capturing packets in background threads
 *   4. ... packets flow through the callback ...
 *   5. stop()        → stop capture threads, close handle, release resources
 */
public interface CaptureEngine {

    /**
     * Callback interface for processing captured packets.
     * 
     * When a packet is intercepted by the capture engine, this callback
     * is invoked. The callback must return a verdict:
     *   - FORWARD: Re-inject the packet into the network stack (allow it)
     *   - DROP:    Silently discard the packet (block it)
     * 
     * The callback runs on the capture thread, so it must be fast.
     * For heavy processing, the callback should enqueue the packet
     * into a worker queue and return immediately.
     */
    @FunctionalInterface
    interface PacketCallback {
        /**
         * Called when a packet is captured.
         * 
         * @param packetData Raw packet bytes (starting at IP header)
         * @param length     Number of valid bytes in packetData
         * @param direction  Whether the packet is inbound or outbound
         * @return The verdict: FORWARD to re-inject, DROP to block
         */
        PacketAction onPacket(byte[] packetData, int length, PacketDirection direction);
    }

    /**
     * Initialize the capture engine (open handles, verify permissions).
     * This step requires Administrator privileges for WinDivert.
     * 
     * @return true if initialization succeeded
     */
    boolean initialize();

    /**
     * Set the callback that will receive captured packets.
     * Must be called before start().
     * 
     * @param callback The packet processing callback
     */
    void setCallback(PacketCallback callback);

    /**
     * Start capturing packets in background threads.
     * Packets will be delivered to the callback set via setCallback().
     * 
     * @return true if capture started successfully
     */
    boolean start();

    /**
     * Stop capturing packets and release all resources.
     * This method blocks until all capture threads have terminated.
     */
    void stop();

    /**
     * Check if the capture engine is currently running.
     */
    boolean isRunning();
}
