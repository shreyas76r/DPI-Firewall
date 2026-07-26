package com.bunde.capture;

import com.bunde.engine.PacketAction;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Live packet capture engine using WinDivert.
 * 
 * HOW THIS CLASS WORKS:
 * ---------------------
 * 1. On initialize(), we load WinDivert.dll via JNA and call WinDivertOpen()
 *    to start intercepting network packets. This requires Administrator.
 * 
 * 2. On start(), we spawn multiple capture threads. Each thread runs a
 *    tight loop calling WinDivertRecv() which blocks until a packet arrives.
 * 
 * 3. When a packet arrives, the capture thread:
 *    a. Copies the packet bytes
 *    b. Reads the direction (inbound/outbound) from WinDivertAddress
 *    c. Calls the callback.onPacket() with the raw bytes
 *    d. The callback returns FORWARD or DROP
 *    e. If FORWARD: call WinDivertSend() to re-inject the packet
 *    f. If DROP: do nothing (packet disappears from the network)
 * 
 * 4. On stop(), we close the WinDivert handle. This unblocks all
 *    WinDivertRecv() calls, causing the capture threads to exit cleanly.
 * 
 * WHY MULTIPLE CAPTURE THREADS?
 * -----------------------------
 * A single WinDivert handle supports concurrent WinDivertRecv() calls
 * from multiple threads. Each call returns a different packet, so
 * multiple threads increase throughput on high-traffic systems.
 * Default: 2 capture threads (sufficient for most personal firewalls).
 * 
 * PERFORMANCE NOTES:
 * ------------------
 * - WinDivertRecv() is a blocking syscall, so threads spend most time waiting
 * - We pre-allocate a 64KB buffer per thread to avoid GC pressure
 * - We copy only the actual packet bytes (not the full 64KB buffer)
 * - The callback should be fast; for heavy processing, use a queue
 */
public class WinDivertCapture implements CaptureEngine {

    private static final Logger log = LoggerFactory.getLogger(WinDivertCapture.class);

    /**
     * Maximum size of a single network packet.
     * Ethernet MTU is typically 1500 bytes, but IP packets can be up to 65535.
     * We allocate the max to handle jumbo frames and IP fragments.
     */
    private static final int MAX_PACKET_SIZE = 65535;

    /** The WinDivert DLL loaded via JNA */
    private WinDivertLibrary winDivert;

    /** Native handle returned by WinDivertOpen() */
    private volatile Pointer handle;

    /** Number of threads to use for packet capture */
    private final int numCaptureThreads;

    /** The capture threads */
    private final List<Thread> captureThreads = new ArrayList<>();

    /** Whether capture is currently running */
    private volatile boolean running = false;

    /** Callback that receives captured packets and returns verdicts */
    private PacketCallback callback;

    /** The WinDivert filter expression */
    private final String filter;

    // --- Statistics ---
    private volatile long totalPacketsCaptured = 0;
    private volatile long totalPacketsDropped = 0;
    private volatile long totalPacketsForwarded = 0;
    private volatile long totalErrors = 0;

    /**
     * Create a WinDivert capture engine.
     * 
     * @param numCaptureThreads Number of threads for concurrent packet capture
     * @param filter WinDivert filter expression:
     *               "ip"    = all IP traffic (IPv4 + IPv6)
     *               "true"  = absolutely everything
     *               "tcp"   = TCP traffic only
     *               "!loopback" = exclude localhost traffic
     */
    public WinDivertCapture(int numCaptureThreads, String filter) {
        this.numCaptureThreads = numCaptureThreads;
        this.filter = filter;
    }

    /**
     * Create with default settings: 2 threads, capture all IP traffic.
     */
    public WinDivertCapture() {
        this(2, "true");
    }

    @Override
    public boolean initialize() {
        try {
            // --- Step 1: Load WinDivert.dll via JNA ---
            // The DLL must be in the same directory as the JAR, or on the system PATH.
            // The kernel driver (WinDivert64.sys) must also be in the same directory.
            log.info("Loading WinDivert library...");
            winDivert = Native.load("WinDivert", WinDivertLibrary.class);

            // --- Step 2: Open a WinDivert handle ---
            // This call:
            //   - Installs the WinDivert kernel driver (if not already installed)
            //   - Creates a filter in the Windows network stack
            //   - Returns a handle for capturing matching packets
            //
            // REQUIRES ADMINISTRATOR PRIVILEGES!
            // If not running as admin, this will fail with error 5 (Access Denied).
            log.info("Opening WinDivert handle with filter: '{}'", filter);
            handle = winDivert.WinDivertOpen(
                filter,                                    // Filter: which packets to capture
                WinDivertLibrary.WINDIVERT_LAYER_NETWORK,  // Network layer (IP-level)
                (short) 0,                                 // Priority: 0 = default
                0                                          // Flags: 0 = full intercept mode
            );

            // Check if the handle is valid
            // WinDivert returns INVALID_HANDLE_VALUE (-1) on failure
            if (handle == null || Pointer.nativeValue(handle) == -1 || Pointer.nativeValue(handle) == 0) {
                log.error("=== WINDIVERT FAILED TO OPEN ===");
                log.error("Possible causes:");
                log.error("  1. Not running as Administrator (most common)");
                log.error("  2. WinDivert.dll not found in the application directory");
                log.error("  3. WinDivert64.sys not found in the application directory");
                log.error("  4. Another program is using WinDivert with conflicting priority");
                log.error("  5. Windows Secure Boot / driver signing is blocking the kernel driver");
                return false;
            }

            log.info("WinDivert handle opened successfully (handle: {})", Pointer.nativeValue(handle));
            return true;

        } catch (UnsatisfiedLinkError e) {
            // JNA could not find or load WinDivert.dll
            log.error("Could not load WinDivert.dll: {}", e.getMessage());
            log.error("Make sure WinDivert.dll and WinDivert64.sys are in the application directory.");
            return false;
        } catch (Exception e) {
            log.error("Failed to initialize WinDivert: {}", e.getMessage(), e);
            return false;
        }
    }

    @Override
    public void setCallback(PacketCallback callback) {
        this.callback = callback;
    }

    @Override
    public boolean start() {
        if (callback == null) {
            log.error("Cannot start capture: no callback set. Call setCallback() first.");
            return false;
        }
        if (handle == null) {
            log.error("Cannot start capture: not initialized. Call initialize() first.");
            return false;
        }

        running = true;

        // Start capture threads
        for (int i = 0; i < numCaptureThreads; i++) {
            int threadId = i;
            Thread thread = new Thread(
                () -> captureLoop(threadId),
                "windivert-capture-" + i
            );
            thread.setDaemon(true);  // Daemon threads die when main thread exits
            thread.start();
            captureThreads.add(thread);
        }

        log.info("Started {} WinDivert capture thread(s)", numCaptureThreads);
        return true;
    }

    /**
     * Main capture loop for each capture thread.
     * 
     * This is a tight loop that:
     *   1. Calls WinDivertRecv() to block until a packet arrives
     *   2. Copies the packet data (only the actual bytes, not the full 64KB buffer)
     *   3. Invokes the callback with the packet data + direction
     *   4. Based on the callback's verdict, either re-injects or drops the packet
     * 
     * This loop runs until stop() is called, which closes the handle
     * and causes WinDivertRecv() to fail, breaking the loop.
     * 
     * @param threadId ID for logging purposes
     */
    private void captureLoop(int threadId) {
        log.info("[capture-{}] Capture loop started", threadId);

        byte[] packetBuffer = new byte[MAX_PACKET_SIZE];
        IntByReference recvLen = new IntByReference();

        while (running) {
            try {
                WinDivertAddress addr = new WinDivertAddress();
                boolean success = winDivert.WinDivertRecv(
                    handle, packetBuffer, packetBuffer.length, recvLen, addr);

                if (!success) {
                    if (running) {
                        totalErrors++;
                        log.warn("[capture-{}] WinDivertRecv failed", threadId);
                    }
                    continue;
                }

                int len = recvLen.getValue();
                byte[] packetData = Arrays.copyOf(packetBuffer, len);
                PacketDirection direction = addr.getDirection();

                totalPacketsCaptured++;

                // --- Invoke the callback for DPI inspection ---
                PacketAction action = callback.onPacket(packetData, len, direction);

                // --- Apply the verdict ---
                if (action == PacketAction.FORWARD || action == PacketAction.LOG_ONLY) {
                    IntByReference sendLen = new IntByReference();
                    boolean sendOk = winDivert.WinDivertSend(handle, packetData, len, sendLen, addr);
                    if (!sendOk) {
                        log.trace("[capture-{}] WinDivertSend failed", threadId);
                    }
                    totalPacketsForwarded++;
                } else {
                    totalPacketsDropped++;
                }

            } catch (Exception e) {
                if (running) {
                    totalErrors++;
                    log.error("[capture-{}] Error in capture loop: {}", threadId, e.getMessage(), e);
                }
            }
        }

        log.info("[capture-{}] Capture loop stopped", threadId);
    }

    @Override
    public void stop() {
        log.info("Stopping WinDivert capture...");
        running = false;

        // Close the handle first — this unblocks all WinDivertRecv() calls
        if (handle != null) {
            winDivert.WinDivertClose(handle);
            handle = null;
        }

        // Wait for all capture threads to finish
        for (Thread t : captureThreads) {
            try {
                t.join(3000);  // Wait up to 3 seconds per thread
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }
        captureThreads.clear();

        log.info("WinDivert capture stopped. Stats: captured={}, forwarded={}, dropped={}, errors={}",
            totalPacketsCaptured, totalPacketsForwarded, totalPacketsDropped, totalErrors);
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    // --- Statistics getters ---
    public long getTotalPacketsCaptured() { return totalPacketsCaptured; }
    public long getTotalPacketsDropped() { return totalPacketsDropped; }
    public long getTotalPacketsForwarded() { return totalPacketsForwarded; }
    public long getTotalErrors() { return totalErrors; }
}
