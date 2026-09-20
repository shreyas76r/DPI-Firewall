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

    // TCP flag bits used when building reset packets
    private static final int TCP_FIN = 0x01;
    private static final int TCP_SYN = 0x02;
    private static final int TCP_RST = 0x04;
    private static final int TCP_ACK = 0x10;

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
    private volatile long totalResetsInjected = 0;

    /** Whether to inject TCP RST packets when a TCP connection is blocked */
    private volatile boolean resetOnBlock = true;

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

            // Resolve the directory containing the JAR so WinDivert.dll is found
            // even when the working directory is elsewhere (e.g., C:\Windows\System32)
            try {
                String jarPath = WinDivertCapture.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI().getPath();
                // On Windows, toURI().getPath() may return "/D:/..." — strip the leading slash
                if (jarPath.length() > 2 && jarPath.charAt(0) == '/' && jarPath.charAt(2) == ':') {
                    jarPath = jarPath.substring(1);
                }
                java.io.File jarFile = new java.io.File(jarPath);
                String jarDir = jarFile.getParent();
                if (jarDir != null) {
                    // Project root is 4 levels up: jar -> libs -> build -> dpi-service -> DPI
                    java.io.File projectRoot = jarFile.getParentFile()  // libs
                        .getParentFile()  // build
                        .getParentFile()  // dpi-service
                        .getParentFile(); // DPI (project root where WinDivert.dll lives)
                    String existingPath = System.getProperty("jna.library.path", "");
                    String newPath = projectRoot.getAbsolutePath() 
                        + java.io.File.pathSeparator + jarDir
                        + (existingPath.isEmpty() ? "" : java.io.File.pathSeparator + existingPath);
                    System.setProperty("jna.library.path", newPath);
                    log.info("JNA library path set to: {}", newPath);
                }
            } catch (Exception e) {
                log.warn("Could not resolve JAR directory for JNA path: {}", e.getMessage());
            }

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
                // Ask Windows what actually went wrong instead of listing every possibility.
                int err = Native.getLastError();
                log.error("=== WINDIVERT FAILED TO OPEN (Windows error {}) ===", err);
                log.error("{}", explainOpenError(err));
                log.error("Until this is fixed the firewall runs in API-only mode:");
                log.error("the dashboard works and rules can be saved, but NO traffic is inspected");
                log.error("and no rule can block anything.");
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

    /**
     * Turn a WinDivertOpen failure code into the one thing the user needs to do.
     * Codes are from the WinDivert documentation and standard Windows error codes.
     */
    private static String explainOpenError(int err) {
        return switch (err) {
            case 5 -> "ACCESS DENIED: this process is not elevated. "
                    + "Start it from an Administrator terminal - packet capture "
                    + "installs a kernel driver and cannot work without it.";
            case 2 -> "FILE NOT FOUND: WinDivert64.sys is missing from the directory "
                    + "next to WinDivert.dll. Both files must sit in the project root.";
            case 87 -> "INVALID PARAMETER: the filter expression was rejected by the driver.";
            case 577 -> "DRIVER SIGNATURE REJECTED: Windows refused to load WinDivert64.sys. "
                    + "This usually means test-signing or Secure Boot policy is blocking it.";
            case 1060 -> "SERVICE DOES NOT EXIST: the WinDivert driver service could not be created.";
            case 1275 -> "DRIVER BLOCKED: a security policy or antivirus blocked WinDivert64.sys.";
            case 1753, 1058 -> "DRIVER DISABLED: a stale WinDivert service is installed but disabled. "
                    + "Remove it with: sc delete WinDivert";
            case 654 -> "STALE DRIVER: an older WinDivert driver is still loaded. Reboot, "
                    + "or remove it with: sc delete WinDivert";
            default -> "Check that the process is elevated, that WinDivert.dll and "
                    + "WinDivert64.sys are both present, and that no other WinDivert-based "
                    + "tool is running.";
        };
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
                    // Silently dropping a TCP packet leaves the browser retransmitting for
                    // 20-30 seconds before it gives up, which looks like the block failed.
                    // Injecting a RST ends the connection at once, so the user gets an
                    // immediate "connection was reset" instead of a long hang.
                    if (resetOnBlock && action == PacketAction.DROP_RESET) {
                        injectTcpReset(packetData, len, addr);
                    }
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

    /**
     * Tear down a blocked TCP connection by injecting RST packets.
     *
     * Two resets are sent:
     *   1. Back toward the sender (the local browser), so it fails instantly.
     *   2. On toward the destination, so the far end releases its socket instead
     *      of leaving a half-open connection to time out.
     *
     * Non-TCP packets (QUIC/UDP, ICMP) are ignored: they have no reset mechanism.
     */
    private void injectTcpReset(byte[] packet, int len, WinDivertAddress addr) {
        try {
            int version = (packet[0] >> 4) & 0x0F;
            int ipHeaderLen;
            int protocol;

            if (version == 4) {
                ipHeaderLen = (packet[0] & 0x0F) * 4;
                protocol = packet[9] & 0xFF;
            } else if (version == 6) {
                ipHeaderLen = 40;
                protocol = packet[6] & 0xFF;
            } else {
                return;
            }

            if (protocol != 6) return;                       // TCP only
            if (len < ipHeaderLen + 20) return;

            int tcpOff = ipHeaderLen;
            int origFlags = packet[tcpOff + 13] & 0xFF;

            // Never answer a RST with a RST
            if ((origFlags & TCP_RST) != 0) return;

            int dataOffset = ((packet[tcpOff + 12] >> 4) & 0x0F) * 4;
            int payloadLen = len - ipHeaderLen - dataOffset;
            if (payloadLen < 0) payloadLen = 0;

            long origSeq = readUint32(packet, tcpOff + 4);
            long origAck = readUint32(packet, tcpOff + 8);

            // What the peer should acknowledge: every sequence number the sender just
            // consumed. SYN and FIN each consume one in addition to any payload bytes.
            long consumed = payloadLen;
            if ((origFlags & TCP_SYN) != 0) consumed += 1;
            if ((origFlags & TCP_FIN) != 0) consumed += 1;
            long ackForSender = (origSeq + consumed) & 0xFFFFFFFFL;
            long seqForSender = ((origFlags & TCP_ACK) != 0) ? origAck : 0L;

            // --- RST back toward the sender (addresses and ports swapped) ---
            byte[] toSender = buildRst(packet, version, ipHeaderLen, tcpOff, true,
                                       seqForSender, ackForSender);
            WinDivertAddress senderAddr = addr.copy();
            senderAddr.setOutbound(!addr.isOutbound());
            senderAddr.clearChecksumFlags();
            sendCrafted(toSender, senderAddr);

            // --- RST onward to the original destination (same direction) ---
            byte[] toReceiver = buildRst(packet, version, ipHeaderLen, tcpOff, false,
                                         ackForSender, 0L);
            WinDivertAddress receiverAddr = addr.copy();
            receiverAddr.clearChecksumFlags();
            sendCrafted(toReceiver, receiverAddr);

            totalResetsInjected++;

        } catch (Exception e) {
            log.trace("Failed to inject TCP reset: {}", e.getMessage());
        }
    }

    /**
     * Build a bare TCP RST packet derived from an intercepted one.
     *
     * @param swap true  = send back toward the original sender (swap src/dst)
     *             false = send on toward the original destination (keep src/dst)
     */
    private byte[] buildRst(byte[] orig, int version, int ipHeaderLen, int tcpOff,
                            boolean swap, long seq, long ack) {
        int ipLen = (version == 4) ? 20 : 40;             // drop any IP options
        byte[] rst = new byte[ipLen + 20];

        int origSrcPort = ((orig[tcpOff] & 0xFF) << 8) | (orig[tcpOff + 1] & 0xFF);
        int origDstPort = ((orig[tcpOff + 2] & 0xFF) << 8) | (orig[tcpOff + 3] & 0xFF);

        if (version == 4) {
            rst[0] = 0x45;
            rst[1] = orig[1];                              // keep DSCP/ECN
            rst[2] = (byte) ((rst.length >> 8) & 0xFF);
            rst[3] = (byte) (rst.length & 0xFF);
            rst[8] = 64;                                   // TTL
            rst[9] = 6;                                    // TCP
            if (swap) {
                System.arraycopy(orig, 16, rst, 12, 4);    // original dst becomes src
                System.arraycopy(orig, 12, rst, 16, 4);    // original src becomes dst
            } else {
                System.arraycopy(orig, 12, rst, 12, 4);
                System.arraycopy(orig, 16, rst, 16, 4);
            }
        } else {
            rst[0] = 0x60;                                 // version 6
            rst[4] = 0x00; rst[5] = 20;                    // payload length = TCP header
            rst[6] = 6;                                    // next header = TCP
            rst[7] = 64;                                   // hop limit
            if (swap) {
                System.arraycopy(orig, 24, rst, 8, 16);
                System.arraycopy(orig, 8, rst, 24, 16);
            } else {
                System.arraycopy(orig, 8, rst, 8, 16);
                System.arraycopy(orig, 24, rst, 24, 16);
            }
        }

        int t = ipLen;
        int srcPort = swap ? origDstPort : origSrcPort;
        int dstPort = swap ? origSrcPort : origDstPort;
        rst[t]     = (byte) ((srcPort >> 8) & 0xFF);
        rst[t + 1] = (byte) (srcPort & 0xFF);
        rst[t + 2] = (byte) ((dstPort >> 8) & 0xFF);
        rst[t + 3] = (byte) (dstPort & 0xFF);
        writeUint32(rst, t + 4, seq);
        writeUint32(rst, t + 8, ack);
        rst[t + 12] = 0x50;                                // data offset 5, no options
        rst[t + 13] = (byte) (ack != 0 ? (TCP_RST | TCP_ACK) : TCP_RST);
        rst[t + 14] = 0x00; rst[t + 15] = 0x00;            // window 0

        return rst;
    }

    /** Fix up checksums on a hand-built packet and inject it. */
    private void sendCrafted(byte[] pkt, WinDivertAddress addr) {
        Pointer h = handle;
        if (h == null) return;
        winDivert.WinDivertHelperCalcChecksums(pkt, pkt.length, addr, 0L);
        IntByReference sendLen = new IntByReference();
        if (!winDivert.WinDivertSend(h, pkt, pkt.length, sendLen, addr)) {
            log.trace("RST injection send failed");
        }
    }

    private static long readUint32(byte[] d, int o) {
        return ((long) (d[o] & 0xFF) << 24) | ((long) (d[o + 1] & 0xFF) << 16)
             | ((long) (d[o + 2] & 0xFF) << 8) | (d[o + 3] & 0xFF);
    }

    private static void writeUint32(byte[] d, int o, long v) {
        d[o]     = (byte) ((v >> 24) & 0xFF);
        d[o + 1] = (byte) ((v >> 16) & 0xFF);
        d[o + 2] = (byte) ((v >> 8) & 0xFF);
        d[o + 3] = (byte) (v & 0xFF);
    }

    /** Enable or disable RST injection for blocked TCP connections. */
    public void setResetOnBlock(boolean resetOnBlock) {
        this.resetOnBlock = resetOnBlock;
    }

    public long getTotalResetsInjected() { return totalResetsInjected; }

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

        log.info("WinDivert capture stopped. Stats: captured={}, forwarded={}, dropped={}, resets={}, errors={}",
            totalPacketsCaptured, totalPacketsForwarded, totalPacketsDropped,
            totalResetsInjected, totalErrors);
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
