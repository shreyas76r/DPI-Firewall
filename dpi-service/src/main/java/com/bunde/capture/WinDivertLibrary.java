package com.bunde.capture;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;

/**
 * JNA (Java Native Access) interface mapping for WinDivert.dll
 * 
 * WHAT IS WINDIVERT?
 * ──────────────────
 * WinDivert is an open-source library for Windows that can:
 *   1. INTERCEPT network packets in real-time (they're paused mid-flight)
 *   2. INSPECT the raw packet bytes
 *   3. RE-INJECT the packet to let it through, or DROP it by not re-injecting
 * 
 * It works by installing a lightweight kernel driver (WinDivert64.sys) that
 * hooks into the Windows network stack at the WFP (Windows Filtering Platform)
 * level. This is the same mechanism used by Windows Firewall and antivirus.
 * 
 * WHAT IS JNA?
 * ────────────
 * JNA lets Java code call functions in native DLLs (like WinDivert.dll)
 * without writing any C/C++ JNI code. We just define a Java interface
 * that mirrors the DLL's function signatures, and JNA handles the rest.
 * 
 * HOW THE FLOW WORKS:
 * ───────────────────
 *   Java code → JNA bridge → WinDivert.dll → WinDivert64.sys (kernel driver)
 *                                              ↕
 *                                    Windows Network Stack
 *                                              ↕
 *                                    Physical Network Card
 * 
 * KEY FUNCTIONS:
 * ──────────────
 *   WinDivertOpen()  → Start capturing packets matching a filter expression
 *   WinDivertRecv()  → Block until a matching packet arrives, then return it
 *   WinDivertSend()  → Re-inject a packet back into the network stack
 *   WinDivertClose() → Stop capturing and release resources
 * 
 * ADMIN REQUIREMENT:
 * ──────────────────
 * WinDivert requires Administrator privileges because it installs a kernel
 * driver. If the service isn't running as admin, WinDivertOpen() will fail.
 * 
 * See: https://reqrypt.org/windivert-doc.html
 */
public interface WinDivertLibrary extends Library {

    // =========================================================================
    // Layer constants — which packets to capture
    // =========================================================================

    /**
     * NETWORK layer: captures packets at the IP layer (most common).
     * Packets can be inspected, modified, dropped, or re-injected.
     * This is what we use for our firewall.
     */
    int WINDIVERT_LAYER_NETWORK = 0;

    /**
     * NETWORK_FORWARD layer: captures packets being forwarded by the OS
     * (when the machine acts as a router/gateway).
     * Not commonly used for personal firewalls.
     */
    int WINDIVERT_LAYER_NETWORK_FORWARD = 1;

    // =========================================================================
    // Flag constants — how to capture
    // =========================================================================

    /**
     * SNIFF mode: receive a COPY of matching packets without intercepting them.
     * The original packet continues through the network stack unaffected.
     * Useful for monitoring/logging without blocking.
     */
    long WINDIVERT_FLAG_SNIFF = 1;

    /**
     * DROP mode: silently drop all matching packets.
     * No need to call WinDivertRecv() — packets are just deleted.
     * Useful for simple blocking without inspection.
     */
    long WINDIVERT_FLAG_DROP = 2;

    /**
     * RECV_ONLY mode: only receive packets (disable WinDivertSend).
     * Packets are intercepted but can never be re-injected.
     */
    long WINDIVERT_FLAG_RECV_ONLY = 4;

    /**
     * SEND_ONLY mode: only inject packets (disable WinDivertRecv).
     * Used for packet injection tools.
     */
    long WINDIVERT_FLAG_SEND_ONLY = 8;

    /**
     * NO_INSTALL mode: do not install the WinDivert driver.
     * Assumes the driver is already installed by another process.
     */
    long WINDIVERT_FLAG_NO_INSTALL = 16;

    // =========================================================================
    // Core Functions
    // =========================================================================

    /**
     * Open a WinDivert handle for packet capture.
     * 
     * This is the first function called. It installs the WinDivert driver
     * (if not already installed), opens a capture handle, and starts
     * filtering packets according to the filter expression.
     * 
     * FILTER EXPRESSION EXAMPLES:
     * ───────────────────────────
     *   "true"                           → Capture ALL packets
     *   "ip"                             → Capture all IPv4/IPv6 packets
     *   "tcp.DstPort == 443"             → Capture HTTPS traffic only
     *   "tcp.DstPort == 80 or tcp.DstPort == 443"  → HTTP + HTTPS
     *   "ip.SrcAddr == 192.168.1.5"      → Traffic from specific IP
     *   "!loopback"                       → Exclude loopback traffic
     * 
     * For our firewall we use "ip" to capture all IP traffic.
     * 
     * @param filter    Filter expression string (WinDivert filter language)
     * @param layer     WINDIVERT_LAYER_NETWORK for standard firewall operation
     * @param priority  Priority (0 = default). Higher priority handles get packets first.
     * @param flags     0 for full intercept mode (capture + re-inject).
     *                  Use WINDIVERT_FLAG_SNIFF for monitoring only.
     * @return Handle pointer, or INVALID_HANDLE_VALUE (-1) on error.
     *         Call Kernel32.GetLastError() for error code.
     */
    Pointer WinDivertOpen(String filter, int layer, short priority, long flags);

    /**
     * Receive (intercept) the next matching packet.
     * 
     * This function BLOCKS until a packet matching the filter arrives.
     * The packet is REMOVED from the network stack — it will not be
     * delivered to its destination until you call WinDivertSend() to
     * re-inject it.
     * 
     * FOR BLOCKING: Simply don't call WinDivertSend() for the packet.
     * The packet disappears — the sender gets no response, the receiver
     * never sees it. To the user, the website just "doesn't load."
     * 
     * FOR ALLOWING: Call WinDivertSend() with the same packet and address.
     * The packet continues to its destination as if nothing happened.
     * 
     * @param handle      Handle from WinDivertOpen()
     * @param pPacket     Buffer to receive the packet data (IP header + payload)
     * @param packetLen   Size of the packet buffer (should be >= 65535)
     * @param pRecvLen    Output: actual number of bytes received
     * @param pAddr       Output: metadata about the packet (direction, interface, etc.)
     * @return true on success, false on error
     */
    boolean WinDivertRecv(Pointer handle, byte[] pPacket, int packetLen,
                          IntByReference pRecvLen, WinDivertAddress pAddr);

    /**
     * Re-inject a packet back into the network stack.
     * 
     * Call this for packets that should be ALLOWED through the firewall.
     * The packet continues to its original destination as if nothing happened.
     * 
     * You can also MODIFY the packet before re-injecting:
     *   - Change destination IP (for NAT/proxy)
     *   - Modify payload (for content filtering)
     *   - Note: if you modify, you must recalculate checksums
     * 
     * @param handle    Handle from WinDivertOpen()
     * @param pPacket   Packet data to inject
     * @param packetLen Length of packet data
     * @param pSendLen  Output: actual number of bytes sent (can be null)
     * @param pAddr     Address info (must match the direction of the original packet)
     * @return true on success, false on error
     */
    boolean WinDivertSend(Pointer handle, byte[] pPacket, int packetLen,
                          IntByReference pSendLen, WinDivertAddress pAddr);

    /**
     * Recalculate the checksums of a (possibly modified or hand-crafted) packet.
     *
     * We build TCP RST packets from scratch to tear down blocked connections
     * immediately. Those packets have no valid IP/TCP checksums until this runs,
     * and the network stack would silently discard them.
     *
     * @param pPacket   The packet buffer to fix up (modified in place)
     * @param packetLen Length of the packet
     * @param pAddr     Address info for the packet (direction matters)
     * @param flags     0 = recalculate all checksums
     * @return true on success
     */
    boolean WinDivertHelperCalcChecksums(byte[] pPacket, int packetLen,
                                         WinDivertAddress pAddr, long flags);

    /**
     * Close the WinDivert handle and stop packet capture.
     * 
     * After this call:
     *   - No more packets will be intercepted
     *   - Any blocked WinDivertRecv() calls will return with an error
     *   - The kernel driver may be unloaded if no other handles are open
     * 
     * @param handle Handle from WinDivertOpen()
     * @return true on success
     */
    boolean WinDivertClose(Pointer handle);
}
