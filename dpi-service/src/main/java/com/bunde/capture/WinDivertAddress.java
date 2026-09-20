package com.bunde.capture;

import com.sun.jna.Structure;
import com.sun.jna.Structure.FieldOrder;

/**
 * JNA structure mapping for WINDIVERT_ADDRESS (WinDivert 2.2).
 * 
 * C struct layout (80 bytes total):
 *   INT64  Timestamp;          // 8 bytes
 *   UINT32 Layer:8;            // bits 0..7
 *   UINT32 Event:8;           // bits 8..15
 *   UINT32 Sniffed:1;         // bit 16
 *   UINT32 Outbound:1;        // bit 17
 *   UINT32 Loopback:1;        // bit 18
 *   UINT32 Impostor:1;        // bit 19
 *   UINT32 IPv6:1;            // bit 20
 *   UINT32 IPChecksum:1;      // bit 21
 *   UINT32 TCPChecksum:1;     // bit 22
 *   UINT32 UDPChecksum:1;     // bit 23
 *   UINT32 Reserved1:8;       // bits 24..31
 *   UINT32 Reserved2;          // 4 bytes
 *   UINT8  Reserved3[64];      // 64 bytes
 */
@FieldOrder({"timestamp", "layerEventFlags", "reserved2", "reserved3"})
public class WinDivertAddress extends Structure {

    public long timestamp;
    public int layerEventFlags;
    public int reserved2;
    public byte[] reserved3 = new byte[64];

    public boolean isOutbound() {
        return (layerEventFlags & 0x00020000) != 0;  // Bit 17
    }

    public boolean isLoopback() {
        return (layerEventFlags & 0x00040000) != 0;  // Bit 18
    }

    public boolean isIPv6() {
        return (layerEventFlags & 0x00100000) != 0;  // Bit 20
    }

    public void setOutbound(boolean outbound) {
        if (outbound) {
            layerEventFlags |= 0x00020000;
        } else {
            layerEventFlags &= ~0x00020000;
        }
    }

    /**
     * Mark the IP/TCP/UDP checksums as invalid so WinDivert recomputes them
     * (or so the stack does not trust stale values on a hand-crafted packet).
     */
    public void clearChecksumFlags() {
        layerEventFlags &= ~0x00E00000;  // Bits 21..23: IPChecksum, TCPChecksum, UDPChecksum
    }

    /**
     * Copy this address, so an injected packet can carry a modified direction
     * without disturbing the address of the packet being processed.
     */
    public WinDivertAddress copy() {
        WinDivertAddress c = new WinDivertAddress();
        c.timestamp = this.timestamp;
        c.layerEventFlags = this.layerEventFlags;
        c.reserved2 = this.reserved2;
        System.arraycopy(this.reserved3, 0, c.reserved3, 0, this.reserved3.length);
        return c;
    }

    public PacketDirection getDirection() {
        return isOutbound() ? PacketDirection.OUTBOUND : PacketDirection.INBOUND;
    }
}
