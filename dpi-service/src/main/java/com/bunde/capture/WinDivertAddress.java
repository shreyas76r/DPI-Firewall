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

    public PacketDirection getDirection() {
        return isOutbound() ? PacketDirection.OUTBOUND : PacketDirection.INBOUND;
    }
}
