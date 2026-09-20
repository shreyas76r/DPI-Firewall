package com.bunde.dpi;

import com.bunde.parser.PacketParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts the Server Name Indication (SNI) from TLS Client Hello messages.
 * 
 * WHY SNI MATTERS:
 * ────────────────
 * Modern websites use HTTPS (TLS encryption), so we can't read the HTTP Host
 * header. However, during the TLS handshake, the client sends a "Client Hello"
 * message that contains the hostname in PLAIN TEXT. This is the SNI extension.
 * 
 * This is how every modern firewall (corporate and personal) knows which
 * websites you're visiting, even though the traffic is encrypted.
 * 
 * Example: When Chrome connects to https://youtube.com:
 *   1. Chrome sends a TCP SYN to establish the connection
 *   2. After TCP handshake, Chrome sends a TLS Client Hello
 *   3. The Client Hello contains SNI = "youtube.com" (UNENCRYPTED!)
 *   4. Our firewall reads this SNI and decides to BLOCK or ALLOW
 *   5. If blocked, we drop the packet — Chrome shows "site can't be reached"
 * 
 * TLS CLIENT HELLO STRUCTURE:
 * ───────────────────────────
 * The TLS Client Hello is nested inside several layers of headers:
 * 
 *   ┌─────────────────────────────────────────────────┐
 *   │ TLS Record Header (5 bytes)                     │
 *   │   Content Type: 0x16 (Handshake)                │
 *   │   Version: 0x0301 (TLS 1.0) or 0x0303 (TLS 1.2)│
 *   │   Length: (2 bytes)                              │
 *   ├─────────────────────────────────────────────────┤
 *   │ Handshake Header (4 bytes)                      │
 *   │   Type: 0x01 (Client Hello)                     │
 *   │   Length: (3 bytes)                              │
 *   ├─────────────────────────────────────────────────┤
 *   │ Client Hello Body                               │
 *   │   Client Version (2 bytes)                      │
 *   │   Random (32 bytes)                             │
 *   │   Session ID Length (1 byte)                    │
 *   │   Session ID (variable)                         │
 *   │   Cipher Suites Length (2 bytes)                │
 *   │   Cipher Suites (variable)                      │
 *   │   Compression Methods Length (1 byte)           │
 *   │   Compression Methods (variable)                │
 *   │   Extensions Length (2 bytes)                   │
 *   │   Extensions (variable)                         │
 *   │     ┌───────────────────────────────────────┐   │
 *   │     │ SNI Extension (type 0x0000)           │   │
 *   │     │   Extension Type: 0x0000 (2 bytes)    │   │
 *   │     │   Extension Length (2 bytes)           │   │
 *   │     │   SNI List Length (2 bytes)            │   │
 *   │     │   SNI Type: 0x00 = hostname (1 byte)  │   │
 *   │     │   SNI Length (2 bytes)                 │   │
 *   │     │   SNI Value: "youtube.com" ← TARGET   │   │
 *   │     └───────────────────────────────────────┘   │
 *   └─────────────────────────────────────────────────┘
 * 
 * Ported from the C++ DPI::SNIExtractor class.
 * Original: include/sni_extractor.h, src/sni_extractor.cpp
 */
public class SniExtractor {

    private static final Logger log = LoggerFactory.getLogger(SniExtractor.class);

    // ─── TLS Constants ───

    /** TLS Record Layer content type for handshake messages */
    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;

    /** Handshake message type for Client Hello */
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;

    /** Extension type for Server Name Indication (SNI) */
    private static final int EXTENSION_SNI = 0x0000;

    /** SNI name type for a DNS hostname */
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    /**
     * Extract the SNI hostname from a TLS Client Hello in the TCP payload.
     * 
     * @param data     The raw packet bytes
     * @param offset   Offset where the TCP payload starts (after TCP header)
     * @param length   Length of the TCP payload
     * @return Optional containing the hostname (e.g., "youtube.com"),
     *         or empty if this is not a TLS Client Hello or SNI is not present
     */
    public static Optional<String> extract(byte[] data, int offset, int length) {
        // ─── Step 1: Verify this is a TLS Handshake record ───
        // Minimum TLS record: 5 (record header) + 4 (handshake header) + 34 (Client Hello min)
        if (!isTLSClientHello(data, offset, length)) {
            return Optional.empty();
        }

        try {
            int clientHelloPos = -1;
            int maxCheck = Math.min(offset + 15, offset + length - 4);
            for (int i = offset + 5; i <= maxCheck; i++) {
                if ((data[i] & 0xFF) == HANDSHAKE_CLIENT_HELLO) {
                    clientHelloPos = i;
                    break;
                }
            }

            if (clientHelloPos == -1) {
                return Optional.empty();
            }

            // Move past Handshake Type (1 byte) + Handshake Length (3 bytes)
            int pos = clientHelloPos + 4;

            // Skip Client Version (2 bytes)
            pos += 2;

            // Skip Random (32 bytes)
            pos += 32;

            // ─── Step 6: Skip Session ID ───
            // First byte is the length of the Session ID (0-32)
            if (pos >= offset + length) return Optional.empty();
            int sessionIdLen = data[pos] & 0xFF;
            pos += 1 + sessionIdLen;  // Skip length byte + Session ID data

            // ─── Step 7: Skip Cipher Suites ───
            // 2-byte length field, followed by that many bytes of cipher suite data
            if (pos + 2 > offset + length) return Optional.empty();
            int cipherSuitesLen = PacketParser.readUint16(data, pos);
            pos += 2 + cipherSuitesLen;

            // ─── Step 8: Skip Compression Methods ───
            // 1-byte length field, followed by that many bytes
            if (pos >= offset + length) return Optional.empty();
            int compressionLen = data[pos] & 0xFF;
            pos += 1 + compressionLen;

            // ─── Step 9: Read Extensions ───
            // 2-byte length field for the total extensions block
            if (pos + 2 > offset + length) return Optional.empty();
            int extensionsLen = PacketParser.readUint16(data, pos);
            pos += 2;

            int extensionsEnd = pos + extensionsLen;
            if (extensionsEnd > offset + length) {
                extensionsEnd = offset + length;  // Clamp to available data
            }

            // ─── Step 10: Iterate through extensions to find SNI ───
            // Each extension has:
            //   - Type (2 bytes): identifies the extension
            //   - Length (2 bytes): length of extension data
            //   - Data (variable): the extension content
            while (pos + 4 <= extensionsEnd) {
                int extType = PacketParser.readUint16(data, pos);
                int extLen = PacketParser.readUint16(data, pos + 2);
                pos += 4;  // Move past type + length

                if (extType == EXTENSION_SNI) {
                    // ─── Found the SNI extension! ───
                    // SNI extension data layout:
                    //   SNI List Length (2 bytes)
                    //   For each entry:
                    //     Name Type (1 byte): 0x00 = hostname
                    //     Name Length (2 bytes)
                    //     Name (variable): the actual hostname string
                    return parseSniExtension(data, pos, extLen);
                }

                pos += extLen;  // Skip to next extension
            }

            // No SNI extension found (rare, but possible with older clients)
            return Optional.empty();

        } catch (ArrayIndexOutOfBoundsException e) {
            // Malformed packet — don't crash, just return empty
            log.trace("Malformed TLS Client Hello: {}", e.getMessage());
            return Optional.empty();
        }
    }

    /**
     * Parse the SNI extension data to extract the hostname.
     * 
     * @param data   Raw packet bytes
     * @param offset Start of the SNI extension data
     * @param length Length of the SNI extension data
     * @return The hostname, or empty if not found
     */
    private static Optional<String> parseSniExtension(byte[] data, int offset, int length) {
        if (length < 5) return Optional.empty();

        int pos = offset;

        // SNI List Length (2 bytes) — usually equals length - 2
        // int sniListLen = PacketParser.readUint16(data, pos);
        pos += 2;

        // SNI entry: Name Type (1 byte)
        int nameType = data[pos] & 0xFF;
        pos += 1;

        if (nameType != SNI_TYPE_HOSTNAME) {
            // Not a hostname entry (very rare)
            return Optional.empty();
        }

        // Name Length (2 bytes)
        int nameLen = PacketParser.readUint16(data, pos);
        pos += 2;

        // Bounds check
        if (nameLen <= 0 || pos + nameLen > offset + length + 4) {
            return Optional.empty();
        }

        // ─── Extract the hostname string! ───
        // This is the gold: the actual domain name in plain ASCII
        String hostname = new String(data, pos, nameLen, StandardCharsets.US_ASCII)
            .toLowerCase()  // Normalize to lowercase
            .trim();

        // Validate: hostname should look reasonable (letters, digits, dots, hyphens)
        if (hostname.isEmpty() || hostname.length() > 253) {
            return Optional.empty();
        }

        log.info("Extracted TLS SNI: {}", hostname);
        return Optional.of(hostname);
    }

    /**
     * Quick check if this payload looks like a TLS Client Hello.
     * Used to avoid parsing non-TLS traffic.
     * 
     * We check:
     *   Byte 0: Content Type must be 0x16 (Handshake)
     *   Byte 5: Handshake Type must be 0x01 (Client Hello)
     * 
     * @param data   Raw packet bytes
     * @param offset Payload offset
     * @param length Payload length
     * @return true if this appears to be a TLS Client Hello
     */
    public static boolean isTLSClientHello(byte[] data, int offset, int length) {
        // Need at least: 5 (TLS record header) + 4 (handshake header) + 2 (version) = 11 bytes
        if (length < 11) return false;

        // Check Content Type = Handshake (0x16)
        if ((data[offset] & 0xFF) != CONTENT_TYPE_HANDSHAKE) return false;

        // Check TLS version is reasonable (0x0300 to 0x0304 = SSL3.0 to TLS 1.3)
        int majorVersion = data[offset + 1] & 0xFF;
        if (majorVersion != 0x03) return false;

        // Check for Client Hello handshake type (0x01) in bytes 5..15
        int maxCheck = Math.min(offset + 15, offset + length - 4);
        for (int i = offset + 5; i <= maxCheck; i++) {
            if ((data[i] & 0xFF) == HANDSHAKE_CLIENT_HELLO) {
                return true;
            }
        }

        return false;
    }
}
