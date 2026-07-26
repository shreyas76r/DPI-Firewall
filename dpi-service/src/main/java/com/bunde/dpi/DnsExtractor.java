package com.bunde.dpi;

import com.bunde.parser.PacketParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts the queried domain name from DNS query packets.
 * 
 * WHY DNS EXTRACTION MATTERS:
 * ───────────────────────────
 * Before a browser can connect to "youtube.com", it must first resolve
 * the domain name to an IP address via DNS. The DNS query contains the
 * domain name in plain text, even if the website uses HTTPS.
 * 
 * By inspecting DNS queries, we can:
 *   1. Block domains at the DNS level (before any connection is established)
 *   2. Correlate IP addresses with domain names for later rule matching
 *   3. Detect when a blocked domain is being accessed
 * 
 * DNS QUERY PACKET STRUCTURE (UDP port 53):
 * ──────────────────────────────────────────
 * 
 *   ┌────────────────────────────────────────┐
 *   │ DNS Header (12 bytes)                  │
 *   │   Transaction ID (2 bytes)             │
 *   │   Flags (2 bytes)                      │
 *   │     QR=0 (query), Opcode=0 (standard)  │
 *   │   Questions Count (2 bytes)            │
 *   │   Answer Count (2 bytes)               │
 *   │   Authority Count (2 bytes)            │
 *   │   Additional Count (2 bytes)           │
 *   ├────────────────────────────────────────┤
 *   │ Question Section                       │
 *   │   Domain Name (variable, label format) │
 *   │     Example: youtube.com is encoded as:│
 *   │     [7]youtube[3]com[0]                │
 *   │     ─ 0x07 "youtube" 0x03 "com" 0x00  │
 *   │   Query Type (2 bytes): A=1, AAAA=28  │
 *   │   Query Class (2 bytes): IN=1          │
 *   └────────────────────────────────────────┘
 * 
 * DNS LABEL FORMAT:
 * ─────────────────
 * Domain names in DNS are encoded as a sequence of "labels":
 *   - Each label starts with a length byte
 *   - Followed by that many ASCII characters
 *   - The sequence ends with a zero-length label (0x00)
 * 
 * Example: "www.youtube.com" → [3]www[7]youtube[3]com[0]
 *   Hex: 03 77 77 77 07 79 6F 75 74 75 62 65 03 63 6F 6D 00
 * 
 * Ported from the C++ DPI::DNSExtractor class.
 */
public class DnsExtractor {

    private static final Logger log = LoggerFactory.getLogger(DnsExtractor.class);

    /** DNS header is always 12 bytes */
    private static final int DNS_HEADER_SIZE = 12;

    /** Maximum reasonable domain name length (per RFC 1035: 253 characters) */
    private static final int MAX_DOMAIN_LENGTH = 253;

    /** Maximum label length (per RFC 1035: 63 characters) */
    private static final int MAX_LABEL_LENGTH = 63;

    /**
     * Extract the queried domain name from a DNS query packet.
     * 
     * @param data   Raw packet bytes
     * @param offset Byte offset where the DNS payload starts (after UDP header)
     * @param length Length of the DNS payload
     * @return The queried domain name (e.g., "youtube.com"), or empty if not a DNS query
     */
    public static Optional<String> extractQuery(byte[] data, int offset, int length) {
        // DNS header is 12 bytes minimum
        if (length < DNS_HEADER_SIZE + 5) {  // +5 for minimum question (1 label + type + class)
            return Optional.empty();
        }

        // ─── Verify this is a DNS query (not a response) ───
        if (!isDnsQuery(data, offset, length)) {
            return Optional.empty();
        }

        try {
            // ─── Read the number of questions ───
            // Bytes 4-5 of the DNS header contain the question count
            int questionCount = PacketParser.readUint16(data, offset + 4);
            if (questionCount < 1) {
                return Optional.empty();
            }

            // ─── Parse the first question's domain name ───
            // The question section starts right after the 12-byte header
            int pos = offset + DNS_HEADER_SIZE;
            return parseDomainName(data, pos, offset + length);

        } catch (ArrayIndexOutOfBoundsException e) {
            log.trace("Malformed DNS query: {}", e.getMessage());
            return Optional.empty();
        }
    }

    /**
     * Check if this payload looks like a DNS query (not a response).
     * 
     * DNS Header Flags (bytes 2-3):
     *   Bit 0:    QR (Query/Response) — 0 = Query, 1 = Response
     *   Bits 1-4: Opcode — 0 = Standard query
     *   Bit 5:    AA (Authoritative Answer)
     *   Bit 6:    TC (Truncated)
     *   Bit 7:    RD (Recursion Desired)
     *   Bit 8:    RA (Recursion Available)
     *   Bits 12-15: RCODE (Response Code)
     * 
     * For a standard query: QR=0, Opcode=0
     */
    public static boolean isDnsQuery(byte[] data, int offset, int length) {
        if (length < DNS_HEADER_SIZE) return false;

        // Read the flags field (bytes 2-3)
        int flags = PacketParser.readUint16(data, offset + 2);

        // Check QR bit (bit 15): must be 0 for a query
        boolean isQuery = (flags & 0x8000) == 0;

        // Check Opcode (bits 11-14): must be 0 for a standard query
        int opcode = (flags >> 11) & 0x0F;

        return isQuery && opcode == 0;
    }

    /**
     * Parse a DNS domain name from the label-encoded format.
     * 
     * Reads labels one at a time, joining them with dots:
     *   [7]youtube[3]com[0] → "youtube.com"
     * 
     * Also handles DNS name compression (pointer labels), where a label
     * starting with bits 11xxxxxx is a pointer to another location in the packet.
     * 
     * @param data      Raw packet bytes
     * @param offset    Start of the domain name in the question section
     * @param endOfData End boundary of the DNS payload
     * @return The parsed domain name
     */
    private static Optional<String> parseDomainName(byte[] data, int offset, int endOfData) {
        StringBuilder domain = new StringBuilder();
        int pos = offset;
        int totalLength = 0;
        boolean jumped = false;

        while (pos < endOfData) {
            int labelLen = data[pos] & 0xFF;

            // ─── Check for end of name (null label) ───
            if (labelLen == 0) {
                break;
            }

            // ─── Check for DNS compression pointer ───
            // If the top 2 bits are set (11xxxxxx), this is a pointer
            // to another location in the DNS message
            if ((labelLen & 0xC0) == 0xC0) {
                if (pos + 1 >= endOfData) break;
                // The pointer is the lower 14 bits, used as offset from DNS header start
                // We don't follow pointers for simplicity in query extraction
                // (pointers are more common in responses than queries)
                break;
            }

            // ─── Validate label length ───
            if (labelLen > MAX_LABEL_LENGTH) {
                log.trace("DNS label too long: {} bytes", labelLen);
                return Optional.empty();
            }

            pos += 1;  // Skip the length byte

            // ─── Read the label characters ───
            if (pos + labelLen > endOfData) break;

            // Add a dot separator between labels (but not before the first one)
            if (domain.length() > 0) {
                domain.append('.');
            }

            domain.append(new String(data, pos, labelLen, StandardCharsets.US_ASCII));
            pos += labelLen;

            totalLength += labelLen + 1;
            if (totalLength > MAX_DOMAIN_LENGTH) {
                log.trace("DNS domain name exceeds max length");
                return Optional.empty();
            }
        }

        if (domain.length() == 0) {
            return Optional.empty();
        }

        String domainStr = domain.toString().toLowerCase();
        log.info("Extracted DNS query: {}", domainStr);
        return Optional.of(domainStr);
    }
}
