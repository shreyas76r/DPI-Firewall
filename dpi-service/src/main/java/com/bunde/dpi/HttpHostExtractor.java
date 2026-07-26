package com.bunde.dpi;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts the Host header from plain HTTP request packets.
 * 
 * WHY HTTP HOST EXTRACTION:
 * ─────────────────────────
 * While most modern websites use HTTPS (where we extract SNI instead),
 * some traffic is still unencrypted HTTP. In HTTP requests, the domain
 * is available in the "Host" header field.
 * 
 * HTTP REQUEST FORMAT:
 * ────────────────────
 *   GET / HTTP/1.1\r\n
 *   Host: www.example.com\r\n     ← THIS IS WHAT WE EXTRACT
 *   User-Agent: Mozilla/5.0...\r\n
 *   Accept: text/html\r\n
 *   \r\n                          ← Empty line marks end of headers
 * 
 * The Host header tells the server which website the client wants.
 * This is necessary because multiple websites can share the same IP address
 * (virtual hosting).
 * 
 * Ported from the C++ DPI::HTTPHostExtractor class.
 */
public class HttpHostExtractor {

    private static final Logger log = LoggerFactory.getLogger(HttpHostExtractor.class);

    /**
     * HTTP request methods that we recognize.
     * If the payload starts with one of these, it's likely an HTTP request.
     */
    private static final String[] HTTP_METHODS = {
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ",
        "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "
    };

    /**
     * The header name we're searching for, case-insensitive.
     * HTTP headers end with \r\n (CRLF).
     */
    private static final String HOST_HEADER_PREFIX = "host:";

    /**
     * Maximum number of bytes to scan for the Host header.
     * HTTP headers are typically within the first 2KB.
     * We limit the search to avoid scanning large request bodies.
     */
    private static final int MAX_SCAN_BYTES = 2048;

    /**
     * Extract the Host header value from an HTTP request payload.
     * 
     * @param data   Raw packet bytes
     * @param offset Byte offset where the HTTP payload starts (after TCP header)
     * @param length Length of the HTTP payload
     * @return The host value (e.g., "www.example.com"), or empty if not an HTTP request
     */
    public static Optional<String> extract(byte[] data, int offset, int length) {
        // ─── Step 1: Verify this looks like an HTTP request ───
        if (!isHttpRequest(data, offset, length)) {
            return Optional.empty();
        }

        // ─── Step 2: Search for the "Host:" header ───
        // Convert the relevant portion of the payload to a string for easier parsing.
        // We only scan the first MAX_SCAN_BYTES to avoid performance issues with large payloads.
        int scanLength = Math.min(length, MAX_SCAN_BYTES);
        String headerSection = new String(data, offset, scanLength, StandardCharsets.US_ASCII);

        // Search for "Host:" (case-insensitive)
        // HTTP headers are separated by \r\n (CRLF)
        String lowerHeaders = headerSection.toLowerCase();
        int hostIndex = lowerHeaders.indexOf("\r\n" + HOST_HEADER_PREFIX);

        if (hostIndex < 0) {
            // Try with just \n (some non-standard implementations)
            hostIndex = lowerHeaders.indexOf("\n" + HOST_HEADER_PREFIX);
            if (hostIndex < 0) {
                return Optional.empty();
            }
            hostIndex += 1;  // Skip the \n
        } else {
            hostIndex += 2;  // Skip the \r\n
        }

        // ─── Step 3: Extract the Host value ───
        // Move past "Host:" to the value
        int valueStart = hostIndex + HOST_HEADER_PREFIX.length();

        // Find the end of this header line (next \r\n or \n)
        int lineEnd = headerSection.indexOf('\r', valueStart);
        if (lineEnd < 0) {
            lineEnd = headerSection.indexOf('\n', valueStart);
        }
        if (lineEnd < 0) {
            lineEnd = Math.min(valueStart + 253, headerSection.length());
        }

        // Extract and clean the hostname
        String host = headerSection.substring(valueStart, lineEnd).trim().toLowerCase();

        // ─── Step 4: Remove port number if present ───
        // The Host header may include a port: "example.com:8080"
        // We only want the domain part.
        int colonIndex = host.indexOf(':');
        if (colonIndex > 0) {
            host = host.substring(0, colonIndex);
        }

        if (host.isEmpty() || host.length() > 253) {
            return Optional.empty();
        }

        log.debug("Extracted HTTP Host: {}", host);
        return Optional.of(host);
    }

    /**
     * Check if the payload looks like an HTTP request.
     * 
     * HTTP requests start with a method keyword followed by a space:
     *   "GET /path HTTP/1.1\r\n"
     *   "POST /api/data HTTP/1.1\r\n"
     * 
     * We check if the payload begins with a known HTTP method.
     * This is a quick O(1) check to avoid scanning non-HTTP traffic.
     */
    public static boolean isHttpRequest(byte[] data, int offset, int length) {
        // Need at least a few bytes to check the method
        if (length < 4) return false;

        // Convert the first 10 bytes to a string for method checking
        int checkLen = Math.min(length, 10);
        String start = new String(data, offset, checkLen, StandardCharsets.US_ASCII);

        // Check if the payload starts with a known HTTP method
        for (String method : HTTP_METHODS) {
            if (start.startsWith(method)) {
                return true;
            }
        }

        return false;
    }
}
