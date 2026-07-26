package com.bunde.dpi;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Caches mapping between IP addresses and domain names extracted via DPI.
 * 
 * WHY THIS IS CRITICAL:
 * ─────────────────────
 * TLS SNI headers are only present in the first packet (TLS Client Hello).
 * Subsequent packets (and pre-existing HTTP/2 connections or TCP SYN packets)
 * carry no domain string in plain text.
 * 
 * By remembering that destination IP "142.250.190.46" maps to "google.com",
 * we can evaluate domain blocking rules for ALL packets to that IP!
 */
public class DomainIpMapper {

    private static final Logger log = LoggerFactory.getLogger(DomainIpMapper.class);

    private static final Map<String, String> ipToDomain = new ConcurrentHashMap<>();
    private static final int MAX_CACHE_SIZE = 20000;

    public static void bind(String ip, String domain) {
        if (ip == null || domain == null || ip.isEmpty() || domain.isEmpty()) return;

        if (ipToDomain.size() > MAX_CACHE_SIZE) {
            ipToDomain.clear();
        }

        String normalizedDomain = domain.toLowerCase().trim();
        ipToDomain.put(ip, normalizedDomain);
    }

    public static String getDomain(String ip) {
        if (ip == null) return null;
        return ipToDomain.get(ip);
    }

    public static void clear() {
        ipToDomain.clear();
    }
}
