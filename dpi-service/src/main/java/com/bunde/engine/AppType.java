package com.bunde.engine;

/**
 * Application types detected via Deep Packet Inspection.
 * Primarily classified by SNI (Server Name Indication) in TLS handshakes,
 * HTTP Host headers, and DNS queries.
 * 
 * Ported from the C++ DPI::AppType enum.
 */
public enum AppType {
    UNKNOWN,

    // Protocol-level classifications
    HTTP,
    HTTPS,
    DNS,
    TLS,
    QUIC,

    // Specific applications (detected via SNI domain matching)
    GOOGLE,
    FACEBOOK,
    YOUTUBE,
    TWITTER,
    INSTAGRAM,
    NETFLIX,
    AMAZON,
    MICROSOFT,
    APPLE,
    WHATSAPP,
    TELEGRAM,
    TIKTOK,
    SPOTIFY,
    ZOOM,
    DISCORD,
    GITHUB,
    CLOUDFLARE,
    REDDIT,
    LINKEDIN,
    TWITCH,
    SNAPCHAT,
    PINTEREST;

    /**
     * Get a user-friendly display name.
     */
    public String displayName() {
        return switch (this) {
            case UNKNOWN -> "Unknown";
            case HTTP -> "HTTP";
            case HTTPS -> "HTTPS";
            case DNS -> "DNS";
            case TLS -> "TLS";
            case QUIC -> "QUIC";
            default -> {
                // Convert ENUM_NAME to Title Case
                String name = name();
                yield name.charAt(0) + name.substring(1).toLowerCase();
            }
        };
    }
}
