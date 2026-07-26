package com.bunde.dpi;

import com.bunde.engine.AppType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Classifies network traffic into application types based on the domain name.
 * 
 * HOW APP CLASSIFICATION WORKS:
 * ─────────────────────────────
 * After extracting a domain name (via SNI, HTTP Host, or DNS), we match it
 * against a table of known domain patterns to identify the application.
 * 
 * Examples:
 *   "www.youtube.com"     → AppType.YOUTUBE
 *   "api.github.com"      → AppType.GITHUB
 *   "edge-chat.instagram.com" → AppType.INSTAGRAM
 * 
 * The matching uses a "contains" check, so "youtube.com" matches any
 * subdomain like "www.youtube.com", "m.youtube.com", "i.ytimg.com", etc.
 * 
 * WHY IT MATTERS:
 * ───────────────
 * Application classification enables:
 *   - Blocking entire applications (e.g., "Block all YouTube traffic")
 *   - Statistics per application (e.g., "YouTube used 2GB today")
 *   - Dashboard display of traffic by application
 * 
 * Ported from the C++ DPI::sniToAppType function.
 */
public class AppClassifier {

    private static final Logger log = LoggerFactory.getLogger(AppClassifier.class);

    /**
     * Mapping of domain patterns to application types.
     * 
     * Each entry maps a substring that appears in the domain name to an AppType.
     * The map is ordered so that more specific patterns are checked first
     * (e.g., "instagram" before "facebook", since Instagram is owned by Meta/Facebook).
     * 
     * LinkedHashMap preserves insertion order for predictable matching.
     */
    private static final Map<String, AppType> DOMAIN_PATTERNS = new LinkedHashMap<>();

    static {
        // ─── Video & Streaming ───
        DOMAIN_PATTERNS.put("youtube",    AppType.YOUTUBE);    // youtube.com, youtu.be, ytimg.com
        DOMAIN_PATTERNS.put("ytimg",      AppType.YOUTUBE);    // YouTube image CDN
        DOMAIN_PATTERNS.put("googlevideo", AppType.YOUTUBE);   // YouTube video CDN
        DOMAIN_PATTERNS.put("netflix",    AppType.NETFLIX);    // netflix.com, nflxvideo.net
        DOMAIN_PATTERNS.put("nflx",       AppType.NETFLIX);    // Netflix CDN domains
        DOMAIN_PATTERNS.put("spotify",    AppType.SPOTIFY);    // spotify.com, scdn.co
        DOMAIN_PATTERNS.put("scdn",       AppType.SPOTIFY);    // Spotify CDN
        DOMAIN_PATTERNS.put("twitch",     AppType.TWITCH);     // twitch.tv

        // ─── Social Media ───
        DOMAIN_PATTERNS.put("instagram",  AppType.INSTAGRAM);  // instagram.com, cdninstagram.com
        DOMAIN_PATTERNS.put("facebook",   AppType.FACEBOOK);   // facebook.com, fbcdn.net
        DOMAIN_PATTERNS.put("fbcdn",      AppType.FACEBOOK);   // Facebook CDN
        DOMAIN_PATTERNS.put("fbsbx",      AppType.FACEBOOK);   // Facebook sandbox
        DOMAIN_PATTERNS.put("twitter",    AppType.TWITTER);    // twitter.com
        DOMAIN_PATTERNS.put("x.com",      AppType.TWITTER);    // X (formerly Twitter)
        DOMAIN_PATTERNS.put("twimg",      AppType.TWITTER);    // Twitter image CDN
        DOMAIN_PATTERNS.put("tiktok",     AppType.TIKTOK);     // tiktok.com
        DOMAIN_PATTERNS.put("tiktokcdn",  AppType.TIKTOK);     // TikTok CDN
        DOMAIN_PATTERNS.put("snapchat",   AppType.SNAPCHAT);   // snapchat.com
        DOMAIN_PATTERNS.put("snap",       AppType.SNAPCHAT);   // snap.com, snapkit.co
        DOMAIN_PATTERNS.put("reddit",     AppType.REDDIT);     // reddit.com, redd.it
        DOMAIN_PATTERNS.put("pinterest",  AppType.PINTEREST);  // pinterest.com
        DOMAIN_PATTERNS.put("linkedin",   AppType.LINKEDIN);   // linkedin.com

        // ─── Messaging ───
        DOMAIN_PATTERNS.put("whatsapp",   AppType.WHATSAPP);   // whatsapp.com, whatsapp.net
        DOMAIN_PATTERNS.put("telegram",   AppType.TELEGRAM);   // telegram.org, t.me
        DOMAIN_PATTERNS.put("discord",    AppType.DISCORD);    // discord.com, discordapp.com

        // ─── Communication ───
        DOMAIN_PATTERNS.put("zoom",       AppType.ZOOM);       // zoom.us, zoomgov.com

        // ─── Tech Giants ───
        DOMAIN_PATTERNS.put("google",     AppType.GOOGLE);     // google.com, googleapis.com
        DOMAIN_PATTERNS.put("gstatic",    AppType.GOOGLE);     // Google static content
        DOMAIN_PATTERNS.put("gmail",      AppType.GOOGLE);     // Gmail
        DOMAIN_PATTERNS.put("microsoft",  AppType.MICROSOFT);  // microsoft.com
        DOMAIN_PATTERNS.put("windows",    AppType.MICROSOFT);  // Windows Update domains
        DOMAIN_PATTERNS.put("office",     AppType.MICROSOFT);  // Office 365
        DOMAIN_PATTERNS.put("live.com",   AppType.MICROSOFT);  // Outlook, OneDrive
        DOMAIN_PATTERNS.put("amazon",     AppType.AMAZON);     // amazon.com, aws
        DOMAIN_PATTERNS.put("apple",      AppType.APPLE);      // apple.com, icloud.com
        DOMAIN_PATTERNS.put("icloud",     AppType.APPLE);      // iCloud

        // ─── Developer Tools ───
        DOMAIN_PATTERNS.put("github",     AppType.GITHUB);     // github.com, githubusercontent.com

        // ─── CDN / Infrastructure ───
        DOMAIN_PATTERNS.put("cloudflare", AppType.CLOUDFLARE); // cloudflare.com
    }

    /**
     * Classify a domain name into an application type.
     * 
     * @param domain The domain name (e.g., "www.youtube.com")
     * @return The identified AppType, or AppType.UNKNOWN if no match
     */
    public static AppType classify(String domain) {
        if (domain == null || domain.isEmpty()) {
            return AppType.UNKNOWN;
        }

        // Normalize to lowercase for case-insensitive matching
        String lowerDomain = domain.toLowerCase();

        // Check each pattern — first match wins
        for (Map.Entry<String, AppType> entry : DOMAIN_PATTERNS.entrySet()) {
            if (lowerDomain.contains(entry.getKey())) {
                log.trace("Classified {} as {}", domain, entry.getValue());
                return entry.getValue();
            }
        }

        // ─── Protocol-level classification based on port ───
        // (This is a fallback; usually classification is done by the caller
        //  who has port information)
        return AppType.UNKNOWN;
    }

    /**
     * Check if a domain belongs to a specific app type.
     * Useful for rule engine checks like "is this a social media site?"
     */
    public static boolean isDomainOfType(String domain, AppType type) {
        return classify(domain) == type;
    }
}
