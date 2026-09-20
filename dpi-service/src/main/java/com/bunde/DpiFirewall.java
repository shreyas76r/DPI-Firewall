package com.bunde;

import com.bunde.api.ApiServer;
import com.bunde.api.websocket.LiveFeedHandler;
import com.bunde.database.DatabaseManager;
import com.bunde.database.AlertRepository;
import com.bunde.engine.FirewallRule;
import com.bunde.engine.RuleEngine;
import com.bunde.logging.PacketLogger;
import com.bunde.pipeline.PacketPipeline;
import com.bunde.stats.StatisticsEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * DPI FIREWALL - Main Entry Point
 * 
 * This is the main class that bootstraps the entire firewall system.
 * One command starts everything:
 *   java -jar build/libs/dpi-firewall-all.jar
 * 
 * STARTUP SEQUENCE:
 *   1. Initialize SQLite database (create tables if first run)
 *   2. Load firewall rules from database into the RuleEngine
 *   3. Start the StatisticsEngine (atomic counters for live stats)
 *   4. Start the async PacketLogger (batches log writes for performance)
 *   5. Start the Javalin API server (REST API + WebSocket + React dashboard)
 *   6. Start the PacketPipeline (WinDivert/WFP capture + DPI)
 *   7. Firewall is now ACTIVE - all traffic is being inspected
 * 
 * PACKET FLOW:
 *   Chrome -> Winsock -> TCP/IP Stack -> WFP -> WinDivert Driver
 *     -> Java DPI Engine -> Rule Engine -> ALLOW/BLOCK
 */
public class DpiFirewall {

    private static final Logger log = LoggerFactory.getLogger(DpiFirewall.class);

    /** Version string displayed in the dashboard and logs */
    public static final String VERSION = "1.0.0";

    /** Default port for the API server + dashboard */
    public static final int DEFAULT_API_PORT = 9876;

    /** Default number of WinDivert/WFP capture threads */
    public static final int DEFAULT_CAPTURE_THREADS = 2;

    // === All components (initialized in start(), cleaned up in stop()) ===
    private DatabaseManager databaseManager;
    private RuleEngine ruleEngine;
    private StatisticsEngine statsEngine;
    private PacketLogger packetLogger;
    private ApiServer apiServer;
    private PacketPipeline packetPipeline;
    private ScheduledExecutorService scheduler;

    /**
     * Entry point for running from command line or IDE.
     * 
     * Arguments:
     *   --open-dashboard  Automatically open http://localhost:9876 in default browser
     * 
     * Example usage:
     *   java -jar dpi-firewall-all.jar --open-dashboard
     *   gradle run                                       (dev mode)
     */
    public static void main(String[] args) {
        DpiFirewall firewall = new DpiFirewall();

        // Register shutdown hook for clean termination (Ctrl+C, kill, etc.)
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            log.info("Shutdown signal received...");
            firewall.stop();
        }, "shutdown-hook"));

        // Start all components
        firewall.start();

        // Handle --open-dashboard flag
        for (String arg : args) {
            if ("--open-dashboard".equals(arg)) {
                openDashboard();
                break;
            }
        }

        // Keep the main thread alive (daemon threads would die otherwise)
        try {
            Thread.currentThread().join();
        } catch (InterruptedException e) {
            log.info("Main thread interrupted, shutting down...");
        }
    }

    /**
     * Initialize and start all firewall components in dependency order.
     */
    public void start() {
        printBanner();

        // === 1. DATABASE ===
        log.info("[1/6] Initializing SQLite database...");
        String dbPath = resolveDatabasePath();
        databaseManager = new DatabaseManager(dbPath);
        databaseManager.initialize();
        log.info("  SQLite:        Connected ({})", dbPath);

        // === 2. RULE ENGINE ===
        log.info("[2/6] Loading firewall rules...");
        ruleEngine = new RuleEngine();
        List<FirewallRule> savedRules = databaseManager.getRuleRepository().findAll();
        ruleEngine.loadRules(savedRules);
        log.info("  Rule Engine:   {} rules loaded", savedRules.size());

        // === 3. STATISTICS ENGINE ===
        log.info("[3/6] Starting statistics engine...");
        statsEngine = new StatisticsEngine();
        log.info("  Stats Engine:  Running");

        // === 4. PACKET LOGGER ===
        log.info("[4/6] Starting async packet logger...");
        packetLogger = new PacketLogger(databaseManager.getLogRepository());
        packetLogger.setLogAllowedPackets(
            databaseManager.getSettingsRepository().getBoolean("log_allowed_packets", false)
        );
        packetLogger.start();
        log.info("  Packet Logger: Running (async batch mode)");

        // === 5. API SERVER (Javalin) ===
        log.info("[5/6] Starting API server...");
        AlertRepository alertRepository = new AlertRepository(databaseManager);
        
        apiServer = new ApiServer(
            ruleEngine,
            databaseManager.getRuleRepository(),
            databaseManager.getLogRepository(),
            databaseManager.getSettingsRepository(),
            alertRepository,
            statsEngine
        );
        apiServer.start(DEFAULT_API_PORT);
        log.info("  Dashboard:     http://localhost:{}", DEFAULT_API_PORT);

        // === 6. PACKET PIPELINE (WinDivert/WFP) ===
        log.info("[6/6] Starting packet pipeline (WFP bridge)...");
        LiveFeedHandler liveFeed = apiServer.getLiveFeedHandler();
        packetPipeline = new PacketPipeline(
            ruleEngine, statsEngine, packetLogger, liveFeed, DEFAULT_CAPTURE_THREADS
        );

        boolean captureStarted = packetPipeline.start();
        if (captureStarted) {
            log.info("  WFP Bridge:    Connected (WinDivert)");
            log.info("  Packet Engine: Running ({} capture threads)", DEFAULT_CAPTURE_THREADS);
        } else {
            log.warn("  WFP Bridge:    FAILED (run as Administrator!)");
            log.warn("  The dashboard and API are still available,");
            log.warn("  but packet capture is disabled.");
        }

        // Reset flow connection tracker whenever rules are added/modified/deleted
        ruleEngine.setOnRuleChangeListener(() -> {
            if (packetPipeline != null && packetPipeline.getWorker() != null) {
                log.info("Rule change detected: resetting flow connection tracker");
                packetPipeline.getWorker().resetConnectionTracker();
            }
        });

        // === Start scheduled tasks ===
        startScheduledTasks();

        // === Print ready banner ===
        printReadyBanner(captureStarted, savedRules.size());
    }

    /**
     * Gracefully stop all components in reverse order.
     */
    public void stop() {
        log.info("Stopping DPI Firewall...");

        // Stop scheduler first
        if (scheduler != null) {
            scheduler.shutdown();
        }

        // Stop packet capture
        if (packetPipeline != null) {
            packetPipeline.stop();
        }

        // Stop API server
        if (apiServer != null) {
            apiServer.stop();
        }

        // Flush and stop logger
        if (packetLogger != null) {
            packetLogger.stop();
        }

        // Persist rule hit counts before closing database
        if (ruleEngine != null && databaseManager != null) {
            databaseManager.getRuleRepository().updateHitCounts(ruleEngine.getAllRules());
        }

        // Close database
        if (databaseManager != null) {
            databaseManager.close();
        }

        log.info("DPI Firewall stopped.");
    }

    /**
     * Start periodic background tasks:
     *   - Stats rate calculation (every 1 second)
     *   - WebSocket stats broadcast (every 1 second)
     *   - Hit count persistence (every 60 seconds)
     *   - Log pruning (every hour)
     */
    private void startScheduledTasks() {
        scheduler = Executors.newScheduledThreadPool(2, r -> {
            Thread t = new Thread(r, "dpi-scheduler");
            t.setDaemon(true);
            return t;
        });

        LiveFeedHandler liveFeed = apiServer.getLiveFeedHandler();

        // Update stats rates and broadcast to WebSocket clients every second
        scheduler.scheduleAtFixedRate(() -> {
            try {
                statsEngine.updateRates();

                // Build stats snapshot and broadcast
                Map<String, Object> stats = new LinkedHashMap<>();
                stats.put("totalPackets", statsEngine.getTotalPackets());
                stats.put("totalBlocked", statsEngine.getTotalBlocked());
                stats.put("totalAllowed", statsEngine.getTotalAllowed());
                stats.put("packetsPerSecond", statsEngine.getPacketsPerSecond());
                stats.put("bytesPerSecond", statsEngine.getBytesPerSecond());
                stats.put("activeConnections", statsEngine.getActiveConnections());
                stats.put("tcpPackets", statsEngine.getTcpPackets());
                stats.put("udpPackets", statsEngine.getUdpPackets());
                stats.put("icmpPackets", statsEngine.getIcmpPackets());
                stats.put("otherPackets", statsEngine.getOtherPackets());
                liveFeed.broadcastStats(stats);
            } catch (Exception e) {
                log.trace("Stats broadcast error: {}", e.getMessage());
            }
        }, 1, 1, TimeUnit.SECONDS);

        // Persist rule hit counts to database every 60 seconds
        scheduler.scheduleAtFixedRate(() -> {
            try {
                databaseManager.getRuleRepository().updateHitCounts(ruleEngine.getAllRules());
            } catch (Exception e) {
                log.warn("Hit count persistence error: {}", e.getMessage());
            }
        }, 60, 60, TimeUnit.SECONDS);
    }

    /**
     * Print the startup banner.
     */
    private void printBanner() {
        log.info("==========================================");
        log.info("  DPI Firewall v{}", VERSION);
        log.info("  Real-Time Deep Packet Inspection");
        log.info("==========================================");
    }

    /**
     * Print the ready banner after all components are initialized.
     */
    private void printReadyBanner(boolean wfpConnected, int ruleCount) {
        log.info("==========================================");
        log.info("  DPI Firewall v{}", VERSION);
        log.info("==========================================");
        log.info("  Dashboard:     http://localhost:{}", DEFAULT_API_PORT);
        log.info("  WFP Bridge:    {}", wfpConnected ? "Connected" : "OFFLINE");
        log.info("  Packet Engine: {}", wfpConnected ? "Running" : "Disabled");
        log.info("  Rule Engine:   {} rules loaded", ruleCount);
        log.info("  SQLite:        Connected");
        log.info("  Firewall:      {}", wfpConnected ? "ACTIVE" : "API-ONLY MODE");
        log.info("==========================================");
        log.info("  Press Ctrl+C to stop.");
    }

    /**
     * Open the dashboard URL in the user's default browser.
     */
    private static void openDashboard() {
        try {
            String url = "http://localhost:" + DEFAULT_API_PORT;
            log.info("Opening dashboard: {}", url);
            Runtime.getRuntime().exec(new String[]{"cmd", "/c", "start", url});
        } catch (Exception e) {
            log.warn("Could not open browser: {}. Open http://localhost:{} manually.",
                     e.getMessage(), DEFAULT_API_PORT);
        }
    }

    /**
     * Resolve the SQLite database file path.
     * Ensures the database is stored in the project directory regardless of CWD.
     */
    private static String resolveDatabasePath() {
        try {
            String jarPath = DpiFirewall.class.getProtectionDomain()
                .getCodeSource().getLocation().toURI().getPath();
            if (jarPath.length() > 2 && jarPath.charAt(0) == '/' && jarPath.charAt(2) == ':') {
                jarPath = jarPath.substring(1);
            }
            java.io.File jarFile = new java.io.File(jarPath);
            if (jarFile.exists() && jarFile.getParentFile() != null) {
                java.io.File projectRoot = jarFile.getParentFile()
                    .getParentFile()
                    .getParentFile()
                    .getParentFile();
                if (projectRoot.exists() && projectRoot.isDirectory()) {
                    java.io.File dbFile = new java.io.File(projectRoot, "dpifirewall.db");
                    return dbFile.getAbsolutePath();
                }
            }
        } catch (Exception e) {
            log.warn("Could not resolve project root for database, defaulting to local dpifirewall.db");
        }
        return "dpifirewall.db";
    }
}
