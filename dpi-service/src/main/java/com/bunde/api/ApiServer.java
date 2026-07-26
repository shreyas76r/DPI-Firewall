package com.bunde.api;

import com.bunde.api.routes.*;
import com.bunde.api.websocket.LiveFeedHandler;
import com.bunde.database.AlertRepository;
import com.bunde.database.LogRepository;
import com.bunde.database.RuleRepository;
import com.bunde.database.SettingsRepository;
import com.bunde.engine.RuleEngine;
import com.bunde.stats.StatisticsEngine;
import io.javalin.Javalin;
import io.javalin.http.staticfiles.Location;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Embedded web server using Javalin.
 * 
 * This class sets up:
 *   1. REST API endpoints (under /api/*)
 *   2. WebSocket endpoint (ws://localhost:9876/ws)
 *   3. Static file serving for the React dashboard (from classpath:/static/)
 * 
 * WHY JAVALIN?
 * ------------
 * Javalin is a lightweight embedded web server (~1MB) built on top of
 * Jetty. It supports REST, WebSocket, and static files in one package.
 * No external web server (like Tomcat or Nginx) is needed.
 * 
 * API DESIGN:
 * -----------
 *   GET    /api/status           → Firewall status (running, uptime, stats)
 *   POST   /api/firewall/start   → Start packet capture
 *   POST   /api/firewall/stop    → Stop packet capture
 * 
 *   GET    /api/rules            → List all rules
 *   POST   /api/rules            → Create a new rule
 *   PUT    /api/rules/:id        → Update a rule
 *   DELETE /api/rules/:id        → Delete a rule
 *   PATCH  /api/rules/:id/toggle → Toggle rule enabled/disabled
 * 
 *   GET    /api/logs             → Query packet logs (with filters)
 *   DELETE /api/logs             → Clear all logs
 *   GET    /api/logs/export      → Export logs as CSV
 * 
 *   GET    /api/alerts           → Query alerts
 *   DELETE /api/alerts/:id       → Delete alert
 * 
 *   GET    /api/stats            → Live statistics snapshot
 *   GET    /api/stats/top-domains → Top blocked domains
 *   GET    /api/stats/top-ips    → Top blocked IPs
 * 
 *   GET    /api/settings         → Get all settings
 *   PUT    /api/settings/:key    → Update a setting
 * 
 *   WS     /ws                   → WebSocket for real-time updates
 * 
 * CORS:
 * -----
 * During development, the React dev server (localhost:5173) makes
 * cross-origin requests to the API (localhost:9876). CORS headers
 * are configured to allow this. In production, the React app is
 * served from the same origin (embedded in the JAR).
 */
public class ApiServer {

    private static final Logger log = LoggerFactory.getLogger(ApiServer.class);

    private final RuleEngine ruleEngine;
    private final RuleRepository ruleRepository;
    private final LogRepository logRepository;
    private final SettingsRepository settingsRepository;
    private final AlertRepository alertRepository;
    private final StatisticsEngine statsEngine;
    private final LiveFeedHandler liveFeedHandler;

    private Javalin app;

    public ApiServer(RuleEngine ruleEngine,
                     RuleRepository ruleRepository,
                     LogRepository logRepository,
                     SettingsRepository settingsRepository,
                     AlertRepository alertRepository,
                     StatisticsEngine statsEngine) {
        this.ruleEngine = ruleEngine;
        this.ruleRepository = ruleRepository;
        this.logRepository = logRepository;
        this.settingsRepository = settingsRepository;
        this.alertRepository = alertRepository;
        this.statsEngine = statsEngine;
        this.liveFeedHandler = new LiveFeedHandler();
    }

    /**
     * Start the Javalin web server on the given port.
     * 
     * @param port The port to listen on (default: 9876)
     */
    public void start(int port) {
        app = Javalin.create(config -> {
            // --- CORS configuration ---
            // Allow requests from the React dev server during development
            config.bundledPlugins.enableCors(cors -> {
                cors.addRule(rule -> {
                    rule.anyHost();  // Allow all origins (for dev + production)
                });
            });

            // --- Static files ---
            // Serve the React dashboard from the classpath /static/ directory.
            // In production, the React build output is copied here before packaging.
            // Javalin serves index.html for the root path (/).
            config.staticFiles.add(staticFiles -> {
                staticFiles.hostedPath = "/";
                staticFiles.directory = "/static";
                staticFiles.location = Location.CLASSPATH;
            });

            // --- Single Page Application mode ---
            // For React Router: any path that doesn't match an API route
            // or static file should return index.html (client-side routing).
            config.spaRoot.addFile("/", "/static/index.html", Location.CLASSPATH);

        }).start(port);

        // --- Register API routes ---
        registerRoutes();

        // --- Register WebSocket ---
        app.ws("/ws", ws -> {
            ws.onConnect(liveFeedHandler::onConnect);
            ws.onClose(liveFeedHandler::onClose);
            ws.onError(liveFeedHandler::onError);
        });

        log.info("API server started on port {}", port);
        log.info("Dashboard:  http://localhost:{}", port);
        log.info("API:        http://localhost:{}/api/status", port);
        log.info("WebSocket:  ws://localhost:{}/ws", port);
    }

    /**
     * Register all REST API route handlers.
     * Each route group is in its own class for organization.
     */
    private void registerRoutes() {
        // Status & control routes
        StatusRoutes statusRoutes = new StatusRoutes(statsEngine);
        app.get("/api/status", statusRoutes::getStatus);
        app.post("/api/firewall/start", statusRoutes::startFirewall);
        app.post("/api/firewall/stop", statusRoutes::stopFirewall);

        // Rule management routes
        RuleRoutes ruleRoutes = new RuleRoutes(ruleEngine, ruleRepository);
        app.get("/api/rules", ruleRoutes::getAllRules);
        app.post("/api/rules", ruleRoutes::createRule);
        app.put("/api/rules/{id}", ruleRoutes::updateRule);
        app.delete("/api/rules/{id}", ruleRoutes::deleteRule);
        app.patch("/api/rules/{id}/toggle", ruleRoutes::toggleRule);

        // Log viewing routes
        LogRoutes logRoutes = new LogRoutes(logRepository);
        app.get("/api/logs", logRoutes::getLogs);
        app.delete("/api/logs", logRoutes::clearLogs);
        app.get("/api/logs/export", logRoutes::exportCsv);

        // Statistics routes
        StatsRoutes statsRoutes = new StatsRoutes(statsEngine, logRepository);
        app.get("/api/stats", statsRoutes::getStats);
        app.get("/api/stats/top-domains", statsRoutes::getTopDomains);
        app.get("/api/stats/top-ips", statsRoutes::getTopIPs);
        app.get("/api/stats/top-apps", statsRoutes::getTopApps);

        // Settings routes
        SettingsRoutes settingsRoutes = new SettingsRoutes(settingsRepository);
        app.get("/api/settings", settingsRoutes::getSettings);
        app.put("/api/settings/{key}", settingsRoutes::updateSetting);

        // Alert routes
        AlertRoutes alertRoutes = new AlertRoutes(alertRepository);
        app.get("/api/alerts", alertRoutes::getAlerts);
        app.post("/api/alerts", alertRoutes::createAlert);
        app.patch("/api/alerts/{id}/read", alertRoutes::markAsRead);
        app.post("/api/alerts/read-all", alertRoutes::markAllAsRead);
        app.delete("/api/alerts", alertRoutes::clearAlerts);

        log.info("API routes registered");
    }

    /**
     * Get the WebSocket live feed handler (for pushing events from the pipeline).
     */
    public LiveFeedHandler getLiveFeedHandler() {
        return liveFeedHandler;
    }

    /**
     * Stop the web server.
     */
    public void stop() {
        if (app != null) {
            app.stop();
            log.info("API server stopped");
        }
    }
}
