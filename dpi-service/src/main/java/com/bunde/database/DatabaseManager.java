package com.bunde.database;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.stream.Collectors;

/**
 * Manages the SQLite database connection and initialization.
 * 
 * WHY SQLITE?
 * -----------
 * SQLite is an embedded database — it's just a single file (bunde.db).
 * No database server to install, configure, or manage. Perfect for a
 * personal firewall that needs persistent storage for rules, logs,
 * and settings.
 * 
 * INITIALIZATION FLOW:
 * --------------------
 * 1. Open (or create) the SQLite database file
 * 2. Enable WAL (Write-Ahead Logging) mode for concurrent reads
 * 3. Execute schema.sql to create tables (IF NOT EXISTS = safe to re-run)
 * 4. Create repository instances for each table
 * 
 * WAL MODE:
 * ---------
 * By default, SQLite locks the entire database during writes.
 * WAL mode allows concurrent readers while a write is in progress,
 * which is essential because:
 *   - Packet logger writes constantly (high write volume)
 *   - API server reads constantly (dashboard queries)
 *   - Both happen simultaneously
 * 
 * CONNECTION STRATEGY:
 * --------------------
 * We use a single connection for SQLite because:
 *   1. SQLite doesn't support true concurrent writes anyway
 *   2. Multiple connections to the same file add overhead
 *   3. We serialize writes through the async PacketLogger anyway
 * For reads, SQLite WAL mode allows the single connection to handle
 * concurrent read requests without blocking.
 */
public class DatabaseManager {

    private static final Logger log = LoggerFactory.getLogger(DatabaseManager.class);

    /** The SQLite database file path */
    private final String dbPath;

    /** The database connection (single connection, thread-safe with WAL) */
    private Connection connection;

    /** Repository for firewall_rules table */
    private RuleRepository ruleRepository;

    /** Repository for packet_logs table */
    private LogRepository logRepository;

    /** Repository for settings table */
    private SettingsRepository settingsRepository;

    /**
     * Create a DatabaseManager for the given database file.
     * 
     * @param dbPath Path to the SQLite database file.
     *               Will be created if it doesn't exist.
     *               Example: "bunde.db" (relative to working directory)
     */
    public DatabaseManager(String dbPath) {
        this.dbPath = dbPath;
    }

    /**
     * Initialize the database: open connection, create tables, set up repositories.
     * 
     * This method is idempotent — safe to call multiple times.
     * Tables use CREATE IF NOT EXISTS, so re-running won't destroy data.
     */
    public void initialize() {
        try {
            // --- Step 1: Open the SQLite database ---
            // JDBC URL format: jdbc:sqlite:<filepath>
            // If the file doesn't exist, SQLite creates it automatically.
            String url = "jdbc:sqlite:" + dbPath;
            connection = DriverManager.getConnection(url);
            log.info("Database opened: {}", Path.of(dbPath).toAbsolutePath());

            // --- Step 2: Enable WAL mode ---
            // WAL (Write-Ahead Logging) allows concurrent reads during writes.
            // Without WAL, readers block while the packet logger writes.
            try (Statement stmt = connection.createStatement()) {
                stmt.execute("PRAGMA journal_mode=WAL");
                stmt.execute("PRAGMA synchronous=NORMAL");  // Faster writes, still safe
                stmt.execute("PRAGMA foreign_keys=ON");     // Enforce foreign key constraints
            }
            log.info("Database configured: WAL mode enabled");

            // --- Step 3: Execute schema.sql to create tables ---
            executeSchema();

            // --- Step 4: Create repository instances ---
            ruleRepository = new RuleRepository(connection);
            logRepository = new LogRepository(connection);
            settingsRepository = new SettingsRepository(connection);

            log.info("Database initialization complete");

        } catch (SQLException e) {
            log.error("Failed to initialize database: {}", e.getMessage(), e);
            throw new RuntimeException("Database initialization failed", e);
        }
    }

    /**
     * Execute the schema.sql resource file to create/update tables.
     * 
     * The schema file is embedded in the JAR (src/main/resources/schema.sql).
     * All CREATE statements use IF NOT EXISTS, so this is safe to re-run
     * on every startup — it won't destroy existing data.
     */
    private void executeSchema() throws SQLException {
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("schema.sql")) {
            if (is == null) {
                log.warn("schema.sql not found in resources, skipping schema creation");
                return;
            }

            // Read the entire SQL file and remove comments
            String sql = new BufferedReader(new InputStreamReader(is))
                .lines()
                .map(line -> line.replaceAll("--.*", ""))
                .collect(Collectors.joining("\n"));

            // Execute each statement (split by semicolons)
            // SQLite doesn't support executing multiple statements in one call,
            // so we split and execute individually.
            try (Statement stmt = connection.createStatement()) {
                for (String statement : sql.split(";")) {
                    String trimmed = statement.trim();
                    if (!trimmed.isEmpty()) {
                        stmt.execute(trimmed);
                    }
                }
            }

            log.info("Database schema created/verified successfully");

        } catch (Exception e) {
            log.error("Failed to execute schema.sql: {}", e.getMessage(), e);
            throw new SQLException("Schema execution failed", e);
        }
    }

    /**
     * Get the connection (for repositories or direct queries).
     */
    public Connection getConnection() {
        return connection;
    }

    /**
     * Get the repository for firewall_rules operations.
     */
    public RuleRepository getRuleRepository() {
        return ruleRepository;
    }

    /**
     * Get the repository for packet_logs operations.
     */
    public LogRepository getLogRepository() {
        return logRepository;
    }

    /**
     * Get the repository for settings operations.
     */
    public SettingsRepository getSettingsRepository() {
        return settingsRepository;
    }

    /**
     * Close the database connection.
     * Called during firewall shutdown.
     */
    public void close() {
        try {
            if (connection != null && !connection.isClosed()) {
                connection.close();
                log.info("Database connection closed");
            }
        } catch (SQLException e) {
            log.warn("Error closing database: {}", e.getMessage());
        }
    }
}
