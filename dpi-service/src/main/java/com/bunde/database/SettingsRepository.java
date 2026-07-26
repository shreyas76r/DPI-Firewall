package com.bunde.database;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.*;
import java.util.HashMap;
import java.util.Map;

/**
 * Repository for the settings key-value table.
 * 
 * Settings are simple key-value pairs stored in SQLite:
 *   "log_retention_days" -> "30"
 *   "firewall_enabled"   -> "true"
 *   "api_port"           -> "9876"
 * 
 * All values are stored as strings and parsed as needed by the caller.
 * This keeps the database schema simple and extensible — adding a new
 * setting doesn't require a schema migration.
 */
public class SettingsRepository {

    private static final Logger log = LoggerFactory.getLogger(SettingsRepository.class);

    private final Connection connection;

    public SettingsRepository(Connection connection) {
        this.connection = connection;
    }

    /**
     * Get a setting value by key.
     * 
     * @param key          The setting name
     * @param defaultValue Value to return if the key doesn't exist
     * @return The setting value, or defaultValue if not found
     */
    public String get(String key, String defaultValue) {
        String sql = "SELECT value FROM settings WHERE key = ?";

        try (PreparedStatement stmt = connection.prepareStatement(sql)) {
            stmt.setString(1, key);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return rs.getString("value");
                }
            }
        } catch (SQLException e) {
            log.error("Failed to get setting '{}': {}", key, e.getMessage(), e);
        }

        return defaultValue;
    }

    /**
     * Get a setting as an integer.
     */
    public int getInt(String key, int defaultValue) {
        String value = get(key, null);
        if (value == null) return defaultValue;
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            log.warn("Setting '{}' is not a valid integer: '{}', using default: {}", key, value, defaultValue);
            return defaultValue;
        }
    }

    /**
     * Get a setting as a boolean.
     */
    public boolean getBoolean(String key, boolean defaultValue) {
        String value = get(key, null);
        if (value == null) return defaultValue;
        return "true".equalsIgnoreCase(value) || "1".equals(value) || "yes".equalsIgnoreCase(value);
    }

    /**
     * Set a setting value (insert or update).
     * Uses SQLite's INSERT OR REPLACE (upsert) for simplicity.
     * 
     * @param key   The setting name
     * @param value The setting value
     */
    public void set(String key, String value) {
        String sql = """
            INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """;

        try (PreparedStatement stmt = connection.prepareStatement(sql)) {
            stmt.setString(1, key);
            stmt.setString(2, value);
            stmt.executeUpdate();
            log.debug("Setting updated: {} = {}", key, value);

        } catch (SQLException e) {
            log.error("Failed to set setting '{}': {}", key, e.getMessage(), e);
        }
    }

    /**
     * Get all settings as a map (for the dashboard "Settings" page).
     */
    public Map<String, String> getAll() {
        Map<String, String> settings = new HashMap<>();
        String sql = "SELECT key, value FROM settings ORDER BY key";

        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {

            while (rs.next()) {
                settings.put(rs.getString("key"), rs.getString("value"));
            }

        } catch (SQLException e) {
            log.error("Failed to load settings: {}", e.getMessage(), e);
        }

        return settings;
    }
}
