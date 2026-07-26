package com.bunde.database;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class AlertRepository {

    private static final Logger log = LoggerFactory.getLogger(AlertRepository.class);
    private final DatabaseManager dbManager;

    public AlertRepository(DatabaseManager dbManager) {
        this.dbManager = dbManager;
    }

    /**
     * Create a new alert
     */
    public void createAlert(String severity, String message) {
        String sql = "INSERT INTO alerts (severity, message, timestamp) VALUES (?, ?, ?)";
        try (Connection conn = dbManager.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, severity);
            stmt.setString(2, message);
            stmt.setString(3, Instant.now().toString());
            stmt.executeUpdate();
        } catch (SQLException e) {
            log.error("Failed to create alert: {}", e.getMessage(), e);
        }
    }

    /**
     * Get recent alerts
     */
    public List<Map<String, Object>> getAlerts(int limit, int offset, Boolean unreadOnly) {
        List<Map<String, Object>> alerts = new ArrayList<>();
        String sql = "SELECT * FROM alerts " + 
                     (unreadOnly != null && unreadOnly ? "WHERE is_read = 0 " : "") +
                     "ORDER BY timestamp DESC LIMIT ? OFFSET ?";
                     
        try (Connection conn = dbManager.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            
            stmt.setInt(1, limit);
            stmt.setInt(2, offset);
            
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> alert = new LinkedHashMap<>();
                    alert.put("id", rs.getInt("id"));
                    alert.put("severity", rs.getString("severity"));
                    alert.put("message", rs.getString("message"));
                    alert.put("isRead", rs.getInt("is_read") == 1);
                    alert.put("timestamp", rs.getString("timestamp"));
                    alerts.add(alert);
                }
            }
        } catch (SQLException e) {
            log.error("Failed to fetch alerts: {}", e.getMessage(), e);
        }
        return alerts;
    }

    /**
     * Mark an alert as read
     */
    public boolean markAsRead(int id) {
        String sql = "UPDATE alerts SET is_read = 1 WHERE id = ?";
        try (Connection conn = dbManager.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setInt(1, id);
            return stmt.executeUpdate() > 0;
        } catch (SQLException e) {
            log.error("Failed to mark alert {} as read: {}", id, e.getMessage(), e);
            return false;
        }
    }

    /**
     * Mark all alerts as read
     */
    public boolean markAllAsRead() {
        String sql = "UPDATE alerts SET is_read = 1 WHERE is_read = 0";
        try (Connection conn = dbManager.getConnection();
             Statement stmt = conn.createStatement()) {
            return stmt.executeUpdate(sql) > 0;
        } catch (SQLException e) {
            log.error("Failed to mark all alerts as read: {}", e.getMessage(), e);
            return false;
        }
    }
    
    /**
     * Delete all alerts
     */
    public boolean clearAlerts() {
        String sql = "DELETE FROM alerts";
        try (Connection conn = dbManager.getConnection();
             Statement stmt = conn.createStatement()) {
            return stmt.executeUpdate(sql) > 0;
        } catch (SQLException e) {
            log.error("Failed to clear alerts: {}", e.getMessage(), e);
            return false;
        }
    }
}
