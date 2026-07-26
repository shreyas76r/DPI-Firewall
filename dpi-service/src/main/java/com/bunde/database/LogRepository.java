package com.bunde.database;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.*;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Repository for operations on the packet_logs table.
 * 
 * WRITE PATTERN:
 * --------------
 * Log entries are NOT written one-by-one. Instead, the async PacketLogger
 * batches entries and calls insertBatch() periodically. This is critical
 * because:
 *   1. SQLite can handle ~50K inserts/sec in batch mode vs ~60/sec individually
 *   2. Each individual insert creates a transaction (huge I/O overhead)
 *   3. Batching reduces disk writes and improves SSD longevity
 * 
 * READ PATTERN:
 * -------------
 * The dashboard "Logs" page queries this table with filters:
 *   - Date range (today, last 7 days, custom)
 *   - Action filter (blocked only, allowed only)
 *   - Domain search
 *   - Pagination (50 entries per page)
 * All queries use the pre-built indexes for fast response.
 */
public class LogRepository {

    private static final Logger log = LoggerFactory.getLogger(LogRepository.class);

    private final Connection connection;

    public LogRepository(Connection connection) {
        this.connection = connection;
    }

    /**
     * Log entry data transfer object for batch inserts.
     * 
     * We use a simple record instead of a full model class because
     * log entries are write-heavy and don't need business logic.
     */
    public record LogEntry(
        String timestamp,
        String direction,
        String srcIp,
        String dstIp,
        Integer srcPort,
        Integer dstPort,
        String protocol,
        String domain,
        String action,
        Integer ruleId,
        String ruleName,
        String reason,
        int packetSize
    ) {}

    /**
     * Insert a batch of log entries in a single transaction.
     * 
     * This is the primary write method, called by the async PacketLogger.
     * All entries are inserted within a single transaction for performance.
     * 
     * @param entries List of log entries to insert
     */
    public void insertBatch(List<LogEntry> entries) {
        if (entries.isEmpty()) return;

        String sql = """
            INSERT INTO packet_logs 
            (timestamp, direction, src_ip, dst_ip, src_port, dst_port, 
             protocol, domain, action, rule_id, rule_name, reason, packet_size)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """;

        try {
            // Wrap all inserts in a single transaction
            connection.setAutoCommit(false);

            try (PreparedStatement stmt = connection.prepareStatement(sql)) {
                for (LogEntry entry : entries) {
                    stmt.setString(1, entry.timestamp());
                    stmt.setString(2, entry.direction());
                    stmt.setString(3, entry.srcIp());
                    stmt.setString(4, entry.dstIp());

                    // Ports can be null (for ICMP packets)
                    if (entry.srcPort() != null) {
                        stmt.setInt(5, entry.srcPort());
                    } else {
                        stmt.setNull(5, Types.INTEGER);
                    }
                    if (entry.dstPort() != null) {
                        stmt.setInt(6, entry.dstPort());
                    } else {
                        stmt.setNull(6, Types.INTEGER);
                    }

                    stmt.setString(7, entry.protocol());
                    stmt.setString(8, entry.domain());
                    stmt.setString(9, entry.action());

                    if (entry.ruleId() != null) {
                        stmt.setInt(10, entry.ruleId());
                    } else {
                        stmt.setNull(10, Types.INTEGER);
                    }

                    stmt.setString(11, entry.ruleName());
                    stmt.setString(12, entry.reason());
                    stmt.setInt(13, entry.packetSize());

                    stmt.addBatch();
                }
                stmt.executeBatch();
            }

            connection.commit();

        } catch (SQLException e) {
            log.error("Failed to insert log batch ({} entries): {}", entries.size(), e.getMessage());
            try {
                connection.rollback();
            } catch (SQLException rollbackEx) {
                log.error("Rollback failed: {}", rollbackEx.getMessage());
            }
        } finally {
            try {
                connection.setAutoCommit(true);
            } catch (SQLException e) {
                log.error("Failed to restore autocommit: {}", e.getMessage());
            }
        }
    }

    /**
     * Query log entries with filters and pagination.
     * Used by the dashboard "Logs" page.
     * 
     * @param action    Filter by action ("BLOCKED", "ALLOWED", or null for all)
     * @param domain    Filter by domain substring (case-insensitive search)
     * @param startDate Filter by start date (ISO 8601 string, e.g., "2024-01-15")
     * @param endDate   Filter by end date
     * @param limit     Max entries to return (pagination page size)
     * @param offset    Offset for pagination (page * limit)
     * @return List of log entries as maps (for easy JSON serialization)
     */
    public List<Map<String, Object>> findWithFilters(String action, String domain,
                                                      String startDate, String endDate,
                                                      int limit, int offset) {
        List<Map<String, Object>> results = new ArrayList<>();

        // Build dynamic SQL with optional filters
        StringBuilder sql = new StringBuilder("SELECT * FROM packet_logs WHERE 1=1");
        List<Object> params = new ArrayList<>();

        if (action != null && !action.isEmpty()) {
            sql.append(" AND action = ?");
            params.add(action);
        }
        if (domain != null && !domain.isEmpty()) {
            sql.append(" AND domain LIKE ?");
            params.add("%" + domain + "%");
        }
        if (startDate != null && !startDate.isEmpty()) {
            sql.append(" AND timestamp >= ?");
            params.add(startDate);
        }
        if (endDate != null && !endDate.isEmpty()) {
            sql.append(" AND timestamp <= ?");
            params.add(endDate);
        }

        sql.append(" ORDER BY timestamp DESC LIMIT ? OFFSET ?");
        params.add(limit);
        params.add(offset);

        try (PreparedStatement stmt = connection.prepareStatement(sql.toString())) {
            for (int i = 0; i < params.size(); i++) {
                Object param = params.get(i);
                if (param instanceof String) {
                    stmt.setString(i + 1, (String) param);
                } else if (param instanceof Integer) {
                    stmt.setInt(i + 1, (Integer) param);
                }
            }

            try (ResultSet rs = stmt.executeQuery()) {
                ResultSetMetaData meta = rs.getMetaData();
                int colCount = meta.getColumnCount();

                while (rs.next()) {
                    Map<String, Object> row = new HashMap<>();
                    for (int i = 1; i <= colCount; i++) {
                        row.put(meta.getColumnName(i), rs.getObject(i));
                    }
                    results.add(row);
                }
            }

        } catch (SQLException e) {
            log.error("Failed to query logs: {}", e.getMessage(), e);
        }

        return results;
    }

    /**
     * Count total log entries matching the given filters.
     * Used for pagination (to calculate total pages).
     */
    public int countWithFilters(String action, String domain, String startDate, String endDate) {
        StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM packet_logs WHERE 1=1");
        List<Object> params = new ArrayList<>();

        if (action != null && !action.isEmpty()) {
            sql.append(" AND action = ?");
            params.add(action);
        }
        if (domain != null && !domain.isEmpty()) {
            sql.append(" AND domain LIKE ?");
            params.add("%" + domain + "%");
        }
        if (startDate != null && !startDate.isEmpty()) {
            sql.append(" AND timestamp >= ?");
            params.add(startDate);
        }
        if (endDate != null && !endDate.isEmpty()) {
            sql.append(" AND timestamp <= ?");
            params.add(endDate);
        }

        try (PreparedStatement stmt = connection.prepareStatement(sql.toString())) {
            for (int i = 0; i < params.size(); i++) {
                Object param = params.get(i);
                if (param instanceof String) {
                    stmt.setString(i + 1, (String) param);
                } else if (param instanceof Integer) {
                    stmt.setInt(i + 1, (Integer) param);
                }
            }

            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return rs.getInt(1);
                }
            }

        } catch (SQLException e) {
            log.error("Failed to count logs: {}", e.getMessage(), e);
        }

        return 0;
    }

    /**
     * Delete old log entries beyond the retention period.
     * Called periodically by the maintenance scheduler.
     * 
     * @param olderThan Delete entries with timestamp before this (ISO 8601)
     * @return Number of entries deleted
     */
    public int deleteOlderThan(String olderThan) {
        String sql = "DELETE FROM packet_logs WHERE timestamp < ?";

        try (PreparedStatement stmt = connection.prepareStatement(sql)) {
            stmt.setString(1, olderThan);
            int deleted = stmt.executeUpdate();
            if (deleted > 0) {
                log.info("Pruned {} old log entries (before {})", deleted, olderThan);
            }
            return deleted;

        } catch (SQLException e) {
            log.error("Failed to prune old logs: {}", e.getMessage(), e);
            return 0;
        }
    }

    /**
     * Delete ALL log entries.
     * Called from the dashboard "Clear Logs" button.
     */
    public int deleteAll() {
        try (Statement stmt = connection.createStatement()) {
            int deleted = stmt.executeUpdate("DELETE FROM packet_logs");
            log.info("All log entries cleared ({} entries)", deleted);
            return deleted;

        } catch (SQLException e) {
            log.error("Failed to clear logs: {}", e.getMessage(), e);
            return 0;
        }
    }

    /**
     * Get top blocked domains for the statistics page.
     * 
     * @param limit Number of top domains to return
     * @return List of {domain, count} maps
     */
    public List<Map<String, Object>> getTopBlockedDomains(int limit) {
        List<Map<String, Object>> results = new ArrayList<>();
        String sql = """
            SELECT domain, COUNT(*) as count 
            FROM packet_logs 
            WHERE action = 'BLOCKED' AND domain IS NOT NULL
            GROUP BY domain 
            ORDER BY count DESC 
            LIMIT ?
            """;

        try (PreparedStatement stmt = connection.prepareStatement(sql)) {
            stmt.setInt(1, limit);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> row = new HashMap<>();
                    row.put("domain", rs.getString("domain"));
                    row.put("count", rs.getInt("count"));
                    results.add(row);
                }
            }
        } catch (SQLException e) {
            log.error("Failed to get top blocked domains: {}", e.getMessage(), e);
        }

        return results;
    }

    /**
     * Get top blocked IPs for the statistics page.
     */
    public List<Map<String, Object>> getTopBlockedIPs(int limit) {
        List<Map<String, Object>> results = new ArrayList<>();
        String sql = """
            SELECT dst_ip, COUNT(*) as count 
            FROM packet_logs 
            WHERE action = 'BLOCKED'
            GROUP BY dst_ip 
            ORDER BY count DESC 
            LIMIT ?
            """;

        try (PreparedStatement stmt = connection.prepareStatement(sql)) {
            stmt.setInt(1, limit);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> row = new HashMap<>();
                    row.put("ip", rs.getString("dst_ip"));
                    row.put("count", rs.getInt("count"));
                    results.add(row);
                }
            }
        } catch (SQLException e) {
            log.error("Failed to get top blocked IPs: {}", e.getMessage(), e);
        }

        return results;
    }
}
