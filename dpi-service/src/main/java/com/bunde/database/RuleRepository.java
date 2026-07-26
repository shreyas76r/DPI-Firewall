package com.bunde.database;

import com.bunde.engine.FirewallRule;
import com.bunde.engine.RuleAction;
import com.bunde.engine.RuleType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Repository for CRUD operations on the firewall_rules table.
 * 
 * This class handles all database interactions for firewall rules:
 *   - Load all rules (on startup, to populate the RuleEngine)
 *   - Add a new rule (from the dashboard)
 *   - Update an existing rule (edit from dashboard)
 *   - Delete a rule
 *   - Toggle a rule's enabled/disabled state
 *   - Update hit counts (periodic flush from RuleEngine)
 * 
 * All methods are synchronized on the Connection to prevent concurrent
 * SQLite write conflicts. Reads are safe under WAL mode.
 */
public class RuleRepository {

    private static final Logger log = LoggerFactory.getLogger(RuleRepository.class);

    private final Connection connection;

    public RuleRepository(Connection connection) {
        this.connection = connection;
    }

    /**
     * Load all rules from the database, ordered by priority.
     * Called once on startup to populate the RuleEngine.
     * 
     * @return List of all rules, sorted by priority (lowest first)
     */
    public List<FirewallRule> findAll() {
        List<FirewallRule> rules = new ArrayList<>();
        String sql = "SELECT * FROM firewall_rules ORDER BY priority ASC";

        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {

            while (rs.next()) {
                rules.add(mapRow(rs));
            }

        } catch (SQLException e) {
            log.error("Failed to load rules: {}", e.getMessage(), e);
        }

        return rules;
    }

    /**
     * Find a single rule by ID.
     */
    public FirewallRule findById(int id) {
        String sql = "SELECT * FROM firewall_rules WHERE id = ?";

        try (PreparedStatement stmt = connection.prepareStatement(sql)) {
            stmt.setInt(1, id);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return mapRow(rs);
                }
            }
        } catch (SQLException e) {
            log.error("Failed to find rule id={}: {}", id, e.getMessage(), e);
        }

        return null;
    }

    /**
     * Insert a new rule into the database.
     * 
     * @param rule The rule to insert (id will be set after insertion)
     * @return The inserted rule with its auto-generated ID
     */
    public FirewallRule insert(FirewallRule rule) {
        String sql = """
            INSERT INTO firewall_rules (name, type, action, value, priority, enabled, category)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """;

        try (PreparedStatement stmt = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            stmt.setString(1, rule.getName());
            stmt.setString(2, rule.getType().name());
            stmt.setString(3, rule.getAction().name());
            stmt.setString(4, rule.getValue());
            stmt.setInt(5, rule.getPriority());
            stmt.setInt(6, rule.isEnabled() ? 1 : 0);
            stmt.setString(7, rule.getCategory());

            stmt.executeUpdate();

            // Get the auto-generated ID
            try (ResultSet keys = stmt.getGeneratedKeys()) {
                if (keys.next()) {
                    rule.setId(keys.getInt(1));
                }
            }

            log.info("Rule inserted: {}", rule);
            return rule;

        } catch (SQLException e) {
            log.error("Failed to insert rule: {}", e.getMessage(), e);
            throw new RuntimeException("Failed to insert rule", e);
        }
    }

    /**
     * Update an existing rule in the database.
     * 
     * @param rule The rule with updated fields
     * @return true if the rule was found and updated
     */
    public boolean update(FirewallRule rule) {
        String sql = """
            UPDATE firewall_rules 
            SET name = ?, type = ?, action = ?, value = ?, priority = ?,
                enabled = ?, category = ?, updated_at = datetime('now')
            WHERE id = ?
            """;

        try (PreparedStatement stmt = connection.prepareStatement(sql)) {
            stmt.setString(1, rule.getName());
            stmt.setString(2, rule.getType().name());
            stmt.setString(3, rule.getAction().name());
            stmt.setString(4, rule.getValue());
            stmt.setInt(5, rule.getPriority());
            stmt.setInt(6, rule.isEnabled() ? 1 : 0);
            stmt.setString(7, rule.getCategory());
            stmt.setInt(8, rule.getId());

            int rows = stmt.executeUpdate();
            if (rows > 0) {
                log.info("Rule updated: {}", rule);
                return true;
            }
            return false;

        } catch (SQLException e) {
            log.error("Failed to update rule id={}: {}", rule.getId(), e.getMessage(), e);
            return false;
        }
    }

    /**
     * Delete a rule by ID.
     * 
     * @return true if the rule was found and deleted
     */
    public boolean delete(int id) {
        String sql = "DELETE FROM firewall_rules WHERE id = ?";

        try (PreparedStatement stmt = connection.prepareStatement(sql)) {
            stmt.setInt(1, id);
            int rows = stmt.executeUpdate();
            if (rows > 0) {
                log.info("Rule deleted: id={}", id);
                return true;
            }
            return false;

        } catch (SQLException e) {
            log.error("Failed to delete rule id={}: {}", id, e.getMessage(), e);
            return false;
        }
    }

    /**
     * Toggle a rule's enabled/disabled state.
     * 
     * @return true if the rule was found and toggled
     */
    public boolean toggleEnabled(int id) {
        String sql = """
            UPDATE firewall_rules 
            SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END,
                updated_at = datetime('now')
            WHERE id = ?
            """;

        try (PreparedStatement stmt = connection.prepareStatement(sql)) {
            stmt.setInt(1, id);
            int rows = stmt.executeUpdate();
            if (rows > 0) {
                log.info("Rule toggled: id={}", id);
                return true;
            }
            return false;

        } catch (SQLException e) {
            log.error("Failed to toggle rule id={}: {}", id, e.getMessage(), e);
            return false;
        }
    }

    /**
     * Update hit counts for all rules from the in-memory RuleEngine.
     * Called periodically to persist hit counts to the database.
     * 
     * @param rules List of rules with updated hit counts
     */
    public void updateHitCounts(List<FirewallRule> rules) {
        String sql = "UPDATE firewall_rules SET hit_count = ? WHERE id = ?";

        try (PreparedStatement stmt = connection.prepareStatement(sql)) {
            for (FirewallRule rule : rules) {
                stmt.setLong(1, rule.getHitCount());
                stmt.setInt(2, rule.getId());
                stmt.addBatch();
            }
            stmt.executeBatch();

        } catch (SQLException e) {
            log.error("Failed to update hit counts: {}", e.getMessage(), e);
        }
    }

    /**
     * Get total number of rules.
     */
    public int count() {
        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM firewall_rules")) {
            if (rs.next()) {
                return rs.getInt(1);
            }
        } catch (SQLException e) {
            log.error("Failed to count rules: {}", e.getMessage(), e);
        }
        return 0;
    }

    // ═══════════════════════════════════════════════════════════════
    // Row mapping
    // ═══════════════════════════════════════════════════════════════

    /**
     * Map a ResultSet row to a FirewallRule object.
     */
    private FirewallRule mapRow(ResultSet rs) throws SQLException {
        FirewallRule rule = new FirewallRule();
        rule.setId(rs.getInt("id"));
        rule.setName(rs.getString("name"));
        rule.setType(RuleType.valueOf(rs.getString("type")));
        rule.setAction(RuleAction.valueOf(rs.getString("action")));
        rule.setValue(rs.getString("value"));
        rule.setPriority(rs.getInt("priority"));
        rule.setEnabled(rs.getInt("enabled") == 1);
        rule.setCategory(rs.getString("category"));
        rule.setHitCount(rs.getLong("hit_count"));

        // Parse timestamps (SQLite stores as TEXT in ISO 8601 format)
        String createdAt = rs.getString("created_at");
        if (createdAt != null) {
            rule.setCreatedAt(Instant.parse(createdAt.replace(" ", "T") + "Z"));
        }
        String updatedAt = rs.getString("updated_at");
        if (updatedAt != null) {
            rule.setUpdatedAt(Instant.parse(updatedAt.replace(" ", "T") + "Z"));
        }

        return rule;
    }
}
