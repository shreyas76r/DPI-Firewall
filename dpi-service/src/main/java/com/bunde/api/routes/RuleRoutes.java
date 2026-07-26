package com.bunde.api.routes;

import com.bunde.database.RuleRepository;
import com.bunde.engine.*;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import io.javalin.http.Context;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Map;

/**
 * REST API routes for firewall rule management (CRUD).
 * 
 * Endpoints:
 *   GET    /api/rules            → List all rules (sorted by priority)
 *   POST   /api/rules            → Create a new rule
 *   PUT    /api/rules/:id        → Update an existing rule
 *   DELETE /api/rules/:id        → Delete a rule
 *   PATCH  /api/rules/:id/toggle → Toggle rule enabled/disabled
 * 
 * When rules are modified through the API, both the database (RuleRepository)
 * and the in-memory engine (RuleEngine) are updated to keep them in sync.
 */
public class RuleRoutes {

    private static final Logger log = LoggerFactory.getLogger(RuleRoutes.class);
    private static final Gson gson = new Gson();

    private final RuleEngine ruleEngine;
    private final RuleRepository ruleRepository;

    public RuleRoutes(RuleEngine ruleEngine, RuleRepository ruleRepository) {
        this.ruleEngine = ruleEngine;
        this.ruleRepository = ruleRepository;
    }

    /**
     * GET /api/rules
     * Returns all rules sorted by priority.
     */
    public void getAllRules(Context ctx) {
        List<FirewallRule> rules = ruleEngine.getAllRules();
        ctx.json(rules);
    }

    /**
     * POST /api/rules
     * Create a new firewall rule.
     * 
     * Request body (JSON):
     * {
     *   "name": "Block YouTube",
     *   "type": "BLOCK_DOMAIN",
     *   "action": "BLOCK",
     *   "value": "youtube.com",
     *   "priority": 10,
     *   "category": "social_media"
     * }
     */
    public void createRule(Context ctx) {
        try {
            JsonObject json = gson.fromJson(ctx.body(), JsonObject.class);

            // Validate required fields
            if (!json.has("name") || !json.has("type") || !json.has("value")) {
                ctx.status(400).json(Map.of("error", "Missing required fields: name, type, value"));
                return;
            }

            // Build the rule from the request
            FirewallRule rule = new FirewallRule();
            rule.setName(json.get("name").getAsString().trim());
            RuleType type = RuleType.valueOf(json.get("type").getAsString());
            rule.setType(type);

            String rawValue = json.get("value").getAsString().trim();
            if ((type == RuleType.BLOCK_DOMAIN || type == RuleType.ALLOW_DOMAIN) && !rawValue.startsWith("*")) {
                rawValue = rawValue.toLowerCase()
                    .replaceFirst("^https?://", "")
                    .replaceAll("/.*$", "")
                    .trim();
            }
            rule.setValue(rawValue);

            // Optional fields with defaults
            rule.setAction(json.has("action")
                ? RuleAction.valueOf(json.get("action").getAsString())
                : RuleAction.BLOCK);
            rule.setPriority(json.has("priority")
                ? json.get("priority").getAsInt()
                : 100);
            rule.setCategory(json.has("category")
                ? json.get("category").getAsString()
                : "custom");
            rule.setEnabled(json.has("enabled")
                ? json.get("enabled").getAsBoolean()
                : true);

            // Save to database (gets auto-generated ID)
            FirewallRule saved = ruleRepository.insert(rule);

            // Add to the in-memory rule engine (rebuilds lookup tables)
            ruleEngine.addRule(saved);

            log.info("Rule created via API: {}", saved);
            ctx.status(201).json(saved);

        } catch (IllegalArgumentException e) {
            ctx.status(400).json(Map.of("error", "Invalid rule type or action: " + e.getMessage()));
        } catch (Exception e) {
            log.error("Failed to create rule: {}", e.getMessage(), e);
            ctx.status(500).json(Map.of("error", "Failed to create rule: " + e.getMessage()));
        }
    }

    /**
     * PUT /api/rules/:id
     * Update an existing rule.
     */
    public void updateRule(Context ctx) {
        try {
            int id = Integer.parseInt(ctx.pathParam("id"));
            JsonObject json = gson.fromJson(ctx.body(), JsonObject.class);

            // Find existing rule
            FirewallRule existing = ruleRepository.findById(id);
            if (existing == null) {
                ctx.status(404).json(Map.of("error", "Rule not found: " + id));
                return;
            }

            // Apply updates (only update fields that are present in the request)
            if (json.has("name")) existing.setName(json.get("name").getAsString());
            if (json.has("type")) existing.setType(RuleType.valueOf(json.get("type").getAsString()));
            if (json.has("action")) existing.setAction(RuleAction.valueOf(json.get("action").getAsString()));
            if (json.has("value")) existing.setValue(json.get("value").getAsString());
            if (json.has("priority")) existing.setPriority(json.get("priority").getAsInt());
            if (json.has("category")) existing.setCategory(json.get("category").getAsString());
            if (json.has("enabled")) existing.setEnabled(json.get("enabled").getAsBoolean());

            // Save to database
            ruleRepository.update(existing);

            // Update in-memory engine
            ruleEngine.updateRule(existing);

            log.info("Rule updated via API: {}", existing);
            ctx.json(existing);

        } catch (NumberFormatException e) {
            ctx.status(400).json(Map.of("error", "Invalid rule ID"));
        } catch (Exception e) {
            log.error("Failed to update rule: {}", e.getMessage(), e);
            ctx.status(500).json(Map.of("error", "Failed to update rule: " + e.getMessage()));
        }
    }

    /**
     * DELETE /api/rules/:id
     * Delete a rule.
     */
    public void deleteRule(Context ctx) {
        try {
            int id = Integer.parseInt(ctx.pathParam("id"));

            boolean deleted = ruleRepository.delete(id);
            if (!deleted) {
                ctx.status(404).json(Map.of("error", "Rule not found: " + id));
                return;
            }

            // Remove from in-memory engine
            ruleEngine.removeRule(id);

            log.info("Rule deleted via API: id={}", id);
            ctx.json(Map.of("message", "Rule deleted", "id", id));

        } catch (NumberFormatException e) {
            ctx.status(400).json(Map.of("error", "Invalid rule ID"));
        }
    }

    /**
     * PATCH /api/rules/:id/toggle
     * Toggle a rule's enabled/disabled state.
     */
    public void toggleRule(Context ctx) {
        try {
            int id = Integer.parseInt(ctx.pathParam("id"));

            boolean toggled = ruleRepository.toggleEnabled(id);
            if (!toggled) {
                ctx.status(404).json(Map.of("error", "Rule not found: " + id));
                return;
            }

            // Toggle in the in-memory engine too
            ruleEngine.toggleRule(id);

            // Return the updated rule
            FirewallRule updated = ruleRepository.findById(id);
            ctx.json(updated);

        } catch (NumberFormatException e) {
            ctx.status(400).json(Map.of("error", "Invalid rule ID"));
        }
    }
}
