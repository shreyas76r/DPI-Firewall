package com.bunde.api.routes;

import com.bunde.database.SettingsRepository;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import io.javalin.http.Context;

import java.util.Map;

/**
 * REST API routes for application settings.
 * 
 * Endpoints:
 *   GET /api/settings       -> Get all settings
 *   PUT /api/settings/:key  -> Update a setting
 */
public class SettingsRoutes {

    private static final Gson gson = new Gson();
    private final SettingsRepository settingsRepository;

    public SettingsRoutes(SettingsRepository settingsRepository) {
        this.settingsRepository = settingsRepository;
    }

    /**
     * GET /api/settings
     * Returns all settings as key-value pairs.
     */
    public void getSettings(Context ctx) {
        ctx.json(settingsRepository.getAll());
    }

    /**
     * PUT /api/settings/:key
     * Update a single setting.
     * 
     * Request body: { "value": "new_value" }
     */
    public void updateSetting(Context ctx) {
        String key = ctx.pathParam("key");
        JsonObject json = gson.fromJson(ctx.body(), JsonObject.class);

        if (!json.has("value")) {
            ctx.status(400).json(Map.of("error", "Missing 'value' field"));
            return;
        }

        String value = json.get("value").getAsString();
        settingsRepository.set(key, value);

        ctx.json(Map.of("key", key, "value", value, "message", "Setting updated"));
    }
}
