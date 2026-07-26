package com.bunde.api.routes;

import com.bunde.database.AlertRepository;
import io.javalin.http.Context;

import java.util.Map;

public class AlertRoutes {

    private final AlertRepository alertRepository;

    public AlertRoutes(AlertRepository alertRepository) {
        this.alertRepository = alertRepository;
    }

    /**
     * GET /api/alerts?limit=50&offset=0&unread=false
     */
    public void getAlerts(Context ctx) {
        int limit = ctx.queryParamAsClass("limit", Integer.class).getOrDefault(50);
        int offset = ctx.queryParamAsClass("offset", Integer.class).getOrDefault(0);
        Boolean unreadOnly = ctx.queryParamAsClass("unread", Boolean.class).getOrDefault(false);

        ctx.json(alertRepository.getAlerts(limit, offset, unreadOnly));
    }

    /**
     * POST /api/alerts
     * Body: { "severity": "WARNING", "message": "High traffic detected" }
     */
    public void createAlert(Context ctx) {
        Map<String, String> body = ctx.bodyAsClass(Map.class);
        String severity = body.getOrDefault("severity", "INFO");
        String message = body.get("message");

        if (message == null || message.trim().isEmpty()) {
            ctx.status(400).json(Map.of("error", "Message is required"));
            return;
        }

        alertRepository.createAlert(severity, message);
        ctx.status(201).json(Map.of("status", "success"));
    }

    /**
     * PATCH /api/alerts/:id/read
     */
    public void markAsRead(Context ctx) {
        int id = ctx.pathParamAsClass("id", Integer.class).get();
        if (alertRepository.markAsRead(id)) {
            ctx.json(Map.of("status", "success"));
        } else {
            ctx.status(404).json(Map.of("error", "Alert not found"));
        }
    }

    /**
     * POST /api/alerts/read-all
     */
    public void markAllAsRead(Context ctx) {
        if (alertRepository.markAllAsRead()) {
            ctx.json(Map.of("status", "success"));
        } else {
            ctx.json(Map.of("status", "no_unread_alerts"));
        }
    }
    
    /**
     * DELETE /api/alerts
     */
    public void clearAlerts(Context ctx) {
        alertRepository.clearAlerts();
        ctx.json(Map.of("status", "success"));
    }
}
