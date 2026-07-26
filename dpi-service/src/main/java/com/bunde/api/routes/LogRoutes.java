package com.bunde.api.routes;

import com.bunde.database.LogRepository;
import io.javalin.http.Context;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * REST API routes for viewing and managing packet logs.
 * 
 * Endpoints:
 *   GET    /api/logs        -> Query logs with filters + pagination
 *   DELETE /api/logs        -> Clear all logs
 *   GET    /api/logs/export -> Export logs as CSV
 */
public class LogRoutes {

    private static final Logger log = LoggerFactory.getLogger(LogRoutes.class);
    private final LogRepository logRepository;

    public LogRoutes(LogRepository logRepository) {
        this.logRepository = logRepository;
    }

    /**
     * GET /api/logs?action=BLOCKED&domain=youtube&start=2024-01-01&end=2024-01-31&page=1&size=50
     * 
     * Query parameters (all optional):
     *   action - Filter by action: "BLOCKED", "ALLOWED", or "LOGGED"
     *   domain - Search by domain substring (case-insensitive)
     *   start  - Start date for date range filter (ISO 8601)
     *   end    - End date for date range filter
     *   page   - Page number (1-based, default: 1)
     *   size   - Page size (default: 50, max: 500)
     */
    public void getLogs(Context ctx) {
        // Parse query parameters
        String action = ctx.queryParam("action");
        String domain = ctx.queryParam("domain");
        String startDate = ctx.queryParam("start");
        String endDate = ctx.queryParam("end");
        int page = ctx.queryParamAsClass("page", Integer.class).getOrDefault(1);
        int size = Math.min(ctx.queryParamAsClass("size", Integer.class).getOrDefault(50), 500);

        int offset = (page - 1) * size;

        // Query database
        List<Map<String, Object>> logs = logRepository.findWithFilters(
            action, domain, startDate, endDate, size, offset);
        int totalCount = logRepository.countWithFilters(action, domain, startDate, endDate);

        // Build paginated response
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("data", logs);
        response.put("page", page);
        response.put("size", size);
        response.put("totalCount", totalCount);
        response.put("totalPages", (int) Math.ceil((double) totalCount / size));

        ctx.json(response);
    }

    /**
     * DELETE /api/logs
     * Clear all packet logs.
     */
    public void clearLogs(Context ctx) {
        int deleted = logRepository.deleteAll();
        ctx.json(Map.of("message", "Logs cleared", "deletedCount", deleted));
    }

    /**
     * GET /api/logs/export
     * Export logs as CSV file download.
     */
    public void exportCsv(Context ctx) {
        // Get all logs (no pagination for export)
        List<Map<String, Object>> logs = logRepository.findWithFilters(
            null, null, null, null, 100000, 0);

        // Build CSV content
        StringBuilder csv = new StringBuilder();
        csv.append("Timestamp,Direction,Source IP,Dest IP,Src Port,Dst Port,Protocol,Domain,Action,Rule,Reason,Size\n");

        for (Map<String, Object> row : logs) {
            csv.append(csvField(row.get("timestamp"))).append(",");
            csv.append(csvField(row.get("direction"))).append(",");
            csv.append(csvField(row.get("src_ip"))).append(",");
            csv.append(csvField(row.get("dst_ip"))).append(",");
            csv.append(csvField(row.get("src_port"))).append(",");
            csv.append(csvField(row.get("dst_port"))).append(",");
            csv.append(csvField(row.get("protocol"))).append(",");
            csv.append(csvField(row.get("domain"))).append(",");
            csv.append(csvField(row.get("action"))).append(",");
            csv.append(csvField(row.get("rule_name"))).append(",");
            csv.append(csvField(row.get("reason"))).append(",");
            csv.append(csvField(row.get("packet_size"))).append("\n");
        }

        ctx.header("Content-Type", "text/csv");
        ctx.header("Content-Disposition", "attachment; filename=dpi-firewall-logs.csv");
        ctx.result(csv.toString());
    }

    /** Escape a value for CSV (wrap in quotes if it contains commas) */
    private String csvField(Object value) {
        if (value == null) return "";
        String s = value.toString();
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }
}
