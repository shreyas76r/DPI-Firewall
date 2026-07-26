-- ============================================================
-- DPI Firewall — SQLite Database Schema
-- ============================================================
-- 
-- This file creates all tables needed by the firewall service.
-- It is executed once on first startup (if the database doesn't exist).
-- SQLite is used because:
--   1. No separate database server needed (it's just a file)
--   2. Zero configuration — works out of the box
--   3. Perfect for single-process applications
--   4. ACID compliant with WAL mode for concurrent reads
-- 
-- Tables:
--   firewall_rules  — User-defined block/allow rules
--   packet_logs     — History of blocked/allowed packets
--   settings        — Key-value configuration store
-- ============================================================

-- ──────────────────────────────────────────────────────────────
-- FIREWALL RULES TABLE
-- ──────────────────────────────────────────────────────────────
-- Stores all user-defined firewall rules.
-- Rules are loaded into memory (RuleEngine) on startup and 
-- reloaded whenever a rule is added/removed/modified via the API.

CREATE TABLE IF NOT EXISTS firewall_rules (
    -- Auto-incrementing unique ID
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    
    -- Human-readable name (e.g., "Block YouTube")
    name TEXT NOT NULL,
    
    -- What to match: BLOCK_IP, BLOCK_DOMAIN, ALLOW_PORT, etc.
    type TEXT NOT NULL CHECK(type IN (
        'BLOCK_IP','BLOCK_CIDR','BLOCK_DOMAIN','BLOCK_PORT','BLOCK_PROTOCOL','BLOCK_APP',
        'ALLOW_IP','ALLOW_CIDR','ALLOW_DOMAIN','ALLOW_PORT','ALLOW_PROTOCOL','ALLOW_APP'
    )),
    
    -- What to do when matched: BLOCK, ALLOW, or LOG
    action TEXT NOT NULL DEFAULT 'BLOCK' CHECK(action IN ('BLOCK','ALLOW','LOG')),
    
    -- The value to match (IP, domain, port, CIDR, etc.)
    value TEXT NOT NULL,
    
    -- Priority: 0-999 (lower = higher priority = checked first)
    priority INTEGER NOT NULL DEFAULT 100 CHECK(priority BETWEEN 0 AND 999),
    
    -- Whether this rule is currently active (0=disabled, 1=enabled)
    enabled INTEGER NOT NULL DEFAULT 1,
    
    -- Category for UI grouping (e.g., "social_media", "adult", "custom")
    category TEXT DEFAULT 'custom',
    
    -- How many packets this rule has matched (updated periodically)
    hit_count INTEGER DEFAULT 0,
    
    -- Timestamps
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Index for fast priority-ordered loading
CREATE INDEX IF NOT EXISTS idx_rules_priority ON firewall_rules(priority);

-- Index for fast type-based filtering in the dashboard
CREATE INDEX IF NOT EXISTS idx_rules_type ON firewall_rules(type);

-- Index for category-based filtering
CREATE INDEX IF NOT EXISTS idx_rules_category ON firewall_rules(category);


-- ──────────────────────────────────────────────────────────────
-- PACKET LOGS TABLE
-- ──────────────────────────────────────────────────────────────
-- Stores a history of packets that were blocked, allowed, or logged.
-- Used for the "Logs" page in the dashboard.
-- 
-- PERFORMANCE NOTE:
-- This table can grow very large. The async PacketLogger batches
-- writes (100 entries per batch) to avoid I/O bottlenecks.
-- Old entries are periodically pruned based on the log_retention setting.

CREATE TABLE IF NOT EXISTS packet_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    
    -- When the packet was captured (ISO 8601 format)
    timestamp TEXT NOT NULL,
    
    -- Direction: INBOUND or OUTBOUND
    direction TEXT NOT NULL CHECK(direction IN ('INBOUND','OUTBOUND')),
    
    -- Source and destination IP addresses
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    
    -- Source and destination ports (NULL for ICMP)
    src_port INTEGER,
    dst_port INTEGER,
    
    -- Protocol name: TCP, UDP, ICMP
    protocol TEXT NOT NULL,
    
    -- Domain name extracted by DPI (may be NULL if not identified)
    domain TEXT,
    
    -- What happened: ALLOWED, BLOCKED, or LOGGED
    action TEXT NOT NULL CHECK(action IN ('ALLOWED','BLOCKED','LOGGED')),
    
    -- Which rule triggered this action (NULL if default allow)
    rule_id INTEGER,
    rule_name TEXT,
    
    -- Human-readable reason (e.g., "Blocked by rule: Block YouTube")
    reason TEXT,
    
    -- Size of the packet in bytes
    packet_size INTEGER,
    
    -- Foreign key to the rule that matched (SET NULL if rule is deleted)
    FOREIGN KEY (rule_id) REFERENCES firewall_rules(id) ON DELETE SET NULL
);

-- Index for time-based queries (dashboard "Logs" page with date filters)
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON packet_logs(timestamp);

-- Index for action-based filtering (show only blocked, or only allowed)
CREATE INDEX IF NOT EXISTS idx_logs_action ON packet_logs(action);

-- Index for domain search
CREATE INDEX IF NOT EXISTS idx_logs_domain ON packet_logs(domain);

-- Composite index for the most common dashboard query:
-- "Show blocked packets from the last hour"
CREATE INDEX IF NOT EXISTS idx_logs_action_time ON packet_logs(action, timestamp);


-- ──────────────────────────────────────────────────────────────
-- SETTINGS TABLE
-- ──────────────────────────────────────────────────────────────
-- Simple key-value store for configuration settings.
-- These are editable from the dashboard "Settings" page.

CREATE TABLE IF NOT EXISTS settings (
    -- Setting name (unique key)
    key TEXT PRIMARY KEY,
    
    -- Setting value (stored as text, parsed as needed)
    value TEXT NOT NULL,
    
    -- When this setting was last changed
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ──────────────────────────────────────────────────────────────
-- DEFAULT SETTINGS
-- ──────────────────────────────────────────────────────────────

INSERT OR IGNORE INTO settings (key, value) VALUES
    -- How many days to keep packet logs (older entries are pruned)
    ('log_retention_days', '30'),
    
    -- Maximum number of log entries to keep (0 = unlimited)
    ('max_log_entries', '1000000'),
    
    -- How often to push stats via WebSocket (milliseconds)
    ('stats_push_interval_ms', '1000'),
    
    -- API server port
    ('api_port', '9876'),
    
    -- Whether the firewall is enabled (can be toggled from dashboard)
    ('firewall_enabled', 'true'),
    
    -- Default action when no rule matches: "allow" or "block"
    ('default_action', 'allow'),
    
    -- Number of packet worker threads
    ('worker_threads', '4'),
    
    -- Whether to log allowed packets (generates lots of data)
    ('log_allowed_packets', 'false'),
    
    -- Whether to log blocked packets
    ('log_blocked_packets', 'true');

-- ──────────────────────────────────────────────────────────────
-- ALERTS TABLE
-- ──────────────────────────────────────────────────────────────
-- Stores system alerts and notifications.

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    
    -- Severity level: INFO, WARNING, CRITICAL
    severity TEXT NOT NULL CHECK(severity IN ('INFO','WARNING','CRITICAL')),
    
    -- Alert message
    message TEXT NOT NULL,
    
    -- Is it read? (0=unread, 1=read)
    is_read INTEGER NOT NULL DEFAULT 0,
    
    -- When the alert was generated
    timestamp TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_unread ON alerts(is_read);
