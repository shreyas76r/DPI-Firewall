package com.bunde.logging;

import com.bunde.database.LogRepository;
import com.bunde.database.LogRepository.LogEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Asynchronous batch packet logger.
 * 
 * WHY ASYNC LOGGING?
 * ------------------
 * Writing each blocked/allowed packet to SQLite synchronously on the
 * capture thread would be devastating for performance:
 *   - SQLite individual inserts: ~60/sec (with WAL)
 *   - SQLite batched inserts:    ~50,000/sec (100x faster)
 *   - A busy network can generate 10,000+ packets/sec
 * 
 * HOW IT WORKS:
 * -------------
 *   1. PacketWorker calls log() — adds entry to an in-memory queue (instant)
 *   2. Background thread drains the queue every 500ms (or when 100 entries queued)
 *   3. Drained entries are written to SQLite in a single batch transaction
 * 
 * This decouples packet processing from I/O. The capture thread never
 * blocks on disk writes.
 * 
 * OVERFLOW:
 * ---------
 * The queue has a cap of 50,000 entries. If it fills up (because SQLite
 * is slower than the packet rate), new entries are silently dropped.
 * This prevents out-of-memory errors under extreme load.
 */
public class PacketLogger {

    private static final Logger log = LoggerFactory.getLogger(PacketLogger.class);

    /** Maximum entries to buffer before force-flushing */
    private static final int BATCH_SIZE = 100;

    /** How often to flush (milliseconds) even if batch isn't full */
    private static final int FLUSH_INTERVAL_MS = 500;

    /** Maximum queue depth to prevent OOM */
    private static final int MAX_QUEUE_SIZE = 50_000;

    private final LogRepository logRepository;
    private final BlockingQueue<LogEntry> queue;
    private volatile boolean running = false;
    private volatile boolean logAllowedPackets = false;
    private Thread writerThread;

    public PacketLogger(LogRepository logRepository) {
        this.logRepository = logRepository;
        this.queue = new LinkedBlockingQueue<>(MAX_QUEUE_SIZE);
    }

    /**
     * Start the background writer thread.
     */
    public void start() {
        running = true;
        writerThread = new Thread(this::writerLoop, "packet-logger");
        writerThread.setDaemon(true);
        writerThread.start();
        log.info("Packet logger started (batch={}, flush={}ms)", BATCH_SIZE, FLUSH_INTERVAL_MS);
    }

    /**
     * Stop the logger and flush remaining entries.
     */
    public void stop() {
        running = false;
        if (writerThread != null) {
            writerThread.interrupt();
            try {
                writerThread.join(3000);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }
        // Final flush of any remaining entries
        flush();
        log.info("Packet logger stopped");
    }

    /**
     * Queue a log entry for async writing.
     * Called from PacketWorker on the capture thread — must be non-blocking.
     */
    public void log(String timestamp, String direction, String srcIp, String dstIp,
                    Integer srcPort, Integer dstPort, String protocol, String domain,
                    String action, Integer ruleId, String ruleName, String reason,
                    int packetSize) {
        LogEntry entry = new LogEntry(
            timestamp, direction, srcIp, dstIp, srcPort, dstPort,
            protocol, domain, action, ruleId, ruleName, reason, packetSize
        );

        // offer() is non-blocking: returns false if queue is full (entry dropped)
        if (!queue.offer(entry)) {
            // Queue full — drop the entry silently to avoid blocking the capture thread
            log.trace("Log queue full, dropping entry");
        }
    }

    /** Whether to log allowed packets (generates lots of data) */
    public boolean shouldLogAllowed() {
        return logAllowedPackets;
    }

    public void setLogAllowedPackets(boolean logAllowed) {
        this.logAllowedPackets = logAllowed;
    }

    /**
     * Background writer loop.
     * Drains the queue in batches and writes to SQLite.
     */
    private void writerLoop() {
        List<LogEntry> batch = new ArrayList<>(BATCH_SIZE);

        while (running) {
            try {
                // Wait for the first entry (blocks up to FLUSH_INTERVAL_MS)
                LogEntry first = queue.poll(FLUSH_INTERVAL_MS, TimeUnit.MILLISECONDS);
                if (first == null) continue;  // Timeout, no entries queued

                batch.clear();
                batch.add(first);

                // Drain up to BATCH_SIZE - 1 more entries (non-blocking)
                queue.drainTo(batch, BATCH_SIZE - 1);

                // Write the batch to SQLite
                logRepository.insertBatch(batch);

            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception e) {
                log.error("Error in packet logger: {}", e.getMessage(), e);
            }
        }
    }

    /**
     * Flush all remaining entries in the queue to the database.
     * Called during shutdown.
     */
    private void flush() {
        List<LogEntry> remaining = new ArrayList<>();
        queue.drainTo(remaining);
        if (!remaining.isEmpty()) {
            logRepository.insertBatch(remaining);
            log.info("Flushed {} remaining log entries", remaining.size());
        }
    }
}
