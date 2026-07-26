package com.bunde.pipeline;

import com.bunde.api.websocket.LiveFeedHandler;
import com.bunde.capture.CaptureEngine;
import com.bunde.capture.PacketDirection;
import com.bunde.capture.WinDivertCapture;
import com.bunde.engine.PacketAction;
import com.bunde.engine.RuleEngine;
import com.bunde.logging.PacketLogger;
import com.bunde.stats.StatisticsEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Orchestrates the entire packet processing pipeline.
 * 
 * ARCHITECTURE:
 * -------------
 * The pipeline connects three layers:
 * 
 *   1. CAPTURE LAYER (WinDivert/WFP)
 *      - N capture threads call WinDivertRecv() in a loop
 *      - Each intercepted packet is passed to the callback
 * 
 *   2. PROCESSING LAYER (PacketWorker)
 *      - The callback runs DPI + rule evaluation synchronously
 *      - Returns ALLOW or BLOCK verdict immediately
 *      - (For higher throughput, packets could be queued to worker
 *        threads, but synchronous processing keeps latency low)
 * 
 *   3. VERDICT LAYER (WinDivert re-inject or drop)
 *      - ALLOW: WinDivertSend() re-injects the packet
 *      - BLOCK: packet is simply not re-injected (dropped)
 * 
 * WHY SYNCHRONOUS?
 * ----------------
 * We process packets synchronously in the capture callback rather than
 * queuing them. This is because WinDivert holds intercepted packets in
 * limbo until we return a verdict — queueing would add latency and the
 * packet would be "paused" in the network stack the whole time.
 * 
 * With 2 capture threads, we can process ~100K packets/sec, which is
 * more than sufficient for a personal firewall.
 */
public class PacketPipeline {

    private static final Logger log = LoggerFactory.getLogger(PacketPipeline.class);

    private final RuleEngine ruleEngine;
    private final StatisticsEngine statsEngine;
    private final PacketLogger packetLogger;
    private final LiveFeedHandler liveFeedHandler;
    private final int captureThreads;

    private WinDivertCapture captureEngine;
    private PacketWorker worker;
    private volatile boolean running = false;

    public PacketPipeline(RuleEngine ruleEngine,
                          StatisticsEngine statsEngine,
                          PacketLogger packetLogger,
                          LiveFeedHandler liveFeedHandler,
                          int captureThreads) {
        this.ruleEngine = ruleEngine;
        this.statsEngine = statsEngine;
        this.packetLogger = packetLogger;
        this.liveFeedHandler = liveFeedHandler;
        this.captureThreads = captureThreads;
    }

    /**
     * Start the packet pipeline.
     * 
     * Steps:
     *   1. Create the PacketWorker (DPI + rules processor)
     *   2. Create the WinDivert capture engine
     *   3. Set the capture callback → PacketWorker.processPacket()
     *   4. Initialize WinDivert (opens WFP handle)
     *   5. Start capture threads
     * 
     * @return true if the pipeline started successfully
     */
    public boolean start() {
        log.info("Starting packet pipeline...");

        // Create the worker that processes each packet
        worker = new PacketWorker(ruleEngine, statsEngine, packetLogger, liveFeedHandler);

        // Create the WinDivert capture engine
        // Filter "!loopback" captures all IPv4 and IPv6 traffic (excluding local loopback)
        captureEngine = new WinDivertCapture(captureThreads, "!loopback");

        // Set the callback: for each captured packet, run the DPI pipeline
        captureEngine.setCallback((packetData, length, direction) ->
            worker.processPacket(packetData, length, direction)
        );

        // Initialize WinDivert (requires Administrator)
        if (!captureEngine.initialize()) {
            log.error("Failed to initialize WFP bridge (WinDivert)");
            log.error("Make sure you're running as Administrator!");
            log.error("Also ensure WinDivert.dll and WinDivert64.sys are in the working directory");
            return false;
        }

        // Start capturing packets
        if (!captureEngine.start()) {
            log.error("Failed to start packet capture");
            return false;
        }

        running = true;
        log.info("Packet pipeline started: {} capture threads", captureThreads);
        return true;
    }

    /**
     * Stop the packet pipeline.
     */
    public void stop() {
        log.info("Stopping packet pipeline...");
        running = false;

        if (captureEngine != null) {
            captureEngine.stop();
        }

        log.info("Packet pipeline stopped");
    }

    public boolean isRunning() {
        return running;
    }

    public CaptureEngine getCaptureEngine() {
        return captureEngine;
    }

    public PacketWorker getWorker() {
        return worker;
    }
}
