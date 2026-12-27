package cn.yunqimc.sentinel.hub;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import io.javalin.http.sse.SseClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Thread-safe live Server-Sent Events (SSE) fan-out broker.
 *
 * <p>Broadcasts named events ({@code REPORT_CREATED}, {@code REVIEW_VOTED}, {@code APPEAL_UPDATED},
 * {@code PUNISHMENT_SYNCED}, {@code ANOMALY_ALERT}, {@code SERVER_REGISTERED}), enforces a hard
 * concurrent subscriber cap ({@value #MAX_CLIENTS}), emits keep-alive heartbeat comments every
 * 25 seconds, and automatically evicts disconnected clients.
 */
public final class SseEventBroker implements AutoCloseable {
    public static final String EVT_REPORT_CREATED = "REPORT_CREATED";
    public static final String EVT_REVIEW_VOTED = "REVIEW_VOTED";
    public static final String EVT_APPEAL_UPDATED = "APPEAL_UPDATED";
    public static final String EVT_PUNISHMENT_SYNCED = "PUNISHMENT_SYNCED";
    public static final String EVT_ANOMALY_ALERT = "ANOMALY_ALERT";
    public static final String EVT_SERVER_REGISTERED = "SERVER_REGISTERED";

    public static final int MAX_CLIENTS = 256;

    private static final Logger LOG = LoggerFactory.getLogger(SseEventBroker.class);
    private static final long HEARTBEAT_INTERVAL_SEC = 25L;

    private final int maxClients;
    private final Set<SseClient> clients = new CopyOnWriteArraySet<>();
    private final AtomicInteger activeSlots = new AtomicInteger(0);
    private final ScheduledExecutorService heartbeatScheduler;

    public SseEventBroker() {
        this(MAX_CLIENTS);
    }

    public SseEventBroker(int maxClients) {
        if (maxClients <= 0) {
            throw new IllegalArgumentException("maxClients must be positive: " + maxClients);
        }
        this.maxClients = maxClients;
        this.heartbeatScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "yunqisentinel-sse-heartbeat");
            t.setDaemon(true);
            return t;
        });
        this.heartbeatScheduler.scheduleAtFixedRate(
                this::sendHeartbeats,
                HEARTBEAT_INTERVAL_SEC,
                HEARTBEAT_INTERVAL_SEC,
                TimeUnit.SECONDS
        );
    }

    public int maxClients() {
        return maxClients;
    }

    /**
     * Atomically reserves a subscriber slot before flushing HTTP 200 SSE headers, preventing
     * unbounded connection/FD exhaustion.
     */
    public boolean tryReserveSlot() {
        pruneTerminated();
        while (true) {
            int current = activeSlots.get();
            if (current >= maxClients) {
                return false;
            }
            if (activeSlots.compareAndSet(current, current + 1)) {
                return true;
            }
        }
    }

    /**
     * Releases a previously reserved slot if SSE setup failed before {@link #registerReserved(SseClient)}.
     */
    public void releaseUnusedSlot() {
        activeSlots.updateAndGet(v -> Math.max(0, v - 1));
    }

    /**
     * Registers a live Javalin {@link SseClient} using a slot previously acquired via {@link #tryReserveSlot()}.
     */
    public void registerReserved(SseClient client) {
        client.keepAlive();
        if (clients.add(client)) {
            client.onClose(() -> removeClient(client));
        } else {
            releaseUnusedSlot();
        }
        try {
            client.sendComment("connected");
        } catch (RuntimeException e) {
            removeClient(client);
        }
    }

    /**
     * Registers a live Javalin {@link SseClient} if below {@link #maxClients()}; returns {@code false}
     * and closes the client if the subscriber cap has been reached.
     */
    public boolean register(SseClient client) {
        if (!tryReserveSlot()) {
            try {
                client.close();
            } catch (RuntimeException ignored) {
                // Best-effort close
            }
            return false;
        }
        registerReserved(client);
        return true;
    }

    /**
     * Fans out a named SSE event serialized with {@link SentinelGson#compact()} to all active subscribers.
     */
    public void broadcast(String eventType, Object payload) {
        if (clients.isEmpty()) {
            return;
        }
        String json = (payload instanceof String s) ? s : SentinelGson.compact().toJson(payload);
        for (SseClient client : clients) {
            if (client.terminated()) {
                removeClient(client);
                continue;
            }
            try {
                client.sendEvent(eventType, json);
            } catch (RuntimeException e) {
                LOG.debug("Removing dead SSE client after broadcast failure: {}", e.getMessage());
                removeClient(client);
            }
        }
    }

    public int activeClients() {
        pruneTerminated();
        return clients.size();
    }

    private void removeClient(SseClient client) {
        if (clients.remove(client)) {
            activeSlots.updateAndGet(v -> Math.max(0, v - 1));
        }
    }

    private void pruneTerminated() {
        for (SseClient client : clients) {
            if (client.terminated()) {
                removeClient(client);
            }
        }
    }

    private void sendHeartbeats() {
        for (SseClient client : clients) {
            if (client.terminated()) {
                removeClient(client);
                continue;
            }
            try {
                client.sendComment("heartbeat");
            } catch (RuntimeException e) {
                removeClient(client);
            }
        }
    }

    @Override
    public void close() {
        heartbeatScheduler.shutdownNow();
        for (SseClient client : clients) {
            try {
                client.close();
            } catch (RuntimeException ignored) {
                // Best-effort close on shutdown
            }
        }
        clients.clear();
        activeSlots.set(0);
    }
}
