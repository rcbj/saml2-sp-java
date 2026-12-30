// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.ssf;

import com.iyasec.pep.EventStream;
import com.iyasec.pep.Pep;
import com.iyasec.saml.Backchannel;
import com.iyasec.saml.Caught;
import com.iyasec.saml.Json;
import com.iyasec.saml.SamlError;
import com.iyasec.saml.SamlLogin;
import com.iyasec.saml.pep.SamlPep;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/** A Shared Signals receiver: one poll stream of CAEP and RISC events (RFC 8936). */
public final class SignalsReceiver {
    public static final String POLL_METHOD = "urn:ietf:rfc:8936";

    @FunctionalInterface
    public interface EndSessions {
        void end(List<String> sessions, SignalEvent event);
    }

    @FunctionalInterface
    public interface Handler {
        void on(SignalEvent event);
    }

    public interface Log {
        void info(String message);
        void warn(String message);
        void error(String message);
    }

    private final String transmitter;
    private final EndSessions onEnd;
    private Map<String, String> tls = Map.of();
    private Supplier<Map<String, String>> headers = Map::of;
    private List<String> eventsRequested = new ArrayList<>(Events.DEFAULT_EVENTS_REQUESTED);
    private List<String> endOn = new ArrayList<>(Events.DEFAULT_ENDING_EVENTS);
    private MemorySessionIndex index = new MemorySessionIndex();
    private String subjectAttribute;
    private String description;
    private int pollIntervalMs = 5000;
    private int maxEvents = 50;
    private Log log = new Log() {
        public void info(String message) { System.out.println(message); }
        public void warn(String message) { System.out.println(message); }
        public void error(String message) { System.out.println(message); }
    };
    // Written by start() and read by request threads (stream(), verify()) and
    // the poll thread, so each is published by a volatile write.
    private volatile Map<String, Object> config;
    private volatile Map<String, Object> stream;
    private volatile List<Map<String, Object>> keys = List.of();
    private volatile long keysAt;
    // start(), stop() and the poll thread's rescheduling hold this lock, so a
    // concurrent start() starts once and a stop() racing a poll leaves no timer
    // and no thread behind. The scheduler is made when polling starts and shut
    // down by stop(); a later start() makes a new one.
    private final Object lifecycle = new Object();
    private ScheduledExecutorService scheduler;
    private volatile ScheduledFuture<?> timer;
    // Which start() a polling chain belongs to: a poll still running when
    // stop() and a new start() happen ends its chain instead of rescheduling
    // beside the new one. Guarded by lifecycle.
    private long generation;
    private volatile boolean running;
    // track() and forget() hold this across the index update and the Add/Remove
    // Subject enqueue, so a sign-out racing a sign-in of the same person cannot
    // queue the Remove after the Add.
    private final Object subjects = new Object();
    private final List<String> ack = new ArrayList<>();
    private final Map<String, Object> errs = new LinkedHashMap<>();
    private final Map<String, List<Handler>> handlers = new ConcurrentHashMap<>();
    private CompletableFuture<Boolean> inflight;
    private final Object gate = new Object();
    private Pep pep;
    private boolean addSubjects = true;
    private volatile String subjectError;
    private volatile EventStream pepStream;
    private volatile EventStream reported;
    private final List<SubjectCall> subjectCalls = new ArrayList<>();
    private static final int MAX_SUBJECT_CALLS = 1000;

    /** How long a SET whose removals failed here is left for redelivery, from its first failure, before it is refused. */
    public static final long MAX_REDELIVERY_AGE_MS = 15 * 60_000L;
    /** How many SETs' first failures are remembered; the oldest is forgotten first. */
    static final int REDELIVERIES_REMEMBERED = 10_000;
    /** At most this many removals wait to be tried again; the oldest is dropped first. */
    public static final int MAX_RETRIES = 10_000;
    /** At most this many removals are tried again per poll... */
    static final int RETRIES_PER_POLL = 100;
    /** ...and for at most this long. */
    static final long RETRY_BUDGET_MS = 2_000;
    /** How far the transmitter's clock may be ahead of this one, for a removal applied late. */
    public static final long REVOCATION_SKEW_MS = 60_000;
    /** How long a retry is kept when the session index has no absolute lifetime. */
    private static final long RETRY_FALLBACK_MS = 30L * 24 * 3600 * 1000;
    private volatile LongSupplier clock = System::currentTimeMillis;
    /** jti to when its removals first failed here; bounded, oldest first. */
    private final LinkedHashMap<String, First> redeliveries = new LinkedHashMap<>();

    /**
     * A SET's first failure here: when, and the entries each of its removals
     * could not read then (retry key to slot to sign-in marker). Past the
     * bound, only those are deleted unread.
     */
    private record First(long at, Map<String, Capture> captured) {}

    /** The unreadable entries a removal saw (slot to sign-in marker), and whether its listing was read. */
    private record Capture(Map<String, String> entries, boolean listed) {}
    /**
     * The jtis evicted from {@link #redeliveries}: past the bound, so never
     * given a fresh window. Bounded the same way; the oldest goes first.
     */
    private final java.util.LinkedHashSet<String> evicted = new java.util.LinkedHashSet<>();
    private int redeliveriesRemembered = REDELIVERIES_REMEMBERED;
    private final RevocationRetries retries = new RevocationRetries(MAX_RETRIES, () -> clock.getAsLong(), new Log() {
        public void info(String message) { log.info(message); }
        public void warn(String message) { log.warn(message); }
        public void error(String message) { log.error(message); }
    });

    public SignalsReceiver(String transmitter, EndSessions onEndSessions) {
        if (onEndSessions == null) throw new SamlError("config", "onEndSessions is required");
        if (transmitter == null || !transmitter.matches("(?i)https?://.*")) {
            throw new SamlError("config", "transmitter must be an http(s) URL");
        }
        this.transmitter = transmitter.replaceAll("/+$", "");
        this.onEnd = onEndSessions;
    }

    public SignalsReceiver tls(Map<String, String> tls) { this.tls = tls == null ? Map.of() : tls; return this; }
    public SignalsReceiver headers(Supplier<Map<String, String>> headers) { this.headers = headers == null ? Map::of : headers; return this; }
    /** The event types to ask the stream for (plus what {@link #endOn} adds beyond its defaults). */
    public SignalsReceiver eventsRequested(List<String> events) { this.eventsRequested = new ArrayList<>(events); return this; }

    /**
     * The event types that end the sessions they name. A type named here
     * beyond {@link Events#DEFAULT_ENDING_EVENTS} (RISC {@code identifier-changed},
     * CAEP {@code credential-change}) is requested as well, so a receiver that
     * names none asks its stream for exactly what it did before.
     */
    public SignalsReceiver endOn(List<String> events) { this.endOn = new ArrayList<>(events); return this; }

    /** What this receiver asks its stream for: {@link #eventsRequested} and what {@link #endOn} adds. */
    private List<String> requested() {
        List<String> out = new ArrayList<>(eventsRequested);
        for (String event : endOn) {
            if (!Events.DEFAULT_ENDING_EVENTS.contains(event) && !out.contains(event)) out.add(event);
        }
        return out;
    }
    public SignalsReceiver sessionIndex(MemorySessionIndex index) { this.index = index; return this; }
    public SignalsReceiver subjectAttribute(String attribute) { this.subjectAttribute = attribute; return this; }
    public SignalsReceiver description(String description) { this.description = description; return this; }
    /** Milliseconds between polls; at least 1. */
    public SignalsReceiver pollIntervalMs(int pollIntervalMs) {
        if (pollIntervalMs < 1) throw new SamlError("config", "pollIntervalMs must be at least 1 millisecond, not " + pollIntervalMs);
        this.pollIntervalMs = pollIntervalMs;
        return this;
    }
    /** The most SETs one poll asks for; at least 1. */
    public SignalsReceiver maxEvents(int maxEvents) {
        if (maxEvents < 1) throw new SamlError("config", "maxEvents must be at least 1, not " + maxEvents);
        this.maxEvents = maxEvents;
        return this;
    }
    public SignalsReceiver log(Log log) { this.log = log; return this; }
    /** The embedded PEP. Policy events are wired when {@link #start()} runs, and only when it wants them. */
    public SignalsReceiver pep(Pep pep) { this.pep = pep; return this; }
    /** Whether sign-in and sign-out send Add Subject and Remove Subject. On unless set false. */
    public SignalsReceiver addSubjects(boolean addSubjects) { this.addSubjects = addSubjects; return this; }

    public Map<String, Object> stream() { return stream; }

    /** The clock the redelivery limit and the retry list are measured with (tests). */
    SignalsReceiver clock(LongSupplier clock) {
        this.clock = clock;
        return this;
    }

    /** How many first failures are remembered (tests). */
    SignalsReceiver redeliveriesRemembered(int max) {
        synchronized (redeliveries) {
            this.redeliveriesRemembered = max;
        }
        return this;
    }

    /** How many session removals wait to be tried again. */
    public int retriesPending() {
        return retries.size();
    }

    /** The removals waiting, in turn order (tests). */
    List<RevocationRetries.Retry> retryList() {
        return retries.pending();
    }

    /** The index of tracked local sessions ({@code ServiceProvider.decideSession}). */
    public MemorySessionIndex sessionIndex() { return index; }

    /** The event types this receiver asks its stream for. */
    public List<String> eventsRequested() { return List.copyOf(requested()); }

    /** The last Add/Remove Subject refusal or failure. These are never fatal and never retried. */
    public String subjectError() { return subjectError; }

    /**
     * What an {@code ssf} block's {@code addSubjects} says: true when it is
     * absent, an error when it is not a boolean.
     */
    public static boolean addSubjectsSetting(Object ssf) {
        if (!(ssf instanceof Map<?, ?> block) || !block.containsKey("addSubjects") || block.get("addSubjects") == null) return true;
        if (!(block.get("addSubjects") instanceof Boolean on)) throw new SamlError("config", "ssf.addSubjects must be true or false");
        return on;
    }

    public void track(String localId, SamlLogin login) { track(localId, login, null); }

    public void track(String localId, SamlLogin login, Instant expiresAt) {
        MemorySessionIndex.Tracked record = MemorySessionIndex.trackedFrom(localId, login, subjectAttribute, expiresAt);
        synchronized (subjects) {
            index.add(record);
            if (!addSubjects) return;
            for (String[] identifier : identifiers(record)) queueSubject(new SubjectCall(true, identifier[0], identifier[1]));
        }
    }

    public void untrack(String localId) { forget(localId); }

    public SignalsReceiver on(String eventType, Handler handler) {
        handlers.computeIfAbsent(eventType, key -> new CopyOnWriteArrayList<>()).add(handler);
        return this;
    }

    /** Starts polling. Safe to call from several threads: the stream is found or created once. */
    public void start() {
        long chain;
        synchronized (lifecycle) {
            if (running) return;
            armPep();
            config = discover();
            jwks(true);
            Map<String, Object> found = ensureStream();
            stream = found;
            reportStreamAtStart();
            Object delivery = found.get("delivery");
            if (!(delivery instanceof Map<?, ?> map) || !(map.get("endpoint_url") instanceof String)) {
                throw new SamlError("ssf", "the stream has no poll endpoint_url");
            }
            running = true;
            chain = ++generation;
            queueApplicationSubject();
            Object delivered = found.get("events_delivered");
            int count = delivered instanceof List<?> list ? list.size() : 0;
            log.info("ssf: polling stream " + found.get("stream_id") + " at " + map.get("endpoint_url") + ", delivering " + count + " event type(s)");
        }
        iteration(chain);
    }

    /** Stops polling and shuts down the receiver's thread once a poll in progress ends. */
    public void stop() {
        synchronized (lifecycle) {
            running = false;
            ScheduledFuture<?> pending = timer;
            if (pending != null) pending.cancel(false);
            timer = null;
            if (scheduler != null) scheduler.shutdown();
            scheduler = null;
        }
        setPepStream(EventStream.DOWN);
    }

    /** One turn of the polling loop on the caller's thread (for tests in this package). */
    void iterateOnce() {
        long chain;
        synchronized (lifecycle) {
            chain = generation;
        }
        iteration(chain);
    }

    /** @return whether polling is on: true from {@link #start()} until {@link #stop()} or a fatal error */
    public boolean isRunning() {
        return running;
    }

    /** The stream state last reported (to the PEP, when there is one), for tests in this package. */
    EventStream reportedStream() {
        return reported;
    }

    public boolean pollOnce() {
        CompletableFuture<Boolean> mine = null;
        CompletableFuture<Boolean> waitFor;
        synchronized (gate) {
            if (inflight != null) waitFor = inflight;
            else {
                inflight = new CompletableFuture<>();
                mine = inflight;
                waitFor = null;
            }
        }
        if (waitFor != null) {
            try {
                return waitFor.join();
            } catch (CompletionException err) {
                Caught.error(err);
                Throwable cause = err.getCause() == null ? err : err.getCause();
                if (cause instanceof RuntimeException runtime) throw runtime;
                if (cause instanceof Error error) throw error;
                throw new SamlError("ssf", String.valueOf(cause), cause);
            }
        }
        try {
            boolean result = pollNow();
            // A stopped receiver never reports its stream up.
            if (running) reportPepStream(true);
            mine.complete(result);
            return result;
        } catch (VirtualMachineError err) {
            // The JVM itself is failing: polling stops (running false, the stream reported down)
            // before anything else, then every caller gets this same error.
            stop();
            mine.completeExceptionally(err);
            Caught.error(err);
            log.error("ssf: poll-loop-fatal: polling stopped: " + err);
            throw err;
        } catch (Throwable err) {
            // Anything else, an Error or a checked exception thrown where none is declared
            // included: a caller waiting on this poll gets an error, never a hang or false.
            Caught.error(err);
            mine.completeExceptionally(err);
            reportPepStream(false);
            if (err instanceof RuntimeException runtime) throw runtime;
            if (err instanceof Error error) throw error;
            throw new SamlError("ssf", "the poll failed: " + err, err);
        } finally {
            if (!mine.isDone()) mine.completeExceptionally(new SamlError("ssf", "the poll ended without a result"));
            synchronized (gate) { inflight = null; }
        }
    }

    public void verify(String state) {
        Object endpoint = config == null ? null : config.get("verification_endpoint");
        if (!(endpoint instanceof String url)) throw new SamlError("ssf", "the transmitter publishes no verification_endpoint");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stream_id", stream.get("stream_id"));
        if (state != null && !state.isEmpty()) body.put("state", state);
        Reply reply = call("POST", url, body);
        if (reply.status != 200 && reply.status != 204) throw new SamlError("ssf", "verification answered " + reply.status);
    }

    private void iteration(long chain) {
        if (!running) return;
        long delay = pollIntervalMs;
        try {
            if (pollOnce()) delay = 0;
        } catch (VirtualMachineError err) {
            // The JVM itself is failing: stop polling (running false, the stream reported down)
            // first, then log, then let it go. pollOnce() has already stopped; stop() is idempotent.
            stop();
            Caught.error(err);
            throw err;
        } catch (Throwable err) {
            // Anything else, an Error from a handler or a library included, is one failed poll:
            // the loop backs off and continues rather than ending with nothing reported.
            Caught.warn(err);
            log.warn("ssf: poll-failed: " + err);
            delay = Math.max(1000L, Math.min(pollIntervalMs * 4L, 60_000L));
        }
        synchronized (lifecycle) {
            if (!running || chain != generation) return;
            if (scheduler == null) {
                scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
                    Thread thread = new Thread(runnable, "saml2-sp-ssf");
                    thread.setDaemon(true);
                    return thread;
                });
            }
            timer = scheduler.schedule(() -> iteration(chain), delay, TimeUnit.MILLISECONDS);
        }
    }

    private boolean pollNow() {
        recheckSubjects();
        sendSubjectCalls();
        applyRetries();
        Object delivery = stream.get("delivery");
        String url = String.valueOf(((Map<?, ?>) delivery).get("endpoint_url"));
        List<String> pendingAck = new ArrayList<>(ack);
        Map<String, Object> pendingErrs = new LinkedHashMap<>(errs);
        ack.clear();
        errs.clear();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("maxEvents", maxEvents);
        body.put("returnImmediately", true);
        if (!pendingAck.isEmpty()) body.put("ack", pendingAck);
        if (!pendingErrs.isEmpty()) body.put("setErrs", pendingErrs);
        Reply reply;
        try {
            reply = call("POST", url, body);
        } catch (Throwable err) {
            // Whatever failed, the acknowledgements and errors not yet sent are sent next time.
            ack.addAll(0, pendingAck);
            errs.putAll(pendingErrs);
            Caught.error(err);
            throw err;
        }
        if (reply.status != 200) {
            ack.addAll(0, pendingAck);
            errs.putAll(pendingErrs);
            throw new SamlError("ssf", "the poll answered " + reply.status + ": " + clip(reply.json));
        }
        Map<String, Object> payload = reply.json instanceof Map<?, ?> map ? cast(map) : Map.of();
        Object sets = payload.get("sets");
        int delivered = 0;
        int progressed = 0;
        if (sets instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String jti = String.valueOf(entry.getKey());
                delivered++;
                try {
                    handle(jti, String.valueOf(entry.getValue()));
                    ack.add(jti);
                    forgetRedelivery(jti);
                    progressed++;
                } catch (Redeliver later) {
                    Caught.warn(later);
                    if (leftLongEnough(jti, later)) progressed++;
                } catch (VirtualMachineError err) {
                    throw err;
                } catch (Throwable err) {
                    if (!refusal(err)) {
                        // Not the SET's fault (the transmitter's keys could
                        // not be fetched, something here failed): left for
                        // redelivery like a failed removal.
                        Caught.warn(err);
                        log.warn("ssf: SET " + jti + " could not be handled here: " + err.getClass().getName());
                        if (leftLongEnough(jti, new Redeliver(err, List.of()))) progressed++;
                        continue;
                    }
                    // A refusal: the SET did not verify or validate.
                    Caught.warn(err);
                    log.warn("ssf: SET " + jti + " refused: " + err);
                    String kind = err instanceof SamlError saml && "signature".equals(saml.code) ? "invalid_key" : "invalid_request";
                    Map<String, String> problem = new LinkedHashMap<>();
                    problem.put("err", kind);
                    problem.put("description", String.valueOf(err.getMessage() == null ? err : err.getMessage()));
                    errs.put(jti, problem);
                    progressed++;
                }
            }
        }
        // Every SET of the batch was left for redelivery: polling again at
        // once would fetch the same batch, so wait for the interval.
        if (delivered > 0 && progressed == 0) return false;
        return Boolean.TRUE.equals(payload.get("moreAvailable"));
    }

    private void handle(String jti, String token) {
        Jws.Verified verified;
        try {
            verified = Jws.verifyCompact(token, keys);
        } catch (SamlError err) {
            if (err.getMessage() == null || !err.getMessage().matches("(?s).*(publishes no|does not verify).*")) throw err;
            verified = Jws.verifyCompact(token, jwks(true));
        }
        Map<String, Object> header = verified.header();
        Map<String, Object> payload = verified.payload();
        if (header.get("typ") != null && !"secevent+jwt".equalsIgnoreCase(String.valueOf(header.get("typ")))) {
            throw new SamlError("validation", "the SET's typ is " + header.get("typ"));
        }
        if (!String.valueOf(config.get("issuer")).equals(String.valueOf(payload.get("iss")))) {
            throw new SamlError("validation", "the SET was issued by " + payload.get("iss") + ", not " + config.get("issuer"));
        }
        List<String> wanted = strings(stream.get("aud"));
        List<String> audience = strings(payload.get("aud"));
        if (!wanted.isEmpty() && audience.stream().noneMatch(wanted::contains)) {
            throw new SamlError("validation", "the SET is for " + String.join(", ", audience) + ", not this stream");
        }
        if (payload.get("jti") != null && !payload.get("jti").equals(jti)) {
            throw new SamlError("validation", "the SET's jti is not the one it was delivered under");
        }
        Object events = payload.get("events");
        if (!(events instanceof Map<?, ?> eventMap) || eventMap.isEmpty()) throw new SamlError("validation", "the SET carries no events");
        long iatBound = iatBound(payload.get("iat"));
        List<RevocationRetries.Retry> unapplied = new ArrayList<>();
        RuntimeException unappliedCause = null;
        for (Map.Entry<?, ?> entry : eventMap.entrySet()) {
            String eventType = String.valueOf(entry.getKey());
            Object body = entry.getValue();
            Object subId = payload.get("sub_id") != null ? payload.get("sub_id") : (body instanceof Map<?, ?> map ? map.get("subject") : null);
            Map<String, String> subject = Events.subjectOf(subId, String.valueOf(config.get("issuer")));
            boolean ending = endOn.contains(eventType);
            MemorySessionIndex.Found found = sessionsFound(eventType, subject, Long.MAX_VALUE);
            List<String> sessions = found.ids();
            RuntimeException failure = found.failure();
            if (ending && failure == null && !found.listRead()) {
                // The list of the subject's sessions cannot be read here:
                // nothing is known to be removed, so the SET comes back.
                failure = new IllegalStateException("the sessions listed for this subject cannot be read here");
            }
            if (ending && failure == null && !found.unreadable().isEmpty()) {
                // A session listed for the subject that this process cannot
                // read is not deleted while the SET can still come back: the
                // removal fails, and the SET is delivered again.
                failure = found.entryFailure() != null ? found.entryFailure()
                    : new IllegalStateException("a session listed for this subject cannot be read here");
            }
            // The library's removals first, each one on its own: one that
            // fails does not stop the others.
            Removal removal = ending ? removeAll(sessions) : new Removal(List.of(), null);
            List<String> removed = removal.removed();
            if (failure == null) failure = removal.failure();
            SignalEvent event = new SignalEvent();
            event.type = eventType;
            event.payload = body instanceof Map<?, ?> map ? cast(map) : Map.of();
            event.subject = subject;
            event.jti = jti;
            event.sessions = sessions;
            event.ended = !removed.isEmpty();
            event.iat = payload.get("iat") instanceof Number number && !(payload.get("iat") instanceof Boolean) ? number.doubleValue() : null;
            event.txn = payload.get("txn") instanceof String text ? text : null;
            if (!removed.isEmpty()) endSessions(removed, event);
            if (ending && failure != null) {
                // A local failure (the session index could not be read or
                // changed), not a refusal: the SET is left for redelivery.
                log.error("ssf: removing the sessions for " + eventType + " failed, SET " + jti + " is left for redelivery: "
                    + failure.getClass().getName());
                unapplied.add(new RevocationRetries.Retry(eventType, subject, clock.getAsLong(), iatBound, capped(found.unreadable()),
                    found.listRead()));
                if (unappliedCause == null) unappliedCause = failure;
            } else if (failure != null) {
                log.warn("ssf: some sessions for " + eventType + " could not be read: " + failure.getClass().getName());
            }
            List<Handler> both = new ArrayList<>();
            if (handlers.get(eventType) != null) both.addAll(handlers.get(eventType));
            if (handlers.get("*") != null) both.addAll(handlers.get("*"));
            for (Handler handler : both) {
                try {
                    handler.on(event);
                } catch (VirtualMachineError err) {
                    throw err;
                } catch (Throwable err) {
                    Caught.error(err);
                    log.error("ssf: a handler for " + eventType + " threw (SET " + jti + " is still acknowledged): " + err);
                }
            }
        }
        if (!unapplied.isEmpty()) throw new Redeliver(unappliedCause, unapplied, iatMs(payload.get("iat")));
    }

    /** The sessions a removal pass removed, and the first failure it went on past. */
    private record Removal(List<String> removed, RuntimeException failure) {}

    /** Removes each session from the index, going on past one that fails. */
    private Removal removeAll(List<String> sessions) {
        RuntimeException failure = null;
        List<String> removed = new ArrayList<>();
        for (String localId : sessions) {
            try {
                forget(localId, true);
                removed.add(localId);
            } catch (RuntimeException err) {
                Caught.warn(err);
                if (failure == null) failure = err;
            }
        }
        return new Removal(removed, failure);
    }

    /** Tells the application of sessions already removed; a callback that throws is logged, and the SET still acknowledged. */
    private void endSessions(List<String> removed, SignalEvent event) {
        try {
            onEnd.end(removed, event);
        } catch (VirtualMachineError err) {
            throw err;
        } catch (Throwable err) {
            // Any other failure of the application's code is logged and the
            // SET is still acknowledged: one bad SET must not stall the stream.
            Caught.error(err);
            log.error("ssf: onEndSessions threw for " + event.type + " (its sessions are removed; SET " + event.jti
                + " is still acknowledged): " + err);
        }
    }

    /** Whether a failure is the SET's own: it did not verify, or did not validate. Anything else is local. */
    private static boolean refusal(Throwable err) {
        return err instanceof SamlError saml && ("signature".equals(saml.code) || "validation".equals(saml.code));
    }

    /**
     * A SET left for redelivery: true when it has now been left for {@link
     * #MAX_REDELIVERY_AGE_MS} and is refused, its removals kept for retry
     * bounded by the earlier of its iat and its first failure, plus the skew.
     */
    private boolean leftLongEnough(String jti, Redeliver later) {
        long now = clock.getAsLong();
        First remembered = firstFailure(jti, now, later.unapplied);
        // A jti evicted from the map is past the bound: refused now, bounded
        // by now since its first failure is no longer known.
        long first = remembered == null ? now : remembered.at();
        // A SET issued more than the bound ago is past it too, however
        // recently it first failed here: that covers a jti no longer
        // remembered at all. One without an iat goes by its first failure.
        boolean oldIat = later.iatMs >= 0 && now - later.iatMs > MAX_REDELIVERY_AGE_MS;
        if (remembered != null && now - first < MAX_REDELIVERY_AGE_MS && !oldIat) {
            log.warn("ssf: SET " + jti + " is left for redelivery");
            return false;
        }
        List<String> types = new ArrayList<>();
        List<RevocationRetries.Retry> kept = new ArrayList<>();
        for (RevocationRetries.Retry retry : later.unapplied) {
            types.add(retry.eventType());
            // The unreadable entries captured at the first failure: an entry
            // seen unreadable only later may be a newer sign-in.
            Capture capture = remembered == null ? null : remembered.captured().get(retry.key());
            if (capture == null) capture = new Capture(retry.captured(), retry.listed());
            kept.add(new RevocationRetries.Retry(retry.eventType(), retry.subject(), first,
                plusSkew(Math.min(retry.boundMs(), first)), capture.entries(), capture.listed()));
        }
        retries.keep(kept);
        log.error("ssf-redelivery-limit: SET " + jti + " (" + String.join(", ", types) + ") could not be applied in "
            + (MAX_REDELIVERY_AGE_MS / 60_000) + " minutes and is refused; its session removals are kept and retried at each poll");
        Map<String, String> problem = new LinkedHashMap<>();
        problem.put("err", "invalid_request");
        problem.put("description", "the receiver could not apply this event");
        errs.put(jti, problem);
        forgetRedelivery(jti);
        return true;
    }

    /** When the jti first failed here, recording now if it is new; null when it was evicted (past the bound). */
    private First firstFailure(String jti, long now, List<RevocationRetries.Retry> unapplied) {
        synchronized (redeliveries) {
            First first = redeliveries.get(jti);
            if (first != null) {
                // A first capture whose listing could not be read is
                // replaced by the first later delivery that reads it.
                for (RevocationRetries.Retry retry : unapplied) {
                    Capture before = first.captured().get(retry.key());
                    if ((before == null || !before.listed()) && retry.listed()) {
                        first.captured().put(retry.key(), new Capture(retry.captured(), true));
                    }
                }
                return first;
            }
            if (evicted.contains(jti)) return null;
            Map<String, Capture> captured = new LinkedHashMap<>();
            for (RevocationRetries.Retry retry : unapplied) captured.put(retry.key(), new Capture(retry.captured(), retry.listed()));
            first = new First(now, captured);
            redeliveries.put(jti, first);
            while (redeliveries.size() > redeliveriesRemembered) {
                String oldest = redeliveries.keySet().iterator().next();
                redeliveries.remove(oldest);
                evicted.add(oldest);
            }
            while (evicted.size() > redeliveriesRemembered) evicted.remove(evicted.iterator().next());
            return first;
        }
    }

    private void forgetRedelivery(String jti) {
        synchronized (redeliveries) {
            if (!redeliveries.isEmpty()) redeliveries.remove(jti);
            if (!evicted.isEmpty()) evicted.remove(jti);
        }
    }

    private static Map<String, String> capped(Map<String, String> unreadable) {
        if (unreadable.size() <= RevocationRetries.Retry.CAPTURED_MAX) return unreadable;
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : unreadable.entrySet()) {
            if (out.size() >= RevocationRetries.Retry.CAPTURED_MAX) break;
            out.put(entry.getKey(), entry.getValue());
        }
        return out;
    }

    /** The end of the SET's iat second in epoch ms, or Long.MAX_VALUE without one. */
    private static long iatBound(Object iat) {
        if (!(iat instanceof Number seconds) || iat instanceof Boolean || !Double.isFinite(seconds.doubleValue())) return Long.MAX_VALUE;
        double ms = Math.max(0, seconds.doubleValue()) * 1000 + 999;
        return ms >= Long.MAX_VALUE ? Long.MAX_VALUE : (long) ms;
    }

    /** The SET's iat in epoch ms, or -1 without a usable one. */
    private static long iatMs(Object iat) {
        if (!(iat instanceof Number seconds) || iat instanceof Boolean || !Double.isFinite(seconds.doubleValue())) return -1;
        double ms = seconds.doubleValue() * 1000;
        return ms < 0 ? -1 : ms >= Long.MAX_VALUE ? Long.MAX_VALUE : (long) ms;
    }

    private static long plusSkew(long ms) {
        return ms >= Long.MAX_VALUE - REVOCATION_SKEW_MS ? Long.MAX_VALUE : ms + REVOCATION_SKEW_MS;
    }

    /** Tries the kept removals again: at most RETRIES_PER_POLL, for at most RETRY_BUDGET_MS, in turn. */
    private void applyRetries() {
        long lifetime = index.absoluteLifetimeMs();
        long keep = lifetime > 0 ? lifetime : RETRY_FALLBACK_MS;
        retries.applyUpdating(keep, RETRIES_PER_POLL, RETRY_BUDGET_MS, kept -> {
            MemorySessionIndex.Found found = sessionsFound(kept.eventType(), kept.subject(), kept.boundMs());
            RevocationRetries.Retry retry = kept;
            if (!retry.listed()) {
                // Nothing was captured: until the listing can be read the
                // retry deletes nothing and stays pending. The first listing
                // read becomes its capture; entries listed later are kept.
                if (!found.listRead() || found.failure() != null) return retry;
                retry = retry.captured(capped(found.unreadable()));
            }
            Removal removal = removeAll(found.ids());
            List<String> removed = removal.removed();
            if (!removed.isEmpty()) {
                SignalEvent event = new SignalEvent();
                event.type = retry.eventType();
                event.subject = retry.subject();
                event.sessions = removed;
                event.ended = true;
                endSessions(removed, event);
            }
            boolean captured = true;
            for (Map.Entry<String, String> entry : retry.captured().entrySet()) {
                try {
                    if (!index.takeCaptured(entry.getKey(), entry.getValue())) captured = false;
                } catch (RuntimeException err) {
                    Caught.warn(err);
                    captured = false;
                }
            }
            // An unreadable entry it did not capture is kept and is not a failure.
            return found.failure() == null && removal.failure() == null && captured ? null : retry;
        });
    }

    /** A verified SET whose removals could not all be made here: neither acknowledged nor refused. */
    static final class Redeliver extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final transient List<RevocationRetries.Retry> unapplied;
        /** The SET's iat in epoch ms, or -1 when it has none (or it is not known). */
        final long iatMs;

        Redeliver(Throwable cause, List<RevocationRetries.Retry> unapplied) {
            this(cause, unapplied, -1);
        }

        Redeliver(Throwable cause, List<RevocationRetries.Retry> unapplied, long iatMs) {
            super("left for redelivery", cause);
            this.unapplied = unapplied;
            this.iatMs = iatMs;
        }
    }

    /**
     * The sessions an event names, created at or before {@code bound}: by the
     * identity provider's session when the subject names one (only by it for
     * session-revoked), else by person, else by address. The first entry
     * that could not be read comes back with what was found.
     */
    private MemorySessionIndex.Found sessionsFound(String eventType, Map<String, String> subject, long bound) {
        if (eventType.equals(Events.EVENT.get("verification")) || eventType.equals(Events.EVENT.get("stream_updated"))) {
            return new MemorySessionIndex.Found(List.of(), null);
        }
        // Only CAEP session-revoked is about one session; an account-wide
        // event ends every session of the person, whatever session the
        // subject also names.
        if (eventType.equals(Events.EVENT.get("session_revoked")) && subject.get("idpSession") != null) {
            return index.lookup(MemorySessionIndex.Kind.IDP_SESSION, subject.get("idpSession"), bound);
        }
        if (subject.get("person") != null) {
            MemorySessionIndex.Found found = index.lookup(MemorySessionIndex.Kind.PERSON, subject.get("person"), bound);
            if (found.failure() != null || !found.ids().isEmpty() || subject.get("email") == null) return found;
        }
        if (subject.get("email") != null) return index.lookup(MemorySessionIndex.Kind.EMAIL, subject.get("email"), bound);
        if (subject.get("idpSession") != null) return ownersOf(subject.get("idpSession"), bound);
        return new MemorySessionIndex.Found(List.of(), null);
    }

    /**
     * For an account-wide event whose subject names only an identity
     * provider session: every session of the people who own that session's
     * local sessions (by person, else by address), with the session's own;
     * only the session's own when no owner is known.
     */
    private MemorySessionIndex.Found ownersOf(String idpSession, long bound) {
        MemorySessionIndex.Found named = index.lookup(MemorySessionIndex.Kind.IDP_SESSION, idpSession, bound);
        java.util.LinkedHashSet<String> ids = new java.util.LinkedHashSet<>(named.ids());
        RuntimeException failure = named.failure();
        RuntimeException entryFailure = named.entryFailure();
        // A named session this process cannot read is unreadable here: within
        // the bound the removal fails, and its owner is found on redelivery.
        Map<String, String> unreadable = new LinkedHashMap<>(named.unreadable());
        boolean listRead = named.listRead();
        java.util.LinkedHashSet<String> people = new java.util.LinkedHashSet<>();
        java.util.LinkedHashSet<String> addresses = new java.util.LinkedHashSet<>();
        for (MemorySessionIndex.Tracked session : named.sessions()) {
            if (session.person() != null && !session.person().isEmpty()) people.add(session.person());
            else if (session.email() != null && !session.email().isEmpty()) addresses.add(session.email());
        }
        List<MemorySessionIndex.Found> more = new ArrayList<>();
        for (String person : people) more.add(index.lookup(MemorySessionIndex.Kind.PERSON, person, bound));
        for (String address : addresses) more.add(index.lookup(MemorySessionIndex.Kind.EMAIL, address, bound));
        for (MemorySessionIndex.Found found : more) {
            ids.addAll(found.ids());
            if (failure == null) failure = found.failure();
            if (entryFailure == null) entryFailure = found.entryFailure();
            unreadable.putAll(found.unreadable());
            listRead = listRead && found.listRead();
        }
        return new MemorySessionIndex.Found(new ArrayList<>(ids), failure, List.of(), unreadable, entryFailure, listRead);
    }

    private Map<String, Object> discover() {
        String url = transmitter + "/.well-known/ssf-configuration";
        Reply reply = call("GET", url, null);
        if (reply.status != 200 || !(reply.json instanceof Map<?, ?> map) || map.get("configuration_endpoint") == null || map.get("jwks_uri") == null) {
            throw new SamlError("ssf", url + " answered " + reply.status + " without a usable transmitter configuration");
        }
        Object supported = map.get("delivery_methods_supported");
        if (supported instanceof List<?> list && list.stream().noneMatch(POLL_METHOD::equals)) {
            throw new SamlError("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
        }
        return cast(map);
    }

    private List<Map<String, Object>> jwks(boolean force) {
        if (!force && !keys.isEmpty() && (System.currentTimeMillis() - keysAt) < 3_600_000L) return keys;
        Reply reply = call("GET", String.valueOf(config.get("jwks_uri")), null);
        Object raw = reply.json instanceof Map<?, ?> map ? map.get("keys") : null;
        if (reply.status != 200 || !(raw instanceof List<?> list)) throw new SamlError("ssf", "the transmitter's JWKS answered " + reply.status);
        List<Map<String, Object>> parsed = new ArrayList<>();
        for (Object item : list) if (item instanceof Map<?, ?> map) parsed.add(cast(map));
        keys = parsed;
        keysAt = System.currentTimeMillis();
        return keys;
    }

    private Map<String, Object> ensureStream() {
        String endpoint = String.valueOf(config.get("configuration_endpoint"));
        Reply listed = call("GET", endpoint, null);
        if (listed.status == 200) {
            List<Object> all = listed.json instanceof List<?> list ? new ArrayList<>(list) : (listed.json == null ? List.of() : List.of(listed.json));
            for (Object item : all) {
                if (item instanceof Map<?, ?> map) {
                    Object delivery = map.get("delivery");
                    if (delivery instanceof Map<?, ?> method && POLL_METHOD.equals(method.get("method")) && map.get("stream_id") != null) {
                        return withRequestedEvents(cast(map), endpoint);
                    }
                }
            }
        } else if (listed.status != 404) {
            throw new SamlError("ssf", "listing the streams at " + endpoint + " answered " + listed.status + ": " + clip(listed.json));
        }
        Map<String, Object> createdBody = new LinkedHashMap<>();
        createdBody.put("delivery", Map.of("method", POLL_METHOD));
        createdBody.put("events_requested", requested());
        if (description != null && !description.isEmpty()) createdBody.put("description", description);
        Reply created = call("POST", endpoint, createdBody);
        Map<String, Object> stream = created.json instanceof Map<?, ?> map ? cast(map) : Map.of();
        if ((created.status != 200 && created.status != 201) || stream.get("stream_id") == null) {
            throw new SamlError("ssf", "creating a stream at " + endpoint + " answered " + created.status + ": " + clip(created.json));
        }
        return stream;
    }

    /**
     * A stream found rather than created can predate an event type this
     * receiver asks for now. PATCH merges the missing types in. A transmitter
     * that refuses leaves the stream as it was; the receiver still starts.
     */
    private Map<String, Object> withRequestedEvents(Map<String, Object> found, String endpoint) {
        List<String> requested = stringList(found.get("events_requested"));
        if (requested == null) requested = stringList(found.get("events_delivered"));
        if (requested == null) return found;
        List<String> missing = new ArrayList<>();
        for (String event : requested()) if (!requested.contains(event)) missing.add(event);
        if (missing.isEmpty()) return found;
        String streamId = String.valueOf(found.get("stream_id"));
        List<String> merged = new ArrayList<>(requested);
        merged.addAll(missing);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stream_id", streamId);
        body.put("events_requested", merged);
        String added = String.join(", ", missing);
        try {
            Reply patched = call("PATCH", endpoint, body);
            if (patched.status == 200 && patched.json instanceof Map<?, ?> map && streamId.equals(String.valueOf(map.get("stream_id")))) {
                Map<String, Object> updated = cast(map);
                if (!updated.containsKey("delivery") && found.get("delivery") != null) updated.put("delivery", found.get("delivery"));
                return updated;
            }
            log.error("ssf: adding " + added + " to stream " + streamId + " answered " + patched.status + ": " + clip(patched.json));
        } catch (RuntimeException err) {
            Caught.error(err);
            log.error("ssf: adding " + added + " to stream " + streamId + " failed: " + err);
        }
        return found;
    }

    private void armPep() {
        if (pep == null) return;
        String tlsKey = tls.get("key");
        String thumbprint;
        try {
            thumbprint = pep.keyThumbprint();
        } catch (RuntimeException err) {
            throw err;
        } catch (Exception err) {
            throw new SamlError("config", err.getMessage(), err);
        }
        if (tlsKey != null && SamlPep.sameThumbprint(tlsKey, thumbprint)) {
            throw new SamlError("config", "the receiver's TLS client key (ssf.clientKey, or the SP's privateKey it falls back to) is pep.assertionKey; the PEP needs a key of its own");
        }
        if (!SamlPep.wantsEvents(pep)) {
            pep = null;
            return;
        }
        if (!eventsRequested.contains(Pep.POLICIES_CHANGED_EVENT)) eventsRequested.add(Pep.POLICIES_CHANGED_EVENT);
        Pep bound = pep;
        on(Pep.POLICIES_CHANGED_EVENT, event -> {
            try {
                bound.onPolicyEvent(SamlPep.toJson(event.payload));
            } catch (Exception err) {
                Caught.error(err);
                log.error("ssf: the PEP refused a policy event (the SET is still acknowledged): " + err);
            }
        });
    }

    private void reportStreamAtStart() {
        if (pep == null) return;
        Boolean delivered = listed(stream.get("events_delivered"));
        Boolean requested = listed(stream.get("events_requested"));
        boolean carried = delivered != null ? delivered : requested != null ? requested : true;
        EventStream state = carried ? EventStream.REQUESTED : EventStream.EXCLUDED;
        pepStream = state;
        setPepStream(state);
    }

    /** Whether the event list carries the policy event, or null when it is not a list. */
    private Boolean listed(Object events) {
        if (!(events instanceof List<?> list)) return null;
        for (Object item : list) if (Pep.POLICIES_CHANGED_EVENT.equals(String.valueOf(item))) return true;
        return false;
    }

    private void reportPepStream(boolean ok) {
        if (pep == null) return;
        if (ok) {
            if (pepStream != null) setPepStream(pepStream);
        } else {
            setPepStream(EventStream.DOWN);
        }
    }

    private void setPepStream(EventStream state) {
        reported = state;
        if (pep == null) return;
        try {
            pep.setEventStream(state);
        } catch (Exception err) {
            Caught.warn(err);
            log.warn("ssf: the PEP was not told the stream is " + state.asString() + ": " + err);
        }
    }

    private void queueApplicationSubject() {
        if (!addSubjects || pep == null) return;
        String application = pep.config().application;
        if (application == null || application.isEmpty()) return;
        synchronized (subjectCalls) {
            subjectCalls.add(0, new SubjectCall(true, "opaque", application));
        }
    }

    private void forget(String localId) {
        forget(localId, false);
    }

    /**
     * Removes a session and queues Remove Subject for each of its
     * identifiers no other session holds. A revocation ({@code checked})
     * deletes only what it read and throws on a key failure, so it is tried
     * again; untrack deletes the session even when it cannot be read.
     */
    private void forget(String localId, boolean checked) {
        synchronized (subjects) {
            MemorySessionIndex.Tracked record = checked ? index.takeChecked(localId) : index.take(localId, addSubjects);
            if (record == null || !addSubjects) return;
            for (String[] identifier : identifiers(record)) removeSubjectIfLast(identifier, true);
        }
    }

    /**
     * Queues Remove Subject when no other session holds the identifier. When
     * that cannot be told now (the index cannot be read), the identifier is
     * checked again at the next poll; true when it was settled.
     */
    private boolean removeSubjectIfLast(String[] identifier, boolean defer) {
        try {
            List<String> others = "email".equals(identifier[0]) ? index.byEmail(identifier[1]) : index.byPerson(identifier[1]);
            if (others.isEmpty()) queueSubject(new SubjectCall(false, identifier[0], identifier[1]));
            return true;
        } catch (RuntimeException err) {
            Caught.warn(err);
            if (defer) {
                synchronized (subjectChecks) {
                    subjectChecks.remove(identifier[0] + "\n" + identifier[1]);
                    subjectChecks.put(identifier[0] + "\n" + identifier[1], identifier);
                    while (subjectChecks.size() > MAX_SUBJECT_CALLS) {
                        subjectChecks.remove(subjectChecks.keySet().iterator().next());
                        log.warn("ssf: too many Remove Subject checks waiting; dropped the oldest");
                    }
                }
            }
            return false;
        }
    }

    /** How many sessions removed unread the index had dropped at the last poll. */
    private long removedUnreadDropped;

    /** Identifiers whose Remove Subject waits on an index that could not be read; bounded, oldest first. */
    private final LinkedHashMap<String, String[]> subjectChecks = new LinkedHashMap<>();

    /** Checks the waiting identifiers again; each poll calls it before sending the subject calls. */
    private void recheckSubjects() {
        // A session untrack removed without reading it (its key provider
        // failed): once it can be read, its identifiers are checked too.
        long dropped = index.removedUnreadDropped();
        if (dropped > removedUnreadDropped) {
            log.warn("ssf: " + (dropped - removedUnreadDropped) + " session(s) removed unread were dropped before they could be read;"
                + " no Remove Subject is sent for them");
            removedUnreadDropped = dropped;
        }
        List<MemorySessionIndex.Tracked> reopened;
        try {
            reopened = index.reopenRemoved();
        } catch (RuntimeException err) {
            Caught.warn(err);
            reopened = List.of();
        }
        if (addSubjects) {
            for (MemorySessionIndex.Tracked record : reopened) {
                synchronized (subjects) {
                    for (String[] identifier : identifiers(record)) removeSubjectIfLast(identifier, true);
                }
            }
        }
        List<String[]> waiting;
        synchronized (subjectChecks) {
            if (subjectChecks.isEmpty()) return;
            waiting = new ArrayList<>(subjectChecks.values());
        }
        for (String[] identifier : waiting) {
            boolean settled;
            synchronized (subjects) {
                settled = removeSubjectIfLast(identifier, false);
            }
            if (settled) {
                synchronized (subjectChecks) {
                    subjectChecks.remove(identifier[0] + "\n" + identifier[1], identifier);
                }
            }
        }
    }

    /** How many Remove Subject checks wait (tests). */
    int subjectChecksPending() {
        synchronized (subjectChecks) {
            return subjectChecks.size();
        }
    }

    private void queueSubject(SubjectCall call) {
        synchronized (subjectCalls) {
            if (subjectCalls.size() >= MAX_SUBJECT_CALLS) {
                subjectCalls.remove(0);
                log.warn("ssf: too many Add/Remove Subject calls waiting for the transmitter; dropped the oldest");
            }
            subjectCalls.add(call);
        }
    }

    private void sendSubjectCalls() {
        String addEndpoint = text(config, "add_subject_endpoint");
        String removeEndpoint = text(config, "remove_subject_endpoint");
        String issuer = text(config, "issuer");
        String streamId = stream == null || stream.get("stream_id") == null ? "" : String.valueOf(stream.get("stream_id"));
        if (streamId.isEmpty()) return;
        List<SubjectCall> calls;
        synchronized (subjectCalls) {
            calls = new ArrayList<>(subjectCalls);
            subjectCalls.clear();
        }
        for (SubjectCall call : calls) {
            String endpoint = call.add ? addEndpoint : removeEndpoint;
            String what = call.add ? "adding" : "removing";
            if (endpoint.isEmpty()) continue;
            Map<String, Object> subject = new LinkedHashMap<>();
            subject.put("format", call.format);
            if ("email".equals(call.format)) subject.put("email", call.value);
            else if ("opaque".equals(call.format)) subject.put("id", call.value);
            else {
                subject.put("iss", issuer);
                subject.put("sub", call.value);
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("stream_id", streamId);
            body.put("subject", subject);
            if (call.add) body.put("verified", true);
            boolean unexpected = true;
            String line;
            try {
                Reply reply = call("POST", endpoint, body);
                if (reply.status == 200 || reply.status == 204) continue;
                if (reply.status == 403) {
                    unexpected = false;
                    line = "ssf: " + what + " an " + call.format + " subject on stream " + streamId + " was refused (403; the transmitter may know no active session for it yet); not retried";
                } else {
                    line = "ssf: " + what + " an " + call.format + " subject on stream " + streamId + " answered " + reply.status + ": " + clip(reply.json);
                }
            } catch (RuntimeException err) {
                Caught.error(err);
                line = "ssf: " + what + " an " + call.format + " subject on stream " + streamId + " failed: " + err;
            }
            if (unexpected) log.error(line);
            else log.warn(line);
            subjectError = line;
        }
    }

    private static String text(Map<String, Object> source, String name) {
        if (source == null || source.get(name) == null) return "";
        return String.valueOf(source.get(name));
    }

    private static List<String[]> identifiers(MemorySessionIndex.Tracked record) {
        List<String[]> out = new ArrayList<>();
        if (record.person() != null && !record.person().isEmpty()) out.add(new String[] {"iss_sub", record.person()});
        if (record.email() != null && !record.email().isEmpty()) out.add(new String[] {"email", record.email()});
        return out;
    }

    private Reply call(String method, String url, Object body) {
        Map<String, String> requestHeaders = new LinkedHashMap<>();
        requestHeaders.put("accept", "application/json");
        Map<String, String> extra = headers.get();
        if (extra != null) requestHeaders.putAll(extra);
        String payload = null;
        if (body != null) {
            requestHeaders.put("content-type", "application/json");
            payload = Json.stringify(body);
        }
        Backchannel.Answer answer = Backchannel.send(url, method, requestHeaders, payload, tls, "ssf");
        Object parsed = null;
        if (answer.body() != null && !answer.body().isEmpty()) {
            try {
                parsed = Json.parse(answer.body());
            } catch (Exception err) {
                Caught.error(err);
                parsed = answer.body();
            }
        }
        return new Reply(answer.status(), parsed);
    }

    /** The value as a list of strings, or null when it is not a list (so a missing key is left alone). */
    private static List<String> stringList(Object value) {
        if (!(value instanceof List<?> list)) return null;
        List<String> out = new ArrayList<>();
        for (Object item : list) out.add(String.valueOf(item));
        return out;
    }

    private static List<String> strings(Object value) {
        if (value instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object item : list) out.add(String.valueOf(item));
            return out;
        }
        if (value == null) return List.of();
        return List.of(String.valueOf(value));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> cast(Map<?, ?> map) {
        return (Map<String, Object>) map;
    }

    private static String clip(Object value) {
        String text = value instanceof String textValue ? textValue : Json.stringify(value);
        if (text == null) return "";
        return text.length() > 300 ? text.substring(0, 300) : text;
    }

    private record Reply(int status, Object json) {}

    private record SubjectCall(boolean add, String format, String value) {}
}
