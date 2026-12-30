// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.ssf;

import com.iyasec.saml.Caught;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/**
 * The session removals a receiver could not finish before the SET carrying
 * them was refused at its redelivery limit (docs/token-cache.md). Each is
 * tried again at every poll, a bounded number per poll and in turn, until it
 * succeeds or is older than the session index's absolute lifetime. At most
 * {@link #max} are kept; when more arrive the oldest is dropped and logged.
 * In this process's memory only.
 */
final class RevocationRetries {
    /**
     * One removal: its event type, its subject, when it was first kept, and
     * the latest session creation time it reaches (epoch ms). Only sessions
     * created at or before {@code boundMs} are removed by it, and of the
     * entries it could not read, only those it captured (slot to sign-in
     * marker). {@code listed} says whether the capture came from a listing
     * that was read: until one is, nothing is deleted unread and the retry
     * stays pending.
     */
    record Retry(String eventType, Map<String, String> subject, long since, long boundMs, Map<String, String> captured,
            boolean listed) {
        Retry(String eventType, Map<String, String> subject, long since, long boundMs) {
            this(eventType, subject, since, boundMs, Map.of(), true);
        }

        /** The same retry with the capture of a listing that was read. */
        Retry captured(Map<String, String> unreadable) {
            return new Retry(eventType, subject, since, boundMs, unreadable, true);
        }

        /** The most unreadable entries one retry captures; one beyond is kept, never deleted unread. */
        static final int CAPTURED_MAX = 1000;

        String key() {
            return eventType + "\n" + subject;
        }

        @Override
        public String toString() {
            return "Retry[eventType=" + eventType + ", subject=<redacted>, since=" + since + ", boundMs=" + boundMs
                + ", captured=" + captured.size() + ", listed=" + listed + "]";
        }
    }

    private final int max;
    private final LongSupplier clock;
    private final SignalsReceiver.Log log;
    // In turn order: the head is the one tried least recently.
    private final LinkedHashMap<String, Retry> retries = new LinkedHashMap<>();

    RevocationRetries(int max, LongSupplier clock, SignalsReceiver.Log log) {
        this.max = max;
        this.clock = clock;
        this.log = log;
    }

    /** Keeps removals for retry; one already kept for the same event and subject is widened. */
    void keep(List<Retry> unapplied) {
        synchronized (retries) {
            for (Retry retry : unapplied) {
                Retry before = retries.remove(retry.key());
                Retry kept = before == null ? retry
                    : new Retry(retry.eventType(), retry.subject(), Math.min(before.since(), retry.since()),
                        Math.max(before.boundMs(), retry.boundMs()), union(before.captured(), retry.captured()),
                        before.listed() && retry.listed());
                retries.put(retry.key(), kept);
            }
            while (retries.size() > max) {
                String oldest = null;
                long at = Long.MAX_VALUE;
                for (Map.Entry<String, Retry> entry : retries.entrySet()) {
                    if (entry.getValue().since() < at) {
                        at = entry.getValue().since();
                        oldest = entry.getKey();
                    }
                }
                log.error("ssf-retry-limit: a session removal (" + retries.get(oldest).eventType()
                    + ") is dropped from the retry list, which is full");
                retries.remove(oldest);
            }
        }
    }

    private static Map<String, String> union(Map<String, String> one, Map<String, String> other) {
        Map<String, String> out = new LinkedHashMap<>(one);
        for (Map.Entry<String, String> entry : other.entrySet()) {
            if (out.size() >= Retry.CAPTURED_MAX) break;
            out.putIfAbsent(entry.getKey(), entry.getValue());
        }
        return out;
    }

    /**
     * Tries kept removals, the least recently tried first, at most
     * {@code maxEntries} of them and for at most {@code maxMs}; one tried and
     * not done goes to the back, so every entry gets its turn. {@code apply}
     * answers whether it was done; one done, or older than {@code keepMs}, is
     * dropped.
     */
    void apply(long keepMs, int maxEntries, long maxMs, Predicate<Retry> apply) {
        applyUpdating(keepMs, maxEntries, maxMs, retry -> apply.test(retry) ? null : retry);
    }

    /**
     * {@link #apply}, where {@code apply} answers null when the retry is
     * done, or the retry to keep in its place (the same one, or one with a
     * new capture).
     */
    void applyUpdating(long keepMs, int maxEntries, long maxMs, java.util.function.UnaryOperator<Retry> apply) {
        List<Retry> turn = new ArrayList<>();
        int waiting;
        synchronized (retries) {
            waiting = retries.size();
            for (Retry retry : retries.values()) {
                if (turn.size() >= maxEntries) break;
                turn.add(retry);
            }
        }
        long started = clock.getAsLong();
        int tried = 0;
        for (Retry retry : turn) {
            long now = clock.getAsLong();
            if (now - started >= maxMs) break;
            tried++;
            boolean done = now - retry.since() >= keepMs;
            Retry next = retry;
            if (done) {
                log.warn("ssf: a session removal (" + retry.eventType() + ") kept for retry is older than the cache's lifetime and is dropped");
            } else {
                try {
                    next = apply.apply(retry);
                    done = next == null;
                } catch (RuntimeException err) {
                    Caught.warn(err);
                    next = retry;
                }
                if (done) log.info("ssf: a session removal (" + retry.eventType() + ") kept for retry is applied");
            }
            synchronized (retries) {
                if (retries.get(retry.key()) != retry) continue;
                retries.remove(retry.key());
                if (!done) retries.put(retry.key(), next);
            }
        }
        // Once per poll: the rest wait for the next one, in turn.
        if (tried < waiting) {
            log.warn("ssf: the retry budget ran out with " + (waiting - tried) + " of " + waiting
                + " session removals left for the next poll");
        }
    }

    int size() {
        synchronized (retries) {
            return retries.size();
        }
    }

    /** The kept removals in turn order (tests). */
    List<Retry> pending() {
        synchronized (retries) {
            return new ArrayList<>(retries.values());
        }
    }
}
