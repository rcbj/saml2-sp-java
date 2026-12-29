// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Remembers which assertions have been accepted, so none is accepted twice.
 *
 * <p>Each accepted assertion is one slot ({@link CacheSeal#slot}) of the
 * identity provider's entityID and the assertion ID, never the ID itself,
 * holding only the time until which it must be remembered (its
 * NotOnOrAfter plus the clock skew). That expiry is the entry's whole
 * lifetime: the idle and absolute lifetimes of the session index do not
 * apply, because forgetting an assertion before it expires would let it be
 * replayed. Recording is one {@link CacheStore#compareAndSet}, so of two
 * callers presenting the same assertion at once exactly one is accepted,
 * in this process or, over a shared store that implements it atomically,
 * in several.
 *
 * <p>A value is its expiry in plaintext and, when a provider is configured,
 * a {@link CacheSeal} envelope whose additional authenticated data binds
 * that expiry. Checking fails closed: a value whose envelope does not open
 * (a changed byte, a kid the provider lacks) still records its assertion
 * until its plaintext expiry, a value with no readable expiry records it
 * forever, and an exception from the provider refuses the assertion. The
 * sweep at the bound reads only the plaintext expiry, so values sealed under
 * a key since dropped are freed once they expire.
 *
 * <p>The decision reads the plaintext expiry and does not authenticate it:
 * the envelope is opened, but a value whose envelope does not open still
 * counts until the expiry in front of it. Anyone who can write the store can
 * also delete a value outright, so a store several processes share must be
 * trusted for integrity; sealing keeps its contents confidential and its
 * slots unlinkable, not tamper-proof. See
 * docs/token-cache.md.
 */
public final class MemoryReplayCache {
    static final String NAMESPACE = "saml-replay";

    private final CacheStore store;
    private final CacheKeyProvider keys;
    private final int max;
    private volatile Clock clock = Clock.systemUTC();
    private static final long NONE = -1;

    /** An in-memory cache of at most 10,000 live assertions, keyed under a random per-process key. */
    public MemoryReplayCache() { this(10_000); }

    /**
     * An in-memory cache of at most {@code max} live assertions.
     *
     * @param max the bound checked at insert
     */
    public MemoryReplayCache(int max) { this(new MemoryCacheStore(), null, max); }

    /**
     * A cache over the application's store, for several processes that
     * must refuse each other's replays.
     *
     * @param store the shared store
     * @param keys the provider whose index key makes the slots (the same
     *             in every process), or null for plain SHA-256 slots
     */
    public MemoryReplayCache(CacheStore store, CacheKeyProvider keys) { this(store, keys, 10_000); }

    /**
     * @param store the store
     * @param keys the slot key provider, or null for plain SHA-256 slots
     * @param max the bound checked at insert
     */
    public MemoryReplayCache(CacheStore store, CacheKeyProvider keys, int max) {
        if (store == null) throw new SamlError("config", "the replay cache needs a store");
        this.store = store;
        this.keys = keys == null && store instanceof MemoryCacheStore memory ? memory.keyProvider() : keys;
        this.max = max;
    }

    /**
     * @param assertionId the identity provider's entityID, a space and the assertion's ID
     * @param expiresAt until when the assertion must be remembered
     * @return true when this assertion was already accepted and is still live
     */
    public boolean checkAndRecord(String assertionId, Instant expiresAt) {
        String slot = CacheSeal.slot(keys, NAMESPACE, assertionId);
        String value = write(slot, expiresAt.toEpochMilli());
        while (true) {
            long now = clock.millis();
            String held = store.get(NAMESPACE, slot);
            if (held != null && until(slot, held) > now) return true;
            if (held == null && store.size(NAMESPACE) >= max) {
                sweep(now);
                if (store.size(NAMESPACE) >= max) {
                    throw new IllegalStateException("the replay cache holds " + max + " live assertions and cannot record another");
                }
            }
            if (store.compareAndSet(NAMESPACE, slot, held, value)) return false;
        }
    }

    /**
     * Drops every value whose plaintext expiry has passed, which needs no
     * key, so values sealed under a key since dropped are still freed. If the
     * bound is still reached, values with no readable expiry at all (not
     * written by this cache) go next, oldest first where the store keeps an
     * order. A value that is still live is never dropped.
     */
    private void sweep(long now) {
        List<String> foreign = new ArrayList<>();
        for (String slot : store.slots(NAMESPACE)) {
            String held = store.get(NAMESPACE, slot);
            if (held == null) continue;
            long expiry = prefix(held);
            if (expiry == NONE) foreign.add(slot);
            else if (expiry <= now) store.compareAndSet(NAMESPACE, slot, held, null);
        }
        for (String slot : foreign) {
            if (store.size(NAMESPACE) < max) return;
            String held = store.get(NAMESPACE, slot);
            if (held != null && prefix(held) == NONE) store.compareAndSet(NAMESPACE, slot, held, null);
        }
    }

    /**
     * The clock expiries are compared with (the system clock unless a test
     * sets another).
     *
     * @param clock the clock
     * @return this cache
     */
    MemoryReplayCache clock(Clock clock) {
        this.clock = clock;
        return this;
    }

    /**
     * {@code <expiry>} without a provider; {@code <expiry>.<envelope>} with
     * one, the expiry also bound into the envelope's additional authenticated
     * data (as part of its slot element), so the sweep reads it without a key
     * and a changed prefix does not open.
     */
    private String write(String slot, long expiry) {
        String text = Long.toString(expiry);
        if (keys == null) return text;
        byte[] plain = text.getBytes(StandardCharsets.UTF_8);
        try {
            return text + "." + CacheSeal.seal(keys, NAMESPACE, bound(slot, text), plain);
        } catch (RuntimeException err) {
            Caught.error(err);
            throw new SamlError("replay", "the replay cache's key provider failed; the assertion is refused", err);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private static String bound(String slot, String expiry) {
        return slot + "." + expiry;
    }

    /** The plaintext expiry at the front of a value, or {@link #NONE}. */
    private static long prefix(String held) {
        int dot = held.indexOf('.');
        String head = dot < 0 ? held : held.substring(0, dot);
        if (head.isEmpty() || head.length() > 19) return NONE;
        for (int i = 0; i < head.length(); i++) {
            if (head.charAt(i) < '0' || head.charAt(i) > '9') return NONE;
        }
        try {
            return Long.parseLong(head);
        } catch (NumberFormatException err) {
            // Too large for a long: not a value this cache wrote.
            Caught.warn(err);
            return NONE;
        }
    }

    /**
     * Until when {@code held} records its assertion, failing closed. A value
     * with no readable expiry counts as recorded forever (the sweep frees it
     * only to make room). A value whose envelope does not open, names a kid
     * this provider lacks, or is missing counts as recorded until its
     * plaintext expiry. A provider error refuses the assertion.
     */
    private long until(String slot, String held) {
        long expiry = prefix(held);
        if (expiry == NONE) return Long.MAX_VALUE;
        if (keys == null) return expiry;
        int dot = held.indexOf('.');
        if (dot < 0) return expiry;
        String text = held.substring(0, dot);
        CacheSeal.Opened opened;
        try {
            opened = CacheSeal.open(keys, NAMESPACE, bound(slot, text), held.substring(dot + 1));
        } catch (RuntimeException err) {
            Caught.error(err);
            throw new SamlError("replay", "the replay cache's key provider failed; the assertion is refused", err);
        }
        if (opened.status() == CacheSeal.Opened.Status.OPENED) Arrays.fill(opened.plaintext(), (byte) 0);
        // Opened or not, the value records its assertion until the expiry it
        // carries: an unreadable value can only refuse, never admit early.
        return expiry;
    }

    @Override
    public String toString() {
        return "MemoryReplayCache[max=" + max + ", entries=" + store.size(NAMESPACE) + ", keys=<redacted>]";
    }
}
