// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;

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
 * <p>The value is sealed ({@link CacheSeal}) when a provider is configured.
 * A value this cache cannot read as one it wrote (one that does not open,
 * one under a kid the provider lacks, one that does not parse) counts as
 * recorded until the end of time: the assertion is refused and the value is
 * never overwritten, so a corrupt or foreign value can only refuse, never
 * admit. An exception from the provider refuses the assertion too. See
 * docs/token-cache.md.
 */
public final class MemoryReplayCache {
    static final String NAMESPACE = "saml-replay";

    private final CacheStore store;
    private final CacheKeyProvider keys;
    private final int max;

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
        String value = write(slot, Long.toString(expiresAt.toEpochMilli()));
        while (true) {
            long now = Instant.now().toEpochMilli();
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

    private void sweep(long now) {
        for (String slot : store.slots(NAMESPACE)) {
            String held = store.get(NAMESPACE, slot);
            if (held != null && until(slot, held) <= now) store.compareAndSet(NAMESPACE, slot, held, null);
        }
    }

    private String write(String slot, String expiry) {
        if (keys == null) return expiry;
        byte[] plain = expiry.getBytes(StandardCharsets.UTF_8);
        try {
            return CacheSeal.seal(keys, NAMESPACE, slot, plain);
        } catch (RuntimeException err) {
            Caught.error(err);
            throw new SamlError("replay", "the replay cache's key provider failed; the assertion is refused", err);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /**
     * Until when {@code held} records its assertion. Anything this cache
     * cannot read as a value it wrote is {@link Long#MAX_VALUE}: recorded, so
     * refused, and never swept or replaced.
     */
    private long until(String slot, String held) {
        String text = held;
        if (keys != null) {
            CacheSeal.Opened opened;
            try {
                opened = CacheSeal.open(keys, NAMESPACE, slot, held);
            } catch (RuntimeException err) {
                Caught.error(err);
                throw new SamlError("replay", "the replay cache's key provider failed; the assertion is refused", err);
            }
            if (opened.status() != CacheSeal.Opened.Status.OPENED) return Long.MAX_VALUE;
            byte[] plain = opened.plaintext();
            text = new String(plain, StandardCharsets.UTF_8);
            Arrays.fill(plain, (byte) 0);
        }
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException err) {
            // Not a value this cache wrote: it counts as recorded, so the
            // assertion is refused rather than the value overwritten.
            Caught.warn(err);
            return Long.MAX_VALUE;
        }
    }

    @Override
    public String toString() {
        return "MemoryReplayCache[max=" + max + ", entries=" + store.size(NAMESPACE) + ", keys=<redacted>]";
    }
}
