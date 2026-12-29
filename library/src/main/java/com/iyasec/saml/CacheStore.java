// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.util.List;
import java.util.Objects;

/**
 * Where {@link MemoryReplayCache} and {@code ssf.MemorySessionIndex} keep
 * their entries (docs/token-cache.md). Every key is a namespace and a slot
 * ({@link CacheSeal#slot}); no identifier is ever a key. Values are
 * strings: an envelope ({@link CacheSeal}) when a {@link CacheKeyProvider}
 * is configured.
 *
 * <p>{@link MemoryCacheStore} is the built-in one. An application that
 * shares one store between processes (Redis, a database table) implements
 * this interface over it, and should implement {@link #compareAndSet}
 * atomically there.
 */
public interface CacheStore {
    /**
     * @param namespace the kind of entry
     * @param slot the slot
     * @return the value, or null
     */
    String get(String namespace, String slot);

    /**
     * Writes a value, replacing what is there.
     *
     * @param namespace the kind of entry
     * @param slot the slot
     * @param value the value
     */
    void put(String namespace, String slot, String value);

    /**
     * Removes a slot; nothing happens when it is absent.
     *
     * @param namespace the kind of entry
     * @param slot the slot
     */
    void remove(String namespace, String slot);

    /**
     * Every slot of a namespace. Read only when a size bound is reached, to
     * drop what has expired.
     *
     * @param namespace the kind of entry
     * @return a snapshot of the slots
     */
    List<String> slots(String namespace);

    /**
     * How many slots a namespace holds.
     *
     * @param namespace the kind of entry
     * @return the count
     */
    default int size(String namespace) {
        return slots(namespace).size();
    }

    /**
     * The slot of a namespace that was written first and is still there, so
     * a cache at its size bound can evict without opening any entry. The
     * default is null: the store keeps no order, and a cache over it does
     * not evict (bound the store itself, for example with a TTL).
     *
     * @param namespace the kind of entry
     * @return the oldest slot, or null
     */
    default String oldest(String namespace) {
        return null;
    }

    /**
     * Writes {@code next} only when the slot still holds {@code expected}.
     * {@code expected == null} means the slot must be absent;
     * {@code next == null} removes it.
     *
     * <p>This default is a synchronized get, compare and put on this
     * object: atomic among callers in this process that share this store
     * object, and NOT atomic across processes. A store that several
     * processes share overrides it with the store's own conditional write.
     *
     * @param namespace the kind of entry
     * @param slot the slot
     * @param expected what the slot must hold, or null for absent
     * @param next what to write, or null to remove
     * @return whether the write happened
     */
    default boolean compareAndSet(String namespace, String slot, String expected, String next) {
        synchronized (this) {
            if (!Objects.equals(get(namespace, slot), expected)) return false;
            if (next == null) remove(namespace, slot);
            else put(namespace, slot, next);
            return true;
        }
    }
}
