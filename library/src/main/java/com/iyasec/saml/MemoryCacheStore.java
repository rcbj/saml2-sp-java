// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The built-in {@link CacheStore}: one process's memory, with an atomic
 * {@link #compareAndSet} and insertion order ({@link #oldest}). It carries
 * one random {@link CacheKeyProvider} ({@link #keyProvider()}), made with the
 * store and held only in memory, which every cache built over this store
 * without a provider of its own uses, so two caches over one store read each
 * other's entries.
 *
 * <p>Each namespace is an insertion-ordered map behind its own lock: every
 * operation, the compare-and-set included, is one critical section, and the
 * oldest slot is the map's first key.
 */
public final class MemoryCacheStore implements CacheStore {
    private final Map<String, LinkedHashMap<String, String>> spaces = new ConcurrentHashMap<>();
    private final CacheKeyProvider keys = CacheKeyProvider.random();

    /**
     * The random key provider of this store, for the library's own caches
     * over it. Never exported: its keys are not readable through it.
     *
     * @return the provider
     */
    public CacheKeyProvider keyProvider() {
        return keys;
    }

    private LinkedHashMap<String, String> space(String namespace) {
        return spaces.computeIfAbsent(namespace, key -> new LinkedHashMap<>());
    }

    @Override
    public String get(String namespace, String slot) {
        LinkedHashMap<String, String> map = space(namespace);
        synchronized (map) {
            return map.get(slot);
        }
    }

    @Override
    public void put(String namespace, String slot, String value) {
        LinkedHashMap<String, String> map = space(namespace);
        synchronized (map) {
            map.put(slot, value);
        }
    }

    @Override
    public void remove(String namespace, String slot) {
        LinkedHashMap<String, String> map = space(namespace);
        synchronized (map) {
            map.remove(slot);
        }
    }

    @Override
    public List<String> slots(String namespace) {
        LinkedHashMap<String, String> map = space(namespace);
        synchronized (map) {
            return new ArrayList<>(map.keySet());
        }
    }

    @Override
    public int size(String namespace) {
        LinkedHashMap<String, String> map = space(namespace);
        synchronized (map) {
            return map.size();
        }
    }

    @Override
    public String oldest(String namespace) {
        LinkedHashMap<String, String> map = space(namespace);
        synchronized (map) {
            Iterator<String> first = map.keySet().iterator();
            return first.hasNext() ? first.next() : null;
        }
    }

    @Override
    public boolean compareAndSet(String namespace, String slot, String expected, String next) {
        LinkedHashMap<String, String> map = space(namespace);
        synchronized (map) {
            if (!Objects.equals(map.get(slot), expected)) return false;
            if (next == null) map.remove(slot);
            else map.put(slot, next);
            return true;
        }
    }

    @Override
    public String toString() {
        int count = 0;
        for (String namespace : spaces.keySet()) count += size(namespace);
        return "MemoryCacheStore[entries=" + count + ", keys=<redacted>]";
    }
}
