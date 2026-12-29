// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The built-in {@link CacheStore}: one process's memory, with an atomic
 * {@link #compareAndSet}. Two caches built over the same instance (and the
 * same {@link CacheKeyProvider}) see each other's entries.
 */
public final class MemoryCacheStore implements CacheStore {
    private final Map<String, ConcurrentHashMap<String, String>> spaces = new ConcurrentHashMap<>();

    private ConcurrentHashMap<String, String> space(String namespace) {
        return spaces.computeIfAbsent(namespace, key -> new ConcurrentHashMap<>());
    }

    @Override
    public String get(String namespace, String slot) {
        return space(namespace).get(slot);
    }

    @Override
    public void put(String namespace, String slot, String value) {
        space(namespace).put(slot, value);
    }

    @Override
    public void remove(String namespace, String slot) {
        space(namespace).remove(slot);
    }

    @Override
    public List<String> slots(String namespace) {
        return new ArrayList<>(space(namespace).keySet());
    }

    @Override
    public int size(String namespace) {
        return space(namespace).size();
    }

    @Override
    public boolean compareAndSet(String namespace, String slot, String expected, String next) {
        ConcurrentHashMap<String, String> map = space(namespace);
        if (expected == null) {
            if (next == null) return !map.containsKey(slot);
            return map.putIfAbsent(slot, next) == null;
        }
        if (next == null) return map.remove(slot, expected);
        return map.replace(slot, expected, next);
    }

    @Override
    public String toString() {
        int count = 0;
        for (ConcurrentHashMap<String, String> map : spaces.values()) count += map.size();
        return "MemoryCacheStore[entries=" + count + "]";
    }
}
