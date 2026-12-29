// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.ssf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.iyasec.saml.CacheKeyProvider;
import com.iyasec.saml.CacheSeal;
import com.iyasec.saml.CacheStore;
import com.iyasec.saml.Json;
import com.iyasec.saml.MemoryCacheStore;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/** find() prunes a listed slot whose session is gone, but only after its grace period. */
class SessionIndexPruneTest {
    private static byte[] key() {
        byte[] out = new byte[32];
        new SecureRandom().nextBytes(out);
        return out;
    }

    private static final class ManualClock extends Clock {
        private final AtomicLong millis = new AtomicLong(System.currentTimeMillis());

        void advance(long ms) {
            millis.addAndGet(ms);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public long millis() {
            return millis.get();
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(millis.get());
        }
    }

    private static List<String> listed(CacheStore store, CacheKeyProvider keys, String person) {
        String listSlot = CacheSeal.slot(keys, MemorySessionIndex.BY_PERSON, person);
        String text = new String(CacheSeal.open(keys, MemorySessionIndex.BY_PERSON, listSlot,
            store.get(MemorySessionIndex.BY_PERSON, listSlot)).plaintext(), StandardCharsets.UTF_8);
        @SuppressWarnings("unchecked")
        List<String> out = (List<String>) Json.parse(text);
        return out;
    }

    @Test
    void aListedSessionThatIsGoneIsPrunedAfterItsGracePeriod() {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key()), "k1", key());
        ManualClock clock = new ManualClock();
        MemorySessionIndex index = new MemorySessionIndex(store, keys).clock(clock);
        index.add(new MemorySessionIndex.Tracked("L-gone", "p-prune", null, null, null));
        index.add(new MemorySessionIndex.Tracked("L-here", "p-prune", null, null, null));
        String gone = CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-gone");
        String here = CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-here");
        store.remove(MemorySessionIndex.SESSIONS, gone);
        assertEquals(List.of("L-here"), index.byPerson("p-prune"));
        assertEquals(List.of(gone, here), listed(store, keys, "p-prune"), "absent for a moment may be a sign-in in progress");
        clock.advance(MemorySessionIndex.PRUNE_GRACE_MS - 1);
        assertEquals(List.of("L-here"), index.byPerson("p-prune"));
        assertEquals(List.of(gone, here), listed(store, keys, "p-prune"));
        clock.advance(1);
        assertEquals(List.of("L-here"), index.byPerson("p-prune"));
        assertEquals(List.of(here), listed(store, keys, "p-prune"), "pruned once its grace has passed");
    }

    @Test
    void aSlotThatReappearsIsNotPruned() {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key()), "k1", key());
        ManualClock clock = new ManualClock();
        MemorySessionIndex index = new MemorySessionIndex(store, keys).clock(clock);
        index.add(new MemorySessionIndex.Tracked("L-slow", "p-slow", null, null, null));
        String slot = CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-slow");
        String held = store.get(MemorySessionIndex.SESSIONS, slot);
        store.remove(MemorySessionIndex.SESSIONS, slot);
        index.byPerson("p-slow");
        store.put(MemorySessionIndex.SESSIONS, slot, held);
        assertEquals(List.of("L-slow"), index.byPerson("p-slow"));
        clock.advance(MemorySessionIndex.PRUNE_GRACE_MS);
        assertEquals(List.of("L-slow"), index.byPerson("p-slow"), "seen present again: no longer a suspect");
        assertEquals(List.of(slot), listed(store, keys, "p-slow"));
    }

    @Test
    void theSeenAbsentMapStaysBoundedAndKeepsPruning() {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key()), "k1", key());
        ManualClock clock = new ManualClock();
        MemorySessionIndex index = new MemorySessionIndex(store, keys).clock(clock).suspectBound(2);
        for (String who : List.of("A", "B", "C", "D")) {
            index.add(new MemorySessionIndex.Tracked("L-" + who, "p-" + who, null, null, null));
            store.remove(MemorySessionIndex.SESSIONS, CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-" + who));
        }
        long grace = MemorySessionIndex.PRUNE_GRACE_MS;
        index.byPerson("p-A");
        index.byPerson("p-B");
        index.byPerson("p-C");
        assertEquals(2, index.suspects(), "full, none old: the least recently seen (A) made room");
        clock.advance(grace);
        assertEquals(List.of(), index.byPerson("p-C"));
        assertNull(store.get(MemorySessionIndex.BY_PERSON, CacheSeal.slot(keys, MemorySessionIndex.BY_PERSON, "p-C")), "C pruned");
        assertEquals(1, index.suspects());
        index.byPerson("p-A");
        assertNotNull(store.get(MemorySessionIndex.BY_PERSON, CacheSeal.slot(keys, MemorySessionIndex.BY_PERSON, "p-A")),
            "A was evicted, so its grace starts again");
        clock.advance(grace);
        index.byPerson("p-D");
        assertEquals(2, index.suspects(), "B, older than twice the grace, went first; A and D remain");
        index.byPerson("p-A");
        assertNull(store.get(MemorySessionIndex.BY_PERSON, CacheSeal.slot(keys, MemorySessionIndex.BY_PERSON, "p-A")),
            "and pruning goes on at the bound");
        assertNotNull(store.get(MemorySessionIndex.BY_PERSON, CacheSeal.slot(keys, MemorySessionIndex.BY_PERSON, "p-B")),
            "B forgotten as a suspect: its list waits for a fresh grace");
    }
}
