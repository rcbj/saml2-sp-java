// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.ssf;

import static org.junit.jupiter.api.Assertions.assertEquals;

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
}
