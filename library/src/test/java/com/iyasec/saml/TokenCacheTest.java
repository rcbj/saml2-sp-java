// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.saml.ssf.Jws;
import com.iyasec.saml.ssf.MemorySessionIndex;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** The replay cache's and the session index's store: sealing, slots, lifetimes, atomicity, redaction (docs/token-cache.md). */
class TokenCacheTest {
    private static final CacheSeal.Opened.Status INVALID = CacheSeal.Opened.Status.INVALID;
    private static final SecureRandom RANDOM = new SecureRandom();

    private static byte[] key() {
        byte[] out = new byte[32];
        RANDOM.nextBytes(out);
        return out;
    }

    private static CacheKeyProvider provider() {
        return CacheKeyProvider.of(Map.of("k1", key()), "k1", key());
    }

    /** Everything a store holds, keys and values, as one string. */
    private static String dump(CacheStore store, String... namespaces) {
        StringBuilder out = new StringBuilder();
        for (String namespace : namespaces) {
            for (String slot : store.slots(namespace)) out.append(slot).append('=').append(store.get(namespace, slot)).append('\n');
        }
        return out.toString();
    }

    private static final String[] SESSION_SPACES = {"saml-session", "saml-session-person", "saml-session-email", "saml-session-idp"};

    @Test
    void anEnvelopeOpensOnlyInItsOwnSlotUnderItsOwnKey() {
        CacheKeyProvider keys = provider();
        byte[] plain = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
        String sealed = CacheSeal.seal(keys, "ns", "slot-1", plain);
        assertArrayEquals(plain, CacheSeal.open(keys, "ns", "slot-1", sealed).plaintext());
        assertNotEquals(sealed, CacheSeal.seal(keys, "ns", "slot-1", plain), "a fresh nonce per write");
        assertEquals(INVALID, CacheSeal.open(keys, "ns", "slot-2", sealed).status(), "another slot");
        assertEquals(INVALID, CacheSeal.open(keys, "other", "slot-1", sealed).status(), "another namespace");
        assertEquals(INVALID, CacheSeal.open(provider(), "ns", "slot-1", sealed).status(), "another key");
        assertEquals(INVALID, CacheSeal.open(keys, "ns", "slot-1", "{\"a\":1}").status(), "a plaintext entry");
        Map<String, Object> parsed = new LinkedHashMap<>(cast(Json.parse(sealed)));
        assertEquals(java.util.Set.of("v", "kid", "nonce", "ct"), parsed.keySet());
        String ct = (String) parsed.get("ct");
        parsed.put("ct", (ct.charAt(0) == 'A' ? "B" : "A") + ct.substring(1));
        assertEquals(INVALID, CacheSeal.open(keys, "ns", "slot-1", Json.stringify(parsed)).status(), "a changed byte");
    }

    @Test
    void aSlotIsAKeyedHashAndNeverTheIdentifier() {
        CacheKeyProvider keys = provider();
        String keyed = CacheSeal.slot(keys, "saml-session", "L-1");
        assertEquals(keyed, CacheSeal.slot(keys, "saml-session", "L-1"));
        assertNotEquals(keyed, CacheSeal.slot(provider(), "saml-session", "L-1"));
        assertNotEquals(keyed, CacheSeal.slot(keys, "saml-session-person", "L-1"));
        assertNotEquals(keyed, CacheSeal.slot(null, "saml-session", "L-1"));
        assertEquals(43, keyed.length());
        assertFalse(keyed.contains("L-1"));
    }

    @Test
    void theSessionIndexStoresNoIdentifierInTheClear() {
        CacheStore store = new MemoryCacheStore();
        MemorySessionIndex index = new MemorySessionIndex(store, provider());
        index.add(new MemorySessionIndex.Tracked("local-session-42", "urn:uuid:person-7", "Someone@Example.com", "IDP-SESSION-9",
            Instant.now().plusSeconds(600)));
        String all = dump(store, SESSION_SPACES);
        for (String secret : List.of("local-session-42", "person-7", "someone@example.com", "IDP-SESSION-9")) {
            assertFalse(all.toLowerCase().contains(secret.toLowerCase()), secret + " is in the store");
        }
        assertEquals(List.of("local-session-42"), index.byPerson("urn:uuid:person-7"));
        assertEquals(List.of("local-session-42"), index.byEmail("SOMEONE@example.com"));
        assertEquals(List.of("local-session-42"), index.byIdpSession("IDP-SESSION-9"));
        assertTrue(index.contains("local-session-42"));
    }

    @Test
    void theDefaultIndexIsSealedAndAnApplicationStoreWithoutAKeyStillWorks() {
        MemorySessionIndex sealed = new MemorySessionIndex();
        sealed.add(new MemorySessionIndex.Tracked("L", "p", null, null, null));
        assertTrue(sealed.contains("L"));
        assertTrue(sealed.toString().contains("sealed=true"));
        CacheStore plain = new CacheStore() {
            final Map<String, String> map = new ConcurrentHashMap<>();
            public String get(String namespace, String slot) { return map.get(namespace + "/" + slot); }
            public void put(String namespace, String slot, String value) { map.put(namespace + "/" + slot, value); }
            public void remove(String namespace, String slot) { map.remove(namespace + "/" + slot); }
            public List<String> slots(String namespace) {
                List<String> out = new ArrayList<>();
                for (String key : map.keySet()) if (key.startsWith(namespace + "/")) out.add(key.substring(namespace.length() + 1));
                return out;
            }
        };
        MemorySessionIndex index = new MemorySessionIndex(plain, null);
        index.add(new MemorySessionIndex.Tracked("L-plain", "p-plain", null, "I-plain", null));
        assertTrue(index.contains("L-plain"));
        assertEquals(List.of("L-plain"), index.byPerson("p-plain"));
        assertEquals("L-plain", index.take("L-plain").localId());
        assertFalse(index.contains("L-plain"));
        assertEquals(List.of(), index.byIdpSession("I-plain"));
    }

    @Test
    void anEntryThatDoesNotOpenIsDeletedAndAbsent() {
        CacheStore store = new MemoryCacheStore();
        byte[] slots = key();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key()), "k1", slots);
        MemorySessionIndex index = new MemorySessionIndex(store, keys);
        index.add(new MemorySessionIndex.Tracked("L-x", "p-x", null, null, null));
        String slot = CacheSeal.slot(keys, "saml-session", "L-x");
        store.put("saml-session", slot, "{\"localId\":\"L-x\",\"createdAt\":1,\"lastUsedAt\":1}");
        assertFalse(index.contains("L-x"));
        assertNull(store.get("saml-session", slot));
        assertEquals(List.of(), index.byPerson("p-x"));
        // The same slots and kid, another sealing key: the tag fails under a key it holds.
        MemorySessionIndex rotated = new MemorySessionIndex(store, CacheKeyProvider.of(Map.of("k1", key()), "k1", slots));
        index.add(new MemorySessionIndex.Tracked("L-y", "p-y", null, null, null));
        assertFalse(rotated.contains("L-y"), "another key under the same kid: the tag fails");
        assertFalse(index.contains("L-y"), "and the entry is deleted");
    }

    /** A provider for a process that holds {@code kids} of a shared rotation, sealing with {@code current}. */
    private static CacheKeyProvider rotation(Map<String, byte[]> all, byte[] index, String current, String... kids) {
        Map<String, byte[]> held = new LinkedHashMap<>();
        for (String kid : kids) held.put(kid, all.get(kid));
        return CacheKeyProvider.of(held, current, index);
    }

    @Test
    void aProcessThatLacksTheNewKeyKeepsTheEntriesItCannotOpen() {
        Map<String, byte[]> all = Map.of("k1", key(), "k2", key());
        byte[] index = key();
        CacheStore store = new MemoryCacheStore();
        MemorySessionIndex rotated = new MemorySessionIndex(store, rotation(all, index, "k2", "k1", "k2"));
        MemorySessionIndex behind = new MemorySessionIndex(store, rotation(all, index, "k1", "k1"));
        rotated.add(new MemorySessionIndex.Tracked("L-new", "p-rot", null, "I-new", null));
        behind.add(new MemorySessionIndex.Tracked("L-old", "p-other", null, "I-old", null));
        assertEquals(CacheSeal.Opened.Status.NO_KEY,
            CacheSeal.open(rotation(all, index, "k1", "k1"), "saml-session", CacheSeal.slot(rotation(all, index, "k1", "k1"), "saml-session", "L-new"),
                store.get("saml-session", CacheSeal.slot(rotation(all, index, "k1", "k1"), "saml-session", "L-new"))).status());
        String before = dump(store, SESSION_SPACES);
        assertFalse(behind.contains("L-new"), "it cannot read it");
        assertEquals(List.of(), behind.byPerson("p-rot"));
        assertEquals(List.of(), behind.byIdpSession("I-new"));
        assertEquals(before, dump(store, SESSION_SPACES), "and deleted nothing");
        assertTrue(rotated.contains("L-new"), "the process with the key still reads it");
        assertEquals(List.of("L-new"), rotated.byPerson("p-rot"));
        assertTrue(rotated.contains("L-old"), "and reads what the other sealed under the old key");
        assertThrows(SamlError.class, () -> behind.add(new MemorySessionIndex.Tracked("L-2", "p-rot", null, null, null)),
            "a list it cannot read is not rewritten");
        assertEquals(List.of("L-new"), rotated.byPerson("p-rot"));
    }

    @Test
    void aProviderThatThrowsDeletesNothing() {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = provider();
        MemorySessionIndex index = new MemorySessionIndex(store, keys);
        index.add(new MemorySessionIndex.Tracked("L-kms", "p-kms", "k@x", "I-kms", null));
        CacheKeyProvider down = new CacheKeyProvider() {
            public CacheKey current() { throw new IllegalStateException("key service unavailable"); }
            public javax.crypto.SecretKey byId(String kid) { throw new IllegalStateException("key service unavailable"); }
            public javax.crypto.SecretKey indexKey() { return keys.indexKey(); }
        };
        MemorySessionIndex outage = new MemorySessionIndex(store, down);
        String before = dump(store, SESSION_SPACES);
        assertThrows(IllegalStateException.class, () -> outage.contains("L-kms"));
        assertThrows(IllegalStateException.class, () -> outage.byPerson("p-kms"));
        assertThrows(IllegalStateException.class, () -> outage.take("L-kms"));
        assertEquals(before, dump(store, SESSION_SPACES));
        assertTrue(index.contains("L-kms"));
    }

    @Test
    void cachesOverOneBuiltInStoreShareItsRandomKey() {
        MemoryCacheStore store = new MemoryCacheStore();
        MemorySessionIndex first = new MemorySessionIndex(store, null);
        MemorySessionIndex second = new MemorySessionIndex(store, null);
        first.add(new MemorySessionIndex.Tracked("L-s", "p-s", null, null, null));
        assertTrue(second.contains("L-s"));
        assertEquals(List.of("L-s"), second.byPerson("p-s"));
        assertTrue(first.toString().contains("sealed=true"));
        MemoryReplayCache one = new MemoryReplayCache(store, null);
        MemoryReplayCache two = new MemoryReplayCache(store, null);
        assertFalse(one.checkAndRecord("idp _a1", Instant.now().plusSeconds(60)));
        assertTrue(two.checkAndRecord("idp _a1", Instant.now().plusSeconds(60)));
        assertFalse(store.keyProvider().toString().contains("SecretKeySpec"));
    }

    @Test
    void lifetimesAreCheckedAtReadAndZeroTurnsOneOff() {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = provider();
        MemorySessionIndex index = new MemorySessionIndex(store, keys).idleTimeoutSec(86_400);
        long now = System.currentTimeMillis();
        long day = 86_400_000L;
        write(store, keys, "L-old", now - 31 * day, now);
        write(store, keys, "L-idle", now - 2 * day, now - day - 60_000);
        write(store, keys, "L-fresh", now - 2 * day, now - 120_000);
        assertFalse(index.contains("L-old"), "past the absolute lifetime");
        assertNull(store.get("saml-session", CacheSeal.slot(keys, "saml-session", "L-old")), "deleted at read");
        assertFalse(index.contains("L-idle"), "past the idle timeout");
        assertTrue(index.contains("L-fresh"));
        Map<String, Object> touched = cast(Json.parse(new String(CacheSeal.open(keys, "saml-session",
            CacheSeal.slot(keys, "saml-session", "L-fresh"), store.get("saml-session", CacheSeal.slot(keys, "saml-session", "L-fresh"))).plaintext(),
            StandardCharsets.UTF_8)));
        assertTrue(((Number) touched.get("lastUsedAt")).longValue() >= now, "the use was written back");
        MemorySessionIndex off = new MemorySessionIndex(store, keys).idleTimeoutSec(0).absoluteLifetimeSec(0);
        write(store, keys, "L-old2", now - 365 * day, now - 300 * day);
        assertTrue(off.contains("L-old2"));
        Map<String, Object> block = new LinkedHashMap<>();
        block.put("tokenCache", Map.of("idleTimeoutSec", 0, "absoluteLifetimeSec", 60));
        assertEquals(new Config.TokenCache(0, 60), Config.TokenCache.from(block.get("tokenCache")));
        assertEquals(Config.TokenCache.DEFAULTS, Config.TokenCache.from(null));
        assertEquals(new Config.TokenCache(0, 2_592_000), Config.TokenCache.DEFAULTS);
        assertEquals(new Config.TokenCache(3600, 2_592_000), Config.TokenCache.from(Map.of("idleTimeoutSec", 3600)));
        assertThrows(SamlError.class, () -> Config.TokenCache.from(Map.of("idleTimeoutSec", -1)));
        assertThrows(SamlError.class, () -> Config.TokenCache.from(Map.of("absoluteLifetimeSec", "1")));
        assertThrows(SamlError.class, () -> Config.TokenCache.from(List.of()));
    }

    @Test
    void underTheDefaultsAnUntouchedSessionIsStillRevokedDaysLater() {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = provider();
        MemorySessionIndex index = new MemorySessionIndex(store, keys).lifetimes(null);
        long now = System.currentTimeMillis();
        long day = 86_400_000L;
        String slot = CacheSeal.slot(keys, "saml-session", "L-quiet");
        String json = "{\"localId\":\"L-quiet\",\"person\":\"p-quiet\",\"idpSession\":\"I-quiet\",\"createdAt\":"
            + (now - 3 * day) + ",\"lastUsedAt\":" + (now - 3 * day) + "}";
        store.put("saml-session", slot, CacheSeal.seal(keys, "saml-session", slot, json.getBytes(StandardCharsets.UTF_8)));
        for (String[] list : new String[][] {{"saml-session-person", "p-quiet"}, {"saml-session-idp", "I-quiet"}}) {
            String listSlot = CacheSeal.slot(keys, list[0], list[1]);
            store.put(list[0], listSlot, CacheSeal.seal(keys, list[0], listSlot, Json.stringify(List.of(slot)).getBytes(StandardCharsets.UTF_8)));
        }
        assertEquals(List.of("L-quiet"), index.byIdpSession("I-quiet"), "found three days after its last use");
        assertEquals(List.of("L-quiet"), index.byPerson("p-quiet"));
        assertEquals("L-quiet", index.take("L-quiet").localId(), "and removed by the revocation");
        assertFalse(index.contains("L-quiet"));
        assertEquals(0, store.size("saml-session"));
    }

    private static void write(CacheStore store, CacheKeyProvider keys, String id, long created, long used) {
        String slot = CacheSeal.slot(keys, "saml-session", id);
        String json = "{\"localId\":\"" + id + "\",\"createdAt\":" + created + ",\"lastUsedAt\":" + used + "}";
        store.put("saml-session", slot, CacheSeal.seal(keys, "saml-session", slot, json.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void twoIndexesOverOneStoreSeeOneAnother() throws Exception {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = provider();
        MemorySessionIndex first = new MemorySessionIndex(store, keys);
        MemorySessionIndex second = new MemorySessionIndex(store, keys);
        int threads = 8;
        int rounds = 200;
        CyclicBarrier barrier = new CyclicBarrier(threads);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        AtomicInteger wrong = new AtomicInteger();
        List<Future<?>> all = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            int me = t;
            all.add(pool.submit(() -> {
                barrier.await();
                MemorySessionIndex writer = me % 2 == 0 ? first : second;
                MemorySessionIndex reader = me % 2 == 0 ? second : first;
                for (int r = 0; r < rounds; r++) {
                    String id = "S" + me + "-" + r;
                    writer.add(new MemorySessionIndex.Tracked(id, "shared-person", null, "I" + id, null));
                    if (!reader.contains(id) || !reader.byIdpSession("I" + id).equals(List.of(id))
                            || !reader.byPerson("shared-person").contains(id)) {
                        wrong.incrementAndGet();
                    }
                    if (r % 2 == 0 && reader.take(id) == null) wrong.incrementAndGet();
                }
                return null;
            }));
        }
        for (Future<?> future : all) future.get();
        pool.shutdownNow();
        assertEquals(0, wrong.get());
        assertEquals(threads * rounds / 2, first.byPerson("shared-person").size());
        assertEquals(threads * rounds / 2, store.size("saml-session"));
    }

    @Test
    void aReplayIsRefusedOnceAcrossTwoCachesOverOneStore() throws Exception {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = provider();
        MemoryReplayCache first = new MemoryReplayCache(store, keys);
        MemoryReplayCache second = new MemoryReplayCache(store, keys);
        int threads = 12;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        for (int round = 0; round < 50; round++) {
            String id = "https://idp.example _assertion-" + round;
            CyclicBarrier barrier = new CyclicBarrier(threads);
            AtomicInteger accepted = new AtomicInteger();
            List<Future<?>> all = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                MemoryReplayCache cache = t % 2 == 0 ? first : second;
                all.add(pool.submit(() -> {
                    barrier.await();
                    if (!cache.checkAndRecord(id, Instant.now().plusSeconds(300))) accepted.incrementAndGet();
                    return null;
                }));
            }
            for (Future<?> future : all) future.get();
            assertEquals(1, accepted.get(), "round " + round);
        }
        pool.shutdownNow();
        assertFalse(dump(store, "saml-replay").contains("_assertion-"), "slots are hashed");
        MemoryReplayCache small = new MemoryReplayCache(2);
        assertFalse(small.checkAndRecord("a", Instant.now().minusSeconds(1)));
        assertFalse(small.checkAndRecord("a", Instant.now().plusSeconds(60)), "an expired record is replaced");
        assertTrue(small.checkAndRecord("a", Instant.now().plusSeconds(60)));
        assertFalse(small.checkAndRecord("b", Instant.now().plusSeconds(60)));
        assertThrows(IllegalStateException.class, () -> small.checkAndRecord("c", Instant.now().plusSeconds(60)));
    }

    @Test
    void aReplayValueTheCacheCannotReadRefusesTheAssertion() {
        Map<String, byte[]> all = Map.of("k1", key(), "k2", key());
        byte[] index = key();
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider behindKeys = rotation(all, index, "k1", "k1");
        MemoryReplayCache rotated = new MemoryReplayCache(store, rotation(all, index, "k2", "k1", "k2"));
        MemoryReplayCache behind = new MemoryReplayCache(store, behindKeys);
        Instant later = Instant.now().plusSeconds(300);
        String corrupt = CacheSeal.slot(behindKeys, "saml-replay", "idp _corrupt");
        store.put("saml-replay", corrupt, "not a value this cache wrote");
        assertTrue(behind.checkAndRecord("idp _corrupt", later), "a corrupt value refuses");
        assertEquals("not a value this cache wrote", store.get("saml-replay", corrupt), "and is not overwritten");
        String bare = CacheSeal.slot(behindKeys, "saml-replay", "idp _bare");
        store.put("saml-replay", bare, Long.toString(later.toEpochMilli()));
        assertTrue(behind.checkAndRecord("idp _bare", later), "an unsealed expiry under a configured key refuses until it passes");
        String forged = CacheSeal.slot(behindKeys, "saml-replay", "idp _forged");
        assertFalse(behind.checkAndRecord("idp _forged", later));
        String sealed = store.get("saml-replay", forged);
        store.put("saml-replay", forged, "1" + sealed.substring(sealed.indexOf('.')));
        assertFalse(behind.checkAndRecord("idp _forged", later), "a changed prefix does not open; the value counts only until it");
        // The prefix is not authenticated by the decision (docs/token-cache.md): a
        // value whose envelope does not open still counts until the expiry in front of it.
        String moved = store.get("saml-replay", forged);
        store.put("saml-replay", forged, "9" + later.toEpochMilli() + moved.substring(moved.indexOf('.')));
        assertTrue(behind.checkAndRecord("idp _forged", later), "a later prefix keeps the assertion refused");
        store.remove("saml-replay", forged);
        assertFalse(behind.checkAndRecord("idp _forged", later), "and a value removed from the store no longer records it");
        assertFalse(rotated.checkAndRecord("idp _new", later));
        assertTrue(behind.checkAndRecord("idp _new", later), "a value under a kid this process lacks refuses");
        assertTrue(rotated.checkAndRecord("idp _new", later));
        CacheKeyProvider down = new CacheKeyProvider() {
            public CacheKey current() { return behindKeys.current(); }
            public javax.crypto.SecretKey byId(String kid) { throw new IllegalStateException("key service unavailable"); }
            public javax.crypto.SecretKey indexKey() { return behindKeys.indexKey(); }
        };
        MemoryReplayCache outage = new MemoryReplayCache(store, down);
        String before = dump(store, "saml-replay");
        assertThrows(SamlError.class, () -> outage.checkAndRecord("idp _new", later), "a provider error refuses");
        assertEquals(before, dump(store, "saml-replay"));
        CacheStore plain = new CacheStore() {
            final Map<String, String> map = new ConcurrentHashMap<>();
            public String get(String namespace, String slot) { return map.get(namespace + "/" + slot); }
            public void put(String namespace, String slot, String value) { map.put(namespace + "/" + slot, value); }
            public void remove(String namespace, String slot) { map.remove(namespace + "/" + slot); }
            public List<String> slots(String namespace) { return new ArrayList<>(map.keySet()); }
        };
        MemoryReplayCache unsealed = new MemoryReplayCache(plain, null);
        plain.put("saml-replay", CacheSeal.slot(null, "saml-replay", "idp _x"), "{\"v\":1}");
        assertTrue(unsealed.checkAndRecord("idp _x", later), "without a key, a value that does not parse refuses too");
        assertFalse(unsealed.checkAndRecord("idp _y", later));
        assertTrue(unsealed.checkAndRecord("idp _y", later));
    }

    @Test
    void valuesUnderADroppedKeyAreSweptOnceTheyExpire() {
        Map<String, byte[]> all = Map.of("k1", key(), "k2", key());
        byte[] index = key();
        CacheStore store = new MemoryCacheStore();
        ManualClock clock = new ManualClock(Instant.now());
        MemoryReplayCache before = new MemoryReplayCache(store, rotation(all, index, "k1", "k1"), 4).clock(clock);
        Instant soon = clock.instant().plusSeconds(60);
        for (String id : List.of("idp _s1", "idp _s2", "idp _s3")) assertFalse(before.checkAndRecord(id, soon));
        store.put("saml-replay", "foreign-slot", "not a value this cache wrote");
        MemoryReplayCache after = new MemoryReplayCache(store, rotation(all, index, "k2", "k2"), 4).clock(clock);
        clock.advance(59_999);
        assertTrue(after.checkAndRecord("idp _s1", clock.instant().plusSeconds(300)), "inside its window, still refused without the key");
        clock.advance(1);
        Instant later = clock.instant().plusSeconds(300);
        assertFalse(after.checkAndRecord("idp _n1", later), "the sweep freed the expired values it cannot open");
        assertTrue(store.size("saml-replay") <= 4);
        assertFalse(after.checkAndRecord("idp _n2", later));
        assertFalse(after.checkAndRecord("idp _n3", later));
        assertFalse(after.checkAndRecord("idp _n4", later), "and the foreign value went to make room");
        assertTrue(after.checkAndRecord("idp _n1", later), "a replay inside the window is refused");
        assertTrue(after.checkAndRecord("idp _n4", later));
        assertThrows(IllegalStateException.class, () -> after.checkAndRecord("idp _n5", later), "live values are never dropped");
    }

    /** A clock a test moves by hand. */
    private static final class ManualClock extends java.time.Clock {
        private final java.util.concurrent.atomic.AtomicLong millis;

        ManualClock(Instant start) {
            this.millis = new java.util.concurrent.atomic.AtomicLong(start.toEpochMilli());
        }

        void advance(long ms) {
            millis.addAndGet(ms);
        }

        @Override
        public java.time.ZoneId getZone() {
            return java.time.ZoneOffset.UTC;
        }

        @Override
        public java.time.Clock withZone(java.time.ZoneId zone) {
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

    @Test
    void aListedSessionThatIsGoneIsPrunedFromItsList() {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = provider();
        MemorySessionIndex index = new MemorySessionIndex(store, keys);
        index.add(new MemorySessionIndex.Tracked("L-gone", "p-prune", null, null, null));
        index.add(new MemorySessionIndex.Tracked("L-here", "p-prune", null, null, null));
        store.remove("saml-session", CacheSeal.slot(keys, "saml-session", "L-gone"));
        assertEquals(List.of("L-here"), index.byPerson("p-prune"));
        String listSlot = CacheSeal.slot(keys, "saml-session-person", "p-prune");
        String list = new String(CacheSeal.open(keys, "saml-session-person", listSlot, store.get("saml-session-person", listSlot)).plaintext(),
            StandardCharsets.UTF_8);
        assertEquals(Json.stringify(List.of(CacheSeal.slot(keys, "saml-session", "L-here"))), list);
    }

    @Test
    void theIndexEvictsTheOldestAtItsBound() throws InterruptedException {
        MemorySessionIndex index = new MemorySessionIndex(3);
        for (String id : List.of("A", "B", "C", "D")) {
            index.add(new MemorySessionIndex.Tracked(id, "p", null, null, null));
            Thread.sleep(3);
        }
        assertFalse(index.contains("A"));
        assertTrue(index.contains("B") && index.contains("C") && index.contains("D"));
        assertEquals(3, index.byPerson("p").size());
    }

    @Test
    void nothingPrintsAKeyAnAssertionOrSessionData() {
        CacheKeyProvider keys = provider();
        String text = keys + " " + keys.current() + " " + new MemoryReplayCache() + " " + new MemorySessionIndex() + " " + new MemoryCacheStore();
        assertTrue(text.contains("<redacted>"));
        assertFalse(text.contains("SecretKeySpec") || text.contains("javax.crypto"), text);
        MemorySessionIndex.Tracked tracked = new MemorySessionIndex.Tracked("local-1", "person-1", "mail-1@x", "idp-1", null);
        for (String secret : List.of("local-1", "person-1", "mail-1", "idp-1")) assertFalse(tracked.toString().contains(secret), secret);
        SamlLogin login = new SamlLogin();
        login.nameId = "nameid-secret";
        login.sessionIndex = "session-secret";
        login.relayState = "relay-secret";
        login.attributes.put("mail", List.of("attr-secret"));
        assertFalse(login.toString().matches("(?s).*(nameid|session|relay|attr)-secret.*"), login.toString());
        Keys.KeyPair pair = Keys.createSelfSigned("unit", 1, 2048);
        assertFalse(pair.toString().contains("PRIVATE KEY"), pair.toString());
        assertFalse(pair.toString().contains(pair.privateKey().getClass().getSimpleName() + "@"), pair.toString());
        Keys.Generated generated = new Keys.Generated("-----BEGIN PRIVATE KEY-----x", new byte[] {1});
        assertFalse(generated.toString().contains("PRIVATE KEY"));
        assertFalse(new Backchannel.Answer(200, "text/xml", "<Assertion>secret</Assertion>").toString().contains("secret"));
        assertFalse(new ResponseValidator.Received("<Assertion>secret</Assertion>", null, "post", "relay-secret", false).toString().contains("secret"));
        assertFalse(new Artifact.Resolved("<Assertion>secret</Assertion>", null).toString().contains("secret"));
        assertFalse(new Jws.Verified(Map.of("alg", "RS256"), Map.of("sub_id", "secret")).toString().contains("secret"));
        Config.Resolved config = Config.resolveConfig(base(pair), null);
        assertFalse(config.toString().contains("PRIVATE KEY"));
        assertFalse(String.valueOf(config.signingKey).contains("PRIVATE KEY"));
        assertFalse(String.valueOf(config.decryptionKey).contains("PRIVATE KEY"));
    }

    private static Map<String, Object> base(Keys.KeyPair pair) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entityId", "https://sp.example");
        out.put("acsUrl", "https://sp.example/acs");
        out.put("privateKey", pair.privateKeyPem());
        out.put("certificate", pair.certificatePem());
        out.put("idpMetadata", "<md:EntityDescriptor/>");
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> cast(Object value) {
        return (Map<String, Object>) value;
    }
}
