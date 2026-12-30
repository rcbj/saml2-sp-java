// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.ssf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.saml.CacheKeyProvider;
import com.iyasec.saml.CacheSeal;
import com.iyasec.saml.CacheStore;
import com.iyasec.saml.Json;
import com.iyasec.saml.MemoryCacheStore;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A removal that fails here leaves the SET to be delivered again; the
 * redelivery is bounded, and what is still owed then goes on a retry list.
 */
class RedeliveryTest {
    private static final java.security.KeyPair SIGNER;

    static {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            SIGNER = generator.generateKeyPair();
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    private Transmitter stub;
    private final AtomicLong now = new AtomicLong(1_900_000_000_000L);
    private final ManualClock clock = new ManualClock(now);
    private final List<String> errors = new CopyOnWriteArrayList<>();

    @BeforeEach
    void up() throws Exception {
        stub = start();
    }

    @AfterEach
    void down() {
        stub.server.stop(0);
    }

    /** A provider whose byId fails while {@code down} is set, as a key service in an outage. */
    private static final class Flaky implements CacheKeyProvider {
        final CacheKeyProvider inner = CacheKeyProvider.of(Map.of("k1", key()), "k1", key());
        volatile boolean down;

        public CacheKey current() { return inner.current(); }

        public SecretKey byId(String kid) {
            if (down) throw new IllegalStateException("key service unavailable");
            return inner.byId(kid);
        }

        public SecretKey indexKey() { return inner.indexKey(); }
    }

    /** A store that fails to read, or to remove, the slots named. */
    private static final class Failing implements CacheStore {
        final MemoryCacheStore inner = new MemoryCacheStore();
        final List<String> unreadable = new CopyOnWriteArrayList<>();
        final List<String> unremovable = new CopyOnWriteArrayList<>();
        final List<String> changing = new CopyOnWriteArrayList<>();

        public String get(String namespace, String slot) {
            if (unreadable.contains(slot)) throw new IllegalStateException("the store cannot read this entry");
            return inner.get(namespace, slot);
        }

        public void put(String namespace, String slot, String value) { inner.put(namespace, slot, value); }

        public void remove(String namespace, String slot) { inner.remove(namespace, slot); }

        public List<String> slots(String namespace) { return inner.slots(namespace); }

        public int size(String namespace) { return inner.size(namespace); }

        public String oldest(String namespace) { return inner.oldest(namespace); }

        public boolean compareAndSet(String namespace, String slot, String expected, String next) {
            if (next == null && unremovable.contains(slot)) throw new IllegalStateException("the store cannot remove this entry");
            if (next == null && changing.contains(slot)) return false;
            return inner.compareAndSet(namespace, slot, expected, next);
        }
    }

    private static byte[] key() {
        byte[] out = new byte[32];
        new SecureRandom().nextBytes(out);
        return out;
    }

    private SignalsReceiver receiver(MemorySessionIndex index, List<List<String>> ended) {
        SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> ended.add(new ArrayList<>(ids)))
            .sessionIndex(index).pollIntervalMs(60_000).addSubjects(false).clock(now::get).log(new SignalsReceiver.Log() {
                public void info(String message) {}
                public void warn(String message) {}
                public void error(String message) { errors.add(message); }
            });
        receiver.start();
        receiver.stop();
        return receiver;
    }

    private static MemorySessionIndex.Tracked session(String id, String person) {
        return new MemorySessionIndex.Tracked(id, "urn:uuid:" + person, person + "@example.com", "IDP-" + id, null);
    }

    @Test
    void aLocalFailureIsNeitherAcknowledgedNorRefused() {
        Flaky keys = new Flaky();
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), keys).clock(clock);
        index.add(session("L-a1", "alice"));
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(index, ended);
        keys.down = true;
        String jti = put(Events.EVENT.get("account_disabled"), person("alice"), null);
        String foreign = put(Events.EVENT.get("account_disabled"), person("alice"), "someone-else");
        receiver.pollOnce();
        receiver.pollOnce();
        assertFalse(stub.acked.contains(jti), "not acknowledged");
        assertFalse(stub.errs.containsKey(jti), "not refused");
        assertTrue(stub.queue.containsKey(jti), "so it is delivered again");
        assertTrue(stub.errs.containsKey(foreign), "a SET that does not validate is still refused");
        assertEquals(List.of(), ended);
        keys.down = false;
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-a1")), ended);
        assertFalse(index.contains("L-a1"));
        receiver.pollOnce();
        assertTrue(stub.acked.contains(jti));
        assertEquals(0, receiver.retriesPending());
    }

    @Test
    void afterFifteenMinutesTheSetIsRefusedAndItsRemovalRetriedAtEachPoll() {
        Flaky keys = new Flaky();
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), keys).clock(clock);
        index.add(session("L-b1", "bob"));
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(index, ended);
        keys.down = true;
        String jti = put(Events.EVENT.get("sessions_revoked"), person("bob"), null);
        receiver.pollOnce();
        now.addAndGet(SignalsReceiver.MAX_REDELIVERY_AGE_MS - 1);
        receiver.pollOnce();
        assertFalse(stub.errs.containsKey(jti), "still within its fifteen minutes");
        now.addAndGet(1);
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals("invalid_request", ((Map<?, ?>) stub.errs.get(jti)).get("err"), "refused at the limit");
        assertFalse(stub.queue.containsKey(jti));
        assertEquals(1, receiver.retriesPending(), "its removal is kept");
        assertTrue(errors.stream().anyMatch(line -> line.startsWith("ssf-redelivery-limit: SET " + jti)));
        receiver.pollOnce();
        assertEquals(1, receiver.retriesPending(), "still failing: still kept");
        keys.down = false;
        receiver.pollOnce();
        assertEquals(0, receiver.retriesPending());
        assertEquals(List.of(List.of("L-b1")), ended, "the retry removed the session and told the application");
        assertFalse(index.contains("L-b1"));
    }

    @Test
    void aRetryRemovesOnlySessionsThatExistedWhenTheEventWasIssued() {
        Flaky keys = new Flaky();
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), keys).clock(clock);
        index.add(session("L-c-old", "carol"));
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(index, ended);
        keys.down = true;
        put(Events.EVENT.get("account_purged"), person("carol"), null, now.get() / 1000);
        receiver.pollOnce();
        now.addAndGet(SignalsReceiver.MAX_REDELIVERY_AGE_MS);
        receiver.pollOnce();
        keys.down = false;
        index.add(session("L-c-new", "carol"));
        now.addAndGet(1);
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-c-old")), ended);
        assertFalse(index.contains("L-c-old"));
        assertTrue(index.contains("L-c-new"), "signed in after the event and its skew: kept");
        assertEquals(0, receiver.retriesPending());
    }

    @Test
    void aSessionWhoseCreationIsUnknownCountsAsCovered() {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key()), "k1", key());
        MemorySessionIndex index = new MemorySessionIndex(store, keys).clock(clock).absoluteLifetimeSec(0);
        index.add(session("L-d1", "dave"));
        String slot = CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-d1");
        // An entry that records no creation time.
        String json = "{\"localId\":\"L-d1\",\"person\":\"urn:uuid:dave\",\"lastUsedAt\":" + now.get() + "}";
        store.put(MemorySessionIndex.SESSIONS, slot, MemorySessionIndex.sealedSession(keys, slot, json));
        index.add(session("L-d2", "dave"));
        assertEquals(List.of("L-d1"), index.lookup(MemorySessionIndex.Kind.PERSON, "urn:uuid:dave", now.get() - 1).ids());
        assertEquals(List.of("L-d1", "L-d2"), index.lookup(MemorySessionIndex.Kind.PERSON, "urn:uuid:dave", now.get()).ids());
    }

    @Test
    void theLibraryRemovesFirstAndTellsTheApplicationOfEverySessionRemoved() {
        Failing store = new Failing();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key()), "k1", key());
        MemorySessionIndex index = new MemorySessionIndex(store, keys).clock(clock);
        index.add(session("L-e1", "erin"));
        index.add(session("L-e2", "erin"));
        index.add(session("L-e3", "erin"));
        String stuck = CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-e2");
        store.unremovable.add(stuck);
        List<List<String>> ended = new ArrayList<>();
        List<Boolean> goneWhenTold = new ArrayList<>();
        SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> {
            ended.add(new ArrayList<>(ids));
            for (String id : ids) goneWhenTold.add(!index.contains(id));
            throw new IllegalStateException("the application's own sign-out failed");
        }).sessionIndex(index).pollIntervalMs(60_000).addSubjects(false).clock(now::get).log(quiet());
        receiver.start();
        receiver.stop();
        String jti = put(Events.EVENT.get("credential_compromise"), person("erin"), null);
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-e1", "L-e3")), ended, "told of the sessions removed, though one removal failed");
        assertEquals(List.of(true, true), goneWhenTold, "removed before the application was told");
        assertTrue(index.contains("L-e2"));
        receiver.pollOnce();
        assertFalse(stub.acked.contains(jti) || stub.errs.containsKey(jti), "the failed removal leaves the SET for redelivery");
        store.unremovable.clear();
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-e1", "L-e3"), List.of("L-e2")), ended);
        receiver.pollOnce();
        assertTrue(stub.acked.contains(jti), "a callback that throws does not stop the acknowledgement");
    }

    @Test
    void aRemovalPassGoesOnPastAnEntryItCannotRead() {
        Failing store = new Failing();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key()), "k1", key());
        MemorySessionIndex index = new MemorySessionIndex(store, keys).clock(clock);
        index.add(session("L-f1", "frank"));
        index.add(session("L-f2", "frank"));
        index.add(session("L-f3", "frank"));
        store.unreadable.add(CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-f2"));
        MemorySessionIndex.Found found = index.lookup(MemorySessionIndex.Kind.PERSON, "urn:uuid:frank", Long.MAX_VALUE);
        assertEquals(List.of("L-f1", "L-f3"), found.ids(), "went on past the unreadable one");
        assertNotNull(found.failure());
        assertThrows(IllegalStateException.class, () -> index.byPerson("urn:uuid:frank"), "and throws once, at the end");
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(index, ended);
        String jti = put(Events.EVENT.get("account_disabled"), person("frank"), null);
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-f1", "L-f3")), ended);
        receiver.pollOnce();
        assertFalse(stub.acked.contains(jti), "left for redelivery");
        store.unreadable.clear();
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-f1", "L-f3"), List.of("L-f2")), ended);
    }

    @Test
    void theRetryListIsBoundedRotatesAndExpires() {
        List<String> logged = new ArrayList<>();
        AtomicLong at = new AtomicLong(1000);
        RevocationRetries list = new RevocationRetries(3, at::get, new SignalsReceiver.Log() {
            public void info(String message) {}
            public void warn(String message) {}
            public void error(String message) { logged.add(message); }
        });
        for (String who : List.of("a", "b", "c", "d")) {
            list.keep(List.of(new RevocationRetries.Retry("type-" + who, Map.of("person", who), at.getAndIncrement(), 0)));
        }
        assertEquals(3, list.size());
        assertTrue(logged.get(0).startsWith("ssf-retry-limit: a session removal (type-a)"), "the oldest is dropped and logged");
        List<String> tried = new ArrayList<>();
        list.apply(Long.MAX_VALUE, 2, Long.MAX_VALUE, retry -> tried.add(retry.eventType()) && false);
        list.apply(Long.MAX_VALUE, 2, Long.MAX_VALUE, retry -> tried.add(retry.eventType()) && false);
        assertEquals(List.of("type-b", "type-c", "type-d", "type-b"), tried, "in turn: every entry gets its turn");
        tried.clear();
        list.apply(Long.MAX_VALUE, 100, 5, retry -> {
            tried.add(retry.eventType());
            at.addAndGet(5);
            return false;
        });
        assertEquals(1, tried.size(), "the time budget ends the pass");
        list.apply(10, 100, Long.MAX_VALUE, retry -> true);
        assertEquals(0, list.size(), "older than the lifetime, or done: dropped");
        assertTrue(new RevocationRetries.Retry("t", Map.of("person", "secret-person"), 0, 0).toString().contains("<redacted>"));
        assertFalse(new RevocationRetries.Retry("t", Map.of("person", "secret-person"), 0, 0).toString().contains("secret-person"));
    }

    @Test
    void aJtiEvictedFromTheFirstFailuresIsPastTheBound() {
        Flaky keys = new Flaky();
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), keys).clock(clock);
        index.add(session("L-g1", "grace"));
        index.add(session("L-h1", "heidi"));
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(index, ended).redeliveriesRemembered(1);
        keys.down = true;
        String first = put(Events.EVENT.get("account_disabled"), person("grace"), null);
        receiver.pollOnce();
        assertFalse(stub.errs.containsKey(first), "left for redelivery");
        stub.queue.remove(first);
        String second = put(Events.EVENT.get("account_disabled"), person("heidi"), null);
        receiver.pollOnce();
        assertFalse(stub.errs.containsKey(second), "left for redelivery, and the first SET is evicted");
        stub.queue.put(first, stub.held.get(first));
        receiver.pollOnce();
        receiver.pollOnce();
        assertTrue(stub.errs.containsKey(first), "evicted: refused at its next delivery, with no fresh window");
        assertFalse(stub.errs.containsKey(second), "still within its window");
        assertEquals(List.of("account-disabled"), receiver.retryList().stream()
            .map(retry -> retry.eventType().substring(retry.eventType().lastIndexOf('/') + 1)).toList());
        assertEquals("urn:uuid:grace", receiver.retryList().get(0).subject().get("person"));
    }

    @Test
    void aPollLogsOnceWhenTheRetryBudgetRunsOut() {
        List<String> warned = new ArrayList<>();
        AtomicLong at = new AtomicLong(1000);
        RevocationRetries list = new RevocationRetries(100, at::get, new SignalsReceiver.Log() {
            public void info(String message) {}
            public void warn(String message) { warned.add(message); }
            public void error(String message) {}
        });
        for (int i = 0; i < 5; i++) {
            list.keep(List.of(new RevocationRetries.Retry("type-" + i, Map.of("person", "p" + i), at.get(), 0)));
        }
        list.apply(Long.MAX_VALUE, 2, Long.MAX_VALUE, retry -> false);
        assertEquals(1, warned.size(), "once per poll");
        assertTrue(warned.get(0).startsWith("ssf: the retry budget ran out with 3 of 5"));
        warned.clear();
        list.apply(Long.MAX_VALUE, 100, Long.MAX_VALUE, retry -> false);
        assertEquals(List.of(), warned, "the whole list was tried: nothing to log");
        list.apply(Long.MAX_VALUE, 100, 3, retry -> {
            at.addAndGet(3);
            return false;
        });
        assertEquals(1, warned.size(), "the time budget logs once too");
    }

    @Test
    void anAccountWideEventEndsEverySessionOfThePerson() {
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), CacheKeyProvider.random()).clock(clock);
        index.add(session("L-i1", "ivan"));
        index.add(session("L-i2", "ivan"));
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(index, ended);
        Map<String, Object> complex = Map.of("format", "complex",
            "user", Map.of("format", "iss_sub", "sub", "urn:uuid:ivan"),
            "session", Map.of("format", "opaque", "id", "IDP-L-i1"));
        put(Events.EVENT.get("account_disabled"), complex, null);
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-i1", "L-i2")), ended, "every session of the person, not only the one named");
        index.add(session("L-i3", "ivan"));
        index.add(session("L-i4", "ivan"));
        put(Events.EVENT.get("session_revoked"), Map.of("format", "complex",
            "user", Map.of("format", "iss_sub", "sub", "urn:uuid:ivan"),
            "session", Map.of("format", "opaque", "id", "IDP-L-i3")), null);
        receiver.pollOnce();
        assertEquals(List.of("L-i3"), ended.get(1), "session-revoked ends only the session it names");
        assertTrue(index.contains("L-i4"));
    }

    @Test
    void untrackRemovesASessionWhoseKeyProviderFails() {
        Flaky keys = new Flaky();
        CacheStore store = new MemoryCacheStore();
        MemorySessionIndex index = new MemorySessionIndex(store, keys).clock(clock);
        index.add(session("L-j1", "judy"));
        index.add(session("L-j2", "judy"));
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> ended.add(ids))
            .sessionIndex(index).pollIntervalMs(60_000).clock(now::get).log(quiet());
        keys.down = true;
        assertEquals(null, index.take("L-j1"), "removed without being read");
        receiver.untrack("L-j2");
        String slot = CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-j1");
        assertEquals(null, store.get(MemorySessionIndex.SESSIONS, slot));
        assertEquals(null, store.get(MemorySessionIndex.SESSIONS, CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-j2")));
        keys.down = false;
        assertFalse(index.contains("L-j1"));
        assertEquals(List.of(), index.byPerson("urn:uuid:judy"), "its names are left for pruning and name no session");
    }

    @Test
    void aSetIssuedLongerAgoThanTheBoundIsPastItAtItsFirstFailure() {
        Flaky keys = new Flaky();
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), keys).clock(clock);
        index.add(session("L-k1", "kim"));
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(index, ended);
        keys.down = true;
        long old = (now.get() - SignalsReceiver.MAX_REDELIVERY_AGE_MS - 1000) / 1000;
        String jti = put(Events.EVENT.get("account_disabled"), person("kim"), null, old);
        String recent = put(Events.EVENT.get("account_disabled"), person("kim"), null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertTrue(stub.errs.containsKey(jti), "refused at its first failure");
        assertFalse(stub.errs.containsKey(recent), "a recent SET is still left for redelivery");
        assertEquals(1, receiver.retriesPending());
    }

    @Test
    void anAccountWideEventNamingOnlyASessionEndsEverySessionOfItsOwner() {
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), CacheKeyProvider.random()).clock(clock);
        index.add(session("L-m1", "mallory"));
        index.add(session("L-m2", "mallory"));
        index.add(session("L-n1", "niaj"));
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(index, ended);
        put(Events.EVENT.get("credential_compromise"), Map.of("format", "complex",
            "session", Map.of("format", "opaque", "id", "IDP-L-m1")), null);
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-m1", "L-m2")), ended, "the owner's other session ends too");
        assertTrue(index.contains("L-n1"));
        // No owner known: only the named session's own.
        index.add(new MemorySessionIndex.Tracked("L-p1", null, null, "IDP-L-p1", null));
        put(Events.EVENT.get("account_disabled"), Map.of("format", "complex",
            "session", Map.of("format", "opaque", "id", "IDP-L-p1")), null);
        receiver.pollOnce();
        assertEquals(List.of("L-p1"), ended.get(1));
        assertTrue(index.contains("L-n1"));
    }

    @Test
    void aRevocationDeletesOnlyWhatItReadAndRetriesOnAKeyFailure() {
        Flaky keys = new Flaky();
        Failing store = new Failing();
        MemorySessionIndex index = new MemorySessionIndex(store, keys).clock(clock);
        index.add(session("L-q1", "quentin"));
        keys.down = true;
        assertThrows(IllegalStateException.class, () -> index.takeChecked("L-q1"), "a key failure is reported");
        keys.down = false;
        assertTrue(index.contains("L-q1"), "and nothing was deleted unread");
        String slot = CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-q1");
        store.changing.add(slot);
        assertThrows(IllegalStateException.class, () -> index.takeChecked("L-q1"), "a session that keeps changing is reported");
        assertTrue(index.contains("L-q1"));
        // Through the receiver: the SET is left for redelivery, then applied.
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(index, ended);
        String jti = put(Events.EVENT.get("account_disabled"), person("quentin"), null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertFalse(stub.acked.contains(jti) || stub.errs.containsKey(jti));
        assertTrue(index.contains("L-q1"));
        store.changing.clear();
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-q1")), ended);
        assertTrue(stub.acked.contains(jti));
        // untrack still deletes on a key failure.
        index.add(session("L-q2", "quentin"));
        keys.down = true;
        receiver.untrack("L-q2");
        keys.down = false;
        assertFalse(index.contains("L-q2"));
    }

    @Test
    void untrackOnAKeyFailureStillSendsRemoveSubjectForThePersonsLastSession() {
        Flaky keys = new Flaky();
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), keys).clock(clock);
        index.add(session("L-r1", "rupert"));
        index.add(session("L-s1", "sybil"));
        index.add(session("L-s2", "sybil"));
        SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> {})
            .sessionIndex(index).pollIntervalMs(60_000).clock(now::get).log(quiet());
        receiver.start();
        receiver.stop();
        keys.down = true;
        receiver.untrack("L-r1");
        receiver.untrack("L-s1");
        receiver.pollOnce();
        assertEquals(List.of(), stub.removedSubjects, "who it was cannot be told yet");
        keys.down = false;
        receiver.pollOnce();
        assertEquals(List.of("urn:uuid:rupert"), stub.removedSubjects, "sent for the last session only");
        receiver.pollOnce();
        assertEquals(List.of("urn:uuid:rupert"), stub.removedSubjects, "once");
    }

    /** Two key sets over one store: {@code both} holds k1 and k2 (current k2), {@code older} only k1. */
    private static final class Rotated {
        final byte[] k1 = key();
        final byte[] k2 = key();
        final byte[] slots = key();
        final CacheKeyProvider both = CacheKeyProvider.of(Map.of("k1", k1, "k2", k2), "k2", slots);
        final CacheKeyProvider bothOnK1 = CacheKeyProvider.of(Map.of("k1", k1, "k2", k2), "k1", slots);
        final CacheKeyProvider older = CacheKeyProvider.of(Map.of("k1", k1), "k1", slots);
    }

    @Test
    void withinTheBoundASessionThatCannotBeReadIsKeptAndTheSetComesBack() {
        Rotated keys = new Rotated();
        CacheStore store = new MemoryCacheStore();
        new MemorySessionIndex(store, keys.both).clock(clock).add(session("L-u1", "uma"));
        new MemorySessionIndex(store, keys.bothOnK1).clock(clock).add(session("L-u2", "uma"));
        MemorySessionIndex here = new MemorySessionIndex(store, keys.older).clock(clock);
        String unread = CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-u1");
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(here, ended);
        String jti = put(Events.EVENT.get("account_disabled"), person("uma"), null);
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-u2")), ended, "the readable session ends");
        assertNotNull(store.get(MemorySessionIndex.SESSIONS, unread), "the unreadable one is kept");
        assertFalse(stub.acked.contains(jti) || stub.errs.containsKey(jti), "and the SET comes back");
    }

    @Test
    void pastTheBoundOnlyTheSignInsCapturedAtTheFirstFailureAreDeleted() {
        Rotated keys = new Rotated();
        CacheStore store = new MemoryCacheStore();
        MemorySessionIndex there = new MemorySessionIndex(store, keys.both).clock(clock);
        there.add(session("L-u1", "uma"));
        there.add(session("L-u3", "uma"));
        new MemorySessionIndex(store, keys.bothOnK1).clock(clock).add(session("L-u2", "uma"));
        MemorySessionIndex here = new MemorySessionIndex(store, keys.older).clock(clock);
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(here, ended);
        String jti = put(Events.EVENT.get("account_disabled"), person("uma"), null);
        receiver.pollOnce();
        now.addAndGet(SignalsReceiver.MAX_REDELIVERY_AGE_MS);
        receiver.pollOnce();
        assertEquals(1, receiver.retriesPending(), "refused at the bound, its removal kept");
        assertEquals(2, receiver.retryList().get(0).captured().size(), "with the two entries it could not read at first");
        // Before the retry: L-u3 signs in again, and L-u4 signs in for the first time.
        String u3 = CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-u3");
        String u3Before = MemorySessionIndex.marker(store.get(MemorySessionIndex.SESSIONS, u3));
        there.add(session("L-u3", "uma"));
        there.add(session("L-u4", "uma"));
        assertNotEquals(u3Before, MemorySessionIndex.marker(store.get(MemorySessionIndex.SESSIONS, u3)), "a new sign-in, a new marker");
        receiver.pollOnce();
        assertTrue(stub.errs.containsKey(jti));
        assertEquals(null, store.get(MemorySessionIndex.SESSIONS, CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-u1")),
            "the captured sign-in is deleted unread");
        assertNotNull(store.get(MemorySessionIndex.SESSIONS, u3), "the newer sign-in in its slot is kept");
        assertNotNull(store.get(MemorySessionIndex.SESSIONS, CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-u4")),
            "one it did not capture is kept");
        assertEquals(0, receiver.retriesPending(), "and that is not a failure");
    }

    @Test
    void aListThatCouldNotBeReadAtFirstIsCapturedWhenItFirstCanBe() {
        Rotated keys = new Rotated();
        Failing store = new Failing();
        MemorySessionIndex there = new MemorySessionIndex(store, keys.both).clock(clock);
        MemorySessionIndex onK1 = new MemorySessionIndex(store, keys.bothOnK1).clock(clock);
        there.add(session("L-z0", "zed"));
        there.add(session("L-z1", "zed"));
        MemorySessionIndex here = new MemorySessionIndex(store, keys.older).clock(clock);
        String z0 = CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-z0");
        String z1 = CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-z1");
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(here, ended);
        String jti = put(Events.EVENT.get("account_disabled"), person("zed"), null);
        receiver.pollOnce();
        assertFalse(stub.acked.contains(jti) || stub.errs.containsKey(jti), "a list it cannot read: the SET comes back");
        now.addAndGet(SignalsReceiver.MAX_REDELIVERY_AGE_MS);
        receiver.pollOnce();
        assertEquals(1, receiver.retriesPending());
        assertFalse(receiver.retryList().get(0).listed(), "nothing captured yet");
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(1, receiver.retriesPending(), "the list still cannot be read: pending");
        assertNotNull(store.get(MemorySessionIndex.SESSIONS, z0));
        assertNotNull(store.get(MemorySessionIndex.SESSIONS, z1), "and nothing is deleted");
        // The list becomes readable here; its two entries still are not.
        onK1.add(session("L-z2", "zed"));
        store.changing.add(z0);
        receiver.pollOnce();
        assertEquals(null, store.get(MemorySessionIndex.SESSIONS, z1), "captured now, and deleted");
        assertNotNull(store.get(MemorySessionIndex.SESSIONS, z0), "this one could not be deleted yet");
        assertEquals(1, receiver.retriesPending());
        assertTrue(receiver.retryList().get(0).listed());
        assertEquals(2, receiver.retryList().get(0).captured().size());
        // Listed after that capture: a newer sign-in.
        there.add(session("L-z3", "zed"));
        onK1.add(session("L-z4", "zed"));
        String z3 = CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-z3");
        store.changing.clear();
        receiver.pollOnce();
        assertEquals(null, store.get(MemorySessionIndex.SESSIONS, z0));
        assertNotNull(store.get(MemorySessionIndex.SESSIONS, z3), "an entry listed after the capture is kept");
        assertEquals(0, receiver.retriesPending(), "with no failure");
        assertTrue(here.contains("L-z2") && here.contains("L-z4"), "sessions signed in after the event are kept");
        assertEquals(List.of(), ended);
    }

    @Test
    void aListingWithASessionThatCouldNotBeFetchedIsNotACapture() {
        Rotated keys = new Rotated();
        Failing store = new Failing();
        new MemorySessionIndex(store, keys.both).clock(clock).add(session("L-a1", "alba"));
        MemorySessionIndex onK1 = new MemorySessionIndex(store, keys.bothOnK1).clock(clock);
        onK1.add(session("L-a2", "alba"));
        onK1.add(session("L-a3", "alba"));
        MemorySessionIndex here = new MemorySessionIndex(store, keys.older).clock(clock);
        String a1 = CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-a1");
        store.unreadable.add(CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-a3"));
        assertFalse(here.lookup(MemorySessionIndex.Kind.PERSON, "urn:uuid:alba", Long.MAX_VALUE).listRead(),
            "a listed session that could not be fetched: the listing is not read");
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(here, ended);
        put(Events.EVENT.get("account_disabled"), person("alba"), null);
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-a2")), ended);
        now.addAndGet(SignalsReceiver.MAX_REDELIVERY_AGE_MS);
        receiver.pollOnce();
        assertEquals(1, receiver.retriesPending());
        assertFalse(receiver.retryList().get(0).listed(), "not a capture");
        receiver.pollOnce();
        receiver.pollOnce();
        assertEquals(1, receiver.retriesPending(), "pending while a listed session cannot be fetched");
        assertNotNull(store.get(MemorySessionIndex.SESSIONS, a1), "and nothing is deleted unread");
        store.unreadable.clear();
        receiver.pollOnce();
        assertEquals(null, store.get(MemorySessionIndex.SESSIONS, a1), "the first complete listing is the capture");
        assertFalse(here.contains("L-a3"));
        assertEquals(0, receiver.retriesPending());
    }

    @Test
    void aFetchedEntryWithoutAMarkerIsSkippedAndTheListingStillCounts() {
        Failing store = new Failing();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key()), "k1", key());
        MemorySessionIndex index = new MemorySessionIndex(store, keys).clock(clock);
        index.add(session("L-b1", "bea"));
        index.add(session("L-b2", "bea"));
        String b1 = CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-b1");
        // Not an entry this index wrote, and the store fails to delete it.
        store.put(MemorySessionIndex.SESSIONS, b1, "not-a-session-entry");
        store.unremovable.add(b1);
        MemorySessionIndex.Found found = index.lookup(MemorySessionIndex.Kind.PERSON, "urn:uuid:bea", Long.MAX_VALUE);
        assertEquals(List.of("L-b2"), found.ids());
        assertTrue(found.listRead(), "the listing still counts as read");
        assertEquals(null, found.failure(), "and it is not a failure");
        assertEquals(null, found.entryFailure());
        assertEquals(Map.of(), found.unreadable(), "nor an unreadable session to capture");
        assertEquals(List.of("L-b2"), index.byPerson("urn:uuid:bea"));
    }

    @Test
    void aMarkerIsKeptByATouchAndBoundIntoTheSeal() {
        CacheStore store = new MemoryCacheStore();
        CacheKeyProvider keys = CacheKeyProvider.of(Map.of("k1", key()), "k1", key());
        MemorySessionIndex index = new MemorySessionIndex(store, keys).clock(clock);
        index.add(session("L-t1", "trent"));
        index.add(session("L-t2", "trent"));
        String t1 = CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-t1");
        String t2 = CacheSeal.slot(keys, MemorySessionIndex.SESSIONS, "L-t2");
        String marker = MemorySessionIndex.marker(store.get(MemorySessionIndex.SESSIONS, t1));
        assertNotNull(marker);
        now.addAndGet(120_000);
        assertTrue(index.contains("L-t1"));
        assertEquals(marker, MemorySessionIndex.marker(store.get(MemorySessionIndex.SESSIONS, t1)), "a touch keeps it");
        String other = MemorySessionIndex.marker(store.get(MemorySessionIndex.SESSIONS, t2));
        String moved = other + store.get(MemorySessionIndex.SESSIONS, t1).substring(marker.length());
        store.put(MemorySessionIndex.SESSIONS, t1, moved);
        assertFalse(index.contains("L-t1"), "an entry under another marker does not open");
    }

    @Test
    void takeCheckedRefusesAnEntryItHasNoKeyFor() {
        Rotated keys = new Rotated();
        CacheStore store = new MemoryCacheStore();
        new MemorySessionIndex(store, keys.both).clock(clock).add(session("L-v1", "victor"));
        MemorySessionIndex here = new MemorySessionIndex(store, keys.older).clock(clock);
        assertThrows(IllegalStateException.class, () -> here.takeChecked("L-v1"));
        assertNotNull(store.get(MemorySessionIndex.SESSIONS, CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-v1")));
        // take() of the same entry removes it, and keeps it to be read later.
        assertEquals(null, here.take("L-v1", true));
        assertEquals(1, here.removedUnreadPending());
        assertEquals(List.of(), here.reopenRemoved(), "still no key here");
        assertEquals(1, here.removedUnreadPending(), "so it waits");
        assertEquals(null, store.get(MemorySessionIndex.SESSIONS, CacheSeal.slot(keys.older, MemorySessionIndex.SESSIONS, "L-v1")));
    }

    @Test
    void anOwnerIsFoundByAddressWhenItsSessionNamesNoPerson() {
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), CacheKeyProvider.random()).clock(clock);
        index.add(new MemorySessionIndex.Tracked("L-w1", null, "olga@example.com", "IDP-L-w1", null));
        index.add(new MemorySessionIndex.Tracked("L-w2", null, "olga@example.com", "IDP-L-w2", null));
        index.add(new MemorySessionIndex.Tracked("L-w3", null, "peggy@example.com", "IDP-L-w3", null));
        List<List<String>> ended = new ArrayList<>();
        SignalsReceiver receiver = receiver(index, ended);
        put(Events.EVENT.get("credential_compromise"), Map.of("format", "complex",
            "session", Map.of("format", "opaque", "id", "IDP-L-w1")), null);
        receiver.pollOnce();
        assertEquals(List.of(List.of("L-w1", "L-w2")), ended);
        assertTrue(index.contains("L-w3"));
    }

    @Test
    void sessionsRemovedUnreadAreBoundedReadInBudgetsAndDropped() {
        Flaky keys = new Flaky();
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), keys).clock(clock);
        for (int i = 0; i < MemorySessionIndex.REMOVED_UNREAD_MAX + 1; i++) index.add(session("L-x" + i, "x" + i));
        keys.down = true;
        for (int i = 0; i < MemorySessionIndex.REMOVED_UNREAD_MAX + 1; i++) assertEquals(null, index.take("L-x" + i, true));
        assertEquals(MemorySessionIndex.REMOVED_UNREAD_MAX, index.removedUnreadPending(), "bounded");
        assertEquals(1, index.removedUnreadDropped(), "the oldest dropped");
        assertEquals(List.of(), index.reopenRemoved(), "the provider still fails: stops at once");
        assertEquals(MemorySessionIndex.REMOVED_UNREAD_MAX, index.removedUnreadPending());
        keys.down = false;
        assertEquals(MemorySessionIndex.REOPEN_PER_CALL, index.reopenRemoved().size(), "a budget per call");
        assertEquals(MemorySessionIndex.REMOVED_UNREAD_MAX - MemorySessionIndex.REOPEN_PER_CALL, index.removedUnreadPending());
        index.absoluteLifetimeSec(1);
        now.addAndGet(1000);
        assertEquals(List.of(), index.reopenRemoved(), "older than the lifetime: dropped, not read");
        assertEquals(MemorySessionIndex.REMOVED_UNREAD_MAX - 2 * MemorySessionIndex.REOPEN_PER_CALL, index.removedUnreadPending());
    }

    @Test
    void theReceiverKeepsSessionsRemovedUnreadOnlyForRemoveSubjectAndLogsADropOnce() {
        Flaky keys = new Flaky();
        MemorySessionIndex index = new MemorySessionIndex(new MemoryCacheStore(), keys).clock(clock);
        index.add(session("L-y0", "yan"));
        SignalsReceiver off = receiver(index, new ArrayList<>());
        keys.down = true;
        off.untrack("L-y0");
        assertEquals(0, index.removedUnreadPending(), "without Add/Remove Subject nothing is kept");
        keys.down = false;
        for (int i = 0; i < MemorySessionIndex.REMOVED_UNREAD_MAX + 1; i++) index.add(session("L-y" + (i + 1), "y" + i));
        List<String> warned = new CopyOnWriteArrayList<>();
        SignalsReceiver on = new SignalsReceiver(stub.url, (ids, event) -> {})
            .sessionIndex(index).pollIntervalMs(60_000).clock(now::get).log(new SignalsReceiver.Log() {
                public void info(String message) {}
                public void warn(String message) { warned.add(message); }
                public void error(String message) {}
            });
        on.start();
        on.stop();
        keys.down = true;
        for (int i = 0; i < MemorySessionIndex.REMOVED_UNREAD_MAX + 1; i++) on.untrack("L-y" + (i + 1));
        assertEquals(MemorySessionIndex.REMOVED_UNREAD_MAX, index.removedUnreadPending());
        on.pollOnce();
        on.pollOnce();
        assertEquals(1, warned.stream().filter(line -> line.contains("removed unread were dropped")).count(), "logged once");
    }

    private static SignalsReceiver.Log quiet() {
        return new SignalsReceiver.Log() {
            public void info(String message) {}
            public void warn(String message) {}
            public void error(String message) {}
        };
    }

    private static Map<String, Object> person(String person) {
        return Map.of("format", "iss_sub", "sub", "urn:uuid:" + person);
    }

    private String put(String type, Map<String, Object> subId, String aud) {
        return put(type, subId, aud, null);
    }

    private String put(String type, Map<String, Object> subId, String aud, Long iat) {
        String jti = UUID.randomUUID().toString();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", stub.url);
        payload.put("aud", aud == null ? "my-app" : aud);
        payload.put("jti", jti);
        payload.put("iat", iat == null ? now.get() / 1000 : iat);
        payload.put("sub_id", subId);
        payload.put("events", Map.of(type, Map.of("event_timestamp", 1)));
        String token = jws(payload);
        stub.queue.put(jti, token);
        stub.held.put(jti, token);
        return jti;
    }

    private static String jws(Map<String, Object> payload) {
        try {
            String h = b64(Json.stringify(Map.of("alg", "RS256", "kid", "k1", "typ", "secevent+jwt")).getBytes(StandardCharsets.UTF_8));
            String p = b64(Json.stringify(payload).getBytes(StandardCharsets.UTF_8));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(SIGNER.getPrivate());
            signature.update((h + "." + p).getBytes(StandardCharsets.UTF_8));
            return h + "." + p + "." + b64(signature.sign());
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    private static Map<String, Object> jwk() {
        RSAPublicKey publicKey = (RSAPublicKey) SIGNER.getPublic();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kty", "RSA");
        out.put("n", b64(unsigned(publicKey.getModulus().toByteArray())));
        out.put("e", b64(unsigned(publicKey.getPublicExponent().toByteArray())));
        out.put("kid", "k1");
        out.put("alg", "RS256");
        out.put("use", "sig");
        return out;
    }

    private static byte[] unsigned(byte[] bytes) {
        if (bytes.length > 1 && bytes[0] == 0) {
            byte[] trimmed = new byte[bytes.length - 1];
            System.arraycopy(bytes, 1, trimmed, 0, trimmed.length);
            return trimmed;
        }
        return bytes;
    }

    private static String b64(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    private static Transmitter start() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        Transmitter transmitter = new Transmitter(server);
        server.createContext("/", exchange -> dispatch(exchange, transmitter));
        server.setExecutor(Executors.newCachedThreadPool(runnable -> {
            Thread thread = new Thread(runnable, "stub-ssf-redelivery");
            thread.setDaemon(true);
            return thread;
        }));
        server.start();
        transmitter.url = "http://127.0.0.1:" + server.getAddress().getPort();
        return transmitter;
    }

    private static void dispatch(HttpExchange exchange, Transmitter transmitter) throws java.io.IOException {
        String path = exchange.getRequestURI().getPath();
        String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        if ("/.well-known/ssf-configuration".equals(path)) {
            send(exchange, 200, Map.of(
                "issuer", transmitter.url,
                "jwks_uri", transmitter.url + "/jwks",
                "configuration_endpoint", transmitter.url + "/ssf/stream",
                "add_subject_endpoint", transmitter.url + "/ssf/subjects/add",
                "remove_subject_endpoint", transmitter.url + "/ssf/subjects/remove",
                "delivery_methods_supported", List.of("urn:ietf:rfc:8936")
            ));
            return;
        }
        if ("/jwks".equals(path)) {
            send(exchange, 200, Map.of("keys", List.of(jwk())));
            return;
        }
        if ("/ssf/stream".equals(path) && "GET".equals(exchange.getRequestMethod())) {
            send(exchange, 200, List.of());
            return;
        }
        if ("/ssf/stream".equals(path) && "POST".equals(exchange.getRequestMethod())) {
            Map<String, Object> stream = new LinkedHashMap<>();
            stream.put("stream_id", "s1");
            stream.put("iss", transmitter.url);
            stream.put("aud", "my-app");
            stream.put("delivery", Map.of("method", "urn:ietf:rfc:8936", "endpoint_url", transmitter.url + "/ssf/poll/s1"));
            send(exchange, 201, stream);
            return;
        }
        if (path.startsWith("/ssf/subjects/")) {
            Map<?, ?> body = (Map<?, ?>) Json.parse(text);
            Map<?, ?> subject = (Map<?, ?>) body.get("subject");
            if (path.endsWith("/remove") && subject.get("sub") != null) transmitter.removedSubjects.add(String.valueOf(subject.get("sub")));
            send(exchange, 200, Map.of());
            return;
        }
        if (path.startsWith("/ssf/poll/")) {
            Map<?, ?> body = text.isEmpty() ? Map.of() : (Map<?, ?>) Json.parse(text);
            if (body.get("ack") instanceof List<?> list) {
                for (Object jti : list) {
                    transmitter.acked.add(String.valueOf(jti));
                    transmitter.queue.remove(String.valueOf(jti));
                }
            }
            if (body.get("setErrs") instanceof Map<?, ?> map) {
                map.forEach((key, value) -> transmitter.errs.put(String.valueOf(key), value));
                for (Object key : map.keySet()) transmitter.queue.remove(String.valueOf(key));
            }
            send(exchange, 200, Map.of("sets", new LinkedHashMap<>(transmitter.queue), "moreAvailable", false));
            return;
        }
        send(exchange, 404, Map.of("err", "not found"));
    }

    private static void send(HttpExchange exchange, int status, Object body) throws java.io.IOException {
        byte[] raw = Json.stringify(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("content-type", "application/json");
        exchange.sendResponseHeaders(status, raw.length);
        exchange.getResponseBody().write(raw);
        exchange.close();
    }

    private static final class Transmitter {
        final HttpServer server;
        final Map<String, String> queue = new java.util.concurrent.ConcurrentHashMap<>();
        final List<String> acked = new CopyOnWriteArrayList<>();
        final Map<String, Object> errs = new java.util.concurrent.ConcurrentHashMap<>();
        final Map<String, String> held = new java.util.concurrent.ConcurrentHashMap<>();
        final List<String> removedSubjects = new CopyOnWriteArrayList<>();
        String url = "";

        Transmitter(HttpServer server) { this.server = server; }
    }

    private static final class ManualClock extends Clock {
        private final AtomicLong millis;

        ManualClock(AtomicLong millis) { this.millis = millis; }

        @Override
        public ZoneId getZone() { return ZoneOffset.UTC; }

        @Override
        public Clock withZone(ZoneId zone) { return this; }

        @Override
        public long millis() { return millis.get(); }

        @Override
        public Instant instant() { return Instant.ofEpochMilli(millis.get()); }
    }
}
