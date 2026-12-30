// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.ssf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.saml.Json;
import com.iyasec.saml.SamlLogin;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The Shared Signals receiver and the session index used from several threads
 * at once: request threads signing people in and out while the receiver's own
 * thread polls and ends sessions. Each test starts its threads at a barrier and
 * repeats enough rounds to catch the race it is about, in a few seconds.
 */
class ConcurrencySignalsTest {
    private static KeyPair key;
    private static Map<String, Object> jwk;
    private static Transmitter stub;

    @BeforeAll
    static void up() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        key = generator.generateKeyPair();
        jwk = jwk(key);
        stub = Transmitter.start();
    }

    @AfterAll
    static void down() { if (stub != null) stub.server.stop(0); }

    /**
     * A sign-out racing a sign-in of the same person, with many others signed
     * in. The person is still signed
     * in afterwards, so the last Add/Remove Subject call the transmitter
     * receives for them must be an Add. Without one lock across forget's
     * "anyone else?" check and its enqueue, the Remove can land after the Add.
     */
    @Test
    void signOutRacingASignInOfTheSamePersonLeavesThemSubscribed() throws Exception {
        Transmitter own = Transmitter.start();
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            SignalsReceiver receiver = new SignalsReceiver(own.url, (ids, event) -> { }).pollIntervalMs(60_000).log(quiet());
            receiver.start();
            receiver.stop();
            int rounds = 600;
            java.util.Random jitter = new java.util.Random(44);
            for (int round = 0; round < rounds; round++) {
                String person = "p" + round;
                receiver.track("A" + round, personAndEmail(person));
                CyclicBarrier barrier = new CyclicBarrier(2);
                String a = "A" + round;
                String b = "B" + round;
                // Each side waits a different few microseconds after the
                // barrier, so over the rounds the sign-in lands at every point
                // of the sign-out.
                long outDelay = jitter.nextInt(15_000);
                long inDelay = jitter.nextInt(15_000);
                Future<?> out = pool.submit(() -> { await(barrier); spin(outDelay); receiver.untrack(a); return null; });
                Future<?> in = pool.submit(() -> { await(barrier); spin(inDelay); receiver.track(b, personAndEmail(person)); return null; });
                out.get();
                in.get();
                // Send what is queued well before the queue's 1000-call cap.
                if (round % 100 == 99) receiver.pollOnce();
            }
            receiver.pollOnce();
            Map<String, String> last = new LinkedHashMap<>();
            for (String call : own.subjectCalls) last.put(call.substring(call.indexOf(' ') + 1), call.substring(0, call.indexOf(' ')));
            int wrong = 0;
            for (int round = 0; round < rounds; round++) {
                if (!"add".equals(last.get("urn:uuid:p" + round))) wrong++;
                if (!"add".equals(last.get("p" + round + "@example.com"))) wrong++;
            }
            assertEquals(0, wrong, "subjects of people still signed in whose last Add/Remove Subject call was a Remove");
        } finally {
            pool.shutdownNow();
            own.server.stop(0);
        }
    }

    /** Many sign-ins and sign-outs of several people at once, with the event thread reading: nothing thrown, nothing lost. */
    @Test
    void theSessionIndexUnderConcurrentAddRemoveAndFind() throws Exception {
        MemorySessionIndex index = new MemorySessionIndex();
        int threads = 8;
        AtomicInteger errors = new AtomicInteger();
        AtomicInteger lost = new AtomicInteger();
        CyclicBarrier barrier = new CyclicBarrier(threads + 1);
        ExecutorService pool = Executors.newFixedThreadPool(threads + 1);
        long end = System.currentTimeMillis() + 1500;
        List<Future<?>> all = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            int me = t;
            all.add(pool.submit(() -> {
                await(barrier);
                int i = 0;
                while (System.currentTimeMillis() < end) {
                    String id = "s" + me + "-" + (i++);
                    try {
                        index.add(new MemorySessionIndex.Tracked(id, "p" + me, "p" + me + "@x", "idp-" + id, Instant.now().plusSeconds(60)));
                        if (!index.contains(id) || !index.byPerson("p" + me).contains(id) || !index.byIdpSession("idp-" + id).equals(List.of(id))) lost.incrementAndGet();
                        if (index.take(id) == null) lost.incrementAndGet();
                    } catch (RuntimeException err) {
                        errors.incrementAndGet();
                    }
                }
                return null;
            }));
        }
        all.add(pool.submit(() -> {
            await(barrier);
            while (System.currentTimeMillis() < end) {
                try {
                    index.byEmail("P0@X");
                    index.byPerson("p1");
                } catch (RuntimeException err) {
                    errors.incrementAndGet();
                }
            }
            return null;
        }));
        for (Future<?> future : all) future.get();
        pool.shutdownNow();
        assertEquals(0, errors.get(), "exceptions");
        assertEquals(0, lost.get(), "sessions missing right after add, or already gone at take");
    }

    private static void until(java.util.function.BooleanSupplier done) throws InterruptedException {
        long deadline = System.nanoTime() + 20_000_000_000L;
        while (!done.getAsBoolean() && System.nanoTime() < deadline) Thread.sleep(10);
    }

    /**
     * An Error from the application's onEndSessions is logged and the SET is acknowledged
     * anyway, so one bad SET does not stall the stream: the next event is delivered.
     */
    @Test
    void anErrorFromOnEndSessionsIsLoggedAndTheSetAcknowledged() throws Exception {
        Transmitter own = Transmitter.start();
        try {
            AtomicInteger calls = new AtomicInteger();
            List<String> ended = new CopyOnWriteArrayList<>();
            SignalsReceiver receiver = new SignalsReceiver(own.url, (ids, event) -> {
                if (calls.getAndIncrement() == 0) throw new AssertionError("an Error injected into the first delivery");
                ended.addAll(ids);
            }).pollIntervalMs(60_000).log(quiet());
            receiver.start();
            receiver.stop();
            receiver.track("bad-1", login("bad"));
            receiver.track("good-1", login("good"));
            own.put(Events.EVENT.get("session_revoked"), Map.of("format", "iss_sub", "iss", own.url, "sub", "urn:uuid:bad"));
            receiver.pollOnce();
            receiver.pollOnce();
            assertEquals(Map.of(), own.queue, "the SET whose onEndSessions threw was acknowledged");
            assertEquals(1, calls.get());
            own.put(Events.EVENT.get("session_revoked"), Map.of("format", "iss_sub", "iss", own.url, "sub", "urn:uuid:good"));
            receiver.pollOnce();
            assertEquals(List.of("good-1"), ended);
        } finally {
            own.server.stop(0);
        }
    }

    /**
     * An Error raised by the poll itself (here by the headers supplier, the stand-in for any
     * library a poll runs) fails that poll only: the polling thread backs off and polls again,
     * and the event is delivered on a later poll.
     */
    @Test
    void thePollingThreadSurvivesAnError() throws Exception {
        Transmitter own = Transmitter.start();
        try {
            java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean();
            AtomicInteger thrown = new AtomicInteger();
            List<String> ended = new CopyOnWriteArrayList<>();
            SignalsReceiver receiver = new SignalsReceiver(own.url, (ids, event) -> ended.addAll(ids))
                .headers(() -> {
                    if (armed.compareAndSet(true, false)) {
                        thrown.incrementAndGet();
                        throw new AssertionError("an Error injected into one poll");
                    }
                    return Map.of();
                }).pollIntervalMs(5).log(quiet());
            receiver.start();
            try {
                receiver.track("survivor-1", login("survivor"));
                armed.set(true);
                own.put(Events.EVENT.get("session_revoked"), Map.of("format", "iss_sub", "iss", own.url, "sub", "urn:uuid:survivor"));
                until(() -> !ended.isEmpty());
                assertEquals(1, thrown.get(), "the Error was raised");
                assertEquals(List.of("survivor-1"), ended);
                assertTrue(receiver.isRunning());
            } finally {
                receiver.stop();
            }
        } finally {
            own.server.stop(0);
        }
    }

    /**
     * A VirtualMachineError stops polling: running is false, the stream is reported down, and
     * the polling loop and every caller of pollOnce() get that same error, not a wrapper.
     */
    @Test
    void aVirtualMachineErrorStopsPollingAndReachesEveryCaller() throws Exception {
        Transmitter own = Transmitter.start();
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            OutOfMemoryError injected = new OutOfMemoryError("a VirtualMachineError injected into a delivery");
            java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean();
            java.util.concurrent.atomic.AtomicBoolean hold = new java.util.concurrent.atomic.AtomicBoolean();
            java.util.concurrent.atomic.AtomicReference<Thread> owner = new java.util.concurrent.atomic.AtomicReference<>();
            java.util.concurrent.CountDownLatch entered = new java.util.concurrent.CountDownLatch(1);
            java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
            SignalsReceiver receiver = new SignalsReceiver(own.url, (ids, event) -> {
                if (!armed.get()) return;
                if (hold.get()) {
                    owner.set(Thread.currentThread());
                    entered.countDown();
                    try {
                        release.await(30, java.util.concurrent.TimeUnit.SECONDS);
                    } catch (InterruptedException err) {
                        Thread.currentThread().interrupt();
                    }
                }
                throw injected;
            }).pollIntervalMs(60_000).log(quiet());
            // The polling loop.
            receiver.start();
            assertTrue(receiver.isRunning());
            receiver.track("fatal-1", login("fatal"));
            armed.set(true);
            own.put(Events.EVENT.get("session_revoked"), Map.of("format", "iss_sub", "iss", own.url, "sub", "urn:uuid:fatal"));
            OutOfMemoryError loop = org.junit.jupiter.api.Assertions.assertThrows(OutOfMemoryError.class, receiver::iterateOnce);
            org.junit.jupiter.api.Assertions.assertSame(injected, loop);
            org.junit.jupiter.api.Assertions.assertFalse(receiver.isRunning(), "running is false");
            assertEquals(com.iyasec.pep.EventStream.DOWN, receiver.reportedStream(), "the stream was reported down");
            // Callers of pollOnce(): the owner is held inside the poll until every other caller
            // is waiting on it (by thread state), so each of them is a waiter. The library removed
            // the session before onEndSessions threw, so it is tracked again for the redelivery.
            receiver.track("fatal-1", login("fatal"));
            hold.set(true);
            Throwable[] got = new Throwable[4];
            Thread[] callers = new Thread[4];
            for (int t = 0; t < 4; t++) {
                int slot = t;
                callers[t] = new Thread(() -> {
                    try {
                        receiver.pollOnce();
                    } catch (Throwable err) {
                        got[slot] = err;
                    }
                }, "pollOnce-caller-" + t);
                callers[t].start();
            }
            assertTrue(entered.await(20, java.util.concurrent.TimeUnit.SECONDS), "a caller owns the poll");
            long deadline = System.nanoTime() + 20_000_000_000L;
            boolean allWaiting = false;
            while (!allWaiting && System.nanoTime() < deadline) {
                allWaiting = true;
                for (Thread caller : callers) {
                    if (caller != owner.get() && caller.getState() != Thread.State.WAITING) allWaiting = false;
                }
                if (!allWaiting) Thread.sleep(5);
            }
            assertTrue(allWaiting, "every other caller is waiting on the owner's poll");
            release.countDown();
            for (Thread caller : callers) caller.join(30_000);
            for (int t = 0; t < 4; t++) org.junit.jupiter.api.Assertions.assertSame(injected, got[t], "caller " + t);
            org.junit.jupiter.api.Assertions.assertFalse(receiver.isRunning());
            assertEquals(com.iyasec.pep.EventStream.DOWN, receiver.reportedStream());
        } finally {
            pool.shutdownNow();
            own.server.stop(0);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> RuntimeException sneaky(Throwable err) throws T {
        throw (T) err;
    }

    /**
     * A checked exception thrown where none is declared (as a handler written in another JVM
     * language can), here from the headers supplier while a poll runs: every caller of
     * pollOnce() gets an error, and none waits forever.
     */
    @Test
    void aPollThatFailsWithAnUndeclaredCheckedExceptionFailsEveryCaller() throws Exception {
        Transmitter own = Transmitter.start();
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            java.util.concurrent.atomic.AtomicBoolean failing = new java.util.concurrent.atomic.AtomicBoolean();
            SignalsReceiver receiver = new SignalsReceiver(own.url, (ids, event) -> { })
                .headers(() -> {
                    if (failing.get()) {
                        spin(100_000_000L);
                        throw ConcurrencySignalsTest.<RuntimeException>sneaky(new java.io.IOException("an IOException nobody declared"));
                    }
                    return Map.of();
                }).pollIntervalMs(60_000).log(quiet());
            receiver.start();
            receiver.stop();
            failing.set(true);
            CyclicBarrier barrier = new CyclicBarrier(4);
            List<Future<Boolean>> all = new ArrayList<>();
            for (int t = 0; t < 4; t++) {
                all.add(pool.submit(() -> {
                    await(barrier);
                    return receiver.pollOnce();
                }));
            }
            for (Future<Boolean> future : all) {
                java.util.concurrent.ExecutionException failed = org.junit.jupiter.api.Assertions.assertThrows(
                    java.util.concurrent.ExecutionException.class, () -> future.get(30, java.util.concurrent.TimeUnit.SECONDS));
                assertTrue(failed.getCause() instanceof com.iyasec.saml.SamlError, String.valueOf(failed.getCause()));
            }
        } finally {
            pool.shutdownNow();
            own.server.stop(0);
        }
    }

    @Test
    void aPollIntervalBelowOneMillisecondIsRefused() {
        for (int interval : new int[] {0, -1, Integer.MIN_VALUE}) {
            com.iyasec.saml.SamlError refused = org.junit.jupiter.api.Assertions.assertThrows(com.iyasec.saml.SamlError.class,
                () -> new SignalsReceiver(stub.url, (ids, event) -> { }).pollIntervalMs(interval), String.valueOf(interval));
            assertEquals("config", refused.code);
        }
        new SignalsReceiver(stub.url, (ids, event) -> { }).pollIntervalMs(1);
    }

    /** A session-revoked event for alice, while alice and bob are signed in, ends alice's sessions only. */
    @Test
    void aRevocationForOneUserEndsOnlyTheirSessions() throws Exception {
        List<String> ended = new CopyOnWriteArrayList<>();
        SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> ended.addAll(ids))
            .pollIntervalMs(60_000).log(quiet());
        receiver.start();
        receiver.stop();
        int users = 8;
        CyclicBarrier barrier = new CyclicBarrier(users);
        ExecutorService pool = Executors.newFixedThreadPool(users);
        List<Future<?>> all = new ArrayList<>();
        for (int u = 0; u < users; u++) {
            String who = "user" + u;
            all.add(pool.submit(() -> {
                await(barrier);
                receiver.track(who + "-1", login(who));
                receiver.track(who + "-2", login(who));
                return null;
            }));
        }
        for (Future<?> future : all) future.get();
        pool.shutdownNow();
        stub.put(Events.EVENT.get("session_revoked"), Map.of("format", "iss_sub", "iss", stub.url, "sub", "urn:uuid:user3"));
        receiver.pollOnce();
        assertEquals(List.of("user3-1", "user3-2"), ended.stream().sorted().toList());
        for (int u = 0; u < users; u++) {
            if (u == 3) continue;
            assertEquals(List.of("user" + u + "-1", "user" + u + "-2"), receiver.sessionIndex().byPerson("urn:uuid:user" + u).stream().sorted().toList());
        }
        assertEquals(List.of(), receiver.sessionIndex().byPerson("urn:uuid:user3"));
    }

    /** Polls from several threads while the receiver is stopped: nothing thrown, and stop() ends the receiver's thread. */
    @Test
    void pollVersusStopEndsTheReceiverThread() throws Exception {
        long before = receiverThreads();
        for (int round = 0; round < 20; round++) {
            SignalsReceiver receiver = new SignalsReceiver(stub.url, (ids, event) -> { }).pollIntervalMs(1).log(quiet());
            receiver.start();
            int threads = 4;
            CyclicBarrier barrier = new CyclicBarrier(threads + 1);
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            AtomicInteger errors = new AtomicInteger();
            List<Future<?>> all = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                all.add(pool.submit(() -> {
                    await(barrier);
                    for (int i = 0; i < 5; i++) {
                        try {
                            receiver.pollOnce();
                        } catch (RuntimeException err) {
                            errors.incrementAndGet();
                        }
                    }
                    return null;
                }));
            }
            await(barrier);
            receiver.stop();
            for (Future<?> future : all) future.get();
            pool.shutdownNow();
            assertEquals(0, errors.get(), "a poll threw while the receiver stopped");
        }
        long deadline = System.currentTimeMillis() + 3000;
        while (receiverThreads() > before && System.currentTimeMillis() < deadline) Thread.sleep(20);
        assertEquals(before, receiverThreads(), "receiver threads left running after stop()");
    }

    /** Two threads starting one receiver at once create one stream and one polling thread. */
    @Test
    void concurrentStartsStartOnce() throws Exception {
        long before = receiverThreads();
        for (int round = 0; round < 10; round++) {
            Transmitter own = Transmitter.start();
            try {
                SignalsReceiver receiver = new SignalsReceiver(own.url, (ids, event) -> { }).pollIntervalMs(60_000).log(quiet());
                CyclicBarrier barrier = new CyclicBarrier(4);
                ExecutorService pool = Executors.newFixedThreadPool(4);
                List<Future<?>> all = new ArrayList<>();
                for (int t = 0; t < 4; t++) all.add(pool.submit(() -> { await(barrier); receiver.start(); return null; }));
                for (Future<?> future : all) future.get();
                pool.shutdownNow();
                receiver.stop();
                assertEquals(1, own.created.get(), "streams created by concurrent start()");
            } finally {
                own.server.stop(0);
            }
        }
        long deadline = System.currentTimeMillis() + 3000;
        while (receiverThreads() > before && System.currentTimeMillis() < deadline) Thread.sleep(20);
        assertEquals(before, receiverThreads(), "receiver threads left running after stop()");
    }

    private static long receiverThreads() {
        return Thread.getAllStackTraces().keySet().stream().filter(thread -> thread.isAlive() && "saml2-sp-ssf".equals(thread.getName())).count();
    }

    private static void await(CyclicBarrier barrier) {
        try {
            barrier.await();
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    private static SignalsReceiver.Log quiet() {
        return new SignalsReceiver.Log() {
            public void info(String message) {}
            public void warn(String message) {}
            public void error(String message) {}
        };
    }

    private static SamlLogin login(String person) {
        SamlLogin login = new SamlLogin();
        login.nameId = person;
        login.sessionIndex = "IDP-" + person + "-" + UUID.randomUUID();
        login.attributes = new LinkedHashMap<>();
        login.attributes.put(MemorySessionIndex.DEFAULT_SUBJECT_ATTRIBUTE, List.of("urn:uuid:" + person));
        login.attributes.put("urn:oid:0.9.2342.19200300.100.1.3", List.of(person + "@example.com"));
        return login;
    }

    /** A sign-in carrying a person and their email: two subjects, each with its own Add/Remove Subject call. */
    private static SamlLogin personAndEmail(String person) {
        SamlLogin login = new SamlLogin();
        login.nameId = person;
        login.attributes = new LinkedHashMap<>();
        login.attributes.put(MemorySessionIndex.DEFAULT_SUBJECT_ATTRIBUTE, List.of("urn:uuid:" + person));
        login.attributes.put("urn:oid:0.9.2342.19200300.100.1.3", List.of(person + "@example.com"));
        return login;
    }

    private static void spin(long nanos) {
        long until = System.nanoTime() + nanos;
        while (System.nanoTime() < until) Thread.onSpinWait();
    }

    private static Map<String, Object> jwk(KeyPair pair) {
        RSAPublicKey publicKey = (RSAPublicKey) pair.getPublic();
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
        if (bytes.length > 1 && bytes[0] == 0) return java.util.Arrays.copyOfRange(bytes, 1, bytes.length);
        return bytes;
    }

    private static String b64(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    /** A transmitter with one poll stream per receiver it is asked for. */
    private static final class Transmitter {
        final HttpServer server;
        final Map<String, String> queue = new ConcurrentHashMap<>();
        final List<Map<String, Object>> streams = new CopyOnWriteArrayList<>();
        final AtomicInteger created = new AtomicInteger();
        final List<String> subjectCalls = new CopyOnWriteArrayList<>();
        volatile String url = "";

        Transmitter(HttpServer server) { this.server = server; }

        static Transmitter start() throws Exception {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            Transmitter transmitter = new Transmitter(server);
            server.createContext("/", transmitter::dispatch);
            server.setExecutor(Executors.newCachedThreadPool(runnable -> {
                Thread thread = new Thread(runnable, "stub-ssf-concurrency");
                thread.setDaemon(true);
                return thread;
            }));
            server.start();
            transmitter.url = "http://127.0.0.1:" + server.getAddress().getPort();
            return transmitter;
        }

        void put(String type, Map<String, Object> subId) {
            String jti = UUID.randomUUID().toString();
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("iss", url);
            payload.put("aud", "my-app");
            payload.put("jti", jti);
            payload.put("iat", 1);
            payload.put("sub_id", subId);
            payload.put("events", Map.of(type, Map.of("event_timestamp", 1)));
            queue.put(jti, jws(payload));
        }

        private String jws(Map<String, Object> payload) {
            try {
                String h = b64(Json.stringify(Map.of("alg", "RS256", "kid", "k1", "typ", "secevent+jwt")).getBytes(StandardCharsets.UTF_8));
                String p = b64(Json.stringify(payload).getBytes(StandardCharsets.UTF_8));
                Signature signature = Signature.getInstance("SHA256withRSA");
                signature.initSign(key.getPrivate());
                signature.update((h + "." + p).getBytes(StandardCharsets.UTF_8));
                return h + "." + p + "." + b64(signature.sign());
            } catch (Exception err) {
                throw new IllegalStateException(err);
            }
        }

        @SuppressWarnings("unchecked")
        private void dispatch(HttpExchange exchange) throws java.io.IOException {
            String path = exchange.getRequestURI().getPath();
            String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if ("/.well-known/ssf-configuration".equals(path)) {
                send(exchange, 200, Map.of(
                    "issuer", url,
                    "jwks_uri", url + "/jwks",
                    "configuration_endpoint", url + "/ssf/stream",
                    "add_subject_endpoint", url + "/ssf/subjects:add",
                    "remove_subject_endpoint", url + "/ssf/subjects:remove",
                    "delivery_methods_supported", List.of("urn:ietf:rfc:8936")
                ));
            } else if (path.startsWith("/ssf/subjects:")) {
                Map<String, Object> body = (Map<String, Object>) Json.parse(text);
                Map<String, Object> subject = (Map<String, Object>) body.get("subject");
                Object value = subject.get("sub") != null ? subject.get("sub") : subject.get("email") != null ? subject.get("email") : subject.get("id");
                subjectCalls.add((path.endsWith(":add") ? "add " : "remove ") + value);
                send(exchange, 204, null);
            } else if ("/jwks".equals(path)) {
                send(exchange, 200, Map.of("keys", List.of(jwk)));
            } else if ("/ssf/stream".equals(path) && "GET".equals(exchange.getRequestMethod())) {
                send(exchange, 200, new ArrayList<>(streams));
            } else if ("/ssf/stream".equals(path) && "POST".equals(exchange.getRequestMethod())) {
                Map<String, Object> body = (Map<String, Object>) Json.parse(text);
                int n = created.incrementAndGet();
                Map<String, Object> stream = new LinkedHashMap<>();
                stream.put("stream_id", "s" + n);
                stream.put("iss", url);
                stream.put("aud", "my-app");
                stream.put("delivery", Map.of("method", ((Map<?, ?>) body.get("delivery")).get("method"), "endpoint_url", url + "/ssf/poll/s" + n));
                stream.put("events_requested", body.get("events_requested"));
                stream.put("events_delivered", body.get("events_requested"));
                streams.add(stream);
                send(exchange, 201, stream);
            } else if (path.startsWith("/ssf/poll/")) {
                Map<String, Object> body = text.isEmpty() ? Map.of() : (Map<String, Object>) Json.parse(text);
                if (body.get("ack") instanceof List<?> acked) for (Object jti : acked) queue.remove(String.valueOf(jti));
                if (body.get("setErrs") instanceof Map<?, ?> errs) for (Object jti : errs.keySet()) queue.remove(String.valueOf(jti));
                send(exchange, 200, Map.of("sets", new LinkedHashMap<>(queue), "moreAvailable", false));
            } else {
                send(exchange, 404, Map.of("err", "not found"));
            }
        }

        private static void send(HttpExchange exchange, int status, Object body) throws java.io.IOException {
            if (body == null) {
                exchange.sendResponseHeaders(status, -1);
                exchange.close();
                return;
            }
            byte[] raw = Json.stringify(body).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("content-type", "application/json");
            exchange.sendResponseHeaders(status, raw.length);
            exchange.getResponseBody().write(raw);
            exchange.close();
        }
    }
}
