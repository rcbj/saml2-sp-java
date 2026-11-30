// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.iyasec.saml.ssf.MemorySessionIndex;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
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

/**
 * One {@link ServiceProvider} shared by many request threads, as a web
 * application shares it: several people signing in at once, and one assertion
 * presented by many threads at once. Threads start at a barrier.
 */
class ConcurrencySignInTest {
    /** Twelve people sign in at once through one service provider: each gets their own login, none is lost or crossed, and one signing out leaves the rest. */
    @Test
    void severalUsersSignInAtOnceAndEachGetsTheirOwnLogin() throws Exception {
        ServiceProvider sp = ServiceProvider.create(config());
        MemorySessionIndex sessions = new MemorySessionIndex();
        int users = 12;
        for (int round = 0; round < 5; round++) {
            CyclicBarrier barrier = new CyclicBarrier(users);
            ExecutorService pool = Executors.newFixedThreadPool(users);
            Map<String, SamlLogin> logins = new ConcurrentHashMap<>();
            List<Future<?>> all = new ArrayList<>();
            int r = round;
            for (int u = 0; u < users; u++) {
                String who = "user" + u;
                all.add(pool.submit(() -> {
                    LoginRequest request = sp.login(new LoginOptions());
                    String response = response(who, request.id);
                    barrier.await();
                    SamlLogin login = post(sp, response, request.id);
                    logins.put(who, login);
                    sessions.add(MemorySessionIndex.trackedFrom(who + "-" + r, login, null, Instant.now().plusSeconds(60)));
                    return null;
                }));
            }
            for (Future<?> future : all) future.get();
            pool.shutdownNow();
            assertEquals(users, logins.size());
            for (int u = 0; u < users; u++) {
                String who = "user" + u;
                SamlLogin login = logins.get(who);
                assertEquals(who, login.nameId, "a login crossed to another person");
                assertEquals(List.of(who), login.attributes.get(MemorySessionIndex.DEFAULT_SUBJECT_ATTRIBUTE));
                assertEquals(List.of(who + "-" + r), sessions.byPerson(who), "the session index lost or crossed " + who);
            }
            sessions.remove("user0-" + r);
            for (int u = 1; u < users; u++) assertEquals(true, sessions.contains("user" + u + "-" + r), "signing user0 out removed user" + u);
            for (int u = 1; u < users; u++) sessions.remove("user" + u + "-" + r);
        }
    }

    /** One signed assertion posted by sixteen threads at once is accepted exactly once, every round. */
    @Test
    void oneAssertionIsAcceptedExactlyOnce() throws Exception {
        ServiceProvider sp = ServiceProvider.create(config());
        int threads = 16;
        int rounds = 60;
        int wrong = 0;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            for (int round = 0; round < rounds; round++) {
                String response = response("replayed", "_r" + round);
                String requestId = "_r" + round;
                CyclicBarrier barrier = new CyclicBarrier(threads);
                AtomicInteger accepted = new AtomicInteger();
                List<Future<?>> all = new ArrayList<>();
                for (int t = 0; t < threads; t++) {
                    all.add(pool.submit(() -> {
                        barrier.await();
                        try {
                            post(sp, response, requestId);
                            accepted.incrementAndGet();
                        } catch (SamlError refused) {
                            if (!"replay".equals(refused.code)) throw refused;
                        }
                        return null;
                    }));
                }
                for (Future<?> future : all) future.get();
                if (accepted.get() != 1) wrong++;
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals(0, wrong, "rounds where one assertion was not accepted exactly once");
    }

    /** The replay cache itself, under a resize: one id recorded by sixteen threads at once is new to exactly one of them. */
    @Test
    void theReplayCacheRecordsAnIdOnce() throws Exception {
        int threads = 16;
        int rounds = 2000;
        int wrong = 0;
        int errors = 0;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        Instant until = Instant.now().plusSeconds(600);
        try {
            for (int round = 0; round < rounds; round++) {
                MemoryReplayCache cache = new MemoryReplayCache();
                for (int k = 0; k < 11; k++) cache.checkAndRecord("warm" + k, until);
                String id = "assertion-" + round;
                CyclicBarrier barrier = new CyclicBarrier(threads);
                AtomicInteger fresh = new AtomicInteger();
                AtomicInteger thrown = new AtomicInteger();
                List<Future<?>> all = new ArrayList<>();
                for (int t = 0; t < threads; t++) {
                    all.add(pool.submit(() -> {
                        try {
                            barrier.await();
                            if (!cache.checkAndRecord(id, until)) fresh.incrementAndGet();
                        } catch (Exception err) {
                            thrown.incrementAndGet();
                        }
                    }));
                }
                for (Future<?> future : all) future.get();
                if (fresh.get() != 1) wrong++;
                errors += thrown.get();
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals(0, errors, "exceptions");
        assertEquals(0, wrong, "rounds where one id was new to more or fewer than one thread");
    }

    /** Refreshing the metadata while other threads sign people in: every sign-in still verifies. */
    @Test
    void metadataRefreshedWhileSigningIn() throws Exception {
        ServiceProvider sp = ServiceProvider.create(config());
        int threads = 8;
        CyclicBarrier barrier = new CyclicBarrier(threads + 1);
        ExecutorService pool = Executors.newFixedThreadPool(threads + 1);
        AtomicInteger failed = new AtomicInteger();
        long end = System.currentTimeMillis() + 1000;
        List<Future<?>> all = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            String who = "refresh" + t;
            all.add(pool.submit(() -> {
                barrier.await();
                int i = 0;
                while (System.currentTimeMillis() < end) {
                    String requestId = "_m" + who + "-" + (i++);
                    try {
                        if (!who.equals(post(sp, response(who, requestId), requestId).nameId)) failed.incrementAndGet();
                    } catch (RuntimeException err) {
                        failed.incrementAndGet();
                    }
                }
                return null;
            }));
        }
        all.add(pool.submit(() -> {
            barrier.await();
            while (System.currentTimeMillis() < end) sp.refreshMetadata();
            return null;
        }));
        for (Future<?> future : all) future.get();
        pool.shutdownNow();
        assertEquals(0, failed.get());
    }

    private static String response(String who, String requestId) {
        Map<String, String> options = new LinkedHashMap<>();
        options.put("nameId", who);
        options.put("inResponseTo", requestId);
        options.put("extraAttributes",
            "<saml:Attribute Name=\"" + MemorySessionIndex.DEFAULT_SUBJECT_ATTRIBUTE + "\"><saml:AttributeValue>" + who + "</saml:AttributeValue></saml:Attribute>");
        String assertion = StubIdp.signedAssertion(options).get("xml");
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("inResponseTo", requestId);
        response.put("assertion", assertion);
        return StubIdp.responseXml(response);
    }

    private static SamlLogin post(ServiceProvider sp, String xml, String requestId) {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("SAMLResponse", Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8)));
        return sp.acs("POST", "/saml/acs", body, requestId);
    }

    private static Map<String, Object> config() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entityId", StubIdp.SP_ENTITY);
        out.put("acsUrl", StubIdp.ACS);
        out.put("privateKey", StubIdp.SP_KEY);
        out.put("certificate", StubIdp.SP_CERT);
        out.put("idpMetadata", StubIdp.idpMetadata(null));
        return out;
    }
}
