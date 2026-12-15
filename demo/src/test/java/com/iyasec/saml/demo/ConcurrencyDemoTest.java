// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.demo;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iyasec.saml.SamlLogin;
import com.iyasec.saml.StubIdp;
import com.iyasec.saml.ssf.Events;
import com.iyasec.saml.ssf.MemorySessionIndex;
import com.iyasec.saml.ssf.SignalEvent;
import com.sun.net.httpserver.HttpServer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The demo with several people using it at once: each browser (cookie jar)
 * sees only its own session, a session-revoked event ends only the sessions
 * of the person it names, and sign-ins finishing at once in one browser
 * leave it one consistent account set.
 */
class ConcurrencyDemoTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
    private Path dir;
    private Demo.App app;
    private HttpServer server;

    @BeforeEach
    void up() throws Exception {
        dir = Files.createTempDirectory("saml-demo-concurrency-");
        Map<String, Object> file = new LinkedHashMap<>();
        file.put("entityId", StubIdp.SP_ENTITY);
        file.put("acsUrl", StubIdp.ACS);
        file.put("privateKey", StubIdp.SP_KEY);
        file.put("certificate", StubIdp.SP_CERT);
        file.put("idpMetadata", StubIdp.idpMetadata(null));
        file.put("signals", false);
        Path config = dir.resolve("saml.json");
        Files.writeString(config, JSON.writeValueAsString(file));
        app = new Demo.App(new Demo.Options(0, null, false, config.toAbsolutePath()));
        server = app.listen();
        app.serviceProvider();
    }

    @AfterEach
    void down() throws Exception {
        if (server != null) server.stop(0);
        if (dir != null) {
            Files.deleteIfExists(dir.resolve("saml.json"));
            Files.deleteIfExists(dir);
        }
    }

    /** Eight browsers ask for their pages at once, many times: each sees its own person, and one signing out leaves the others signed in. */
    @Test
    void severalBrowsersAtOnceEachSeeOnlyTheirOwnSession() throws Exception {
        int users = 8;
        List<String> sets = new ArrayList<>();
        for (int u = 0; u < users; u++) sets.add(plant("user" + u));
        CyclicBarrier barrier = new CyclicBarrier(users);
        ExecutorService pool = Executors.newFixedThreadPool(users);
        List<Future<String>> all = new ArrayList<>();
        for (int u = 0; u < users; u++) {
            int me = u;
            all.add(pool.submit(() -> {
                barrier.await();
                for (int i = 0; i < 15; i++) {
                    HttpResponse<String> page = get("/u/acct-user" + me + "/", sets.get(me));
                    if (page.statusCode() != 200) return "user" + me + " got " + page.statusCode();
                    if (!page.body().contains("Signed in as user" + me + "<")) return "user" + me + " did not see their own name";
                    if (!page.body().contains("role=\"tablist\"") || !page.body().contains(">Identity</a>")
                            || !page.body().contains("CAEP &amp; RISC events") || !page.body().contains(">Policy enforcement</a>")) {
                        return "user" + me + " home is missing a tab";
                    }
                    for (int other = 0; other < users; other++) {
                        if (other != me && page.body().contains("user" + other + "@example.com")) return "user" + me + " saw user" + other;
                    }
                }
                return null;
            }));
        }
        for (Future<String> future : all) assertNull(future.get());
        pool.shutdownNow();
        HttpResponse<String> out = post("/logout", sets.get(0));
        assertEquals(303, out.statusCode());
        assertEquals(401, get("/attribute-protected", sets.get(0)).statusCode(), "user0 after signing out");
        for (int u = 1; u < users; u++) assertEquals(200, get("/u/acct-user" + u + "/", sets.get(u)).statusCode(), "user" + u + " after user0 signed out");
    }

    /**
     * A session-revoked event about alice whose IdP session matches nothing
     * tracked, while only bob is signed in: bob stays signed in.
     */
    @Test
    void anUnmatchedRevocationForSomeoneElseEndsNobody() throws Exception {
        String bob = plant("bob");
        app.onEvent(revoked(Map.of("email", "alice@example.com", "idpSession", "caep-session-alice")));
        assertEquals(200, get("/u/acct-bob/", bob).statusCode());
        assertTrue(app.sessions.containsKey("sid-bob"));
        assertTrue(app.tracked.contains("sid-bob"));
    }

    /** The same event while alice and bob are both signed in ends alice's session and not bob's. */
    @Test
    void anUnmatchedRevocationEndsOnlyThatPersonsSessions() throws Exception {
        plant("alice");
        plant("bob");
        plant("carol");
        app.onEvent(revoked(Map.of("person", "urn:uuid:carol", "idpSession", "caep-session-carol")));
        app.onEvent(revoked(Map.of("email", "ALICE@example.com", "idpSession", "caep-session-alice")));
        assertFalse(app.sessions.containsKey("sid-alice"));
        assertFalse(app.sessions.containsKey("sid-carol"));
        assertTrue(app.sessions.containsKey("sid-bob"));
        assertFalse(app.tracked.contains("sid-alice"));
        assertTrue(app.tracked.contains("sid-bob"));
    }

    /**
     * A brand-new browser starts two sign-ins and both responses reach the
     * assertion consumer at once. The browser keeps one: exactly one response
     * sets its account set, the demo holds one session and one set, and the
     * other sign-in leaves no session and nothing tracked.
     */
    @Test
    void twoSignInsAtOnceInANewBrowserKeepOne() throws Exception {
        for (int round = 0; round < 25; round++) {
            synchronized (app.state) {
                app.sessions.clear();
                app.accountSets.clear();
            }
            Outcome outcome = signInTwiceAtOnce(null, "new" + round + "a", "new" + round + "b");
            assertEquals(1, outcome.kept, "round " + round + ": responses that set the browser's account set");
            synchronized (app.state) {
                assertEquals(1, app.sessions.size(), "round " + round + ": sessions");
                assertEquals(1, app.accountSets.size(), "round " + round + ": account sets");
                assertEquals(outcome.keptSet, app.accountSets.keySet().iterator().next());
            }
            int tracked = app.tracked.byPerson("urn:uuid:new" + round + "a").size() + app.tracked.byPerson("urn:uuid:new" + round + "b").size();
            assertEquals(1, tracked, "round " + round + ": tracked sessions");
        }
    }

    /**
     * A browser that already holds an account starts two more sign-ins that
     * finish at once: its set ends up with the first account and exactly one
     * of the two, and every session in the demo is in that set.
     */
    @Test
    void twoSignInsAtOnceInABrowserWithAnAccountKeepItsSetWhole() throws Exception {
        for (int round = 0; round < 25; round++) {
            synchronized (app.state) {
                app.sessions.clear();
                app.accountSets.clear();
            }
            String first = plant("first" + round);
            Outcome outcome = signInTwiceAtOnce(first, "more" + round + "a", "more" + round + "b");
            assertEquals(1, outcome.kept, "round " + round + ": responses that set the browser's account set");
            synchronized (app.state) {
                assertEquals(1, app.accountSets.size(), "round " + round + ": account sets");
                List<String> members = app.accountSets.get(outcome.keptSet);
                assertNotNull(members, "round " + round + ": the set the browser keeps exists");
                assertEquals(2, members.size(), "round " + round + ": " + members);
                assertTrue(members.contains("sid-first" + round), "round " + round + ": the first account was dropped");
                assertEquals(2, app.sessions.size(), "round " + round + ": sessions");
                for (String sid : members) assertEquals(outcome.keptSet, app.sessions.get(sid).setId);
            }
        }
    }

    private record Outcome(int kept, String keptSet) {}

    /** Two /login calls in one cookie jar, then both responses posted to the ACS at once. */
    private Outcome signInTwiceAtOnce(String accountSet, String userA, String userB) throws Exception {
        String pending = null;
        for (int i = 0; i < 2; i++) {
            List<String> jar = new ArrayList<>();
            if (accountSet != null) jar.add("saml2_sp_java_aset=" + accountSet);
            if (pending != null) jar.add("saml2_sp_java_pending=" + pending);
            HttpRequest.Builder login = request("/login", null);
            if (!jar.isEmpty()) login.header("cookie", String.join("; ", jar));
            HttpResponse<String> answer = HTTP.send(login.GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(302, answer.statusCode(), answer.body());
            pending = cookieValue(answer, "saml2_sp_java_pending");
        }
        Map<String, Object> sealed = asMap(app.unseal(java.net.URLDecoder.decode(pending, StandardCharsets.UTF_8)));
        List<?> ids = (List<?>) sealed.get("ids");
        String requestA = String.valueOf(ids.get(1));
        String requestB = String.valueOf(ids.get(0));
        String jar = "saml2_sp_java_pending=" + pending;
        CyclicBarrier barrier = new CyclicBarrier(2);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<HttpResponse<String>> a = pool.submit(() -> { String body = acsBody(userA, requestA); barrier.await(); return acs(body, jar); });
            Future<HttpResponse<String>> b = pool.submit(() -> { String body = acsBody(userB, requestB); barrier.await(); return acs(body, jar); });
            int kept = 0;
            String keptSet = null;
            for (HttpResponse<String> answer : List.of(a.get(), b.get())) {
                assertEquals(303, answer.statusCode(), answer.body());
                String set = cookieValue(answer, "saml2_sp_java_aset");
                if (set != null && !set.isEmpty()) {
                    kept++;
                    keptSet = java.net.URLDecoder.decode(set, StandardCharsets.UTF_8);
                }
            }
            return new Outcome(kept, keptSet);
        } finally {
            pool.shutdownNow();
        }
    }

    private HttpResponse<String> acs(String body, String cookies) throws Exception {
        HttpRequest post = request("/saml/acs", null)
            .header("cookie", cookies)
            .header("content-type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        return HTTP.send(post, HttpResponse.BodyHandlers.ofString());
    }

    private static String acsBody(String user, String requestId) {
        Map<String, String> options = new LinkedHashMap<>();
        options.put("nameId", user);
        options.put("inResponseTo", requestId);
        options.put("extraAttributes", "<saml:Attribute Name=\"" + MemorySessionIndex.DEFAULT_SUBJECT_ATTRIBUTE
            + "\"><saml:AttributeValue>urn:uuid:" + user + "</saml:AttributeValue></saml:Attribute>");
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("inResponseTo", requestId);
        response.put("assertion", StubIdp.signedAssertion(options).get("xml"));
        String xml = StubIdp.responseXml(response);
        return "SAMLResponse=" + URLEncoder.encode(Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
    }

    private static String cookieValue(HttpResponse<?> answer, String name) {
        for (String header : answer.headers().allValues("set-cookie")) {
            if (header.startsWith(name + "=")) return header.substring(name.length() + 1, header.indexOf(';') < 0 ? header.length() : header.indexOf(';'));
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object value) {
        return (Map<String, Object>) value;
    }

    private SignalEvent revoked(Map<String, String> subject) {
        SignalEvent event = new SignalEvent();
        event.type = Events.EVENT.get("session_revoked");
        event.subject = subject;
        event.jti = "jti-" + subject.hashCode();
        event.sessions = List.of();
        event.ended = false;
        event.payload = Map.of("reason_admin", Map.of("en", "test"));
        return event;
    }

    private String plant(String user) {
        SamlLogin login = person(user);
        String sid = "sid-" + user;
        String setId = "set-" + user;
        long until = System.currentTimeMillis() + 3_600_000L;
        synchronized (app.state) {
            app.sessions.put(sid, new Demo.Session(login, "acct-" + user, until, setId));
            app.accountSets.put(setId, new ArrayList<>(List.of(sid)));
        }
        app.tracked.add(MemorySessionIndex.trackedFrom(sid, login, null, Instant.ofEpochMilli(until)));
        return setId;
    }

    private static SamlLogin person(String user) {
        SamlLogin login = new SamlLogin();
        login.nameId = "_transient-" + user;
        login.nameIdFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
        login.sessionIndex = "idp-" + user;
        login.authnInstant = Instant.parse("2026-01-01T00:00:00Z");
        login.issuer = StubIdp.IDP_ENTITY;
        login.attributes = new LinkedHashMap<>();
        login.attributes.put("uid", List.of(user));
        login.attributes.put("mail", List.of(user + "@example.com"));
        login.attributes.put(MemorySessionIndex.DEFAULT_SUBJECT_ATTRIBUTE, List.of("urn:uuid:" + user));
        return login;
    }

    private HttpResponse<String> get(String path, String set) throws Exception {
        return HTTP.send(request(path, set).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, String set) throws Exception {
        return HTTP.send(request(path, set).POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest.Builder request(String path, String set) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path));
        if (set != null) builder.header("cookie", "saml2_sp_java_aset=" + set);
        return builder;
    }
}
