// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package com.iyasec.saml.demo;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.saml.Json;
import com.iyasec.saml.SamlLogin;
import com.iyasec.saml.StubIdp;
import com.iyasec.saml.ssf.Events;
import com.iyasec.saml.ssf.MemorySessionIndex;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;

/**
 * The demo in process, against a stub transmitter and a stub PDP.
 * Signed-out pages are 401. A verification event is one log row. The orders
 * policy then moves the PEP from 0 to 3 decisions (2 allowed, 1 refused),
 * and the other user is refused only the attribute page.
 */
class DemoFlowTest {
    private static final String ALLOWED = "saml-demo-user";
    private static final String DENIED = "saml-demo-denied";
    private static final String PEP = "pep-saml-java";
    private static final String VERIFICATION = Events.EVENT.get("verification");
    private static final String ABOUT = "about the stream: the verification this session asked for";

    @Test
    void demoFlowMatchesThePolicy() throws Exception {
        try (Fixture demo = Fixture.start()) {
            for (String path : List.of("/attribute-protected", "/orders/42")) {
                Page signedOut = demo.call("GET", path, null);
                assertEquals(401, signedOut.status, signedOut.body);
                assertTrue(signedOut.body.contains("<h1>Sign in first</h1>"), signedOut.body);
            }
            String allowed = demo.plant(ALLOWED);
            demo.waitReady();
            Page home = demo.call("GET", demo.home(ALLOWED), allowed);
            assertEquals(200, home.status, home.body);
            assertTrue(home.body.contains("<h1>Signed in as " + ALLOWED + "</h1>"), home.body);
            assertTrue(home.body.contains("role=\"tablist\""), home.body);
            assertTrue(home.body.contains(">Identity<"), home.body);
            assertTrue(home.body.contains("CAEP &amp; RISC events"), home.body);
            assertTrue(home.body.contains(">Policy enforcement<"), home.body);

            Page events = demo.call("GET", demo.home(ALLOWED) + "?tab=events", allowed);
            assertEquals(200, events.status, events.body);
            assertTrue(events.body.contains("Request verification event"), events.body);
            assertTrue(events.body.contains("No CAEP or RISC event about this session yet."), events.body);
            assertEquals(0, countOf(events.body, "class=\"log-item\""), events.body);
            requireCounts(demo.call("GET", demo.home(ALLOWED) + "?tab=pep", allowed).body, 0, 0, 0);

            Page asked = demo.call("POST", demo.home(ALLOWED) + "signals/verify", allowed);
            assertEquals(303, asked.status, asked.body);
            assertTrue(asked.header("location").contains("verify=sent"), asked.header("location"));
            String reported = demo.waitForVerification(allowed, ALLOWED);
            assertEquals(1, countOf(reported, "class=\"log-item\""), reported);
            assertTrue(reported.contains("<strong>verification</strong>"), reported);
            assertTrue(reported.contains(ABOUT), reported);

            Page attribute = demo.call("GET", "/attribute-protected", allowed);
            assertEquals(200, attribute.status, attribute.body);
            assertTrue(attribute.body.contains("<h1>Allowed</h1>"), attribute.body);
            assertTrue(attribute.body.contains("your <code>attr1</code> is <code>abc123</code>"), attribute.body);
            Page order = demo.call("GET", "/orders/42", allowed);
            assertEquals(200, order.status, order.body);
            assertTrue(order.body.contains("<h1>Order 42</h1>"), order.body);
            assertTrue(order.body.contains("The PEP permitted <code>read</code>."), order.body);
            Page write = demo.call("POST", "/orders/42", allowed);
            assertEquals(403, write.status, write.body);
            assertTrue(write.body.contains("<h1>Not allowed</h1>"), write.body);
            requireCounts(demo.call("GET", demo.home(ALLOWED) + "?tab=pep", allowed).body, 3, 2, 1);

            String denied = demo.plant(DENIED);
            Page deniedHome = demo.call("GET", demo.home(DENIED), denied);
            assertEquals(200, deniedHome.status, deniedHome.body);
            assertTrue(deniedHome.body.contains("<h1>Signed in as " + DENIED + "</h1>"), deniedHome.body);
            assertTrue(deniedHome.body.contains(">Policy enforcement<"), deniedHome.body);
            requireCounts(demo.call("GET", demo.home(DENIED) + "?tab=pep", denied).body, 3, 2, 1);

            Page deniedAttribute = demo.call("GET", "/attribute-protected", denied);
            assertEquals(403, deniedAttribute.status, deniedAttribute.body);
            assertTrue(deniedAttribute.body.contains("<h1>Not allowed</h1>"), deniedAttribute.body);
            Page deniedOrder = demo.call("GET", "/orders/42", denied);
            assertEquals(200, deniedOrder.status, deniedOrder.body);
            assertTrue(deniedOrder.body.contains("<h1>Order 42</h1>"), deniedOrder.body);
            assertTrue(deniedOrder.body.contains("The PEP permitted <code>read</code>."), deniedOrder.body);
            Page deniedWrite = demo.call("POST", "/orders/42", denied);
            assertEquals(403, deniedWrite.status, deniedWrite.body);
            assertTrue(deniedWrite.body.contains("<h1>Not allowed</h1>"), deniedWrite.body);
            requireCounts(demo.call("GET", demo.home(DENIED) + "?tab=pep", denied).body, 6, 3, 3);
        }
    }

    private static void requireCounts(String body, int decisions, int allowed, int refused) {
        for (String part : List.of(
                "<th>decisions</th><td>" + decisions + "</td>",
                "<th>allowed</th><td>" + allowed + "</td>",
                "<th>refused</th><td>" + refused + "</td>",
                "<th>holdsPolicy</th><td>true</td>",
                "<th>policyCount</th><td>1</td>",
                "<th>name</th><td>" + PEP + "</td>")) {
            assertTrue(body.contains(part), "missing " + part + " in " + body);
        }
        assertNoLastError(body);
    }

    /** An empty lastError row is absent or blank. A set error fails the flow. */
    private static void assertNoLastError(String body) {
        String needle = "<th>lastError</th><td>";
        int at = body.indexOf(needle);
        if (at < 0) return;
        int end = body.indexOf("</td>", at);
        String value = end < 0 ? body.substring(at) : body.substring(at + needle.length(), end);
        assertTrue(value.isEmpty(), "lastError " + value);
    }

    private static int countOf(String body, String needle) {
        int count = 0;
        int from = 0;
        while (true) {
            int at = body.indexOf(needle, from);
            if (at < 0) return count;
            count++;
            from = at + needle.length();
        }
    }

    private static final class Fixture implements AutoCloseable {
        final String origin;
        final Pdp pdp;
        private final HttpServer demo;
        private final Transmitter transmitter;
        private final Demo.App app;
        private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(10)).build();

        private Fixture(String origin, HttpServer demo, Transmitter transmitter, Pdp pdp, Demo.App app) {
            this.origin = origin;
            this.demo = demo;
            this.transmitter = transmitter;
            this.pdp = pdp;
            this.app = app;
        }

        static Fixture start() throws Exception {
            Pdp pdp = Pdp.start();
            Transmitter transmitter = Transmitter.start();
            Path dir = Files.createTempDirectory("saml-demo-flow-");
            Path key = dir.resolve("pep-key.pem");
            Files.writeString(key, pemOf(ec()));
            Map<String, Object> file = new LinkedHashMap<>();
            file.put("entityId", StubIdp.SP_ENTITY);
            file.put("acsUrl", StubIdp.ACS);
            file.put("privateKey", StubIdp.SP_KEY);
            file.put("certificate", StubIdp.SP_CERT);
            file.put("idpMetadata", StubIdp.idpMetadata(null));
            Map<String, Object> ssf = new LinkedHashMap<>();
            ssf.put("transmitter", transmitter.origin);
            ssf.put("pollIntervalMs", 50);
            ssf.put("addSubjects", false);
            file.put("ssf", ssf);
            Map<String, Object> pep = new LinkedHashMap<>();
            pep.put("name", PEP);
            pep.put("mode", "local");
            pep.put("assertionKey", key.toAbsolutePath().toString());
            pep.put("pdpUrl", pdp.origin);
            pep.put("application", StubIdp.SP_ENTITY);
            pep.put("heartbeatIntervalMs", 60000);
            pep.put("pollIntervalMs", 60000);
            pep.put("decisionRecords", false);
            pep.put("signals", false);
            file.put("pep", pep);
            Path config = dir.resolve("saml.json");
            Files.writeString(config, Json.stringify(file));
            Demo.App app = new Demo.App(new Demo.Options(0, null, false, config.toAbsolutePath()));
            HttpServer demo = app.listen();
            return new Fixture("http://127.0.0.1:" + demo.getAddress().getPort(), demo, transmitter, pdp, app);
        }

        String home(String user) {
            return "/u/acct-" + user + "/";
        }

        /** Plants one account and its aset cookie. The receiver's index is the same object the PEP asks. */
        String plant(String user) {
            SamlLogin login = new SamlLogin();
            login.nameId = "_transient-" + user;
            login.nameIdFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
            login.sessionIndex = "idp-" + user;
            login.authnInstant = Instant.parse("2026-01-01T00:00:00Z");
            login.authnContextClassRef = "mfa";
            login.issuer = StubIdp.IDP_ENTITY;
            login.attributes = new LinkedHashMap<>();
            login.attributes.put("username", List.of(user));
            String sid = "sid-" + user;
            String setId = "set-" + user;
            long until = System.currentTimeMillis() + 3_600_000L;
            synchronized (app.state) {
                app.sessions.put(sid, new Demo.Session(login, "acct-" + user, until, setId));
                app.accountSets.put(setId, new ArrayList<>(List.of(sid)));
            }
            app.tracked.add(MemorySessionIndex.trackedFrom(sid, login, null, Instant.ofEpochMilli(until)));
            return "aset=" + setId;
        }

        void waitReady() throws Exception {
            long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
            String last = "";
            while (System.nanoTime() < deadline) {
                Page page = call("GET", "/live-status", null);
                last = page.body;
                Object parsed = page.body == null || page.body.isBlank() ? null : Json.parse(page.body);
                Map<String, Object> body = parsed instanceof Map<?, ?> map ? cast(map) : null;
                Object pepRaw = body == null ? null : body.get("pep");
                Map<String, Object> pep = pepRaw instanceof Map<?, ?> map ? cast(map) : null;
                String receiver = body == null || body.get("receiver") == null ? "" : String.valueOf(body.get("receiver"));
                Object error = pep == null ? null : pep.get("lastError");
                if (error != null && !String.valueOf(error).isBlank()) {
                    throw new AssertionError("pep lastError: " + error + " calls " + pdp.rejected);
                }
                if (receiver.startsWith("not running")) throw new AssertionError(receiver + " calls " + pdp.rejected);
                if (pep != null && Boolean.TRUE.equals(pep.get("holdsPolicy")) && receiver.contains("polling")) return;
                Thread.sleep(50);
            }
            throw new AssertionError("the demo never held the policy with a polling receiver: " + last + " calls " + pdp.rejected);
        }

        String waitForVerification(String cookie, String user) throws Exception {
            long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            String last = "";
            while (System.nanoTime() < deadline) {
                Page page = call("GET", home(user) + "?tab=events", cookie);
                last = page.body;
                int rows = countOf(last, "class=\"log-item\"");
                if (rows > 1) throw new AssertionError("more than one log row: " + last);
                if (rows == 1 && last.contains(ABOUT)) return last;
                Thread.sleep(50);
            }
            throw new AssertionError("the verification event was not reported as a log row: " + last);
        }

        Page call(String method, String path, String cookie) throws Exception {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(origin + path)).timeout(Duration.ofSeconds(30));
            if (cookie != null) builder.header("cookie", cookie);
            HttpRequest request = "POST".equals(method) ? builder.POST(HttpRequest.BodyPublishers.noBody()).build() : builder.GET().build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            return new Page(response.statusCode(), response.headers().map(), response.body());
        }

        @Override
        public void close() {
            if (app.receiver != null) {
                try {
                    app.receiver.stop();
                } catch (RuntimeException ignored) {
                    // Still stop the PEP and the servers.
                }
            }
            if (app.provider != null && app.provider.pep() != null) {
                try {
                    app.provider.pep().stop();
                } catch (RuntimeException ignored) {
                    // Still stop the servers.
                }
            }
            if (demo != null) demo.stop(0);
            transmitter.close();
            pdp.close();
        }
    }

    private static final class Page {
        final int status;
        final Map<String, List<String>> headers;
        final String body;

        Page(int status, Map<String, List<String>> headers, String body) {
            this.status = status;
            this.headers = headers;
            this.body = body;
        }

        String header(String name) {
            for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
                if (entry.getKey().equalsIgnoreCase(name) && !entry.getValue().isEmpty()) return entry.getValue().get(0);
            }
            return "";
        }
    }

    /**
     * Stub Shared Signals transmitter. The demo receiver sends no Authorization
     * on this HTTP transmitter (its client key is offered only as TLS).
     */
    private static final class Transmitter {
        final String origin;
        private final HttpServer server;
        private final ExecutorService pool;
        private final RSAPrivateKey setKey;
        private final Map<String, Object> setJwk;
        private final Map<String, String> sets = new ConcurrentHashMap<>();
        private final List<String> order = new CopyOnWriteArrayList<>();

        private Transmitter(String origin, HttpServer server, ExecutorService pool, RSAPrivateKey setKey, Map<String, Object> setJwk) {
            this.origin = origin;
            this.server = server;
            this.pool = pool;
            this.setKey = setKey;
            this.setJwk = setJwk;
        }

        static Transmitter start() throws Exception {
            KeyPair set = rsa();
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ExecutorService pool = daemon("saml-demo-flow-tx");
            server.setExecutor(pool);
            Transmitter transmitter = new Transmitter("http://127.0.0.1:" + server.getAddress().getPort(), server, pool,
                    (RSAPrivateKey) set.getPrivate(), jwk((RSAPublicKey) set.getPublic(), "k1"));
            server.createContext("/", transmitter::handle);
            server.start();
            return transmitter;
        }

        void close() {
            server.stop(0);
            pool.shutdownNow();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try {
                String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String path = exchange.getRequestURI().getPath();
                String method = exchange.getRequestMethod();
                if ("GET".equals(method) && "/.well-known/ssf-configuration".equals(path)) {
                    Map<String, Object> doc = new LinkedHashMap<>();
                    doc.put("issuer", origin);
                    doc.put("jwks_uri", origin + "/jwks");
                    doc.put("configuration_endpoint", origin + "/ssf/stream");
                    doc.put("verification_endpoint", origin + "/ssf/verify");
                    doc.put("delivery_methods_supported", List.of("urn:ietf:rfc:8936"));
                    json(exchange, 200, doc);
                    return;
                }
                if ("GET".equals(method) && "/jwks".equals(path)) {
                    json(exchange, 200, Map.of("keys", List.of(setJwk)));
                    return;
                }
                if ("/ssf/stream".equals(path) && "GET".equals(method)) {
                    json(exchange, 200, List.of());
                    return;
                }
                if ("/ssf/stream".equals(path) && ("POST".equals(method) || "PATCH".equals(method))) {
                    Object parsed = text.isBlank() ? null : Json.parse(text);
                    Map<String, Object> doc = parsed instanceof Map<?, ?> map ? cast(map) : null;
                    Object requested = doc == null ? null : doc.get("events_requested");
                    json(exchange, "POST".equals(method) ? 201 : 200, stream(requested));
                    return;
                }
                if ("/ssf/verify".equals(path) && "POST".equals(method)) {
                    enqueue(text);
                    exchange.sendResponseHeaders(204, -1);
                    return;
                }
                if (path.startsWith("/ssf/poll/") && "POST".equals(method)) {
                    json(exchange, 200, poll(text));
                    return;
                }
                json(exchange, 404, Map.of("error", "not_found"));
            } catch (Exception err) {
                if (exchange.getResponseCode() < 0) json(exchange, 500, Map.of("error", "server_error"));
            } finally {
                exchange.close();
            }
        }

        private Map<String, Object> stream(Object requested) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("stream_id", "ssf-demo");
            out.put("iss", origin);
            out.put("aud", StubIdp.SP_ENTITY);
            out.put("delivery", Map.of("method", "urn:ietf:rfc:8936", "endpoint_url", origin + "/ssf/poll/ssf-demo"));
            out.put("events_requested", requested == null ? List.of() : requested);
            out.put("events_delivered", requested == null ? List.of() : requested);
            return out;
        }

        private void enqueue(String text) throws Exception {
            Object parsed = text.isBlank() ? null : Json.parse(text);
            Map<String, Object> doc = parsed instanceof Map<?, ?> map ? cast(map) : null;
            String state = doc == null || doc.get("state") == null ? "" : String.valueOf(doc.get("state"));
            byte[] raw = new byte[16];
            new SecureRandom().nextBytes(raw);
            StringBuilder jti = new StringBuilder();
            for (byte one : raw) jti.append(String.format("%02x", one));
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("iss", origin);
            payload.put("aud", StubIdp.SP_ENTITY);
            payload.put("jti", jti.toString());
            payload.put("iat", System.currentTimeMillis() / 1000);
            payload.put("events", Map.of(VERIFICATION, Map.of("state", state)));
            sets.put(jti.toString(), jwt(payload));
            order.add(jti.toString());
        }

        private Map<String, Object> poll(String text) {
            Object parsed = text == null || text.isBlank() ? null : Json.parse(text);
            Map<String, Object> doc = parsed instanceof Map<?, ?> map ? cast(map) : Map.of();
            Object ack = doc.get("ack");
            if (ack instanceof List<?> ids) for (Object id : ids) sets.remove(String.valueOf(id));
            Map<String, String> ready = new LinkedHashMap<>();
            for (String jti : order) {
                String token = sets.get(jti);
                if (token != null) ready.put(jti, token);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("sets", ready);
            out.put("moreAvailable", false);
            return out;
        }

        private String jwt(Map<String, Object> payload) throws Exception {
            String header = b64(Json.stringify(Map.of("alg", "RS256", "kid", "k1", "typ", "secevent+jwt")).getBytes(StandardCharsets.UTF_8));
            String body = b64(Json.stringify(payload).getBytes(StandardCharsets.UTF_8));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(setKey);
            signature.update((header + "." + body).getBytes(StandardCharsets.US_ASCII));
            return header + "." + body + "." + b64(signature.sign());
        }
    }

    /** The local PEP's PDP: a DPoP token, the orders policy, the catalogue, the PIP, and audit. */
    private static final class Pdp {
        final String origin;
        final List<String> rejected = new CopyOnWriteArrayList<>();
        private final HttpServer server;
        private final ExecutorService pool;

        private Pdp(String origin, HttpServer server, ExecutorService pool) {
            this.origin = origin;
            this.server = server;
            this.pool = pool;
        }

        static Pdp start() throws Exception {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ExecutorService pool = daemon("saml-demo-flow-pdp");
            server.setExecutor(pool);
            Pdp pdp = new Pdp("http://127.0.0.1:" + server.getAddress().getPort(), server, pool);
            server.createContext("/", pdp::handle);
            server.start();
            return pdp;
        }

        void close() {
            server.stop(0);
            pool.shutdownNow();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try {
                String text = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String method = exchange.getRequestMethod();
                String path = exchange.getRequestURI().getPath();
                if ("POST".equals(method) && "/oauth2/token".equals(path)) {
                    json(exchange, 200, Map.of("access_token", "tok-xacml:pep", "token_type", "DPoP", "expires_in", 300));
                    return;
                }
                String authorization = exchange.getRequestHeaders().getFirst("Authorization");
                String proof = exchange.getRequestHeaders().getFirst("DPoP");
                if (authorization == null || !authorization.startsWith("DPoP ") || proof == null || proof.isEmpty()) {
                    rejected.add(method + " " + path + " " + new ArrayList<>(exchange.getRequestHeaders().keySet()));
                    json(exchange, 401, Map.of("error", "invalid_token"));
                    return;
                }
                if ("POST".equals(method) && "/xacml/pep/register".equals(path)) {
                    json(exchange, 201, Map.of("registered", true, "name", PEP, "created", true));
                    return;
                }
                if ("POST".equals(method) && "/xacml/pep/heartbeat".equals(path)) {
                    json(exchange, 200, Map.of("acknowledged", true, "name", PEP, "syncToken", "p1", "current", true));
                    return;
                }
                if ("GET".equals(method) && "/xacml/pep/policies".equals(path)) {
                    if (noneMatch(exchange, "p1")) {
                        exchange.getResponseHeaders().set("ETag", "\"p1\"");
                        exchange.sendResponseHeaders(304, -1);
                        return;
                    }
                    exchange.getResponseHeaders().set("ETag", "\"p1\"");
                    json(exchange, 200, Map.of("syncToken", "p1", "root", "orders", "policies", List.of(ordersPolicy()), "withheld", List.of(), "note", ""));
                    return;
                }
                if ("GET".equals(method) && "/xacml/pep/authzen-catalogue".equals(path)) {
                    if (noneMatch(exchange, "c1")) {
                        exchange.getResponseHeaders().set("ETag", "\"c1\"");
                        exchange.sendResponseHeaders(304, -1);
                        return;
                    }
                    exchange.getResponseHeaders().set("ETag", "\"c1\"");
                    json(exchange, 200, catalogue());
                    return;
                }
                if ("POST".equals(method) && "/xacml/pip".equals(path)) {
                    String value = text.contains(">" + ALLOWED + "<") ? "abc123" : "not-abc123";
                    byte[] body = pipAttr1(value).getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/xml");
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                    return;
                }
                if ("POST".equals(method) && "/admin-api/pep-audit".equals(path)) {
                    json(exchange, 200, Map.of("acknowledged", 1, "recorded", 1, "duplicates", 0, "ignored", 0, "recording", true));
                    return;
                }
                json(exchange, 404, Map.of("error", "not_found", "path", path));
            } catch (Exception err) {
                if (exchange.getResponseCode() < 0) json(exchange, 500, Map.of("error", "server_error"));
            } finally {
                exchange.close();
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> cast(Map<?, ?> map) {
        return (Map<String, Object>) map;
    }

    private static boolean noneMatch(HttpExchange exchange, String tag) {
        String match = exchange.getRequestHeaders().getFirst("If-None-Match");
        return match != null && match.contains(tag);
    }

    private static Map<String, Object> catalogue() {
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put("enabled", true);
        settings.put("resolveSubjectTypes", List.of("user"));
        settings.put("batchEnabled", true);
        settings.put("maxEvaluations", 100);
        settings.put("maxBodyBytes", 65536);
        settings.put("returnReasons", false);
        settings.put("obligationsProfile", false);
        settings.put("tokenExchange", false);
        settings.put("tokenExchangeDetailTypes", List.of());
        settings.put("tokenExchangeTokenTypes", List.of());
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("syncToken", "c1");
        doc.put("realm", "demo");
        doc.put("rows", List.of(Map.of("object", "subject", "property", "acr", "attributeId", "urn:example:acr")));
        doc.put("leftOut", 0);
        doc.put("settings", settings);
        doc.put("note", "");
        return doc;
    }

    private static Map<String, Object> ordersPolicy() {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("name", "orders");
        row.put("policyId", "urn:example:pepdemo-orders");
        row.put("kind", "Policy");
        row.put("version", "1.0");
        row.put("combiningAlgId", "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable");
        row.put("isRoot", true);
        row.put("description", "");
        row.put("document", ordersDocument());
        return row;
    }

    private static String ordersDocument() {
        String ns = "xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\"";
        String xs = "http://www.w3.org/2001/XMLSchema#string";
        String action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
        String resource = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
        String subject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
        String match = "urn:oasis:names:tc:xacml:1.0:function:string-equal";
        String readOrder = "<Rule RuleId=\"readOrder\" Effect=\"Permit\"><Target><AnyOf><AllOf>"
                + equals(match, xs, action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read")
                + equals(match, xs, resource, "urn:sts:xacml:authzen:resource-type", "order")
                + "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:integer-greater-than\"><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-bag-size\"><AttributeDesignator Category=\""
                + subject + "\" AttributeId=\"urn:example:acr\" DataType=\"" + xs + "\" MustBePresent=\"false\"/></Apply><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#integer\">0</AttributeValue></Apply></Condition></Rule>";
        String readAttr = "<Rule RuleId=\"readAttributeProtected\" Effect=\"Permit\"><Target><AnyOf><AllOf>"
                + equals(match, xs, action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read")
                + equals(match, xs, resource, "urn:sts:xacml:authzen:resource-type", "attribute-protected")
                + "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\"><AttributeValue DataType=\""
                + xs + "\">abc123</AttributeValue><AttributeDesignator Category=\"" + subject + "\" AttributeId=\"urn:sts:xacml:attribute:attr1\" DataType=\"" + xs + "\" MustBePresent=\"false\"/></Apply></Condition></Rule>";
        return "<Policy " + ns + " PolicyId=\"urn:example:pepdemo-orders\" Version=\"1.0\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable\"><Target/>"
                + readOrder + readAttr + "<Rule RuleId=\"otherwise\" Effect=\"Deny\"/></Policy>";
    }

    private static String equals(String match, String xs, String category, String id, String value) {
        return "<Match MatchId=\"" + match + "\"><AttributeValue DataType=\"" + xs + "\">" + value + "</AttributeValue><AttributeDesignator Category=\""
                + category + "\" AttributeId=\"" + id + "\" DataType=\"" + xs + "\" MustBePresent=\"false\"/></Match>";
    }

    private static String pipAttr1(String value) {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\"><Attribute AttributeId=\"urn:sts:xacml:attribute:attr1\" IncludeInResult=\"false\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">"
                + value + "</AttributeValue></Attribute></Attributes></PIPResponse>";
    }

    private static void json(HttpExchange exchange, int status, Object body) throws IOException {
        byte[] bytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    private static KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static Map<String, Object> jwk(RSAPublicKey publicKey, String kid) {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("n", b64(unsigned(publicKey.getModulus())));
        jwk.put("e", b64(unsigned(publicKey.getPublicExponent())));
        jwk.put("kid", kid);
        jwk.put("alg", "RS256");
        jwk.put("use", "sig");
        return jwk;
    }

    private static byte[] unsigned(BigInteger number) {
        byte[] raw = number.toByteArray();
        if (raw[0] == 0) raw = java.util.Arrays.copyOfRange(raw, 1, raw.length);
        return raw;
    }

    private static String b64(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    private static byte[] ec() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair().getPrivate().getEncoded();
    }

    private static String pemOf(byte[] der) {
        return "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(der) + "\n-----END PRIVATE KEY-----\n";
    }

    private static ExecutorService daemon(String name) {
        return Executors.newCachedThreadPool(runnable -> {
            Thread thread = new Thread(runnable, name);
            thread.setDaemon(true);
            return thread;
        });
    }
}
