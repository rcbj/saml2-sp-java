// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.demo;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iyasec.pep.Access;
import com.iyasec.pep.Decision;
import com.iyasec.saml.SamlLogin;
import com.iyasec.saml.StubIdp;
import com.iyasec.saml.ssf.MemorySessionIndex;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * The demo's two PEP-protected pages, decided by a local PEP holding the
 * XACML iya-sts stores for the install script's orders policy.
 */
class ProtectedPagesTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String ATTR1 = "urn:sts:xacml:attribute:attr1";
    private static final Pattern SUBJECT = Pattern.compile("subject-id\"[^>]*>\\s*<AttributeValue[^>]*>([^<]*)<");
    private static final Pattern DESIGNATOR = Pattern.compile("<AttributeDesignator[^>]*AttributeId=\"([^\"]*)\"");
    private static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    @Test
    void anAllowedUserReadsBothProtectedPages() throws Exception {
        try (Harness harness = Harness.start(true)) {
            SamlLogin alice = person("alice", true);
            String page = harness.check("GET", "/attribute-protected", alice, readAttribute(), 200);
            assertTrue(page.contains("<title>Attribute-protected</title>") && page.contains("<h1>Allowed</h1>")
                && page.contains("The PEP permitted it: your <code>attr1</code> is <code>abc123</code>."), page);
            String order = harness.check("GET", "/orders/42", alice, readOrder(), 200);
            assertTrue(order.contains("<h1>Order 42</h1>") && order.contains("The PEP permitted <code>read</code>."), order);
            assertTrue(harness.pip.stream().anyMatch(row -> "alice".equals(row.user) && row.ids.contains(ATTR1)),
                "attr1 came from the PIP, for alice: " + harness.pip);
            Answer home = harness.call("GET", "/u/acct-alice/", alice);
            assertEquals(200, home.status);
            assertTrue(home.body.contains("class=\"site-nav\"") && home.body.contains("href=\"/attribute-protected\"") && home.body.contains("href=\"/orders/42\""), home.body);
            assertTrue(home.body.contains("acct-menu") && home.body.contains("title=\"alice\">alice</span>"), home.body);
            assertTrue(home.body.contains("<h1>Signed in as alice</h1>") && home.body.contains("href=\"/login?force=1\""), home.body);
            assertTrue(home.body.contains("<form method=\"post\" action=\"/logout\">"), home.body);
            assertTrue(home.body.contains("role=\"tablist\""), home.body);
            assertTrue(home.body.contains(">Identity</a>") && home.body.contains("CAEP &amp; RISC events") && home.body.contains(">Policy enforcement</a>"), home.body);
        }
    }

    @Test
    void aDeniedUserIs403OnAttributeProtectedAndCanStillReadAnOrder() throws Exception {
        try (Harness harness = Harness.start(true)) {
            for (String user : List.of("bob", "carol")) {
                SamlLogin login = person(user, true);
                String page = harness.check("GET", "/attribute-protected", login, readAttribute(), 403);
                assertTrue(page.contains("<title>Forbidden</title>") && page.contains("<h1>Not allowed</h1>") && page.contains("The PEP denied it"), user + ": " + page);
                assertFalse(page.contains("<h1>Allowed</h1>"));
                String order = harness.check("GET", "/orders/42", login, readOrder(), 200);
                assertTrue(order.contains("<h1>Order 42</h1>"), user + ": " + order);
            }
        }
    }

    @Test
    void writingAnOrderIs403EvenForTheAllowedUser() throws Exception {
        try (Harness harness = Harness.start(true)) {
            SamlLogin alice = person("alice", true);
            String page = harness.check("POST", "/orders/42", alice, writeOrder(), 403);
            assertTrue(page.contains("<title>Forbidden</title>") && page.contains("The PEP denied <code>write</code> on order 42"), page);
            harness.check("DELETE", "/orders/42", alice, writeOrder(), 403);
        }
    }

    @Test
    void aSignInWithoutAnAuthnContextClassRefCannotReadAnOrder() throws Exception {
        try (Harness harness = Harness.start(true)) {
            SamlLogin alice = person("alice", false);
            String order = harness.check("GET", "/orders/42", alice, readOrder(), 403);
            assertTrue(order.contains("The PEP denied <code>read</code> on order 42"), order);
            harness.check("GET", "/attribute-protected", alice, readAttribute(), 200);
        }
    }

    @Test
    void signedOutIs401OnBothProtectedPages() throws Exception {
        try (Harness harness = Harness.start(true)) {
            for (String method : List.of("GET", "POST")) {
                for (String path : method.equals("POST") ? List.of("/orders/42") : List.of("/attribute-protected", "/orders/42")) {
                    Answer bare = harness.call(method, path, null);
                    assertEquals(401, bare.status, method + " " + path + ": " + bare.body);
                    assertTrue(bare.body.contains("<h1>Sign in first</h1>") && bare.body.contains("href=\"/login\""), bare.body);
                    assertFalse(bare.body.contains("acct-menu"), bare.body);
                    Answer unknown = harness.exchange(method, path, "no-such-session");
                    assertEquals(401, unknown.status, method + " " + path);
                }
            }
            SamlLogin alice = person("alice", true);
            String set = harness.sessionFor(alice);
            assertEquals(200, harness.exchange("GET", "/attribute-protected", set).status);
            Answer goodbye = harness.exchange("POST", "/logout", set);
            assertEquals(303, goodbye.status);
            // The same cookie now names a set the sign-out removed. Do not plant the session again.
            assertEquals(401, harness.exchange("GET", "/attribute-protected", set).status);
            assertEquals(401, harness.exchange("GET", "/orders/42", set).status);
            Answer anonymous = harness.call("GET", "/", null);
            assertEquals(200, anonymous.status);
            assertTrue(anonymous.body.contains("Sign in with SAML 2.0") && anonymous.body.contains("href=\"/login\""), anonymous.body);
            assertFalse(anonymous.body.contains("site-nav") || anonymous.body.contains("acct-menu"), anonymous.body);
        }
    }

    @Test
    void aPepThatCannotDecideIs403OnBothPages() throws Exception {
        try (Harness harness = Harness.start(false)) {
            SamlLogin alice = person("alice", true);
            for (var pair : List.of(Map.entry("/attribute-protected", readAttribute()), Map.entry("/orders/42", readOrder()))) {
                String page = harness.check("GET", pair.getKey(), alice, pair.getValue(), 403);
                assertTrue(page.contains("<h1>No decision</h1>") && page.contains("The PEP could not decide"), pair.getKey() + ": " + page);
            }
        }
    }

    @Test
    void thePolicyDocumentIsTheInstallScriptsPolicy() throws Exception {
        String script = Files.readString(Path.of("scripts", "configure_iya_sts.py"));
        String orders = Files.readString(Path.of("library", "src", "test", "resources", "authzen", "demo-orders.xml"));
        for (var pair : List.of(
            Map.entry("ACR_ATTRIBUTE", "urn:example:acr"),
            Map.entry("TEST_ATTRIBUTE_VALUE", "abc123"),
            Map.entry("ATTRIBUTE_PROTECTED", "attribute-protected"))) {
            assertTrue(script.contains(pair.getKey() + " = \"" + pair.getValue() + "\""), pair.getKey());
            assertTrue(orders.contains(">" + pair.getValue() + "<") || orders.contains("\"" + pair.getValue() + "\""), pair.getValue());
        }
        assertTrue(script.contains("OWN_POLICY_IDS = (\"urn:saml-sp-demo:samlspdemo:orders\",)"));
        assertTrue(orders.contains("PolicyId=\"urn:saml-sp-demo:samlspdemo:orders\""));
        assertTrue(orders.contains(ATTR1) && orders.contains("string-bag-size"));
    }

    private static Access readOrder() { return Access.of("read", "order", "42"); }
    private static Access writeOrder() { return Access.of("write", "order", "42"); }
    private static Access readAttribute() { return Access.of("read", "attribute-protected", "attr1"); }

    private static SamlLogin person(String user, boolean withAcr) {
        SamlLogin login = new SamlLogin();
        login.nameId = "_transient-" + user;
        login.nameIdFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
        login.sessionIndex = "idp-" + user;
        login.authnInstant = Instant.parse("2026-01-01T00:00:00Z");
        login.authnContextClassRef = withAcr ? "urn:example:acr" : "";
        login.issuer = StubIdp.IDP_ENTITY;
        login.attributes = new LinkedHashMap<>();
        login.attributes.put("uid", List.of(user));
        login.attributes.put("mail", List.of(user + "@example.com"));
        login.attributes.put("displayName", List.of("<" + user + "> person"));
        assertFalse(login.attributes.keySet().stream().anyMatch(name -> name.contains("attr1")));
        return login;
    }

    private static String attr1Of(String user) {
        if ("alice".equals(user)) return "abc123";
        if ("bob".equals(user)) return "not-abc123";
        return null;
    }

    private record PipQuery(String user, List<String> ids) {}

    private record Answer(int status, String body) {}

    private static final class Harness implements AutoCloseable {
        final HttpServer stub;
        final ExecutorService stubThreads;
        final HttpServer demo;
        final Demo.App app;
        final Path config;
        final Path key;
        final List<PipQuery> pip;

        Harness(HttpServer stub, ExecutorService stubThreads, HttpServer demo, Demo.App app, Path config, Path key, List<PipQuery> pip) {
            this.stub = stub;
            this.stubThreads = stubThreads;
            this.demo = demo;
            this.app = app;
            this.config = config;
            this.key = key;
            this.pip = pip;
        }

        static Harness start(boolean policiesUp) throws Exception {
            HttpServer stub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ExecutorService threads = Executors.newCachedThreadPool(runnable -> {
                Thread thread = new Thread(runnable, "saml-demo-pdp");
                thread.setDaemon(true);
                return thread;
            });
            List<PipQuery> pip = new CopyOnWriteArrayList<>();
            String orders = Files.readString(Path.of("library", "src", "test", "resources", "authzen", "demo-orders.xml"));
            stub.createContext("/", exchange -> answer(exchange, policiesUp, orders, pip));
            stub.setExecutor(threads);
            stub.start();
            int port = stub.getAddress().getPort();
            Path dir = Files.createTempDirectory("saml-demo-pages-");
            Path key = ecKey(dir);
            Map<String, Object> file = new LinkedHashMap<>();
            file.put("entityId", StubIdp.SP_ENTITY);
            file.put("acsUrl", StubIdp.ACS);
            file.put("privateKey", StubIdp.SP_KEY);
            file.put("certificate", StubIdp.SP_CERT);
            file.put("idpMetadata", StubIdp.idpMetadata(null));
            file.put("signals", false);
            Map<String, Object> pep = new LinkedHashMap<>();
            pep.put("name", "pep-saml-demo");
            pep.put("mode", "local");
            pep.put("assertionKey", key.toString());
            pep.put("pdpUrl", "http://127.0.0.1:" + port + "/realm/demo");
            pep.put("heartbeatIntervalMs", 60000);
            pep.put("pollIntervalMs", 60000);
            pep.put("decisionRecords", false);
            file.put("pep", pep);
            Path config = dir.resolve("saml.json");
            Files.writeString(config, JSON.writerWithDefaultPrettyPrinter().writeValueAsString(file));
            Demo.App app = new Demo.App(new Demo.Options(0, null, false, config.toAbsolutePath()));
            HttpServer demo = app.listen();
            // The stub appends to this same list. The assertions read it.
            Harness harness = new Harness(stub, threads, demo, app, config, key, pip);
            if (policiesUp) {
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
                while (!app.serviceProvider().pep().status().holdsPolicy) {
                    assertTrue(System.nanoTime() < deadline, "the local PEP never held the demo's policy: " + app.serviceProvider().pep().status().lastError);
                    Thread.sleep(50);
                }
            } else {
                app.serviceProvider();
            }
            return harness;
        }

        String check(String method, String path, SamlLogin login, Access access, int want) throws Exception {
            Answer answer = call(method, path, login);
            Decision decided = app.serviceProvider().decide(login, access);
            assertEquals(decided.httpStatus(), answer.status, method + " " + path + ": the page's status is the decision's httpStatus()");
            assertEquals(want, answer.status, method + " " + path + " for " + Demo.displayName(login) + ": " + answer.body);
            assertTrue(answer.body.contains("class=\"site-nav\"") && answer.body.contains("acct-menu"), "a signed-in page, with the top bar: " + answer.body);
            return answer.body;
        }

        Answer call(String method, String path, SamlLogin login) throws Exception {
            String set = login == null ? null : sessionFor(login);
            return exchange(method, path, set);
        }

        Answer exchange(String method, String path, String setId) throws Exception {
            int port = demo.getAddress().getPort();
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
            if ("POST".equals(method) || "DELETE".equals(method)) builder.method(method, HttpRequest.BodyPublishers.noBody());
            else builder.GET();
            if (setId != null) builder.header("cookie", "saml2_sp_java_aset=" + setId);
            HttpResponse<String> response = HTTP.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            return new Answer(response.statusCode(), response.body());
        }

        String sessionFor(SamlLogin login) {
            String user = login.username();
            String sid = "sid-" + user;
            if (app.sessions.containsKey(sid)) {
                for (var entry : app.accountSets.entrySet()) {
                    if (entry.getValue().contains(sid)) return entry.getKey();
                }
            }
            String setId = "set-" + user;
            long until = System.currentTimeMillis() + 3_600_000L;
            synchronized (app.state) {
                app.sessions.put(sid, new Demo.Session(login, "acct-" + user, until, setId));
                app.accountSets.put(setId, new ArrayList<>(List.of(sid)));
            }
            app.tracked.add(MemorySessionIndex.trackedFrom(sid, login, null, Instant.ofEpochMilli(until)));
            return setId;
        }

        @Override
        public void close() {
            if (app.provider != null && app.provider.pep() != null) {
                try {
                    app.provider.pep().stop();
                } catch (RuntimeException ignored) {
                    // Still close the servers.
                }
            }
            if (demo != null) demo.stop(0);
            if (stub != null) stub.stop(0);
            if (stubThreads != null) stubThreads.shutdownNow();
            try {
                if (key != null) Files.deleteIfExists(key);
                if (config != null) {
                    Files.deleteIfExists(config);
                    Files.deleteIfExists(config.getParent());
                }
            } catch (Exception ignored) {
                // A temporary directory the suite can leave behind.
            }
        }
    }

    private static void answer(HttpExchange exchange, boolean policiesUp, String orders, List<PipQuery> pip) {
        try {
            byte[] raw = exchange.getRequestBody().readAllBytes();
            String path = exchange.getRequestURI().getPath();
            String prefix = "/realm/demo";
            if (path != null && path.startsWith(prefix)) path = path.substring(prefix.length());
            if (path == null || path.isEmpty()) path = "/";
            String authorization = exchange.getRequestHeaders().getFirst("Authorization");
            if (!"/oauth2/token".equals(path) && (authorization == null || !authorization.startsWith("DPoP "))) {
                send(exchange, 401, "application/json", "{\"error\":\"invalid_token\"}");
                return;
            }
            if ("/oauth2/token".equals(path)) {
                send(exchange, 200, "application/json", "{\"access_token\":\"demo-pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
            } else if ("/xacml/pep/register".equals(path)) {
                send(exchange, 201, "application/json", "{\"registered\":true,\"identity\":\"uid=pep-saml-demo,ou=users,dc=demo\"}");
            } else if ("/xacml/pep/heartbeat".equals(path)) {
                send(exchange, 200, "application/json", "{\"acknowledged\":true,\"current\":true}");
            } else if ("/xacml/pep/authzen-catalogue".equals(path)) {
                String catalogue = "{\"syncToken\":\"c1\",\"realm\":\"demo\",\"rows\":[{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"}],"
                    + "\"fgaApplications\":[\"" + StubIdp.SP_ENTITY + "\"],\"settings\":{\"obligationsProfile\":false}}";
                send(exchange, 200, "application/json", catalogue);
            } else if ("/xacml/pep/policies".equals(path)) {
                if (!policiesUp) {
                    send(exchange, 503, "application/json", "{\"error\":\"server_error\",\"error_description\":\"not now\"}");
                    return;
                }
                var body = JSON.createObjectNode();
                body.put("syncToken", "p1");
                body.put("scope", "bound-application");
                body.put("source", "application");
                var policies = body.putArray("policies");
                var row = policies.addObject();
                row.put("name", "saml2-sp demo");
                row.put("policyId", "urn:saml-sp-demo:samlspdemo:orders");
                row.put("kind", "Policy");
                row.put("version", "1.0");
                row.put("isRoot", true);
                row.put("description", "");
                row.put("document", orders);
                body.putArray("withheld");
                body.put("note", "");
                send(exchange, 200, "application/json", JSON.writeValueAsString(body));
            } else if ("/xacml/pip".equals(path)) {
                String query = new String(raw, StandardCharsets.UTF_8);
                Matcher subject = SUBJECT.matcher(query);
                String user = subject.find() ? subject.group(1) : "";
                List<String> ids = new ArrayList<>();
                Matcher designators = DESIGNATOR.matcher(query);
                StringBuilder out = new StringBuilder("<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\">");
                while (designators.find()) {
                    ids.add(designators.group(1));
                    if (!ATTR1.equals(designators.group(1))) continue;
                    String value = attr1Of(user);
                    if (value == null) continue;
                    out.append("<Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\"><Attribute AttributeId=\"")
                        .append(ATTR1)
                        .append("\" IncludeInResult=\"false\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">")
                        .append(value)
                        .append("</AttributeValue></Attribute></Attributes>");
                }
                pip.add(new PipQuery(user, ids));
                out.append("</PIPResponse>");
                send(exchange, 200, "application/xml", out.toString());
            } else if ("/admin-api/pep-audit".equals(path)) {
                send(exchange, 200, "application/json", "{\"acknowledged\":0}");
            } else {
                send(exchange, 404, "application/json", "{\"error\":\"not_found\"}");
            }
        } catch (Exception err) {
            try {
                byte[] body = String.valueOf(err).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(500, body.length);
                exchange.getResponseBody().write(body);
            } catch (Exception ignored) {
                // The exchange is already gone.
            }
        } finally {
            exchange.close();
        }
    }

    private static void send(HttpExchange exchange, int status, String type, String body) throws java.io.IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", type);
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    private static Path ecKey(Path dir) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        byte[] encoded = generator.generateKeyPair().getPrivate().getEncoded();
        String pem = "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(encoded) + "\n-----END PRIVATE KEY-----\n";
        Path path = dir.resolve("pep-key.pem");
        Files.writeString(path, pem);
        return path.toAbsolutePath();
    }
}
