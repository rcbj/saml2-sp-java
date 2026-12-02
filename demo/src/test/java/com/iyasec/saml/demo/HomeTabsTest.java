// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.demo;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.saml.SamlLogin;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The signed-in home's three tabs, without starting a service provider or a PEP. */
class HomeTabsTest {
    @Test
    void signedInHomeHasIdentityEventsAndPolicyTabs() throws Exception {
        Path config = Files.createTempFile("saml-tabs-", ".json");
        try {
            Files.writeString(config, "{}");
            Demo.App app = new Demo.App(new Demo.Options(0, null, false, config.toAbsolutePath()));
            SamlLogin login = new SamlLogin();
            login.nameId = "ada";
            login.issuer = "https://idp.example";
            login.attributes.put("username", List.of("ada"));
            Demo.Session session = new Demo.Session(login, "acctada1", System.currentTimeMillis() + 60_000, "set");
            List<Demo.Held> accounts = List.of(new Demo.Held("sid", session));

            String home = app.home(session, null, null, "identity", null, accounts, null);
            assertTabs(home, "identity");
            assertTrue(home.contains("<h1>Signed in as ada</h1>"), home);
            assertTrue(home.contains("href=\"/attribute-protected\"") && home.contains("href=\"/orders/42\""), home);
            assertTrue(home.contains("data-tab=\"identity\""), home);
            assertTrue(home.contains(">NameID</th>"), home);

            Map<String, Object> signal = new LinkedHashMap<>();
            signal.put("id", 1);
            signal.put("family", "CAEP");
            signal.put("type", "https://schemas.openid.net/secevent/caep/event-type/session-revoked");
            signal.put("at", "2026-01-01T00:00:00Z");
            signal.put("jti", "jti-1");
            signal.put("about", "person");
            session.signals.add(signal);
            String events = app.home(session, null, null, "events",
                    "A verification event was requested; it appears below when the transmitter sends it.", accounts, null);
            assertTabs(events, "events");
            assertTrue(events.contains("data-tab=\"events\""), events);
            assertTrue(events.contains("action=\"/u/acctada1/signals/verify\""), events);
            assertTrue(events.contains(">Request verification event</button>"), events);
            assertTrue(events.contains("class=\"log-item\""), events);
            assertTrue(events.contains("A verification event was requested; it appears below when the transmitter sends it."), events);
            assertFalse(events.contains("verification event requested"), events);

            String pep = app.home(session, null, null, "pep", null, accounts, null);
            assertTabs(pep, "pep");
            assertTrue(pep.contains("data-tab=\"pep\""), pep);
            assertTrue(pep.contains("<h2>Policy enforcement</h2>"), pep);
            assertTrue(pep.contains("No policy enforcement point is configured."), pep);

            String rows = Demo.App.pepRows(Map.of("name", "demo", "decisions", 4, "allowed", 3, "refused", 1));
            assertTrue(rows.contains("id=\"pep-decisions\""), rows);
            assertTrue(rows.contains("id=\"pep-cached-policy\""), rows);
            assertTrue(rows.contains("id=\"pep-the-pep\""), rows);
            assertTrue(rows.contains("id=\"pep-control-plane\""), rows);
            assertTrue(rows.contains("<th>Decisions</th><td>4</td>"), rows);
            assertTrue(rows.contains("<th>Allowed</th><td>3</td>"), rows);
            assertTrue(rows.contains("<th>Denied</th><td>1</td>"), rows);
        } finally {
            Files.deleteIfExists(config);
        }
    }

    private static void assertTabs(String page, String active) {
        assertTrue(page.contains("role=\"tablist\""), page);
        assertTrue(page.contains(">Identity</a>"), page);
        assertTrue(page.contains("CAEP &amp; RISC events"), page);
        assertTrue(page.contains(">Policy enforcement</a>"), page);
        assertTrue(page.contains("href=\"/u/acctada1/?tab=identity\""), page);
        assertTrue(page.contains("href=\"/u/acctada1/?tab=events\""), page);
        assertTrue(page.contains("href=\"/u/acctada1/?tab=pep\""), page);
        assertTrue(page.contains("href=\"/u/acctada1/?tab=" + active + "\" aria-selected=\"true\""), page);
        assertTrue(page.contains("id=\"signal-count\">"), page);
    }
}
