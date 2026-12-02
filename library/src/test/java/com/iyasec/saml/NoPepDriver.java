// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import com.iyasec.saml.pep.PepSection;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * An application without com.iyasec:iya-pep, compiled against the library
 * as it would be. {@link NoPepClasspathTest} loads it in {@link WithoutPep}
 * and calls {@link #run}. It must name no class of the package.
 */
public final class NoPepDriver {
    private NoPepDriver() {}

    public static List<String> run() {
        List<String> out = new ArrayList<>();
        out.add("available " + PepSection.available());
        ServiceProvider plain = ServiceProvider.create(NoPepClasspathTest.config(null));
        out.add("pep " + (plain.pep() == null ? "null" : "present"));
        out.add("metadata names the SP " + plain.metadata().contains(StubIdp.SP_ENTITY));
        LoginRequest request = plain.login();
        out.add("login has a URL " + (request.url != null && request.url.startsWith("http")));
        Map<String, Object> section = new LinkedHashMap<>();
        section.put("name", "pep-demo");
        section.put("assertionKey", "/nonexistent.pem");
        try {
            ServiceProvider.create(NoPepClasspathTest.config(section));
            out.add("created");
        } catch (SamlError err) {
            out.add("refused " + err.code + ": " + err.getMessage());
        }
        return out;
    }
}
