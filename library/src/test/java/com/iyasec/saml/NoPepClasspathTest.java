// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import com.iyasec.saml.pep.PepSection;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * com.iyasec:iya-pep is optional. The library's classes, loaded without that
 * package as an application that never added it would load them, still link
 * and work, and a pep section is refused with a message naming how to enable
 * it (the Rust library's build without its pep feature).
 */
class NoPepClasspathTest {
    /** Classes used only once a PEP exists; they name the package's types. */
    private static final Set<String> PEP_ONLY = Set.of("com.iyasec.saml.pep.SamlPep");

    @Test
    void theLibraryWorksWithoutThePackageAndRefusesAPepSection() throws Exception {
        ClassLoader loader = new WithoutPep("com.iyasec.saml.");
        assertThrows(ClassNotFoundException.class, () -> Class.forName(PepSection.MARKER, false, loader));
        List<String> names = WithoutPep.libraryClasses(Keys.class, PEP_ONLY);
        assertTrue(names.size() > 10, "found the library's classes: " + names);
        for (String name : names) {
            Class<?> loaded = Class.forName(name, true, loader);
            assertEquals(loader, loaded.getClassLoader(), name);
        }
        // Application code compiled against the library, run in that loader.
        Object said = Class.forName("com.iyasec.saml.NoPepDriver", true, loader).getMethod("run").invoke(null);
        assertEquals(List.of(
            "available false",
            "pep null",
            "metadata names the SP true",
            "login has a URL true",
            "refused config: pep is configured, and this build has no embedded PEP: add the optional dependency "
                + "com.iyasec:iya-pep to the application (docs/remote-pep.md)"), said);
        assertTrue(PepSection.available(), "this test's own class path has the package");
    }

    static Map<String, Object> config(Object pep) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entityId", StubIdp.SP_ENTITY);
        out.put("acsUrl", StubIdp.ACS);
        out.put("privateKey", StubIdp.SP_KEY);
        out.put("certificate", StubIdp.SP_CERT);
        out.put("idpMetadata", StubIdp.idpMetadata(null));
        if (pep != null) out.put("pep", pep);
        return out;
    }
}
