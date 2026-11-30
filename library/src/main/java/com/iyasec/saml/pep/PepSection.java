// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.pep;

import com.iyasec.saml.SamlError;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The {@code pep} section, read without the PEP. {@code com.iyasec:iya-pep}
 * is an optional dependency, as the Rust library's {@code pep} feature: this
 * class names none of its classes, so the configuration is read, and a
 * service provider without a {@code pep} section works, when it is absent. A
 * section without it is refused here.
 */
public final class PepSection {
    /** The class whose presence means the package is installed. */
    public static final String MARKER = "com.iyasec.pep.Pep";

    private PepSection() {}

    /**
     * True when {@code com.iyasec:iya-pep} can be loaded.
     *
     * @return whether the embedded PEP is available
     */
    public static boolean available() {
        try {
            Class.forName(MARKER, false, PepSection.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException | LinkageError err) {
            return false;
        }
    }

    /**
     * The {@code pep} section with this library's defaults filled in, or null
     * when there is none. {@code pdpUrl} and {@code application} are filled
     * later, once the identity provider's entityID is known.
     *
     * @throws SamlError {@code config} when the section is not an object, or
     *         when the package is not on the classpath
     */
    public static Map<String, Object> section(Map<String, Object> config, String baseDir, String idpCaPem) {
        if (config == null || !config.containsKey("pep") || config.get("pep") == null) return null;
        if (!(config.get("pep") instanceof Map<?, ?> raw)) throw new SamlError("config", "pep must be an object");
        if (!available()) {
            throw new SamlError("config", "pep is configured, and this build has no embedded PEP: add the optional "
                + "dependency com.iyasec:iya-pep to the application (docs/remote-pep.md)");
        }
        Map<String, Object> map = new LinkedHashMap<>();
        raw.forEach((key, value) -> map.put(String.valueOf(key), value));
        if (map.get("assertionKey") instanceof String key) {
            String expanded = com.iyasec.saml.Config.expand(key);
            if (!expanded.isEmpty() && !Path.of(expanded).isAbsolute()) {
                String root = baseDir == null ? "" : baseDir;
                map.put("assertionKey", Path.of(root).resolve(expanded).normalize().toAbsolutePath().toString());
            } else {
                map.put("assertionKey", expanded);
            }
        }
        if (!map.containsKey("signals")) {
            boolean receiver = config.get("ssf") instanceof Map<?, ?> && !Boolean.FALSE.equals(config.get("signals"));
            map.put("signals", receiver);
        }
        if (!map.containsKey("tlsCa") && idpCaPem != null && !idpCaPem.isEmpty()) {
            map.put("tlsCa", idpCaPem);
        }
        return map;
    }
}
