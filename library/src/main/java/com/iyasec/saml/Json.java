// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.text.ParseException;
import java.util.LinkedHashMap;
import java.util.Map;

/** JSON objects and arrays through the parser Nimbus already ships. */
public final class Json {
    private Json() {}

    /** The deepest nesting of objects and arrays accepted. */
    public static final int MAX_DEPTH = 64;

    public static Object parse(String text) {
        String trimmed = text == null ? "" : text.strip();
        checkDepth(trimmed);
        try {
            if (trimmed.startsWith("[")) return JSONObjectUtils.parse("{\"v\":" + trimmed + "}").get("v");
            if (trimmed.startsWith("{")) return new LinkedHashMap<>(JSONObjectUtils.parse(trimmed));
        } catch (ParseException err) {
            Caught.error(err);
            throw new IllegalArgumentException(err);
        }
        throw new IllegalArgumentException("not JSON");
    }

    public static String stringify(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> typed = new LinkedHashMap<>();
            map.forEach((key, item) -> typed.put(String.valueOf(key), item));
            return JSONObjectUtils.toJSONString(typed);
        }
        Map<String, Object> wrapped = new LinkedHashMap<>();
        wrapped.put("v", value);
        String json = JSONObjectUtils.toJSONString(wrapped);
        return json.substring(json.indexOf(':') + 1, json.length() - 1);
    }

    /**
     * Refuses text nested deeper than {@link #MAX_DEPTH}, before any parser sees it. The scan
     * is a loop, never a recursion, so no input can exhaust the stack here, and the parser is
     * never handed one that could exhaust it there.
     */
    static void checkDepth(String text) {
        int depth = 0;
        boolean inString = false;
        for (int index = 0; index < text.length(); index++) {
            char c = text.charAt(index);
            if (inString) {
                if (c == '\\') index++;
                else if (c == '"') inString = false;
            } else if (c == '"') {
                inString = true;
            } else if (c == '{' || c == '[') {
                if (++depth > MAX_DEPTH) throw new IllegalArgumentException("JSON nested deeper than " + MAX_DEPTH);
            } else if (c == '}' || c == ']') {
                depth--;
            }
        }
    }
}
