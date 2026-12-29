// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.saml.crypto.Base64Url;
import com.iyasec.saml.ssf.Jws;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * base64url segments are decoded strictly: a segment or JWK member whose last character
 * differs from the canonical one only in its unused low bits (so a lenient decoder reads the
 * same octets) is refused, for algorithms on Nimbus and on this library's own code alike.
 */
class StrictBase64UrlTest {
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    private static final List<String> ALGS = List.of("RS256", "PS256", "ES256", "ES256K", "EdDSA-ed25519", "ML-DSA-44", "SLH-DSA-SHA2-128s", "ML-DSA-44-ES256-draft07", "ML-DSA-65-ES256-draft07");

    /** The same octets under a lenient decoder, with the last character's lowest (unused) bit set. */
    static String nonCanonical(String segment) {
        if (segment.length() % 4 == 0) return null;
        char last = segment.charAt(segment.length() - 1);
        String changed = segment.substring(0, segment.length() - 1) + ALPHABET.charAt(ALPHABET.indexOf(last) ^ 1);
        assertArrayEquals(Base64.getUrlDecoder().decode(segment), Base64.getUrlDecoder().decode(changed));
        return changed;
    }

    @Test
    void theHelperRefusesNonCanonicalText() {
        assertArrayEquals(new byte[] {(byte) 0xff}, Base64Url.decode("_w"));
        assertThrows(IllegalArgumentException.class, () -> Base64Url.decode("_x"));
        assertThrows(IllegalArgumentException.class, () -> Base64Url.decode("_w=="));
        assertThrows(IllegalArgumentException.class, () -> Base64Url.decode("_w+"));
        assertThrows(IllegalArgumentException.class, () -> Base64Url.decode("A"));
    }

    /**
     * The signature segment is the case that matters: a header or payload change also changes
     * the signing input, so even a lenient decoder fails it, but a signature whose last
     * character differs only in its unused bits decodes to the same signature. The header and
     * payload are still checked to be refused by the strict decoder itself.
     */
    @Test
    void aNonCanonicalLastCharacterIsRefusedInEverySegment() {
        int signatures = 0;
        int expected = 0;
        for (String alg : ALGS) {
            Map<String, Object> vector = SignatureVectorsTest.load("jws/" + alg + ".json");
            String token = String.valueOf(vector.get("token"));
            List<Map<String, Object>> keys = SignatureVectorsTest.keys(vector);
            Jws.verifyCompact(token, keys);
            String[] parts = token.split("\\.", -1);
            if (parts[2].length() % 4 != 0) expected++;
            for (int index = 0; index < 3; index++) {
                String changed = nonCanonical(parts[index]);
                if (changed == null) continue;
                String[] copy = parts.clone();
                copy[index] = changed;
                String altered = String.join(".", copy);
                SamlError err = assertThrows(SamlError.class, () -> Jws.verifyCompact(altered, keys), alg + " segment " + index);
                assertEquals("signature", err.code);
                String segment = index == 0 ? "header" : index == 1 ? "payload" : "signature";
                assertEquals("the SET's " + segment + " is not base64url", err.getMessage(), alg + " segment " + index);
                if (index == 2) signatures++;
            }
        }
        assertEquals(expected, signatures, "every signature segment with unused bits was tried");
        // RSA signatures here are a multiple of three octets, so they have no unused bits to alter.
        assertTrue(signatures >= 7, "signature segments tried, standard and iya rows alike: " + signatures);
    }

    @Test
    void aNonCanonicalLastCharacterInAKeyMemberIsRefused() {
        int refused = 0;
        for (String alg : ALGS) {
            Map<String, Object> vector = SignatureVectorsTest.load("jws/" + alg + ".json");
            String token = String.valueOf(vector.get("token"));
            for (String member : List.of("n", "e", "x", "y", "pub")) {
                List<Map<String, Object>> keys = new ArrayList<>();
                boolean changedOne = false;
                for (Map<String, Object> key : SignatureVectorsTest.keys(vector)) {
                    Map<String, Object> copy = new LinkedHashMap<>(key);
                    String changed = copy.get(member) instanceof String text ? nonCanonical(text) : null;
                    if (changed != null) {
                        copy.put(member, changed);
                        changedOne = true;
                    }
                    keys.add(copy);
                }
                if (!changedOne) continue;
                SamlError err = assertThrows(SamlError.class, () -> Jws.verifyCompact(token, keys), alg + " " + member);
                assertEquals("the SET's signature does not verify against the transmitter's keys", err.getMessage(), alg + " " + member);
                refused++;
            }
        }
        // Standard (ES256, ES256K) and iya (EdDSA, ML-DSA, SLH-DSA, a composite) rows alike.
        assertTrue(refused >= 8, "key members tried: " + refused);
    }
}
