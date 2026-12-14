// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import com.iyasec.saml.ssf.Jws;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The interop vectors in src/test/resources/sig-interop-vectors (signed by iya-sts) go
 * through Jws.verifyCompact, the check the Shared Signals receiver runs on every SET.
 */
class SignatureVectorsTest {
    private static final String ROOT = "/sig-interop-vectors/";

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object value) {
        if (!(value instanceof Map<?, ?> raw)) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        raw.forEach((key, item) -> out.put(String.valueOf(key), item));
        return out;
    }

    static List<?> list(Object value) {
        return value instanceof List<?> raw ? raw : null;
    }

    static Map<String, Object> load(String file) {
        try (InputStream in = SignatureVectorsTest.class.getResourceAsStream(ROOT + file)) {
            if (in == null) throw new IllegalStateException("missing fixture " + file);
            return map(Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
        } catch (java.io.IOException err) {
            throw new IllegalStateException(err);
        }
    }

    static List<Map<String, Object>> vectors(String kind) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object entry : list(load("index.json").get("vectors"))) {
            Map<String, Object> item = map(entry);
            if (!kind.equals(item.get("kind"))) continue;
            Map<String, Object> vector = load(String.valueOf(item.get("file")));
            vector.put("file", item.get("file"));
            out.add(vector);
        }
        return out;
    }

    static List<Map<String, Object>> keys(Map<String, Object> vector) {
        List<Map<String, Object>> keys = new ArrayList<>();
        for (Object key : list(map(vector.get("jwks")).get("keys"))) keys.add(map(key));
        return keys;
    }

    private static Map<String, Object> verify(String token, List<Map<String, Object>> keys) {
        return Jws.verifyCompact(token, keys).payload();
    }

    /** Runs every JWS vector and returns the algorithms whose valid vector verified. */
    private static Set<String> runVectors(List<String> failures) {
        Set<String> verified = new TreeSet<>();
        for (Map<String, Object> vector : vectors("jws")) {
            String file = String.valueOf(vector.get("file"));
            String alg = String.valueOf(vector.get("alg"));
            String token = String.valueOf(vector.get("token"));
            if ("valid".equals(vector.get("expect")) && Jws.SUPPORTED.contains(alg)) {
                try {
                    Map<String, Object> payload = verify(token, keys(vector));
                    if (!map(vector.get("payload")).get("jti").equals(payload.get("jti"))) {
                        failures.add(file + ": the payload read back is not the vector's");
                    } else {
                        verified.add(alg);
                    }
                } catch (SamlError err) {
                    failures.add(file + ": " + err.getMessage());
                }
            } else {
                // An invalid vector, or an algorithm a SET may not use (HMAC).
                try {
                    verify(token, keys(vector));
                    failures.add(file + ": accepted, expected a refusal");
                } catch (SamlError err) {
                    if (!"signature".equals(err.code)) failures.add(file + ": refused with code " + err.code);
                }
            }
        }
        return verified;
    }

    @Test
    void everyVectorGetsTheExpectedVerdict() {
        List<String> failures = new ArrayList<>();
        Set<String> verified = runVectors(failures);
        assertEquals(List.of(), failures);
        assertFalse(verified.isEmpty());
    }

    @Test
    void everyListedAlgorithmHasAPassingVector() throws Exception {
        List<String> failures = new ArrayList<>();
        Set<String> verified = runVectors(failures);
        // iya-sts never signs a JWS with the RFC 9864 name Ed25519, so its vector is made here.
        if (localEdDsa("Ed25519", "Ed25519", 32)) verified.add("Ed25519");
        for (String alg : Jws.SUPPORTED) {
            assertTrue(verified.contains(alg), alg + " is on the allow-list and no vector verifies with it");
        }
        assertEquals(List.of(), failures);
    }

    @Test
    void ed448SignAndVerifyRoundTrip() throws Exception {
        assertTrue(localEdDsa("EdDSA", "Ed448", 57));
    }

    @Test
    void compositeMessageRepresentativeMatchesTheVectors() {
        int checked = 0;
        for (Map<String, Object> vector : vectors("jws")) {
            Map<String, Object> composite = map(vector.get("composite"));
            if (composite == null || composite.get("message_representative_hex") == null) continue;
            String token = String.valueOf(vector.get("token"));
            byte[] input = token.substring(0, token.lastIndexOf('.')).getBytes(StandardCharsets.US_ASCII);
            assertEquals(String.valueOf(composite.get("message_representative_hex")).toLowerCase(),
                    HexFormat.of().formatHex(JwsAlgorithms.compositeMessage(String.valueOf(vector.get("alg")), input)),
                    String.valueOf(vector.get("file")));
            checked++;
        }
        assertTrue(checked >= 11, "composite vectors checked: " + checked);
    }

    @Test
    void edDsaFollowsTheKeysCurveAndTheCurveMustMatch() {
        Map<String, Object> ed448 = load("jws/EdDSA-ed448.json");
        String token = String.valueOf(ed448.get("token"));
        Map<String, Object> key = new LinkedHashMap<>(keys(ed448).get(0));
        assertEquals("Ed448", key.get("crv"));
        verify(token, List.of(key));
        key.put("crv", "Ed25519");
        assertEquals("signature", assertThrows(SamlError.class, () -> verify(token, List.of(key))).code);
        key.put("crv", "X448");
        assertTrue(assertThrows(SamlError.class, () -> verify(token, List.of(key))).getMessage().contains("no OKP signing key"));
    }

    @Test
    void anAkpKeyBoundToAnotherAlgorithmIsRefused() {
        Map<String, Object> vector = load("jws/ML-DSA-44.json");
        String token = String.valueOf(vector.get("token"));
        Map<String, Object> key = new LinkedHashMap<>(keys(vector).get(0));
        key.put("alg", "ML-DSA-65");
        assertTrue(assertThrows(SamlError.class, () -> verify(token, List.of(key))).getMessage().contains("no AKP signing key"));
    }

    @Test
    void anEcKeyOnAnotherCurveIsRefused() {
        Map<String, Object> vector = load("jws/ES256K.json");
        String token = String.valueOf(vector.get("token"));
        Map<String, Object> key = new LinkedHashMap<>(keys(vector).get(0));
        key.put("crv", "P-256");
        assertTrue(assertThrows(SamlError.class, () -> verify(token, List.of(key))).getMessage().contains("no EC signing key"));
    }

    @Test
    void aCompositeNeedsBothHalves() {
        for (String name : List.of("ML-DSA-44-ES256-draft07", "ML-DSA-87-Ed448-draft03")) {
            for (String half : List.of("--trad-half-corrupted", "--mldsa-half-corrupted")) {
                Map<String, Object> vector = load("jws/" + name + half + ".json");
                assertThrows(SamlError.class, () -> verify(String.valueOf(vector.get("token")), keys(vector)), name + half);
            }
        }
    }

    /** Signs a SET with a fresh JDK EdDSA key, verifies it, and refuses it with one octet changed. */
    private static boolean localEdDsa(String alg, String curve, int length) throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance(curve).generateKeyPair();
        byte[] spki = pair.getPublic().getEncoded();
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "OKP");
        jwk.put("crv", curve);
        jwk.put("x", b64.encodeToString(Arrays.copyOfRange(spki, spki.length - length, spki.length)));
        jwk.put("kid", "local-" + curve);
        String input = b64.encodeToString(("{\"alg\":\"" + alg + "\",\"kid\":\"local-" + curve + "\",\"typ\":\"secevent+jwt\"}").getBytes(StandardCharsets.UTF_8))
                + "." + b64.encodeToString("{\"jti\":\"1\"}".getBytes(StandardCharsets.UTF_8));
        Signature signer = Signature.getInstance(curve);
        signer.initSign(pair.getPrivate());
        signer.update(input.getBytes(StandardCharsets.US_ASCII));
        byte[] signature = signer.sign();
        if (!"1".equals(verify(input + "." + b64.encodeToString(signature), List.of(jwk)).get("jti"))) return false;
        signature[10] ^= 1;
        String forged = input + "." + b64.encodeToString(signature);
        assertThrows(SamlError.class, () -> verify(forged, List.of(jwk)));
        return true;
    }
}
