// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.saml.crypto.IyaJoseProvider;
import com.iyasec.saml.crypto.NimbusJoseProvider;
import com.iyasec.saml.ssf.Jws;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.util.Base64URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Every verifier the library hands out is bound to one algorithm and a key that fits it, and
 * the Security Event Token header is checked member by member.
 */
class JwsVerifierPolicyTest {
    private static final Base64.Encoder B64U = Base64.getUrlEncoder().withoutPadding();

    private static KeyPair rsa2048() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static Map<String, Object> jwk(KeyPair pair, String kid) {
        RSAPublicKey key = (RSAPublicKey) pair.getPublic();
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("kid", kid);
        jwk.put("n", B64U.encodeToString(unsigned(key.getModulus().toByteArray())));
        jwk.put("e", B64U.encodeToString(unsigned(key.getPublicExponent().toByteArray())));
        return jwk;
    }

    private static byte[] unsigned(byte[] value) {
        return value.length > 1 && value[0] == 0 ? java.util.Arrays.copyOfRange(value, 1, value.length) : value;
    }

    private static String token(KeyPair pair, String headerJson) throws Exception {
        String input = B64U.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8)) + "."
            + B64U.encodeToString("{\"iss\":\"https://transmitter.example\",\"jti\":\"1\",\"events\":{}}".getBytes(StandardCharsets.UTF_8));
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + B64U.encodeToString(signer.sign());
    }

    private static Map<String, Object> okp() {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "OKP");
        jwk.put("crv", "Ed25519");
        jwk.put("x", B64U.encodeToString(new byte[32]));
        return jwk;
    }

    @Test
    void aVerifierNeedsAKeyThatFitsItsAlgorithm() throws Exception {
        Map<String, Object> okp = okp();
        assertNull(JwsAlgorithms.verifier(okp, "ML-DSA-44"));
        assertNull(IyaJoseProvider.INSTANCE.verifier(okp, "ML-DSA-44"));
        assertNull(NimbusJoseProvider.INSTANCE.verifier(okp, "RS256"));
        assertNotNull(IyaJoseProvider.INSTANCE.verifier(okp, "EdDSA"));
        Map<String, Object> rsa = jwk(rsa2048(), "k");
        assertNull(IyaJoseProvider.INSTANCE.verifier(rsa, "EdDSA"));
        assertNull(NimbusJoseProvider.INSTANCE.verifier(rsa, "ES256"));
        assertNull(NimbusJoseProvider.INSTANCE.verifier(rsa, "EdDSA"), "a provider imports only its own rows");
        assertNull(IyaJoseProvider.INSTANCE.verifier(okp(), "RS256"), "a provider imports only its own rows");
        assertNotNull(NimbusJoseProvider.INSTANCE.verifier(rsa, "RS256"));
    }

    @Test
    void anRsaKeyUnder2048BitsIsRefused() throws Exception {
        // A 1024-bit public key made from a modulus alone: the refusal is by size, before any signature.
        byte[] modulus = new byte[128];
        new java.security.SecureRandom().nextBytes(modulus);
        modulus[0] |= (byte) 0x80;
        modulus[127] |= 1;
        java.math.BigInteger n = new java.math.BigInteger(1, modulus);
        java.security.PublicKey small = java.security.KeyFactory.getInstance("RSA")
            .generatePublic(new java.security.spec.RSAPublicKeySpec(n, java.math.BigInteger.valueOf(65537)));
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("kid", "small");
        jwk.put("n", B64U.encodeToString(modulus));
        jwk.put("e", "AQAB");
        assertEquals(1024, n.bitLength());
        assertNull(JwsAlgorithms.verifier(jwk, "RS256"));
        assertNull(NimbusJoseProvider.INSTANCE.verifier(jwk, "RS256"));
        assertFalse(JwsAlgorithms.rsa(small, "RS256", new byte[1], new byte[128]));
    }

    @Test
    void aVerifierVerifiesOnlyItsOwnAlgorithm() throws Exception {
        KeyPair pair = rsa2048();
        JWSVerifier verifier = JwsAlgorithms.verifier(jwk(pair, "k"), "RS256");
        assertEquals(java.util.Set.of(JWSAlgorithm.RS256), verifier.supportedJWSAlgorithms());
        byte[] input = "a.b".getBytes(StandardCharsets.US_ASCII);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(input);
        Base64URL signature = Base64URL.encode(signer.sign());
        assertTrue(verifier.verify(new JWSHeader(JWSAlgorithm.RS256), input, signature));
        assertFalse(verifier.verify(new JWSHeader(JWSAlgorithm.PS256), input, signature));
        assertFalse(verifier.verify(new JWSHeader(JWSAlgorithm.RS512), input, signature));
    }

    @Test
    void theHeaderIsCheckedMemberByMember() throws Exception {
        KeyPair pair = rsa2048();
        List<Map<String, Object>> keys = List.of(jwk(pair, "k"));
        assertNotNull(Jws.verifyCompact(token(pair, "{\"alg\":\"RS256\",\"kid\":\"k\"}"), keys));
        for (String header : List.of(
                "{\"alg\":\"RS256\",\"kid\":5}",
                "{\"alg\":\"RS256\",\"kid\":\"k\",\"b64\":false,\"crit\":[\"b64\"]}",
                "{\"alg\":\"RS256\",\"kid\":\"k\",\"b64\":true}",
                "{\"alg\":\"RS256\",\"kid\":\"k\",\"jwk\":\"not a key\"}",
                "{\"alg\":\"RS256\",\"kid\":\"k\",\"x5u\":5}",
                "{\"alg\":\"RS256\",\"kid\":\"k\",\"x5c\":\"not a list\"}")) {
            String token = token(pair, header);
            SamlError refused = assertThrows(SamlError.class, () -> Jws.verifyCompact(token, keys), header);
            assertEquals("signature", refused.code, header);
        }
    }
    @Test
    void aDeeplyNestedHeaderIsRefusedWithoutExhaustingTheStack() throws Exception {
        KeyPair pair = rsa2048();
        List<Map<String, Object>> keys = List.of(jwk(pair, "k"));
        String deep = "{\"alg\":\"RS256\",\"a\":" + "[".repeat(50_000) + "]".repeat(50_000) + "}";
        SamlError refused = assertThrows(SamlError.class, () -> Jws.verifyCompact(token(pair, deep), keys));
        assertEquals("signature", refused.code);
        String unclosed = "{\"a\":" + "[".repeat(50_000);
        assertThrows(IllegalArgumentException.class, () -> Json.parse(unclosed));
        String overTheLimit = "{\"a\":" + "[".repeat(Json.MAX_DEPTH) + "]".repeat(Json.MAX_DEPTH) + "}";
        IllegalArgumentException deeper = assertThrows(IllegalArgumentException.class, () -> Json.parse(overTheLimit));
        assertEquals("JSON nested deeper than 64", deeper.getMessage());
        String atTheLimit = "{\"a\":" + "[".repeat(Json.MAX_DEPTH - 1) + "]".repeat(Json.MAX_DEPTH - 1) + "}";
        assertTrue(Json.parse(atTheLimit) instanceof Map);
        String escaped = "{\"a\":\"[[[\\\"[[[\"}";
        assertEquals("[[[\"[[[", ((Map<?, ?>) Json.parse(escaped)).get("a"));
    }
}
