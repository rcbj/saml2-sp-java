// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.ssf;

import com.iyasec.saml.Caught;
import com.iyasec.saml.Json;
import com.iyasec.saml.JwsAlgorithms;
import com.iyasec.saml.SamlError;
import com.iyasec.saml.crypto.Base64Url;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSVerifier;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Verifying a Security Event Token (a compact JWS) against the transmitter's published keys.
 *
 * <p>The policy is here: the algorithm allow-list, no {@code none} and no HMAC, no {@code crit},
 * and the key chosen from the JWKS by {@code kid} and its fit, never from the token. Nimbus
 * JOSE+JWT parses the JWS and drives the verification ({@code JWSObject.verify}) with the
 * verifier {@link JwsAlgorithms#verifier} imports, whichever provider the algorithm table
 * names. Nimbus's {@code JWKSet} and key selector are not used: Nimbus 10.11 cannot parse an
 * {@code AKP} key (RFC 9964), so a JWKS holding one would be refused whole.
 */
public final class Jws {
    /** Every algorithm a Security Event Token may be signed with (JwsAlgorithms.ASYMMETRIC). */
    public static final List<String> SUPPORTED = JwsAlgorithms.ASYMMETRIC;

    /** A verified token. {@link #toString()} prints the header only: the payload names people. */
    public record Verified(Map<String, Object> header, Map<String, Object> payload) {
        @Override
        public String toString() {
            return "Verified[header=" + header + ", payload=<redacted>]";
        }
    }

    private Jws() {}

    public static Verified verifyCompact(String token, List<Map<String, Object>> keys) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) throw new SamlError("signature", "the SET is not a compact JWS");
        Map<String, Object> header = jsonObject(parts[0], "header");
        Map<String, Object> payload = jsonObject(parts[1], "payload");
        String alg = header.get("alg") == null ? "" : String.valueOf(header.get("alg"));
        String kty = JwsAlgorithms.keyType(alg);
        if (kty == null) {
            throw new SamlError("signature", "the SET is signed with " + (alg.isEmpty() ? "(no alg)" : alg)
                + ", which this receiver does not verify (" + String.join(", ", SUPPORTED) + ")");
        }
        if (header.containsKey("crit")) {
            throw new SamlError("signature", "the SET's header has a crit member this receiver does not understand");
        }
        if (header.containsKey("b64")) {
            // RFC 7797's unencoded payload is not for a SET (RFC 8417 section 2.2's compact JWS).
            throw new SamlError("signature", "the SET's header has a b64 member, which this receiver does not accept");
        }
        String kid = header.get("kid") instanceof String text ? text : null;
        List<Map<String, Object>> candidates = keys.stream().filter(key ->
            (kid == null || kid.equals(key.get("kid"))) && JwsAlgorithms.keyFits(key, alg)
                && (key.get("use") == null || "sig".equals(key.get("use")))
                && (key.get("alg") == null || alg.equals(key.get("alg")))
        ).toList();
        if (candidates.isEmpty()) {
            throw new SamlError("signature", "the transmitter publishes no " + kty + " signing key" + (kid == null ? "" : " with kid " + kid));
        }
        b64(parts[2], "signature");
        JWSObject jws;
        try {
            jws = JWSObject.parse(token);
        } catch (java.text.ParseException err) {
            Caught.error(err);
            throw new SamlError("signature", "the SET is not a compact JWS", err);
        }
        for (Map<String, Object> jwk : candidates) {
            JWSVerifier verifier = JwsAlgorithms.verifier(jwk, alg);
            if (verifier == null) continue;
            try {
                if (jws.verify(verifier)) return new Verified(header, payload);
            } catch (Exception err) {
                Caught.warn(err);
            }
        }
        throw new SamlError("signature", "the SET's signature does not verify against the transmitter's keys");
    }

    private static Map<String, Object> jsonObject(String part, String what) {
        try {
            Object parsed = Json.parse(new String(b64(part, what), StandardCharsets.UTF_8));
            if (!(parsed instanceof Map<?, ?> object)) throw new SamlError("signature", "the SET's header or payload is not a JSON object");
            Map<String, Object> out = new LinkedHashMap<>();
            object.forEach((key, item) -> out.put(String.valueOf(key), item));
            return out;
        } catch (SamlError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("signature", "the SET's header or payload is not JSON", err);
        }
    }

    private static byte[] b64(String value, String what) {
        // base64url segments are decoded strictly (crypto.Base64Url).
        try {
            return Base64Url.decode(value);
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("signature", "the SET's " + what + " is not base64url", err);
        }
    }
}
