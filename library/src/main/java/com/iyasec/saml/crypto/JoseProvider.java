// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import com.nimbusds.jose.JWSVerifier;
import java.util.Map;

/**
 * JWK import and JWS verification for the algorithms {@link AlgorithmTable} routes to one
 * provider. Both providers hand back a Nimbus {@link JWSVerifier}, so Nimbus's
 * {@code JWSObject} parses and drives every verification, standard or not.
 *
 * <p>This library signs no JWS and decrypts no JWE (the Shared Signals receiver only
 * verifies Security Event Tokens), so the interface has no signing or decryption half.
 */
public interface JoseProvider {
    /**
     * Imports a public JWK as a verifier for one algorithm. The key must fit it
     * ({@code JwsAlgorithms.keyFits}, checked again here), the table must route the algorithm to
     * this provider, and an RSA key must have at least 2048 bits; the verifier accepts only a
     * header with that {@code alg}, and none with {@code crit} or {@code b64}.
     *
     * @return the verifier, or null when the key cannot be used (it is then skipped, and the
     *     reason is logged)
     */
    JWSVerifier verifier(Map<String, ?> jwk, String alg);
}
