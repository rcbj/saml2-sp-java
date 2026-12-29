// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import com.iyasec.saml.Caught;
import com.iyasec.saml.JwsAlgorithms;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import java.util.Map;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * The standard JOSE provider: Nimbus JOSE+JWT's {@link RSASSAVerifier} (RS256/384/512,
 * PS256/384/512) and {@link ECDSAVerifier} (ES256/384/512, ES256K).
 *
 * <p>Only the public members are imported ({@code n}, {@code e}; {@code crv}, {@code x},
 * {@code y}); Nimbus checks that an EC point is on its curve. ES256K's secp256k1 is no longer
 * in the JDK, so its verifier is given a Bouncy Castle provider instance for that one key;
 * the provider is never registered with {@code java.security.Security}.
 */
public final class NimbusJoseProvider implements JoseProvider {
    public static final NimbusJoseProvider INSTANCE = new NimbusJoseProvider();
    /** The smallest RSA modulus accepted, in bits (the policy is the caller's; this repeats it). */
    static final int MIN_RSA_BITS = 2048;
    private static final java.security.Provider SECP256K1 = new BouncyCastleProvider();

    private NimbusJoseProvider() {}

    @Override
    public JWSVerifier verifier(Map<String, ?> jwk, String alg) {
        // The policy again, so a direct caller cannot import a key for an algorithm it does not fit.
        if (AlgorithmTable.jose(alg) != this || !JwsAlgorithms.keyFits(jwk, alg)) return null;
        JWSVerifier verifier = unpinned(jwk);
        return verifier == null ? null : new PinnedVerifier(verifier, alg);
    }

    private static JWSVerifier unpinned(Map<String, ?> jwk) {
        try {
            String kty = text(jwk.get("kty"));
            if ("RSA".equals(kty)) {
                RSAKey key = new RSAKey.Builder(base64url(jwk.get("n")), base64url(jwk.get("e"))).build();
                int bits = key.toRSAPublicKey().getModulus().bitLength();
                if (bits < MIN_RSA_BITS) {
                    Caught.warn(new IllegalArgumentException("the RSA key is " + bits + " bits; at least " + MIN_RSA_BITS + " are required"));
                    return null;
                }
                return new RSASSAVerifier(key);
            }
            if ("EC".equals(kty)) {
                Curve curve = Curve.parse(text(jwk.get("crv")));
                ECKey key = new ECKey.Builder(curve, base64url(jwk.get("x")), base64url(jwk.get("y"))).build();
                if (Curve.SECP256K1.equals(curve)) {
                    ECDSAVerifier verifier = new ECDSAVerifier(key.toECPublicKey(SECP256K1));
                    verifier.getJCAContext().setProvider(SECP256K1);
                    return verifier;
                }
                return new ECDSAVerifier(key);
            }
            return null;
        } catch (Exception err) {
            Caught.warn(err);
            return null;
        }
    }

    private static Base64URL base64url(Object value) {
        if (!(value instanceof String text) || text.isEmpty() || !Base64Url.isStrict(text)) {
            throw new IllegalArgumentException("a key member is not base64url");
        }
        return new Base64URL(text);
    }

    private static String text(Object value) {
        return value instanceof String text ? text : null;
    }
}
