// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import com.iyasec.saml.Caught;
import com.iyasec.saml.JwsAlgorithms;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;

/**
 * This library's own JWS verification, for the algorithms no released Nimbus JOSE+JWT
 * verifies without an extra dependency ({@link AlgorithmTable} names them, and the release
 * expected to add each): EdDSA and Ed25519 (Nimbus needs Tink for them), ML-DSA (FIPS 204,
 * RFC 9964), SLH-DSA (FIPS 205) and the draft-ietf-jose-pq-composite-sigs composites.
 *
 * <p>It plugs in through Nimbus's own extension point: {@link #verifier} returns a
 * {@link JWSVerifier}, so {@code JWSObject.verify} drives it as it drives Nimbus's own.
 * EdDSA runs on the JDK; ML-DSA (with the context string composites need), SLH-DSA and the
 * SHAKE256 pre-hash on Bouncy Castle's lightweight API, with no security provider registered.
 * The ECDSA half of a composite runs on the JDK.
 */
public final class IyaJoseProvider implements JoseProvider {
    public static final IyaJoseProvider INSTANCE = new IyaJoseProvider();

    private static final byte[] COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ED25519_SPKI = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
    private static final byte[] ED448_SPKI = {0x30, 0x43, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00};

    private record MlDsa(MLDSAParameters parameters, int publicKey, int signature) {}

    private record Composite(String mlDsa, String traditional, String preHash, String label) {}

    private static final Map<String, MlDsa> ML_DSA = Map.of(
            "ML-DSA-44", new MlDsa(MLDSAParameters.ml_dsa_44, 1312, 2420),
            "ML-DSA-65", new MlDsa(MLDSAParameters.ml_dsa_65, 1952, 3309),
            "ML-DSA-87", new MlDsa(MLDSAParameters.ml_dsa_87, 2592, 4627));

    private static final Map<String, SLHDSAParameters> SLH_DSA = Map.of(
            "SLH-DSA-SHA2-128s", SLHDSAParameters.sha2_128s,
            "SLH-DSA-SHAKE-128s", SLHDSAParameters.shake_128s);

    private static final int SLH_DSA_PUBLIC_KEY = 32;
    private static final int SLH_DSA_SIGNATURE = 7856;

    // draft-ietf-jose-pq-composite-sigs-07 (and -03 for the last two).
    private static final Map<String, Composite> COMPOSITES = Map.of(
            "ML-DSA-44-ES256", new Composite("ML-DSA-44", "P-256", "SHA-256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
            "ML-DSA-65-ES256", new Composite("ML-DSA-65", "P-256", "SHA-512", "COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
            "ML-DSA-65-ES384", new Composite("ML-DSA-65", "P-384", "SHA-512", "COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
            "ML-DSA-87-ES384", new Composite("ML-DSA-87", "P-384", "SHA-512", "COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
            "ML-DSA-44-Ed25519", new Composite("ML-DSA-44", "Ed25519", "SHA-512", "COMPSIG-MLDSA44-Ed25519-SHA512"),
            "ML-DSA-65-Ed25519", new Composite("ML-DSA-65", "Ed25519", "SHA-512", "COMPSIG-MLDSA65-Ed25519-SHA512"),
            "ML-DSA-87-Ed448", new Composite("ML-DSA-87", "Ed448", "SHAKE256", "COMPSIG-MLDSA87-Ed448-SHAKE256"));

    private IyaJoseProvider() {}

    @Override
    public JWSVerifier verifier(Map<String, ?> jwk, String alg) {
        // The policy again, so a direct caller cannot import a key for an algorithm it does not fit
        // (an OKP key only for EdDSA and Ed25519, an AKP key only for its own alg).
        if (AlgorithmTable.jose(alg) != this || !JwsAlgorithms.keyFits(jwk, alg)) return null;
        return new PinnedVerifier(new Verifier(jwk, alg), alg);
    }

    /** A Nimbus {@link JWSVerifier} over {@link #verify}; it refuses a {@code crit} header as Nimbus's own do. */
    private static final class Verifier implements JWSVerifier {
        private final Map<String, ?> jwk;
        private final JWSAlgorithm alg;
        private final JCAContext jca = new JCAContext();

        Verifier(Map<String, ?> jwk, String alg) {
            this.jwk = jwk;
            this.alg = new JWSAlgorithm(alg);
        }

        @Override
        public boolean verify(JWSHeader header, byte[] signingInput, Base64URL signature) {
            if (!alg.equals(header.getAlgorithm())) return false;
            if (header.getCriticalParams() != null && !header.getCriticalParams().isEmpty()) return false;
            return IyaJoseProvider.verify(jwk, alg.getName(), signingInput, signature.decode());
        }

        @Override
        public Set<JWSAlgorithm> supportedJWSAlgorithms() {
            return Set.of(alg);
        }

        @Override
        public JCAContext getJCAContext() {
            return jca;
        }
    }

    /** Verifies one of this provider's algorithms; a malformed key or signature is false, and the reason is logged. */
    static boolean verify(Map<String, ?> jwk, String alg, byte[] input, byte[] signature) {
        if (input == null || signature == null || !JwsAlgorithms.keyFits(jwk, alg)) return false;
        try {
            if ("EdDSA".equals(alg) || "Ed25519".equals(alg)) {
                return eddsa(text(jwk.get("crv")), b64u(jwk.get("x")), input, signature);
            }
            byte[] pub = b64u(jwk.get("pub"));
            if (ML_DSA.containsKey(alg)) return verifyMlDsa(alg, pub, new byte[0], input, signature);
            if (SLH_DSA.containsKey(alg)) return verifySlhDsa(alg, pub, input, signature);
            if (COMPOSITES.containsKey(alg)) return composite(alg, pub, input, signature);
            return false;
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /** @return whether this provider has code for the algorithm (the table decides whether it is used) */
    public static boolean implemented(String alg) {
        return "EdDSA".equals(alg) || "Ed25519".equals(alg) || ML_DSA.containsKey(alg) || SLH_DSA.containsKey(alg) || COMPOSITES.containsKey(alg);
    }

    /**
     * The composite message representative M' = Prefix || Label || 0x00 || PH(M)
     * (draft-ietf-jose-pq-composite-sigs, RFC 10073 with an empty application context).
     */
    public static byte[] compositeMessage(String alg, byte[] input) {
        Composite composite = COMPOSITES.get(alg);
        if (composite == null) throw new IllegalArgumentException(alg + " is not a composite algorithm");
        byte[] label = composite.label.getBytes(StandardCharsets.US_ASCII);
        byte[] preHash = preHash(composite.preHash, input);
        byte[] out = new byte[COMPOSITE_PREFIX.length + label.length + 1 + preHash.length];
        System.arraycopy(COMPOSITE_PREFIX, 0, out, 0, COMPOSITE_PREFIX.length);
        System.arraycopy(label, 0, out, COMPOSITE_PREFIX.length, label.length);
        out[COMPOSITE_PREFIX.length + label.length] = 0;
        System.arraycopy(preHash, 0, out, COMPOSITE_PREFIX.length + label.length + 1, preHash.length);
        return out;
    }

    /** Pure ML-DSA (FIPS 204 ML-DSA.Verify) with the given context string. */
    public static boolean verifyMlDsa(String alg, byte[] publicKey, byte[] context, byte[] message, byte[] signature) {
        MlDsa spec = ML_DSA.get(alg);
        if (spec == null || publicKey == null || publicKey.length != spec.publicKey
                || signature == null || signature.length != spec.signature) {
            return false;
        }
        try {
            MLDSAPublicKeyParameters key = new MLDSAPublicKeyParameters(spec.parameters, publicKey);
            MLDSASigner signer = new MLDSASigner();
            signer.init(false, context == null || context.length == 0 ? key : new ParametersWithContext(key, context));
            signer.update(message, 0, message.length);
            return signer.verifySignature(signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /** Pure SLH-DSA (FIPS 205 slh_verify) with an empty context. */
    public static boolean verifySlhDsa(String alg, byte[] publicKey, byte[] message, byte[] signature) {
        SLHDSAParameters parameters = SLH_DSA.get(alg);
        if (parameters == null || publicKey == null || publicKey.length != SLH_DSA_PUBLIC_KEY
                || signature == null || signature.length != SLH_DSA_SIGNATURE) {
            return false;
        }
        try {
            SLHDSASigner signer = new SLHDSASigner();
            signer.init(false, new SLHDSAPublicKeyParameters(parameters, publicKey));
            return signer.verifySignature(message, signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    private static boolean composite(String alg, byte[] pub, byte[] input, byte[] signature) throws Exception {
        Composite composite = COMPOSITES.get(alg);
        MlDsa mlDsa = ML_DSA.get(composite.mlDsa);
        if (pub.length <= mlDsa.publicKey || signature.length <= mlDsa.signature) return false;
        byte[] mlPub = Arrays.copyOfRange(pub, 0, mlDsa.publicKey);
        byte[] tradPub = Arrays.copyOfRange(pub, mlDsa.publicKey, pub.length);
        byte[] mlSig = Arrays.copyOfRange(signature, 0, mlDsa.signature);
        byte[] tradSig = Arrays.copyOfRange(signature, mlDsa.signature, signature.length);
        byte[] message = compositeMessage(alg, input);
        boolean traditional = composite.traditional.startsWith("Ed")
                ? eddsa(composite.traditional, tradPub, message, tradSig)
                : compositeEcdsa(composite.traditional, tradPub, message, tradSig);
        boolean post = verifyMlDsa(composite.mlDsa, mlPub, composite.label.getBytes(StandardCharsets.US_ASCII), message, mlSig);
        return traditional && post;
    }

    // -07 (RFC 10073): 0x04||x||y and a DER Ecdsa-Sig-Value. -03: x||y and r||s.
    private static boolean compositeEcdsa(String crv, byte[] pub, byte[] message, byte[] signature) throws Exception {
        int size = fieldSize(crv);
        byte[] x;
        byte[] y;
        if (pub.length == 2 * size) {
            x = Arrays.copyOfRange(pub, 0, size);
            y = Arrays.copyOfRange(pub, size, 2 * size);
        } else if (pub.length == 2 * size + 1 && pub[0] == 0x04) {
            x = Arrays.copyOfRange(pub, 1, size + 1);
            y = Arrays.copyOfRange(pub, size + 1, 2 * size + 1);
        } else {
            return false;
        }
        if (signature.length < 8 || signature.length > 2 * size + 8) return false;
        String hash = "P-384".equals(crv) ? "SHA-384" : "SHA-256";
        boolean der = signature[0] == 0x30 && (signature[1] & 0xff) == signature.length - 2;
        if (der && ecdsa(crv, x, y, hash + "withECDSA", message, signature)) return true;
        return signature.length == 2 * size && ecdsa(crv, x, y, hash + "withECDSAinP1363Format", message, signature);
    }

    private static boolean ecdsa(String crv, byte[] x, byte[] y, String algorithm, byte[] input, byte[] signature) {
        try {
            BigInteger bx = new BigInteger(1, x);
            BigInteger by = new BigInteger(1, y);
            // Throws when the point is not on the curve.
            CustomNamedCurves.getByName(curveName(crv)).getCurve().validatePoint(bx, by);
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec(curveName(crv)));
            ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(bx, by), spec));
            Signature verifier = Signature.getInstance(algorithm.replace("SHA-", "SHA"));
            verifier.initVerify(key);
            verifier.update(input);
            return verifier.verify(signature);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    // PureEdDSA (RFC 8032): Ed25519, or Ed448 with an empty context.
    private static boolean eddsa(String crv, byte[] x, byte[] message, byte[] signature) throws Exception {
        byte[] prefix;
        int signatureLength;
        if ("Ed25519".equals(crv) && x.length == 32) {
            prefix = ED25519_SPKI;
            signatureLength = 64;
        } else if ("Ed448".equals(crv) && x.length == 57) {
            prefix = ED448_SPKI;
            signatureLength = 114;
        } else {
            return false;
        }
        if (signature.length != signatureLength) return false;
        byte[] spki = Arrays.copyOf(prefix, prefix.length + x.length);
        System.arraycopy(x, 0, spki, prefix.length, x.length);
        PublicKey key = KeyFactory.getInstance(crv).generatePublic(new X509EncodedKeySpec(spki));
        Signature verifier = Signature.getInstance(crv);
        verifier.initVerify(key);
        verifier.update(message);
        return verifier.verify(signature);
    }

    private static byte[] preHash(String name, byte[] input) {
        try {
            if ("SHAKE256".equals(name)) {
                SHAKEDigest shake = new SHAKEDigest(256);
                shake.update(input, 0, input.length);
                byte[] out = new byte[64];
                shake.doFinal(out, 0, out.length);
                return out;
            }
            return MessageDigest.getInstance(name).digest(input);
        } catch (java.security.NoSuchAlgorithmException err) {
            Caught.error(err);
            throw new IllegalStateException(name + " is not available", err);
        }
    }

    private static int fieldSize(String crv) {
        return switch (crv == null ? "" : crv) {
            case "P-256" -> 32;
            case "P-384" -> 48;
            default -> throw new IllegalArgumentException("the curve " + crv + " is not supported");
        };
    }

    private static String curveName(String crv) {
        return switch (crv) {
            case "P-256" -> "secp256r1";
            case "P-384" -> "secp384r1";
            default -> throw new IllegalArgumentException("the curve " + crv + " is not supported");
        };
    }

    private static byte[] b64u(Object value) {
        if (!(value instanceof String text)) throw new IllegalArgumentException("a key member is not base64url");
        return Base64Url.decode(text);
    }

    private static String text(Object value) {
        return value instanceof String text ? text : null;
    }
}
