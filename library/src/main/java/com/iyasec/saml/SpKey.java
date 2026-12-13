// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;

/**
 * The service provider's signing key, and what it signs with: an XML Signature
 * SignatureMethod URI (also the HTTP-Redirect {@code SigAlg}).
 *
 * <ul>
 *   <li>RSA, 2048 bits or more: {@code rsa-sha256}, {@code rsa-sha384}, {@code rsa-sha512}.</li>
 *   <li>EC on P-256, P-384 or P-521 (by curve OID): {@code ecdsa-sha256}, {@code ecdsa-sha384},
 *       {@code ecdsa-sha512}, raw {@code r || s} (XML Signature 1.1).</li>
 *   <li>ML-DSA-44/65/87, SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s: the 2026/08 xmldsig-more
 *       URIs, pure, empty context.</li>
 * </ul>
 *
 * Signing runs on Bouncy Castle's lightweight API; no provider is registered.
 */
public final class SpKey {
    public static final String RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    public static final String RSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    public static final String RSA_SHA512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
    public static final String ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    public static final String ECDSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
    public static final String ECDSA_SHA512 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
    public static final String ML_DSA_44 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";
    public static final String ML_DSA_65 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";
    public static final String ML_DSA_87 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87";
    public static final String SLH_DSA_SHA2_128S = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s";
    public static final String SLH_DSA_SHAKE_128S = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s";
    /** Every SignatureMethod URI this library signs with. */
    public static final List<String> ALGORITHMS = List.of(RSA_SHA256, RSA_SHA384, RSA_SHA512, ECDSA_SHA256, ECDSA_SHA384,
        ECDSA_SHA512, ML_DSA_44, ML_DSA_65, ML_DSA_87, SLH_DSA_SHA2_128S, SLH_DSA_SHAKE_128S);
    public static final int MIN_RSA_BITS = 2048;
    static final String SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    static final String SHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384";
    static final String SHA512 = "http://www.w3.org/2001/04/xmlenc#sha512";
    private static final Map<ASN1ObjectIdentifier, String> CURVES = Map.of(
        X9ObjectIdentifiers.prime256v1, "P-256", SECObjectIdentifiers.secp384r1, "P-384", SECObjectIdentifiers.secp521r1, "P-521");
    private static final SecureRandom RANDOM = new SecureRandom();

    private final AsymmetricKeyParameter key;
    private final String type;

    private SpKey(AsymmetricKeyParameter key) {
        this.key = key;
        this.type = typeOf(key);
    }

    /** Reads a PEM private key: PKCS#8 (RSA, EC, ML-DSA, SLH-DSA), PKCS#1 RSA, or SEC 1 EC. */
    public static SpKey fromPem(String pem) {
        return new SpKey(readPrivate(pem));
    }

    /** A JDK private key (RSA or EC). */
    public static SpKey of(PrivateKey key) {
        try {
            return new SpKey(parameter(PrivateKeyInfo.getInstance(key.getEncoded())));
        } catch (SamlError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", "the private key cannot be read: " + err.getMessage(), err);
        }
    }

    /** @return {@code RSA}, {@code EC P-256}/{@code P-384}/{@code P-521}, {@code ML-DSA-*} or {@code SLH-DSA-*} */
    public String describe() {
        return type;
    }

    /** @return the SignatureMethod URIs this key signs with; the first is the default */
    public List<String> algorithms() {
        if (type.equals("RSA")) return List.of(RSA_SHA256, RSA_SHA384, RSA_SHA512);
        if (type.startsWith("EC ")) {
            return switch (type) {
                case "EC P-384" -> List.of(ECDSA_SHA384, ECDSA_SHA256, ECDSA_SHA512);
                case "EC P-521" -> List.of(ECDSA_SHA512, ECDSA_SHA256, ECDSA_SHA384);
                default -> List.of(ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512);
            };
        }
        return List.of(switch (type) {
            case "ML-DSA-44" -> ML_DSA_44;
            case "ML-DSA-65" -> ML_DSA_65;
            case "ML-DSA-87" -> ML_DSA_87;
            case "SLH-DSA-SHA2-128s" -> SLH_DSA_SHA2_128S;
            default -> SLH_DSA_SHAKE_128S;
        });
    }

    /**
     * The SignatureMethod to sign with.
     *
     * @param requested the configured {@code signatureAlgorithm} (a URI), or null for the key's default
     * @return the URI
     */
    public String choose(String requested) {
        if (requested == null || requested.isBlank()) return algorithms().get(0);
        if (!algorithms().contains(requested)) {
            throw new SamlError("config", "signatureAlgorithm " + requested + " does not fit the " + type + " key; it signs with "
                + String.join(", ", algorithms()));
        }
        return requested;
    }

    /** The DigestMethod a signature with this method uses: SHA-256, or SHA-384/512 for the larger methods. */
    public static String digestFor(String method) {
        if (method.endsWith("sha384") || method.equals(ML_DSA_65)) return SHA384;
        if (method.endsWith("sha512") || method.equals(ML_DSA_87)) return SHA512;
        return SHA256;
    }

    /** Signs the octets with the method (raw {@code r || s} for ECDSA; pure ML-DSA and SLH-DSA). */
    public byte[] sign(String method, byte[] data) {
        if (!algorithms().contains(method)) throw new SamlError("signature", "the " + type + " key does not sign with " + method);
        try {
            if (key instanceof RSAKeyParameters) {
                RSADigestSigner signer = new RSADigestSigner(XmlEncryption.digest(hashName(method)));
                signer.init(true, new ParametersWithRandom(key, RANDOM));
                signer.update(data, 0, data.length);
                return signer.generateSignature();
            }
            if (key instanceof ECPrivateKeyParameters ec) {
                Digest digest = XmlEncryption.digest(hashName(method));
                byte[] hash = new byte[digest.getDigestSize()];
                digest.update(data, 0, data.length);
                digest.doFinal(hash, 0);
                ECDSASigner signer = new ECDSASigner();
                signer.init(true, new ParametersWithRandom(ec, RANDOM));
                BigInteger[] rs = signer.generateSignature(hash);
                int size = (ec.getParameters().getCurve().getFieldSize() + 7) / 8;
                byte[] out = new byte[2 * size];
                System.arraycopy(fixed(rs[0], size), 0, out, 0, size);
                System.arraycopy(fixed(rs[1], size), 0, out, size, size);
                return out;
            }
            if (key instanceof MLDSAPrivateKeyParameters) {
                MLDSASigner signer = new MLDSASigner();
                signer.init(true, new ParametersWithRandom(key, RANDOM));
                signer.update(data, 0, data.length);
                return signer.generateSignature();
            }
            SLHDSASigner signer = new SLHDSASigner();
            signer.init(true, new ParametersWithRandom(key, RANDOM));
            return signer.generateSignature(data);
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("signature", "the message could not be signed with " + method, err);
        }
    }

    /** @return whether the certificate holds this key's public half */
    public boolean matches(X509Certificate certificate) {
        try {
            SubjectPublicKeyInfo spki = org.bouncycastle.asn1.x509.Certificate.getInstance(certificate.getEncoded()).getSubjectPublicKeyInfo();
            return Arrays.equals(spki.getEncoded(), publicInfo(key).getEncoded());
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /** @return the JDK private key (RSA or EC), or null for a key the JDK of bytecode 17 does not hold */
    public PrivateKey jdkPrivateKey() {
        if (!type.equals("RSA") && !type.startsWith("EC ")) return null;
        try {
            byte[] der = pkcs8(key);
            return KeyFactory.getInstance(type.equals("RSA") ? "RSA" : "EC").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", "the private key cannot be read: " + err.getMessage(), err);
        }
    }

    /** @return the PKCS#8 PEM of this key */
    public String pem() {
        return "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII)).encodeToString(pkcs8(key))
            + "\n-----END PRIVATE KEY-----\n";
    }

    private static String hashName(String method) {
        if (method.endsWith("sha384")) return "SHA-384";
        if (method.endsWith("sha512")) return "SHA-512";
        return "SHA-256";
    }

    private static String typeOf(AsymmetricKeyParameter key) {
        if (key instanceof RSAKeyParameters rsa) {
            int bits = rsa.getModulus().bitLength();
            if (bits < MIN_RSA_BITS) throw new SamlError("config", "the private key is RSA with " + bits + " bits; at least " + MIN_RSA_BITS + " are required");
            return "RSA";
        }
        if (key instanceof ECPrivateKeyParameters ec) {
            String curve = ec.getParameters() instanceof ECNamedDomainParameters named ? CURVES.get(named.getName()) : null;
            if (curve == null) throw new SamlError("config", "the private key is EC on a curve other than P-256, P-384 and P-521");
            return "EC " + curve;
        }
        if (key instanceof MLDSAPrivateKeyParameters ml) {
            MLDSAParameters p = ml.getParameters();
            return p == MLDSAParameters.ml_dsa_44 ? "ML-DSA-44" : p == MLDSAParameters.ml_dsa_65 ? "ML-DSA-65" : p == MLDSAParameters.ml_dsa_87 ? "ML-DSA-87" : refuse("a pre-hash ML-DSA key");
        }
        if (key instanceof SLHDSAPrivateKeyParameters slh) {
            SLHDSAParameters p = slh.getParameters();
            if (p == SLHDSAParameters.sha2_128s) return "SLH-DSA-SHA2-128s";
            if (p == SLHDSAParameters.shake_128s) return "SLH-DSA-SHAKE-128s";
            return refuse("SLH-DSA " + p.getName());
        }
        if (key instanceof MLKEMPrivateKeyParameters) return refuse("an ML-KEM key, which decrypts and cannot sign (set it as encryptionKey)");
        return refuse(key.getClass().getSimpleName().replace("PrivateKeyParameters", ""));
    }

    private static String refuse(String what) {
        throw new SamlError("config", "the signing key is " + what + "; it must be RSA (2048 bits or more), EC P-256/P-384/P-521, ML-DSA-44/65/87, SLH-DSA-SHA2-128s or SLH-DSA-SHAKE-128s");
    }

    /** Reads a PEM private key into Bouncy Castle's parameters: PKCS#8, PKCS#1 RSA or SEC 1 EC. */
    static AsymmetricKeyParameter readPrivate(String pem) {
        try {
            String body = pem.replaceAll("-----[A-Z0-9 ]+-----", "").replaceAll("\\s+", "");
            byte[] der = Base64.getDecoder().decode(body);
            PrivateKeyInfo info;
            if (pem.contains("BEGIN RSA PRIVATE KEY")) {
                info = new PrivateKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, org.bouncycastle.asn1.DERNull.INSTANCE), ASN1Primitive.fromByteArray(der));
            } else if (pem.contains("BEGIN EC PRIVATE KEY")) {
                org.bouncycastle.asn1.sec.ECPrivateKey sec1 = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(der);
                var params = sec1.getParametersObject();
                if (params == null) throw new SamlError("config", "the SEC 1 EC key does not name its curve");
                info = new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, params), sec1);
            } else {
                info = PrivateKeyInfo.getInstance(der);
            }
            return parameter(info);
        } catch (SamlError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", "the private key cannot be read: " + err.getMessage(), err);
        }
    }

    static AsymmetricKeyParameter parameter(PrivateKeyInfo info) throws java.io.IOException {
        try {
            return org.bouncycastle.crypto.util.PrivateKeyFactory.createKey(info);
        } catch (RuntimeException | java.io.IOException err) {
            Caught.warn(err);
            return org.bouncycastle.pqc.crypto.util.PrivateKeyFactory.createKey(info);
        }
    }

    static SubjectPublicKeyInfo publicInfo(AsymmetricKeyParameter key) throws java.io.IOException {
        AsymmetricKeyParameter pub;
        if (key instanceof RSAPrivateCrtKeyParameters rsa) pub = new RSAKeyParameters(false, rsa.getModulus(), rsa.getPublicExponent());
        else if (key instanceof ECPrivateKeyParameters ec) pub = new ECPublicKeyParameters(ec.getParameters().getG().multiply(ec.getD()).normalize(), ec.getParameters());
        else if (key instanceof MLDSAPrivateKeyParameters ml) pub = ml.getPublicKeyParameters();
        else if (key instanceof SLHDSAPrivateKeyParameters slh) pub = new SLHDSAPublicKeyParameters(slh.getParameters(), slh.getPublicKey());
        else if (key instanceof MLKEMPrivateKeyParameters kem) pub = kem.getPublicKeyParameters();
        else throw new java.io.IOException("no public key for " + key.getClass().getSimpleName());
        try {
            return org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pub);
        } catch (RuntimeException | java.io.IOException err) {
            Caught.warn(err);
            return org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pub);
        }
    }

    static byte[] pkcs8(AsymmetricKeyParameter key) {
        try {
            try {
                return org.bouncycastle.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(key).getEncoded();
            } catch (RuntimeException | java.io.IOException err) {
                Caught.warn(err);
                return org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(key).getEncoded();
            }
        } catch (java.io.IOException err) {
            Caught.error(err);
            throw new SamlError("config", "the private key cannot be encoded: " + err.getMessage(), err);
        }
    }

    static byte[] fixed(BigInteger value, int size) {
        byte[] raw = value.toByteArray();
        if (raw.length == size) return raw;
        byte[] out = new byte[size];
        if (raw.length > size) System.arraycopy(raw, raw.length - size, out, 0, size);
        else System.arraycopy(raw, 0, out, size - raw.length, raw.length);
        return out;
    }
}
