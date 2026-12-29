// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Locale;

/** A self-signed certificate for a service provider's signing key. SAML uses it only as a public-key container. */
public final class Keys {
    public record KeyPair(String privateKeyPem, String certificatePem, PrivateKey privateKey, X509Certificate certificate) {
        public String fingerprint256() {
            try {
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded());
                StringBuilder out = new StringBuilder();
                for (int i = 0; i < digest.length; i++) {
                    if (i > 0) out.append(':');
                    out.append(String.format("%02X", digest[i]));
                }
                return out.toString();
            } catch (Exception err) {
                Caught.error(err);
                throw new SamlError("config", "the certificate fingerprint could not be computed", err);
            }
        }

        public String validTo() {
            var when = certificate.getNotAfter().toInstant().atZone(ZoneOffset.UTC);
            return DateTimeFormatter.ofPattern("MMM dd HH:mm:ss yyyy 'GMT'", Locale.US).format(when).replaceFirst(" 0", "  ");
        }

        /** Names the certificate, never the private key. */
        @Override
        public String toString() {
            return "KeyPair[privateKeyPem=<redacted>, privateKey=<redacted>, certificate=" + certificate.getSubjectX500Principal() + "]";
        }
    }

    /**
     * What a generated certificate names: its common name, an organization
     * (empty: none) and URIs for its subjectAltName (a service provider's
     * entityID), so the certificate says whose it is wherever it is listed.
     */
    public record CertificateSubject(String commonName, String organization, java.util.List<String> uris) {
        public CertificateSubject {
            commonName = commonName == null ? "" : commonName;
            organization = organization == null ? "" : organization;
            uris = uris == null ? java.util.List.of() : java.util.List.copyOf(uris);
        }

        /** {@code CN=<name>}, then {@code , O=<organization>} when there is one. */
        public String describe() {
            return "CN=" + commonName + (organization.isEmpty() ? "" : ", O=" + organization);
        }
    }

    private Keys() {}

    /**
     * The subject {@code saml2-sp generate-keys} gives a service provider's
     * key pair when it is not told otherwise: {@code CN=<commonName>},
     * {@code O=saml2-sp}, and the entityID as a subjectAltName URI when it is
     * a URI. Never a bare host name.
     *
     * @param commonName the common name; blank is {@code saml2-sp service provider}
     * @param entityId the service provider's entityID
     * @return the subject
     */
    public static CertificateSubject serviceProviderSubject(String commonName, String entityId) {
        String cn = commonName == null || commonName.isBlank() ? "saml2-sp service provider" : commonName.strip();
        String entity = entityId == null ? "" : entityId;
        boolean uri = entity.contains(":") && entity.codePoints().noneMatch(Character::isWhitespace);
        return new CertificateSubject(cn, "saml2-sp", uri ? java.util.List.of(entity) : java.util.List.of());
    }

    public static KeyPair createSelfSigned(String commonName, int days, int bits) {
        return createSelfSigned(new CertificateSubject(commonName, "", java.util.List.of()), days, bits);
    }

    /**
     * {@link #createSelfSigned(String, int, int)} with a whole subject: the
     * common name, an organization and subjectAltName URIs.
     */
    public static KeyPair createSelfSigned(CertificateSubject subject, int days, int bits) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(bits);
            java.security.KeyPair generated = generator.generateKeyPair();
            X509Certificate certificate = selfSigned((RSAPublicKey) generated.getPublic(), generated.getPrivate(), subject, days);
            String keyPem = pem("PRIVATE KEY", generated.getPrivate().getEncoded());
            String certPem = pem("CERTIFICATE", certificate.getEncoded());
            return new KeyPair(keyPem, certPem, generated.getPrivate(), certificate);
        } catch (SamlError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", "the key pair could not be created: " + err.getMessage(), err);
        }
    }

    /**
     * A PEM private key: PKCS#8 ({@code BEGIN PRIVATE KEY}, RSA or EC), PKCS#1
     * RSA, or SEC 1 EC P-256 ({@code BEGIN EC PRIVATE KEY}). The service
     * provider's own key is RSA. The realm issues the receiver's TLS client
     * key as P-256.
     */
    public static PrivateKey loadPrivateKey(String pem) {
        try {
            boolean pkcs1 = pem.contains("BEGIN RSA PRIVATE KEY");
            boolean sec1 = pem.contains("BEGIN EC PRIVATE KEY");
            String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s+", "");
            byte[] der = Base64.getDecoder().decode(body);
            if (pkcs1) der = pkcs1ToPkcs8(der);
            else if (sec1) der = sec1ToPkcs8(der);
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
            if (pkcs1) return KeyFactory.getInstance("RSA").generatePrivate(spec);
            if (sec1) return KeyFactory.getInstance("EC").generatePrivate(spec);
            try {
                return KeyFactory.getInstance("RSA").generatePrivate(spec);
            } catch (Exception rsa) {
                return KeyFactory.getInstance("EC").generatePrivate(spec);
            }
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", "the private key or certificate cannot be read: " + err.getMessage(), err);
        }
    }

    public static X509Certificate loadCertificate(String pem) {
        try {
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(pem.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", "the private key or certificate cannot be read: " + err.getMessage(), err);
        }
    }

    /** The key types {@link #generate} makes, for {@code generate-keys --key-type} and {@code --encryption}. */
    public static final java.util.List<String> KEY_TYPES = java.util.List.of("rsa", "ec-p256", "ec-p384", "ec-p521", "ml-dsa-44", "ml-dsa-65",
        "ml-dsa-87", "slh-dsa-sha2-128s", "slh-dsa-shake-128s", "ml-kem-512", "ml-kem-768", "ml-kem-1024");

    /** A generated private key (PKCS#8 PEM) and its SubjectPublicKeyInfo (DER). */
    public record Generated(String privateKeyPem, byte[] subjectPublicKeyInfo) {
        @Override
        public String toString() {
            return "Generated[privateKeyPem=<redacted>, subjectPublicKeyInfo=" + subjectPublicKeyInfo.length + " bytes]";
        }
    }

    /**
     * A new key of one of {@link #KEY_TYPES} (RSA is {@code bits} long), made with Bouncy Castle's
     * lightweight API. ML-KEM keys decrypt; the others sign.
     */
    public static Generated generate(String type, int bits) {
        SecureRandom random = new SecureRandom();
        org.bouncycastle.crypto.AsymmetricCipherKeyPair pair;
        switch (type) {
            case "rsa" -> {
                var generator = new org.bouncycastle.crypto.generators.RSAKeyPairGenerator();
                generator.init(new org.bouncycastle.crypto.params.RSAKeyGenerationParameters(BigInteger.valueOf(65537), random, bits, 100));
                pair = generator.generateKeyPair();
            }
            case "ec-p256", "ec-p384", "ec-p521" -> {
                var oid = switch (type) {
                    case "ec-p256" -> org.bouncycastle.asn1.x9.X9ObjectIdentifiers.prime256v1;
                    case "ec-p384" -> org.bouncycastle.asn1.sec.SECObjectIdentifiers.secp384r1;
                    default -> org.bouncycastle.asn1.sec.SECObjectIdentifiers.secp521r1;
                };
                var generator = new org.bouncycastle.crypto.generators.ECKeyPairGenerator();
                generator.init(new org.bouncycastle.crypto.params.ECKeyGenerationParameters(
                    new org.bouncycastle.crypto.params.ECNamedDomainParameters(oid, org.bouncycastle.asn1.x9.ECNamedCurveTable.getByOID(oid)), random));
                pair = generator.generateKeyPair();
            }
            case "ml-dsa-44", "ml-dsa-65", "ml-dsa-87" -> {
                var generator = new org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator();
                generator.init(new org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters(random, switch (type) {
                    case "ml-dsa-44" -> org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_44;
                    case "ml-dsa-65" -> org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_65;
                    default -> org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_87;
                }));
                pair = generator.generateKeyPair();
            }
            case "slh-dsa-sha2-128s", "slh-dsa-shake-128s" -> {
                var generator = new org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator();
                generator.init(new org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters(random,
                    type.contains("sha2") ? org.bouncycastle.crypto.params.SLHDSAParameters.sha2_128s : org.bouncycastle.crypto.params.SLHDSAParameters.shake_128s));
                pair = generator.generateKeyPair();
            }
            case "ml-kem-512", "ml-kem-768", "ml-kem-1024" -> {
                var generator = new org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator();
                generator.init(new org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters(random, switch (type) {
                    case "ml-kem-512" -> org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_512;
                    case "ml-kem-768" -> org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_768;
                    default -> org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_1024;
                }));
                pair = generator.generateKeyPair();
            }
            default -> throw new SamlError("config", "the key type " + type + " is not one of " + String.join(", ", KEY_TYPES));
        }
        try {
            return new Generated(pem("PRIVATE KEY", SpKey.pkcs8(pair.getPrivate())), SpKey.publicInfo(pair.getPrivate()).getEncoded());
        } catch (java.io.IOException err) {
            Caught.error(err);
            throw new SamlError("config", "the key could not be encoded: " + err.getMessage(), err);
        }
    }

    /**
     * A certificate for a public key, signed by the issuer's key: self-signed when the subject is
     * the issuer, or an ML-KEM encryption certificate issued by the service provider's signing key
     * (ML-KEM cannot sign). Key usage is digitalSignature for a signing key, keyEncipherment for an
     * encryption key (RFC 9935 for ML-KEM).
     *
     * @param subjectPublicKeyInfo the DER SubjectPublicKeyInfo of the certified key
     * @param issuerKey the key that signs the certificate, with its default SignatureMethod
     * @param issuer the issuer's name (equal to {@code subject} for a self-signed certificate)
     * @param encryption whether the certified key encrypts (keyEncipherment) rather than signs
     * @return the certificate
     */
    public static X509Certificate certificate(byte[] subjectPublicKeyInfo, CertificateSubject subject, SpKey issuerKey,
                                              CertificateSubject issuer, int days, boolean encryption) {
        try {
            Instant notBefore = Instant.now().minusSeconds(60).truncatedTo(ChronoUnit.SECONDS);
            Instant notAfter = notBefore.plus(days, ChronoUnit.DAYS);
            byte[] serial = new byte[8];
            new SecureRandom().nextBytes(serial);
            serial[0] = (byte) (serial[0] & 0x7f);
            String method = issuerKey.choose(null);
            byte[] algorithm = signatureAlgorithm(method);
            byte[] usage = encryption ? Der.bitString(new byte[] {(byte) 0x20}, 5) : Der.bitString(new byte[] {(byte) 0x80}, 7);
            byte[] tbs = Der.seq(
                Der.explicit(0, Der.integer(BigInteger.valueOf(2))),
                Der.integer(new BigInteger(serial)),
                algorithm,
                name(issuer),
                Der.seq(Der.utc(notBefore), Der.utc(notAfter)),
                name(subject),
                subjectPublicKeyInfo,
                Der.explicit(3, extensions(subject.uris(), usage))
            );
            byte[] signature = issuerKey.sign(method, tbs);
            if (method.contains("ecdsa")) signature = derEcdsa(signature);
            byte[] certificate = Der.seq(tbs, algorithm, Der.bitString(signature));
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(certificate));
        } catch (SamlError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", "the certificate could not be created: " + err.getMessage(), err);
        }
    }

    private static byte[] signatureAlgorithm(String method) {
        return switch (method) {
            case SpKey.RSA_SHA256 -> Der.seq(Der.oid("1.2.840.113549.1.1.11"), Der.nul());
            case SpKey.RSA_SHA384 -> Der.seq(Der.oid("1.2.840.113549.1.1.12"), Der.nul());
            case SpKey.RSA_SHA512 -> Der.seq(Der.oid("1.2.840.113549.1.1.13"), Der.nul());
            case SpKey.ECDSA_SHA256 -> Der.seq(Der.oid("1.2.840.10045.4.3.2"));
            case SpKey.ECDSA_SHA384 -> Der.seq(Der.oid("1.2.840.10045.4.3.3"));
            case SpKey.ECDSA_SHA512 -> Der.seq(Der.oid("1.2.840.10045.4.3.4"));
            case SpKey.ML_DSA_44 -> Der.seq(Der.oid("2.16.840.1.101.3.4.3.17"));
            case SpKey.ML_DSA_65 -> Der.seq(Der.oid("2.16.840.1.101.3.4.3.18"));
            case SpKey.ML_DSA_87 -> Der.seq(Der.oid("2.16.840.1.101.3.4.3.19"));
            case SpKey.SLH_DSA_SHA2_128S -> Der.seq(Der.oid("2.16.840.1.101.3.4.3.20"));
            default -> Der.seq(Der.oid("2.16.840.1.101.3.4.3.26"));
        };
    }

    private static byte[] derEcdsa(byte[] raw) {
        int half = raw.length / 2;
        return Der.seq(Der.integer(new BigInteger(1, java.util.Arrays.copyOfRange(raw, 0, half))),
            Der.integer(new BigInteger(1, java.util.Arrays.copyOfRange(raw, half, raw.length))));
    }

    public static String certificatePem(X509Certificate certificate) {
        try {
            return pem("CERTIFICATE", certificate.getEncoded());
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", "the certificate could not be written", err);
        }
    }

    public static String privateKeyPem(PrivateKey key) {
        return pem("PRIVATE KEY", key.getEncoded());
    }

    private static X509Certificate selfSigned(RSAPublicKey publicKey, PrivateKey privateKey, CertificateSubject subject, int days) throws Exception {
        Instant notBefore = Instant.now().minusSeconds(60).truncatedTo(ChronoUnit.SECONDS);
        Instant notAfter = notBefore.plus(days, ChronoUnit.DAYS);
        byte[] name = name(subject);
        byte[] spki = subjectPublicKeyInfo(publicKey);
        byte[] serial = new byte[8];
        new SecureRandom().nextBytes(serial);
        serial[0] = (byte) (serial[0] & 0x7f);
        byte[] tbs = Der.seq(
            Der.explicit(0, Der.integer(BigInteger.valueOf(2))),
            Der.integer(new BigInteger(serial)),
            algorithm(),
            name,
            Der.seq(Der.utc(notBefore), Der.utc(notAfter)),
            name,
            spki,
            Der.explicit(3, extensions(subject.uris(), Der.bitString(new byte[] {(byte) 0xa0}, 5)))
        );
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(privateKey);
        signer.update(tbs);
        byte[] signature = signer.sign();
        byte[] certificate = Der.seq(tbs, algorithm(), Der.bitString(signature));
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(certificate));
    }

    private static byte[] algorithm() {
        return Der.seq(Der.oid("1.2.840.113549.1.1.11"), Der.nul());
    }

    private static byte[] name(CertificateSubject subject) {
        byte[] cn = Der.set(Der.seq(Der.oid("2.5.4.3"), Der.utf8(subject.commonName())));
        if (subject.organization().isEmpty()) return Der.seq(cn);
        byte[] o = Der.set(Der.seq(Der.oid("2.5.4.10"), Der.utf8(subject.organization())));
        return Der.seq(cn, o);
    }

    private static byte[] subjectPublicKeyInfo(RSAPublicKey key) {
        byte[] rsa = Der.seq(Der.integer(key.getModulus()), Der.integer(key.getPublicExponent()));
        return Der.seq(Der.seq(Der.oid("1.2.840.113549.1.1.1"), Der.nul()), Der.bitString(rsa));
    }

    private static byte[] extensions(java.util.List<String> uris, byte[] usage) {
        byte[] basic = Der.seq(Der.bool(false));
        byte[] basicExt = Der.seq(Der.oid("2.5.29.19"), Der.bool(true), Der.octet(basic));
        byte[] usageExt = Der.seq(Der.oid("2.5.29.15"), Der.bool(true), Der.octet(usage));
        if (uris.isEmpty()) return Der.seq(basicExt, usageExt);
        // subjectAltName: each URI a GeneralName uniformResourceIdentifier, [6] IMPLICIT IA5String.
        byte[][] names = new byte[uris.size()][];
        for (int i = 0; i < names.length; i++) {
            String uri = uris.get(i);
            for (int c = 0; c < uri.length(); c++) {
                if (uri.charAt(c) > 0x7f) throw new SamlError("config", uri + " cannot be a subjectAltName URI: not ASCII");
            }
            names[i] = Der.tagged(0x86, uri.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        }
        byte[] sanExt = Der.seq(Der.oid("2.5.29.17"), Der.octet(Der.seq(names)));
        return Der.seq(basicExt, usageExt, sanExt);
    }

    private static byte[] pkcs1ToPkcs8(byte[] pkcs1) {
        byte[] alg = Der.seq(Der.oid("1.2.840.113549.1.1.1"), Der.nul());
        return Der.seq(Der.integer(BigInteger.ZERO), alg, Der.octet(pkcs1));
    }

    /** SEC 1 ECPrivateKey wrapped as PKCS#8 for the named curve prime256v1. */
    private static byte[] sec1ToPkcs8(byte[] sec1) {
        byte[] alg = Der.seq(Der.oid("1.2.840.10045.2.1"), Der.oid("1.2.840.10045.3.1.7"));
        return Der.seq(Der.integer(BigInteger.ZERO), alg, Der.octet(sec1));
    }

    private static String pem(String kind, byte[] der) {
        String body = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
        return "-----BEGIN " + kind + "-----\n" + body + "\n-----END " + kind + "-----\n";
    }

    static boolean sameKey(PrivateKey privateKey, X509Certificate certificate) {
        if (!(certificate.getPublicKey() instanceof RSAPublicKey cert)) return false;
        if (privateKey instanceof RSAPrivateCrtKey crt) {
            return crt.getModulus().equals(cert.getModulus()) && crt.getPublicExponent().equals(cert.getPublicExponent());
        }
        try {
            RSAPublicKey pub = (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(
                ((RSAPublicKey) certificate.getPublicKey()).getModulus(),
                ((RSAPublicKey) certificate.getPublicKey()).getPublicExponent()));
            return pub.getModulus().equals(cert.getModulus());
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /** Small DER writer for the self-signed certificate. No extra cryptography library. */
    static final class Der {
        private Der() {}

        static byte[] seq(byte[]... parts) { return tag(0x30, concat(parts)); }
        static byte[] set(byte[] part) { return tag(0x31, part); }
        static byte[] octet(byte[] part) { return tag(0x04, part); }
        static byte[] tagged(int tag, byte[] body) { return tag(tag, body); }
        static byte[] nul() { return new byte[] {0x05, 0x00}; }
        static byte[] bool(boolean value) { return new byte[] {0x01, 0x01, (byte) (value ? 0xff : 0x00)}; }
        static byte[] utf8(String value) { return tag(0x0c, value.getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
        static byte[] explicit(int number, byte[] inner) { return tag(0xa0 | number, inner); }

        static byte[] integer(BigInteger value) { return tag(0x02, value.toByteArray()); }

        static byte[] bitString(byte[] payload) { return bitString(payload, 0); }

        static byte[] bitString(byte[] payload, int unused) {
            byte[] body = new byte[payload.length + 1];
            body[0] = (byte) unused;
            System.arraycopy(payload, 0, body, 1, payload.length);
            return tag(0x03, body);
        }

        static byte[] utc(Instant instant) {
            int year = instant.atZone(ZoneOffset.UTC).getYear();
            if (year >= 2050) {
                String text = DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC).format(instant);
                return tag(0x18, text.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            }
            String text = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC).format(instant);
            return tag(0x17, text.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        }

        static byte[] oid(String dotted) {
            String[] parts = dotted.split("\\.");
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            body.write(Integer.parseInt(parts[0]) * 40 + Integer.parseInt(parts[1]));
            for (int i = 2; i < parts.length; i++) base128(body, Integer.parseInt(parts[i]));
            return tag(0x06, body.toByteArray());
        }

        private static void base128(ByteArrayOutputStream out, int value) {
            byte[] stack = new byte[6];
            int n = 0;
            stack[n++] = (byte) (value & 0x7f);
            value >>>= 7;
            while (value > 0) {
                stack[n++] = (byte) ((value & 0x7f) | 0x80);
                value >>>= 7;
            }
            for (int i = n - 1; i >= 0; i--) out.write(stack[i]);
        }

        private static byte[] tag(int tag, byte[] body) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(tag);
            if (body.length < 128) out.write(body.length);
            else {
                int length = body.length;
                byte[] len = BigInteger.valueOf(length).toByteArray();
                int start = len[0] == 0 ? 1 : 0;
                out.write(0x80 | (len.length - start));
                out.write(len, start, len.length - start);
            }
            out.writeBytes(body);
            return out.toByteArray();
        }

        private static byte[] concat(byte[]... parts) {
            int size = 0;
            for (byte[] part : parts) size += part.length;
            byte[] out = new byte[size];
            int at = 0;
            for (byte[] part : parts) {
                System.arraycopy(part, 0, out, at, part.length);
                at += part.length;
            }
            return out;
        }
    }
}
