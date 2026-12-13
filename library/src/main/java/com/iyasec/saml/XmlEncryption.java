// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.encodings.OAEPEncoding;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.RFC3394WrapEngine;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * Decrypting an EncryptedAssertion, EncryptedID or EncryptedAttribute (XML Encryption 1.1,
 * as iya-sts sends it: sig-interop-vectors/OUTBOUND_SPEC.md section 10).
 *
 * <ul>
 *   <li>Key transport: RSA-OAEP ({@code xmlenc#rsa-oaep-mgf1p}, {@code xmlenc11#rsa-oaep} with
 *       any of SHA-1/256/384/512 as digest and MGF1 hash, independently); ECDH-ES key agreement
 *       ({@code xmlenc11#ECDH-ES}, ConcatKDF with SHA-256/384/512, then {@code kw-aes128/192/256});
 *       ML-KEM-512/768/1024 ({@code 2026/08 xmldsig-more#ml-kem-*}, HKDF with HMAC-SHA-256/384/512,
 *       the output is the content key). RSA PKCS#1 v1.5 is refused.</li>
 *   <li>Content: AES-128/192/256-GCM; AES-CBC only when the caller allows it.</li>
 *   <li>Every failure of the cryptography itself (wrong key, a tag or padding that does not check,
 *       a ciphertext of the wrong length) is the one message {@link #FAILED}.</li>
 * </ul>
 */
public final class XmlEncryption {
    /** The one message for every cryptographic failure, so that no failure tells one cause from another. */
    public static final String FAILED = "the encrypted content could not be decrypted";
    static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
    static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";
    static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    static final String DSIG11 = "http://www.w3.org/2009/xmldsig11#";
    static final String DSIG_MORE_2021 = "http://www.w3.org/2021/04/xmldsig-more#";
    public static final String RSA_OAEP_MGF1P = XENC + "rsa-oaep-mgf1p";
    public static final String RSA_OAEP = XENC11 + "rsa-oaep";
    public static final String ECDH_ES = XENC11 + "ECDH-ES";
    public static final String CONCAT_KDF = XENC11 + "ConcatKDF";
    public static final String HKDF = DSIG_MORE_2021 + "hkdf";
    public static final String ML_KEM_512 = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512";
    public static final String ML_KEM_768 = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768";
    public static final String ML_KEM_1024 = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024";
    public static final String AES128_GCM = XENC11 + "aes128-gcm";
    public static final String AES192_GCM = XENC11 + "aes192-gcm";
    public static final String AES256_GCM = XENC11 + "aes256-gcm";
    public static final String AES128_CBC = XENC + "aes128-cbc";
    public static final String AES192_CBC = XENC + "aes192-cbc";
    public static final String AES256_CBC = XENC + "aes256-cbc";
    private static final Map<String, Integer> WRAPS = Map.of(XENC + "kw-aes128", 16, XENC + "kw-aes192", 24, XENC + "kw-aes256", 32);
    private static final Map<String, CipherSpec> CIPHERS = Map.of(
        AES128_GCM, new CipherSpec(true, 16), AES192_GCM, new CipherSpec(true, 24), AES256_GCM, new CipherSpec(true, 32),
        AES128_CBC, new CipherSpec(false, 16), AES192_CBC, new CipherSpec(false, 24), AES256_CBC, new CipherSpec(false, 32));
    private static final Map<String, String> DIGESTS = Map.of(
        "http://www.w3.org/2000/09/xmldsig#sha1", "SHA-1",
        XENC + "sha256", "SHA-256",
        "http://www.w3.org/2001/04/xmldsig-more#sha384", "SHA-384",
        XENC + "sha512", "SHA-512");
    private static final Map<String, String> MGFS = Map.of(
        XENC11 + "mgf1sha1", "SHA-1", XENC11 + "mgf1sha256", "SHA-256",
        XENC11 + "mgf1sha384", "SHA-384", XENC11 + "mgf1sha512", "SHA-512");
    private static final Map<String, String> PRFS = Map.of(
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", "SHA-256",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384", "SHA-384",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512", "SHA-512");
    private static final Map<String, ASN1ObjectIdentifier> CURVES = Map.of(
        "urn:oid:1.2.840.10045.3.1.7", X9ObjectIdentifiers.prime256v1,
        "urn:oid:1.3.132.0.34", new ASN1ObjectIdentifier("1.3.132.0.34"),
        "urn:oid:1.3.132.0.35", new ASN1ObjectIdentifier("1.3.132.0.35"));
    /** The key transport and agreement methods accepted, by recipient key type, for metadata and docs. */
    public static final Map<String, List<String>> KEY_METHODS = Map.of(
        "RSA", List.of(RSA_OAEP, RSA_OAEP_MGF1P),
        "EC", List.of(ECDH_ES),
        "ML-KEM-512", List.of(ML_KEM_512),
        "ML-KEM-768", List.of(ML_KEM_768),
        "ML-KEM-1024", List.of(ML_KEM_1024));
    /** The content ciphers accepted without the CBC opt-in. */
    public static final List<String> GCM_CIPHERS = List.of(AES256_GCM, AES192_GCM, AES128_GCM);
    /** The CBC content ciphers, accepted only with the opt-in. */
    public static final List<String> CBC_CIPHERS = List.of(AES256_CBC, AES192_CBC, AES128_CBC);

    private record CipherSpec(boolean gcm, int keyLength) {}

    private XmlEncryption() {}

    /**
     * A key that decrypts: RSA (2048 bits or more), EC on P-256/P-384/P-521, or ML-KEM-512/768/1024.
     */
    public static final class DecryptionKey {
        private final AsymmetricKeyParameter key;
        private final String type;

        private DecryptionKey(AsymmetricKeyParameter key) {
            this.key = key;
            if (key instanceof RSAKeyParameters rsa) {
                if (rsa.getModulus().bitLength() < 2048) {
                    throw new SamlError("config", "the decryption key is RSA with " + rsa.getModulus().bitLength() + " bits; at least 2048 are required");
                }
                type = "RSA";
            } else if (key instanceof ECPrivateKeyParameters ec) {
                if (!(ec.getParameters() instanceof ECNamedDomainParameters named) || !CURVES.containsValue(named.getName())) {
                    throw new SamlError("config", "the decryption key is EC on a curve other than P-256, P-384 and P-521");
                }
                type = "EC";
            } else if (key instanceof MLKEMPrivateKeyParameters kem) {
                type = kem.getParameters().getName().toUpperCase(java.util.Locale.ROOT);
            } else {
                throw new SamlError("config", "the decryption key is " + key.getClass().getSimpleName().replace("PrivateKeyParameters", "")
                    + "; an RSA, EC (P-256/P-384/P-521) or ML-KEM key decrypts");
            }
        }

        /** Reads a PEM private key: PKCS#8, PKCS#1 RSA or SEC 1 EC. */
        public static DecryptionKey fromPem(String pem) {
            return new DecryptionKey(SpKey.readPrivate(pem));
        }

        /** A JDK private key (RSA or EC). */
        public static DecryptionKey of(PrivateKey key) {
            try {
                return new DecryptionKey(SpKey.parameter(PrivateKeyInfo.getInstance(key.getEncoded())));
            } catch (SamlError err) {
                throw err;
            } catch (Exception err) {
                Caught.error(err);
                throw new SamlError("config", "the decryption key cannot be read: " + err.getMessage(), err);
            }
        }

        /** @return {@code RSA}, {@code EC}, {@code ML-KEM-512}, {@code ML-KEM-768} or {@code ML-KEM-1024} */
        public String type() {
            return type;
        }

        /** @return whether the certificate holds this key's public half */
        public boolean matches(X509Certificate certificate) {
            try {
                SubjectPublicKeyInfo spki = org.bouncycastle.asn1.x509.Certificate.getInstance(certificate.getEncoded()).getSubjectPublicKeyInfo();
                return Arrays.equals(spki.getEncoded(), SpKey.publicInfo(key).getEncoded());
            } catch (Exception err) {
                Caught.warn(err);
                return false;
            }
        }
    }

    /** {@link #decryptElement(Element, DecryptionKey, boolean)} with a JDK key and CBC refused. */
    public static String decryptElement(Element encrypted, PrivateKey key) {
        return decryptElement(encrypted, DecryptionKey.of(key), false);
    }

    /**
     * Decrypts one encrypted element and returns the plaintext XML.
     *
     * @param encrypted the {@code EncryptedAssertion}, {@code EncryptedID} or {@code EncryptedAttribute}
     * @param key the service provider's decryption key
     * @param allowCbc whether AES-CBC content is accepted (it has no integrity of its own)
     * @return the decrypted XML
     */
    public static String decryptElement(Element encrypted, DecryptionKey key, boolean allowCbc) {
        Element data = child(encrypted, XENC, "EncryptedData");
        if (data == null) fail("<" + encrypted.getLocalName() + "> has no EncryptedData");
        String alg = algorithm(child(data, XENC, "EncryptionMethod"));
        CipherSpec cipher = CIPHERS.get(alg);
        if (cipher == null) fail("the content is encrypted with " + named(alg) + ", which is not supported (AES-GCM; AES-CBC only when allowed)");
        if (!cipher.gcm && !allowCbc) {
            fail("the content is encrypted with " + alg + "; AES-CBC is refused unless the configuration allows it (allowCbcDecryption)");
        }
        List<Element> encryptedKeys = descendants(encrypted, XENC, "EncryptedKey");
        if (encryptedKeys.isEmpty()) fail("<" + encrypted.getLocalName() + "> carries no EncryptedKey");
        byte[] blob = base64(text(child(child(data, XENC, "CipherData"), XENC, "CipherValue")));
        byte[] contentKey = contentKey(encryptedKeys.get(0), key, alg, cipher.keyLength);
        try {
            byte[] plain = cipher.gcm ? gcm(contentKey, blob) : cbc(contentKey, blob);
            return new String(plain, StandardCharsets.UTF_8);
        } catch (Exception err) {
            Caught.warn(err);
            throw new SamlError("decryption", FAILED, err);
        }
    }

    private static byte[] contentKey(Element encryptedKey, DecryptionKey key, String contentAlg, int keyLength) {
        Element method = child(encryptedKey, XENC, "EncryptionMethod");
        String alg = algorithm(method);
        byte[] cipherValue = base64(text(child(child(encryptedKey, XENC, "CipherData"), XENC, "CipherValue")));
        byte[] out;
        if (RSA_OAEP_MGF1P.equals(alg) || RSA_OAEP.equals(alg)) {
            needs(key, "RSA", alg);
            String digest = DIGESTS.getOrDefault(algorithm(child(method, DS, "DigestMethod"), "http://www.w3.org/2000/09/xmldsig#sha1"), "");
            if (digest.isEmpty()) fail("the OAEP digest " + algorithm(child(method, DS, "DigestMethod")) + " is not supported");
            String mgf = "SHA-1";
            if (RSA_OAEP.equals(alg)) {
                Element mgfElement = child(method, XENC11, "MGF");
                if (mgfElement != null) {
                    mgf = MGFS.getOrDefault(algorithm(mgfElement), "");
                    if (mgf.isEmpty()) fail("the OAEP mask generation function " + algorithm(mgfElement) + " is not supported");
                }
            }
            Element params = child(method, XENC, "OAEPparams");
            byte[] label = params == null ? new byte[0] : base64(text(params));
            String mgfHash = mgf;
            out = crypto(() -> {
                OAEPEncoding oaep = new OAEPEncoding(new RSABlindedEngine(), digest(digest), digest(mgfHash), label);
                oaep.init(false, key.key);
                return oaep.processBlock(cipherValue, 0, cipherValue.length);
            });
        } else if (WRAPS.containsKey(alg)) {
            Element agreement = descendant(child(encryptedKey, DS, "KeyInfo"), XENC, "AgreementMethod");
            if (agreement == null || !ECDH_ES.equals(algorithm(agreement))) {
                fail("the content key is wrapped with " + alg + " and no ECDH-ES AgreementMethod; nothing else derives the wrapping key");
            }
            needs(key, "EC", ECDH_ES);
            byte[] kek = ecdhEs(agreement, (ECPrivateKeyParameters) key.key, alg, WRAPS.get(alg));
            out = crypto(() -> {
                RFC3394WrapEngine wrap = new RFC3394WrapEngine(AESEngine.newInstance());
                wrap.init(false, new KeyParameter(kek));
                return wrap.unwrap(cipherValue, 0, cipherValue.length);
            });
        } else if (KEY_METHODS.get("ML-KEM-512").contains(alg) || KEY_METHODS.get("ML-KEM-768").contains(alg) || KEY_METHODS.get("ML-KEM-1024").contains(alg)) {
            String kem = "ML-KEM-" + alg.substring(alg.lastIndexOf('-') + 1);
            needs(key, kem, alg);
            Element kdf = child(method, XENC11, "KeyDerivationMethod");
            if (kdf == null || !HKDF.equals(algorithm(kdf))) fail("the ML-KEM key derivation must be " + HKDF);
            Element params = child(kdf, DSIG_MORE_2021, "HKDFParams");
            String prf = PRFS.getOrDefault(algorithm(child(params, DSIG_MORE_2021, "PRF")), "");
            if (prf.isEmpty()) fail("the HKDF PRF " + named(algorithm(child(params, DSIG_MORE_2021, "PRF"))) + " is not supported (hmac-sha256/384/512)");
            if (keyLengthOf(params) != keyLength) fail("the HKDF KeyLength is not the content cipher's key length (" + keyLength + ")");
            byte[] info = base64(text(child(params, DSIG_MORE_2021, "Info")));
            byte[] expected = (alg + "|" + contentAlg).getBytes(StandardCharsets.US_ASCII);
            if (!Arrays.equals(info, expected)) fail("the HKDF Info is not \"<kem URI>|<content cipher URI>\"");
            MLKEMPrivateKeyParameters dk = (MLKEMPrivateKeyParameters) key.key;
            int ciphertextLength = kemCiphertextLength(dk.getParameters());
            out = crypto(() -> {
                if (cipherValue.length != ciphertextLength) throw new IllegalArgumentException("ML-KEM ciphertext length");
                byte[] secret = new MLKEMExtractor(dk).extractSecret(cipherValue);
                HKDFBytesGenerator hkdf = new HKDFBytesGenerator(digest(prf));
                hkdf.init(new HKDFParameters(secret, null, info));
                byte[] derived = new byte[keyLength];
                hkdf.generateBytes(derived, 0, keyLength);
                return derived;
            });
        } else {
            fail("the content key is protected with " + named(alg) + ", which is not supported (RSA-OAEP, ECDH-ES with AES key wrap, ML-KEM)");
            return new byte[0];
        }
        if (out.length != keyLength) throw new SamlError("decryption", FAILED);
        return out;
    }

    private static int keyLengthOf(Element params) {
        try {
            return Integer.parseInt(text(child(params, DSIG_MORE_2021, "KeyLength")).strip());
        } catch (NumberFormatException err) {
            Caught.warn(err);
            return -1;
        }
    }

    /** ECDH-ES with ConcatKDF (XML Encryption 1.1 sections 5.6.2 and 5.4.1): the key-encryption key. */
    private static byte[] ecdhEs(Element agreement, ECPrivateKeyParameters key, String wrapAlg, int length) {
        Element kdf = child(agreement, XENC11, "KeyDerivationMethod");
        if (kdf == null || !CONCAT_KDF.equals(algorithm(kdf))) fail("the ECDH-ES key derivation must be " + CONCAT_KDF);
        Element params = child(kdf, XENC11, "ConcatKDFParams");
        if (params == null) fail("the ConcatKDF has no ConcatKDFParams");
        String digest = DIGESTS.getOrDefault(algorithm(child(params, DS, "DigestMethod")), "");
        if (digest.isEmpty() || "SHA-1".equals(digest)) fail("the ConcatKDF digest " + named(algorithm(child(params, DS, "DigestMethod"))) + " is not supported (SHA-256/384/512)");
        byte[] otherInfo = concat(bitString(params, "AlgorithmID"), bitString(params, "PartyUInfo"), bitString(params, "PartyVInfo"),
            bitString(params, "SuppPubInfo"), bitString(params, "SuppPrivInfo"));
        Element value = descendant(child(agreement, XENC, "OriginatorKeyInfo"), DSIG11, "ECKeyValue");
        if (value == null) fail("the AgreementMethod has no originator ECKeyValue");
        Element curve = child(value, DSIG11, "NamedCurve");
        ASN1ObjectIdentifier oid = curve == null ? null : CURVES.get(curve.getAttribute("URI"));
        ECNamedDomainParameters domain = (ECNamedDomainParameters) key.getParameters();
        if (oid == null || !oid.equals(domain.getName())) fail("the originator key is not on the decryption key's curve");
        byte[] point = base64(text(child(value, DSIG11, "PublicKey")));
        return crypto(() -> {
            ECPublicKeyParameters originator = new ECPublicKeyParameters(domain.getCurve().decodePoint(point), domain);
            ECDHBasicAgreement ecdh = new ECDHBasicAgreement();
            ecdh.init(key);
            BigInteger shared = ecdh.calculateAgreement(originator);
            byte[] z = SpKey.fixed(shared, (domain.getCurve().getFieldSize() + 7) / 8);
            Digest hash = digest(digest);
            byte[] out = new byte[length];
            byte[] block = new byte[hash.getDigestSize()];
            for (int counter = 1, offset = 0; offset < length; counter++, offset += block.length) {
                hash.update(new byte[] {(byte) (counter >>> 24), (byte) (counter >>> 16), (byte) (counter >>> 8), (byte) counter}, 0, 4);
                hash.update(z, 0, z.length);
                hash.update(otherInfo, 0, otherInfo.length);
                hash.doFinal(block, 0);
                System.arraycopy(block, 0, out, offset, Math.min(block.length, length - offset));
            }
            return out;
        });
    }

    /** A ConcatKDFParams attribute: hex, whose first octet counts the padding bits (it must be 0). */
    private static byte[] bitString(Element params, String name) {
        String hex = params.getAttribute(name);
        if (hex.isEmpty()) return new byte[0];
        if (hex.length() % 2 != 0 || hex.length() < 2 || !hex.startsWith("00")) fail("ConcatKDFParams " + name + " is not a whole-octet bit string");
        try {
            return java.util.HexFormat.of().parseHex(hex.substring(2));
        } catch (IllegalArgumentException err) {
            Caught.warn(err);
            fail("ConcatKDFParams " + name + " is not hex");
            return new byte[0];
        }
    }

    private static byte[] gcm(byte[] key, byte[] blob) throws InvalidCipherTextException {
        if (blob.length < 12 + 16) throw new IllegalArgumentException("GCM ciphertext too short");
        GCMBlockCipher gcm = (GCMBlockCipher) GCMBlockCipher.newInstance(AESEngine.newInstance());
        gcm.init(false, new AEADParameters(new KeyParameter(key), 128, Arrays.copyOf(blob, 12)));
        byte[] out = new byte[gcm.getOutputSize(blob.length - 12)];
        int n = gcm.processBytes(blob, 12, blob.length - 12, out, 0);
        n += gcm.doFinal(out, n);
        return Arrays.copyOf(out, n);
    }

    /**
     * AES-CBC. XML Encryption section 5.2 defines only the last octet of the padding (its count);
     * the other padding octets are arbitrary and are not checked.
     */
    private static byte[] cbc(byte[] key, byte[] blob) {
        if (blob.length < 32 || blob.length % 16 != 0) throw new IllegalArgumentException("CBC length");
        org.bouncycastle.crypto.BlockCipher cbc = CBCBlockCipher.newInstance(AESEngine.newInstance());
        cbc.init(false, new ParametersWithIV(new KeyParameter(key), blob, 0, 16));
        byte[] plain = new byte[blob.length - 16];
        for (int offset = 0; offset < plain.length; offset += 16) cbc.processBlock(blob, 16 + offset, plain, offset);
        int pad = plain[plain.length - 1] & 0xff;
        if (pad < 1 || pad > 16) throw new IllegalArgumentException("CBC padding");
        return Arrays.copyOf(plain, plain.length - pad);
    }

    private interface Step {
        byte[] run() throws Exception;
    }

    private static byte[] crypto(Step step) {
        try {
            return step.run();
        } catch (Exception err) {
            Caught.warn(err);
            throw new SamlError("decryption", FAILED, err);
        }
    }

    private static void needs(DecryptionKey key, String type, String alg) {
        if (!key.type.equals(type)) {
            fail("the content key is protected with " + alg + ", which needs a " + type + " decryption key; this service provider's is " + key.type);
        }
    }

    private static int kemCiphertextLength(MLKEMParameters parameters) {
        if (parameters == MLKEMParameters.ml_kem_512) return 768;
        if (parameters == MLKEMParameters.ml_kem_768) return 1088;
        return 1568;
    }

    static Digest digest(String name) {
        return switch (name) {
            case "SHA-1" -> new SHA1Digest();
            case "SHA-256" -> new SHA256Digest();
            case "SHA-384" -> new SHA384Digest();
            default -> new SHA512Digest();
        };
    }

    private static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) length += part.length;
        byte[] out = new byte[length];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    private static Element child(Element parent, String ns, String local) {
        if (parent == null) return null;
        for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element element && ns.equals(element.getNamespaceURI()) && local.equals(element.getLocalName())) return element;
        }
        return null;
    }

    private static Element descendant(Element parent, String ns, String local) {
        List<Element> found = descendants(parent, ns, local);
        return found.isEmpty() ? null : found.get(0);
    }

    private static List<Element> descendants(Element parent, String ns, String local) {
        List<Element> out = new ArrayList<>();
        if (parent == null) return out;
        var nodes = parent.getElementsByTagNameNS(ns, local);
        for (int i = 0; i < nodes.getLength(); i++) out.add((Element) nodes.item(i));
        return out;
    }

    private static String algorithm(Element element) {
        return algorithm(element, "");
    }

    private static String algorithm(Element element, String absent) {
        if (element == null || !element.hasAttribute("Algorithm")) return absent;
        return element.getAttribute("Algorithm");
    }

    private static String text(Element element) {
        return element == null ? "" : element.getTextContent();
    }

    private static String named(String alg) {
        return alg == null || alg.isEmpty() ? "(none)" : alg;
    }

    private static byte[] base64(String value) {
        try {
            return Base64.getMimeDecoder().decode(value.replaceAll("\\s+", ""));
        } catch (IllegalArgumentException err) {
            Caught.warn(err);
            fail("a CipherValue is not base64");
            return new byte[0];
        }
    }

    private static void fail(String message) {
        throw new SamlError("decryption", message);
    }
}
