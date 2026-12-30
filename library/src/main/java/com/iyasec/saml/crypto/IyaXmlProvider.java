// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import com.iyasec.saml.Caught;
import com.iyasec.saml.XmlEncryption;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.HexFormat;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Base64;
import java.util.Map;
import org.apache.xml.security.algorithms.SignatureAlgorithm;
import org.apache.xml.security.algorithms.SignatureAlgorithmSpi;
import org.apache.xml.security.exceptions.AlgorithmAlreadyRegisteredException;
import org.apache.xml.security.signature.XMLSignatureException;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.RFC3394WrapEngine;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * This library's own XML cryptography, for what no released Apache Santuario supports
 * ({@link AlgorithmTable} names the rows and the release expected to add each):
 *
 * <ul>
 *   <li>The ML-DSA-44/65/87, SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s SignatureMethods
 *       (draft-eastlake-rfc9231bis-xmlsec-uris, pure, empty context), as Santuario
 *       {@link SignatureAlgorithmSpi}s registered through {@link SignatureAlgorithm#register}, so
 *       Santuario parses, canonicalizes and digests and only the signature primitive is here.
 *       Their signing and verification methods therefore go through Santuario too. The SPIs
 *       work only inside this library's own calls ({@link #registerSignatureMethods}).</li>
 *   <li>ML-KEM-512/768/1024 key encapsulation with HKDF (the HKDF output is the content key).</li>
 *   <li>ECDH-ES with ConcatKDF and AES key wrap: Santuario 4.0.4 has it, and refuses the empty
 *       ConcatKDFParams bit string {@code "00"} that iya-sts sends.</li>
 * </ul>
 *
 * The primitives are Bouncy Castle's lightweight API; no security provider is registered.
 */
public final class IyaXmlProvider implements XmlProvider {
    public static final IyaXmlProvider INSTANCE = new IyaXmlProvider();
    private static final String PQ = "http://www.w3.org/2026/08/xmldsig-more#";
    private static final SecureRandom RANDOM = new SecureRandom();

    /** The SPI class for each post-quantum SignatureMethod this code implements. */
    private static final Map<String, Class<? extends SignatureAlgorithmSpi>> SPIS = Map.of(
        PQ + "ml-dsa-44", MlDsa44.class,
        PQ + "ml-dsa-65", MlDsa65.class,
        PQ + "ml-dsa-87", MlDsa87.class,
        PQ + "slh-dsa-sha2-128s", SlhDsaSha2128s.class,
        PQ + "slh-dsa-shake-128s", SlhDsaShake128s.class);

    private static final Map<String, String> PRFS = Map.of(
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", "SHA-256",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384", "SHA-384",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512", "SHA-512");
    private static final String DSIG_MORE_2021 = "http://www.w3.org/2021/04/xmldsig-more#";
    private static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
    private static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";
    private static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    private static final String DSIG11 = "http://www.w3.org/2009/xmldsig11#";
    private static final Map<String, Integer> WRAPS = Map.of(XENC + "kw-aes128", 16, XENC + "kw-aes192", 24, XENC + "kw-aes256", 32);
    private static final Map<String, String> DIGESTS = Map.of(
        XENC + "sha256", "SHA-256", "http://www.w3.org/2001/04/xmldsig-more#sha384", "SHA-384", XENC + "sha512", "SHA-512");

    private IyaXmlProvider() {}

    /** What {@link PostQuantumSpi#engineGetJCEProviderName} answers, so a registration can be told to be ours. */
    static final String SPI_PROVIDER_NAME = "com.iyasec.saml.crypto.IyaXmlProvider (Bouncy Castle lightweight API)";

    /**
     * Registers the SPI of every {@link Provider#IYA} SignatureMethod row with Santuario. Called
     * once, from {@link SantuarioXmlProvider}'s class initialiser; a row moved to
     * {@link Provider#STANDARD} is no longer registered, so Santuario's own implementation runs.
     *
     * <p><b>Santuario's table of SignatureMethods is process-wide</b> (one per class loader),
     * so the registration is visible to every other user of Santuario in the process. It
     * does not let them verify or sign with these methods: each SPI works only inside a call
     * this library makes ({@link #within}), and anywhere else it refuses to initialise, as an
     * unregistered method would. When another implementation already holds one of the URIs
     * (another component, or a future Santuario release), that method is refused here at
     * every use (fail closed, {@link #ours}); the other methods are unaffected.
     */
    static void registerSignatureMethods() {
        for (AlgorithmTable.Row row : AlgorithmTable.rows(AlgorithmTable.Kind.XML_SIGNATURE_METHOD, Provider.IYA)) {
            Class<? extends SignatureAlgorithmSpi> spi = SPIS.get(row.name());
            if (spi == null) throw new IllegalStateException("no implementation for " + row.name());
            register(row.name(), spi);
        }
    }

    /**
     * Registers one SPI, and checks that the implementation now registered for the URI is
     * this library's.
     *
     * @return whether it is; when it is not, the error is logged and {@link #ours} refuses the method
     */
    static boolean register(String uri, Class<? extends SignatureAlgorithmSpi> spi) {
        try {
            SignatureAlgorithm.register(uri, spi);
        } catch (AlgorithmAlreadyRegisteredException err) {
            // Registered before: by this library in another initialisation, or by someone else.
            Caught.warn(err);
        } catch (Exception err) {
            Caught.error(err);
            throw new IllegalStateException("the SignatureMethod " + uri + " cannot be registered", err);
        }
        try {
            ours(uri);
            return true;
        } catch (IllegalStateException err) {
            Caught.error(err);
            return false;
        }
    }

    /**
     * Fails unless Santuario's implementation of the SignatureMethod is this library's.
     *
     * @throws IllegalStateException when another implementation is registered for the URI
     */
    static void ours(String uri) {
        String provider;
        try {
            provider = new SignatureAlgorithm(SantuarioXmlProvider.emptyDocument(), uri).getJCEProviderName();
        } catch (Exception err) {
            Caught.error(err);
            throw new IllegalStateException("the SignatureMethod " + uri + " has no usable implementation", err);
        }
        if (!SPI_PROVIDER_NAME.equals(provider)) {
            throw new IllegalStateException("the SignatureMethod " + uri + " is registered with Santuario by another component ("
                + provider + "); this library does not use it");
        }
    }

    /** How deep the current thread is inside a call of this library that may use the SPIs. */
    private static final ThreadLocal<int[]> ACTIVE = ThreadLocal.withInitial(() -> new int[1]);

    /** A step that may throw. */
    @FunctionalInterface
    interface Step<T> {
        T run() throws Exception;
    }

    /** Runs a step during which this thread may initialise the post-quantum SPIs. */
    static <T> T within(Step<T> step) throws Exception {
        int[] depth = ACTIVE.get();
        depth[0]++;
        try {
            return step.run();
        } finally {
            depth[0]--;
        }
    }

    private static void requireActive(String name) throws XMLSignatureException {
        if (ACTIVE.get()[0] == 0) {
            throw new XMLSignatureException("empty", new Object[] {name + " is available only to com.iyasec.saml"});
        }
    }

    /** @return the SignatureMethods this code implements (the table decides whether it is used) */
    public static java.util.Set<String> signatureMethods() {
        return SPIS.keySet();
    }

    @Override
    public boolean verifyValue(String method, PublicKey key, byte[] data, byte[] signature) {
        return SantuarioXmlProvider.INSTANCE.verifyValue(method, key, data, signature);
    }

    @Override
    public byte[] signValue(String method, Key key, byte[] data) throws Exception {
        return SantuarioXmlProvider.INSTANCE.signValue(method, key, data);
    }

    @Override
    public boolean verifyEnveloped(Element signature, Element target, String method, PublicKey key) {
        return SantuarioXmlProvider.INSTANCE.verifyEnveloped(signature, target, method, key);
    }

    @Override
    public Element signEnveloped(Element target, String id, Node before, String method, String digestMethod, Key key) throws Exception {
        return SantuarioXmlProvider.INSTANCE.signEnveloped(target, id, before, method, digestMethod, key);
    }

    /**
     * ML-KEM decapsulation, then HKDF (no salt, the Info and PRF the caller checked): the
     * output is the content key.
     */
    @Override
    public byte[] contentKey(Element encryptedKey, String method, String contentCipher, int keyLength,
                             PrivateKey jdkKey, AsymmetricKeyParameter key) throws Exception {
        // The policy again, so a direct caller gets the checks the facade makes.
        XmlEncryption.checkStructure(encryptedKey);
        if (!method.equals(algorithm(child(encryptedKey, XENC, "EncryptionMethod")))) throw new IllegalArgumentException("the key method is not " + method);
        if (AlgorithmTable.provider(AlgorithmTable.Kind.XML_CONTENT_CIPHER, contentCipher) == null) throw new IllegalArgumentException("content cipher " + contentCipher);
        if (WRAPS.containsKey(method)) {
            if (!(key instanceof ECPrivateKeyParameters ec)) throw new IllegalArgumentException("not an EC key");
            XmlEncryption.checkKeyAgreement(encryptedKey, ec);
            return ecdhEsUnwrap(encryptedKey, method, ec);
        }
        if (!(key instanceof MLKEMPrivateKeyParameters dk)) throw new IllegalArgumentException("not an ML-KEM key");
        MLKEMParameters set = dk.getParameters();
        String size = set == MLKEMParameters.ml_kem_512 ? "512" : set == MLKEMParameters.ml_kem_768 ? "768" : set == MLKEMParameters.ml_kem_1024 ? "1024" : "";
        if (size.isEmpty() || !method.endsWith("-" + size)) throw new IllegalArgumentException("the ML-KEM key is not for " + method);
        XmlEncryption.checkMlKem(encryptedKey, contentCipher, keyLength);
        Element method0 = child(encryptedKey, XENC, "EncryptionMethod");
        Element params = child(child(method0, XENC11, "KeyDerivationMethod"), DSIG_MORE_2021, "HKDFParams");
        String prf = PRFS.get(algorithm(child(params, DSIG_MORE_2021, "PRF")));
        if (prf == null) throw new IllegalArgumentException("HKDF PRF");
        byte[] info = decode(text(child(params, DSIG_MORE_2021, "Info")));
        byte[] cipherValue = decode(text(child(child(encryptedKey, XENC, "CipherData"), XENC, "CipherValue")));
        if (cipherValue.length != kemCiphertextLength(dk.getParameters())) throw new IllegalArgumentException("ML-KEM ciphertext length");
        byte[] secret = new MLKEMExtractor(dk).extractSecret(cipherValue);
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(digest(prf));
        hkdf.init(new HKDFParameters(secret, null, info));
        byte[] derived = new byte[keyLength];
        hkdf.generateBytes(derived, 0, keyLength);
        return derived;
    }

    /**
     * ECDH-ES (XML Encryption 1.1 section 5.6.2) with ConcatKDF (section 5.4.1), then AES key
     * unwrap (RFC 3394). Santuario 4.0.4 refuses an empty ConcatKDFParams bit string written
     * {@code "00"} (the padding octet alone), which iya-sts sends, so this stays here; the caller
     * has checked every parameter and that the originator point is on the key's curve.
     */
    private static byte[] ecdhEsUnwrap(Element encryptedKey, String wrapMethod, ECPrivateKeyParameters key) throws Exception {
        int length = WRAPS.get(wrapMethod);
        Element agreement = descendant(child(encryptedKey, DS, "KeyInfo"), XENC, "AgreementMethod");
        Element params = child(child(agreement, XENC11, "KeyDerivationMethod"), XENC11, "ConcatKDFParams");
        Digest hash = digest(DIGESTS.get(algorithm(child(params, DS, "DigestMethod"))));
        ByteArrayOutputStream otherInfo = new ByteArrayOutputStream();
        for (String name : new String[] {"AlgorithmID", "PartyUInfo", "PartyVInfo", "SuppPubInfo", "SuppPrivInfo"}) {
            String hex = params.getAttribute(name);
            if (!hex.isEmpty()) otherInfo.writeBytes(HexFormat.of().parseHex(hex.substring(2)));
        }
        byte[] info = otherInfo.toByteArray();
        Element value = descendant(child(agreement, XENC, "OriginatorKeyInfo"), DSIG11, "ECKeyValue");
        byte[] point = decode(text(child(value, DSIG11, "PublicKey")));
        ECNamedDomainParameters domain = (ECNamedDomainParameters) key.getParameters();
        ECPublicKeyParameters originator = new ECPublicKeyParameters(domain.getCurve().decodePoint(point), domain);
        ECDHBasicAgreement ecdh = new ECDHBasicAgreement();
        ecdh.init(key);
        BigInteger shared = ecdh.calculateAgreement(originator);
        byte[] z = fixed(shared, (domain.getCurve().getFieldSize() + 7) / 8);
        byte[] kek = new byte[length];
        byte[] block = new byte[hash.getDigestSize()];
        for (int counter = 1, offset = 0; offset < length; counter++, offset += block.length) {
            hash.update(new byte[] {(byte) (counter >>> 24), (byte) (counter >>> 16), (byte) (counter >>> 8), (byte) counter}, 0, 4);
            hash.update(z, 0, z.length);
            hash.update(info, 0, info.length);
            hash.doFinal(block, 0);
            System.arraycopy(block, 0, kek, offset, Math.min(block.length, length - offset));
        }
        byte[] wrapped = decode(text(child(child(encryptedKey, XENC, "CipherData"), XENC, "CipherValue")));
        RFC3394WrapEngine wrap = new RFC3394WrapEngine(AESEngine.newInstance());
        wrap.init(false, new KeyParameter(kek));
        return wrap.unwrap(wrapped, 0, wrapped.length);
    }

    private static byte[] fixed(BigInteger value, int size) {
        byte[] raw = value.toByteArray();
        if (raw.length == size) return raw;
        byte[] out = new byte[size];
        if (raw.length > size) System.arraycopy(raw, raw.length - size, out, 0, size);
        else System.arraycopy(raw, 0, out, size - raw.length, raw.length);
        return out;
    }

    private static Element descendant(Element parent, String ns, String local) {
        if (parent == null) return null;
        var nodes = parent.getElementsByTagNameNS(ns, local);
        return nodes.getLength() == 0 ? null : (Element) nodes.item(0);
    }

    @Override
    public byte[] decryptContent(Element encryptedData, String contentCipher, byte[] contentKey) {
        throw new UnsupportedOperationException("no content cipher is routed to this library's own code");
    }

    private static int kemCiphertextLength(MLKEMParameters parameters) {
        if (parameters == MLKEMParameters.ml_kem_512) return 768;
        if (parameters == MLKEMParameters.ml_kem_768) return 1088;
        return 1568;
    }

    private static Digest digest(String name) {
        return switch (name == null ? "" : name) {
            case "SHA-256" -> new SHA256Digest();
            case "SHA-384" -> new SHA384Digest();
            case "SHA-512" -> new SHA512Digest();
            default -> throw new IllegalArgumentException("the digest " + name + " is not supported");
        };
    }

    private static Element child(Element parent, String ns, String local) {
        if (parent == null) return null;
        for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element element && ns.equals(element.getNamespaceURI()) && local.equals(element.getLocalName())) return element;
        }
        return null;
    }

    private static String algorithm(Element element) {
        return element == null ? "" : element.getAttribute("Algorithm");
    }

    private static String text(Element element) {
        return element == null ? "" : element.getTextContent();
    }

    private static byte[] decode(String value) {
        return Base64.getMimeDecoder().decode(value.replaceAll("\\s+", ""));
    }

    /**
     * A signing key held in Bouncy Castle's lightweight form (ML-DSA or SLH-DSA), handed to
     * Santuario's {@code XMLSignature.sign} and from there to this library's SPI.
     */
    public static final class LightweightKey implements Key {
        private static final long serialVersionUID = 1L;
        private final transient AsymmetricKeyParameter key;

        public LightweightKey(AsymmetricKeyParameter key) {
            this.key = key;
        }

        @Override
        public String getAlgorithm() {
            return key == null ? "none" : key.getClass().getSimpleName().replace("PrivateKeyParameters", "");
        }

        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }
    }

    /**
     * A post-quantum SignatureMethod for Santuario: pure ML-DSA or SLH-DSA with an empty
     * context, over the octets Santuario feeds it (the canonical SignedInfo, or a query).
     * One instance per signature; never shared between threads.
     */
    public abstract static class PostQuantumSpi extends SignatureAlgorithmSpi {
        private final String uri;
        private final String name;
        private final String oid;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private byte[] publicKey;
        private AsymmetricKeyParameter privateKey;

        protected PostQuantumSpi(String uri, String name, String oid) {
            this.uri = uri;
            this.name = name;
            this.oid = oid;
        }

        @Override
        protected String engineGetURI() {
            return uri;
        }

        @Override
        protected String engineGetJCEAlgorithmString() {
            return name;
        }

        @Override
        protected String engineGetJCEProviderName() {
            return SPI_PROVIDER_NAME;
        }

        @Override
        protected void engineUpdate(byte[] input) {
            buffer.write(input, 0, input.length);
        }

        @Override
        protected void engineUpdate(byte input) {
            buffer.write(input);
        }

        @Override
        protected void engineUpdate(byte[] buf, int offset, int len) {
            buffer.write(buf, offset, len);
        }

        @Override
        protected void engineInitSign(Key signingKey) throws XMLSignatureException {
            requireActive(name);
            AsymmetricKeyParameter key = signingKey instanceof LightweightKey light ? light.key : null;
            boolean fits = name.startsWith("ML-DSA")
                ? key instanceof MLDSAPrivateKeyParameters ml && mlParameters().equals(ml.getParameters())
                : key instanceof SLHDSAPrivateKeyParameters slh && slhParameters().equals(slh.getParameters());
            if (!fits) throw new XMLSignatureException("empty", new Object[] {"the key does not sign with " + name});
            privateKey = key;
            publicKey = null;
            buffer.reset();
        }

        @Override
        protected void engineInitSign(Key signingKey, SecureRandom secureRandom) throws XMLSignatureException {
            engineInitSign(signingKey);
        }

        @Override
        protected void engineInitSign(Key signingKey, AlgorithmParameterSpec algorithmParameterSpec) throws XMLSignatureException {
            throw new XMLSignatureException("empty", new Object[] {name + " takes no parameters"});
        }

        @Override
        protected byte[] engineSign() throws XMLSignatureException {
            if (privateKey == null) throw new XMLSignatureException("empty", new Object[] {"not initialised for signing"});
            byte[] data = buffer.toByteArray();
            buffer.reset();
            try {
                if (privateKey instanceof MLDSAPrivateKeyParameters) {
                    MLDSASigner signer = new MLDSASigner();
                    signer.init(true, new ParametersWithRandom(privateKey, RANDOM));
                    signer.update(data, 0, data.length);
                    return signer.generateSignature();
                }
                SLHDSASigner signer = new SLHDSASigner();
                signer.init(true, new ParametersWithRandom(privateKey, RANDOM));
                return signer.generateSignature(data);
            } catch (Exception err) {
                Caught.error(err);
                throw new XMLSignatureException(err);
            }
        }

        /** Accepts only a public key whose SubjectPublicKeyInfo carries this method's OID, with no parameters. */
        @Override
        protected void engineInitVerify(Key verificationKey) throws XMLSignatureException {
            requireActive(name);
            byte[] encoded = verificationKey instanceof PublicKey pub ? pub.getEncoded() : null;
            byte[] raw = null;
            try {
                if (encoded != null) {
                    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(encoded);
                    if (oid.equals(spki.getAlgorithm().getAlgorithm().getId()) && spki.getAlgorithm().getParameters() == null) {
                        raw = spki.getPublicKeyData().getOctets();
                    }
                }
            } catch (RuntimeException err) {
                Caught.warn(err);
            }
            if (raw == null) throw new XMLSignatureException("empty", new Object[] {"the key is not an " + name + " key"});
            publicKey = raw;
            privateKey = null;
            buffer.reset();
        }

        @Override
        protected boolean engineVerify(byte[] signature) {
            if (publicKey == null) return false;
            byte[] data = buffer.toByteArray();
            buffer.reset();
            return name.startsWith("ML-DSA")
                ? IyaJoseProvider.verifyMlDsa(name, publicKey, new byte[0], data, signature)
                : IyaJoseProvider.verifySlhDsa(name, publicKey, data, signature);
        }

        @Override
        protected void engineSetParameter(AlgorithmParameterSpec params) throws XMLSignatureException {
            throw new XMLSignatureException("empty", new Object[] {name + " takes no parameters"});
        }

        @Override
        protected void engineSetHMACOutputLength(int length) throws XMLSignatureException {
            throw new XMLSignatureException("empty", new Object[] {name + " is not an HMAC"});
        }

        private MLDSAParameters mlParameters() {
            return switch (name) {
                case "ML-DSA-44" -> MLDSAParameters.ml_dsa_44;
                case "ML-DSA-65" -> MLDSAParameters.ml_dsa_65;
                default -> MLDSAParameters.ml_dsa_87;
            };
        }

        private SLHDSAParameters slhParameters() {
            return "SLH-DSA-SHA2-128s".equals(name) ? SLHDSAParameters.sha2_128s : SLHDSAParameters.shake_128s;
        }
    }

    /** ML-DSA-44 ({@code id-ml-dsa-44}, RFC 9881). */
    public static final class MlDsa44 extends PostQuantumSpi {
        public MlDsa44() {
            super(PQ + "ml-dsa-44", "ML-DSA-44", "2.16.840.1.101.3.4.3.17");
        }
    }

    /** ML-DSA-65 ({@code id-ml-dsa-65}). */
    public static final class MlDsa65 extends PostQuantumSpi {
        public MlDsa65() {
            super(PQ + "ml-dsa-65", "ML-DSA-65", "2.16.840.1.101.3.4.3.18");
        }
    }

    /** ML-DSA-87 ({@code id-ml-dsa-87}). */
    public static final class MlDsa87 extends PostQuantumSpi {
        public MlDsa87() {
            super(PQ + "ml-dsa-87", "ML-DSA-87", "2.16.840.1.101.3.4.3.19");
        }
    }

    /** SLH-DSA-SHA2-128s ({@code id-slh-dsa-sha2-128s}, RFC 9909). */
    public static final class SlhDsaSha2128s extends PostQuantumSpi {
        public SlhDsaSha2128s() {
            super(PQ + "slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20");
        }
    }

    /** SLH-DSA-SHAKE-128s ({@code id-slh-dsa-shake-128s}). */
    public static final class SlhDsaShake128s extends PostQuantumSpi {
        public SlhDsaShake128s() {
            super(PQ + "slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.26");
        }
    }
}
