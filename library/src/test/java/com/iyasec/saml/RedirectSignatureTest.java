// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The HTTP-Redirect query signature (SigAlg + Signature) through Bindings.readRedirect:
 * the XML path's method set, the key type bound to the method, RSA of 2048 bits or more,
 * and only the configured certificate trusted.
 */
class RedirectSignatureTest {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String XML = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_r1\" Version=\"2.0\"/>";
    private static final String RSA_SHA256 = XmlSignature.RSA_SHA256;
    private static final String RSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    private static final String RSA_SHA512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
    private static final String RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    private static final KeyPair CA = jdkPair("RSA", 2048);

    /** A signer and the certificate that carries its public key. */
    record Signer(Function<byte[], byte[]> sign, X509Certificate certificate) {}

    // ---- keys and certificates -----------------------------------------------------------

    private static KeyPair jdkPair(String type, Object size) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(type);
            if (size instanceof Integer bits) generator.initialize(bits);
            else generator.initialize(new ECGenParameterSpec((String) size));
            return generator.generateKeyPair();
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    /** A certificate for the subject key, signed by the test CA (the library never checks it). */
    private static X509Certificate certificate(SubjectPublicKeyInfo spki) {
        try {
            AlgorithmIdentifier sha256Rsa = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, org.bouncycastle.asn1.DERNull.INSTANCE);
            V3TBSCertificateGenerator tbs = new V3TBSCertificateGenerator();
            tbs.setSerialNumber(new ASN1Integer(new BigInteger(64, RANDOM)));
            tbs.setSignature(sha256Rsa);
            tbs.setIssuer(new X500Name("CN=redirect test CA"));
            tbs.setSubject(new X500Name("CN=redirect test IdP"));
            tbs.setStartDate(new Time(new Date(System.currentTimeMillis() - 60_000)));
            tbs.setEndDate(new Time(new Date(System.currentTimeMillis() + 86_400_000L)));
            tbs.setSubjectPublicKeyInfo(spki);
            TBSCertificate body = tbs.generateTBSCertificate();
            byte[] signature = jdkSign(CA.getPrivate(), "SHA256withRSA", body.getEncoded(ASN1Encoding.DER));
            ASN1EncodableVector cert = new ASN1EncodableVector();
            cert.add(body);
            cert.add(sha256Rsa);
            cert.add(new DERBitString(signature));
            byte[] der = new DERSequence(cert).getEncoded(ASN1Encoding.DER);
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    private static byte[] jdkSign(PrivateKey key, String algorithm, byte[] data) {
        try {
            Signature signature = Signature.getInstance(algorithm);
            signature.initSign(key);
            signature.update(data);
            return signature.sign();
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    /** A JDK RSA or EC key pair, signing with the named JDK algorithm. */
    static Signer jdk(KeyPair pair, String algorithm) {
        return new Signer(data -> jdkSign(pair.getPrivate(), algorithm, data),
                certificate(SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded())));
    }

    static Signer mlDsa(MLDSAParameters parameters, String oid) {
        MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
        generator.init(new MLDSAKeyGenerationParameters(RANDOM, parameters));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        byte[] publicKey = ((MLDSAPublicKeyParameters) pair.getPublic()).getEncoded();
        return new Signer(data -> {
            try {
                MLDSASigner signer = new MLDSASigner();
                signer.init(true, pair.getPrivate());
                signer.update(data, 0, data.length);
                return signer.generateSignature();
            } catch (Exception err) {
                throw new IllegalStateException(err);
            }
        }, certificate(new SubjectPublicKeyInfo(new AlgorithmIdentifier(new ASN1ObjectIdentifier(oid)), publicKey)));
    }

    static Signer slhDsa() {
        SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
        generator.init(new SLHDSAKeyGenerationParameters(RANDOM, SLHDSAParameters.sha2_128s));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        byte[] publicKey = ((SLHDSAPublicKeyParameters) pair.getPublic()).getEncoded();
        return new Signer(data -> {
            SLHDSASigner signer = new SLHDSASigner();
            signer.init(true, pair.getPrivate());
            return signer.generateSignature(data);
        }, certificate(new SubjectPublicKeyInfo(new AlgorithmIdentifier(new ASN1ObjectIdentifier("2.16.840.1.101.3.4.3.20")), publicKey)));
    }

    // ---- the query ------------------------------------------------------------------------

    /** A signed HTTP-Redirect query for a Response, as an IdP sends it, labelled with sigAlg. */
    static String query(String sigAlg, Signer signer) {
        String message = Base64.getEncoder().encodeToString(Bindings.deflateRaw(XML.getBytes(StandardCharsets.UTF_8)));
        String signed = "SAMLResponse=" + Bindings.uriEscape(message) + "&RelayState=" + Bindings.uriEscape("/after login")
                + "&SigAlg=" + Bindings.uriEscape(sigAlg);
        byte[] signature = signer.sign().apply(signed.getBytes(StandardCharsets.UTF_8));
        return signed + "&Signature=" + Bindings.uriEscape(Base64.getEncoder().encodeToString(signature));
    }

    static Map<String, Object> read(String sigAlg, Signer signer, X509Certificate configured) {
        return Bindings.readRedirect(query(sigAlg, signer), "SAMLResponse", List.of(configured));
    }

    static void assertVerifies(String sigAlg, Signer signer) {
        Map<String, Object> out = read(sigAlg, signer, signer.certificate());
        assertEquals(true, out.get("signed"), sigAlg);
        assertEquals(XML, out.get("xml"));
        assertEquals("/after login", out.get("relayState"));
    }

    static void assertRefused(String sigAlg, Signer signer, X509Certificate configured) {
        SamlError err = assertThrows(SamlError.class, () -> read(sigAlg, signer, configured), sigAlg);
        assertEquals("signature", err.code);
    }

    // ---- the tests ------------------------------------------------------------------------

    @Test
    void theRedirectBindingAcceptsExactlyTheXmlMethods() {
        assertSame(XmlSignature.SIGNATURE_ALGORITHMS, XmlSignature.QUERY_ALGORITHMS);
    }

    @Test
    void refusesAnRsaKeyUnder2048Bits() {
        Signer small = jdk(jdkPair("RSA", 1024), "SHA256withRSA");
        assertRefused(RSA_SHA256, small, small.certificate());
    }

    @Test
    void refusesAnRsaSha256LabelOnAnEcdsaSignature() {
        KeyPair ec = jdkPair("EC", "secp256r1");
        Signer der = jdk(ec, "SHA256withECDSA");
        Signer raw = new Signer(data -> jdkSign(ec.getPrivate(), "SHA256withECDSAinP1363Format", data), der.certificate());
        assertRefused(RSA_SHA256, der, der.certificate());
        assertRefused(RSA_SHA256, raw, der.certificate());
        // The same signatures verify under their own label, so only the label/key mismatch refuses them.
        assertVerifies(XmlSignature.ECDSA_SHA256, der);
        assertVerifies(XmlSignature.ECDSA_SHA256, raw);
    }

    @Test
    void everyAcceptedMethodVerifiesWithItsOwnKey() {
        Set<String> verified = new TreeSet<>();
        KeyPair rsa2048 = jdkPair("RSA", 2048);
        KeyPair rsa3072 = jdkPair("RSA", 3072);
        Map<String, List<Signer>> cases = Map.of(
                RSA_SHA256, List.of(jdk(rsa2048, "SHA256withRSA"), jdk(rsa3072, "SHA256withRSA")),
                RSA_SHA384, List.of(jdk(rsa2048, "SHA384withRSA"), jdk(rsa3072, "SHA384withRSA")),
                RSA_SHA512, List.of(jdk(rsa2048, "SHA512withRSA"), jdk(rsa3072, "SHA512withRSA")),
                XmlSignature.ECDSA_SHA256, List.of(jdk(jdkPair("EC", "secp256r1"), "SHA256withECDSAinP1363Format")),
                XmlSignature.ECDSA_SHA384, List.of(jdk(jdkPair("EC", "secp384r1"), "SHA384withECDSAinP1363Format")),
                XmlSignature.ML_DSA_44, List.of(mlDsa(MLDSAParameters.ml_dsa_44, "2.16.840.1.101.3.4.3.17")),
                XmlSignature.ML_DSA_65, List.of(mlDsa(MLDSAParameters.ml_dsa_65, "2.16.840.1.101.3.4.3.18")),
                XmlSignature.ML_DSA_87, List.of(mlDsa(MLDSAParameters.ml_dsa_87, "2.16.840.1.101.3.4.3.19")),
                XmlSignature.SLH_DSA_SHA2_128S, List.of(slhDsa()));
        for (Map.Entry<String, List<Signer>> entry : cases.entrySet()) {
            for (Signer signer : entry.getValue()) assertVerifies(entry.getKey(), signer);
            verified.add(entry.getKey());
        }
        assertEquals(new TreeSet<>(XmlSignature.QUERY_ALGORITHMS.keySet()), verified, "every SigAlg on the list has a passing case");
    }

    @Test
    void refusesAMethodWithAKeyOfAnotherKind() {
        Signer ml65 = mlDsa(MLDSAParameters.ml_dsa_65, "2.16.840.1.101.3.4.3.18");
        assertRefused(XmlSignature.ML_DSA_44, ml65, ml65.certificate());
        Signer ml44 = mlDsa(MLDSAParameters.ml_dsa_44, "2.16.840.1.101.3.4.3.17");
        assertRefused(XmlSignature.ML_DSA_65, ml44, ml44.certificate());
        Signer rsa = jdk(jdkPair("RSA", 2048), "SHA256withRSA");
        assertRefused(XmlSignature.ECDSA_SHA256, rsa, rsa.certificate());
        assertRefused(XmlSignature.ML_DSA_44, rsa, rsa.certificate());
        Signer ec = jdk(jdkPair("EC", "secp256r1"), "SHA256withECDSAinP1363Format");
        assertRefused(XmlSignature.SLH_DSA_SHA2_128S, ec, ec.certificate());
    }

    @Test
    void refusesSha1AndUnknownMethods() {
        Signer rsa = jdk(jdkPair("RSA", 2048), "SHA1withRSA");
        assertRefused(RSA_SHA1, rsa, rsa.certificate());
        assertRefused("http://example.test/unknown", rsa, rsa.certificate());
        SamlError err = assertThrows(SamlError.class, () -> read(RSA_SHA1, rsa, rsa.certificate()));
        assertTrue(err.getMessage().contains("which is refused"), err.getMessage());
    }

    @Test
    void trustsOnlyTheConfiguredCertificate() {
        Signer signer = mlDsa(MLDSAParameters.ml_dsa_44, "2.16.840.1.101.3.4.3.17");
        Signer other = mlDsa(MLDSAParameters.ml_dsa_44, "2.16.840.1.101.3.4.3.17");
        assertRefused(XmlSignature.ML_DSA_44, signer, other.certificate());
        Signer rsa = jdk(jdkPair("RSA", 2048), "SHA256withRSA");
        assertRefused(RSA_SHA256, rsa, jdk(jdkPair("RSA", 2048), "SHA256withRSA").certificate());
    }
}
