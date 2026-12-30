// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the service provider signs (issue #78): an AuthnRequest over HTTP-Redirect (SigAlg) and
 * HTTP-POST (enveloped), and an ArtifactResolve, with every SignatureMethod {@link SpKey} offers,
 * each verified with the certificate; SP metadata by encryption key type; and generate-keys.
 *
 * <p>With {@code OUTBOUND_ARTIFACTS} set to a directory, each signed message is written there in
 * the iya-sts harness input format (sig-interop-vectors/OUTBOUND_SPEC.md section 11).
 */
class SigningAlgorithmsTest {
    static final Map<String, String> KEY_TYPE = Map.ofEntries(
        Map.entry(SpKey.RSA_SHA256, "rsa"), Map.entry(SpKey.RSA_SHA384, "rsa"), Map.entry(SpKey.RSA_SHA512, "rsa"),
        Map.entry(SpKey.ECDSA_SHA256, "ec-p256"), Map.entry(SpKey.ECDSA_SHA384, "ec-p384"), Map.entry(SpKey.ECDSA_SHA512, "ec-p521"),
        Map.entry(SpKey.ML_DSA_44, "ml-dsa-44"), Map.entry(SpKey.ML_DSA_65, "ml-dsa-65"), Map.entry(SpKey.ML_DSA_87, "ml-dsa-87"),
        Map.entry(SpKey.SLH_DSA_SHA2_128S, "slh-dsa-sha2-128s"), Map.entry(SpKey.SLH_DSA_SHAKE_128S, "slh-dsa-shake-128s"));
    /** What XmlSignature.verifyValue calls each method. */
    static final Map<String, String> VERIFIER = Map.ofEntries(
        Map.entry(SpKey.RSA_SHA256, "SHA256withRSA"), Map.entry(SpKey.RSA_SHA384, "SHA384withRSA"), Map.entry(SpKey.RSA_SHA512, "SHA512withRSA"),
        Map.entry(SpKey.ECDSA_SHA256, "SHA256withECDSA"), Map.entry(SpKey.ECDSA_SHA384, "SHA384withECDSA"), Map.entry(SpKey.ECDSA_SHA512, "SHA512withECDSA"),
        Map.entry(SpKey.ML_DSA_44, "ML-DSA-44"), Map.entry(SpKey.ML_DSA_65, "ML-DSA-65"), Map.entry(SpKey.ML_DSA_87, "ML-DSA-87"),
        Map.entry(SpKey.SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128s"), Map.entry(SpKey.SLH_DSA_SHAKE_128S, "SLH-DSA-SHAKE-128s"));

    record Pair(String keyPem, X509Certificate certificate) {}

    static Pair pair(String type) {
        if ("rsa".equals(type)) {
            // 3072 bits: iya-sts product mode refuses a smaller RSA SP key (saml.xmlSignatureMinRsaBits).
            Keys.KeyPair rsa = Keys.createSelfSigned("sp", 30, 3072);
            return new Pair(rsa.privateKeyPem(), rsa.certificate());
        }
        Keys.Generated generated = Keys.generate(type, 0);
        Keys.CertificateSubject subject = new Keys.CertificateSubject("sp " + type, "", List.of());
        return new Pair(generated.privateKeyPem(), Keys.certificate(generated.subjectPublicKeyInfo(), subject, SpKey.fromPem(generated.privateKeyPem()), subject, 30, false));
    }

    static Map<String, Object> config(Pair pair, String method) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entityId", StubIdp.SP_ENTITY);
        out.put("acsUrl", StubIdp.ACS);
        out.put("privateKey", pair.keyPem());
        out.put("certificate", Keys.certificatePem(pair.certificate()));
        out.put("idpMetadata", StubIdp.idpMetadata(null));
        if (method != null) out.put("signatureAlgorithm", method);
        return out;
    }

    /** Verifies an enveloped signature: the reference digest, then SignatureValue over exclusive-C14N SignedInfo. */
    static boolean envelopedVerifies(String xml, String method, X509Certificate certificate) {
        Element root = Xml.parse(xml, "signed").getDocumentElement();
        Element signature = Xml.children(root, Xml.DS, "Signature").get(0);
        Element signedInfo = Xml.children(signature, Xml.DS, "SignedInfo").get(0);
        Element signatureMethod = Xml.children(signedInfo, Xml.DS, "SignatureMethod").get(0);
        assertEquals(method, Xml.attr(signatureMethod, "Algorithm"));
        Element reference = Xml.children(signedInfo, Xml.DS, "Reference").get(0);
        String digestUri = Xml.attr(Xml.children(reference, Xml.DS, "DigestMethod").get(0), "Algorithm");
        assertEquals(SpKey.digestFor(method), digestUri);
        byte[] value = Base64.getMimeDecoder().decode(Xml.children(signature, Xml.DS, "SignatureValue").get(0).getTextContent());
        if (!verifies(certificate, method, XmlSignature.canonicalize(signedInfo, XmlSignature.EXC_C14N, null), value)) return false;
        root.removeChild(signature);
        try {
            byte[] digest = java.security.MessageDigest.getInstance(XmlSignature.DIGEST_ALGORITHMS.get(digestUri)).digest(XmlSignature.canonicalize(root, XmlSignature.EXC_C14N, null));
            return Base64.getEncoder().encodeToString(digest).equals(Xml.children(reference, Xml.DS, "DigestValue").get(0).getTextContent());
        } catch (java.security.NoSuchAlgorithmException err) {
            throw new IllegalStateException(err);
        }
    }

    static boolean redirectVerifies(String url, String method, X509Certificate certificate) {
        String query = url.substring(url.indexOf('?') + 1);
        int at = query.indexOf("&Signature=");
        String signed = query.substring(0, at);
        assertTrue(signed.endsWith("&SigAlg=" + java.net.URLEncoder.encode(method, StandardCharsets.UTF_8)), signed);
        byte[] signature = Base64.getDecoder().decode(URLDecoder.decode(query.substring(at + "&Signature=".length()), StandardCharsets.UTF_8));
        return verifies(certificate, method, signed.getBytes(StandardCharsets.UTF_8), signature);
    }

    /**
     * A method this library also accepts is verified by XmlSignature.verifyValue; the two it
     * signs with and does not accept on a received message (ecdsa-sha512, slh-dsa-shake-128s)
     * are verified here, independently, since the library refuses them.
     */
    static boolean verifies(X509Certificate certificate, String method, byte[] data, byte[] value) {
        if (XmlSignature.SIGNATURE_ALGORITHMS.containsKey(method)) return XmlSignature.verifyValue(certificate, VERIFIER.get(method), data, value);
        assertFalse(XmlSignature.verifyValue(certificate, VERIFIER.get(method), data, value), method + " is not accepted on a received message");
        try {
            if (SpKey.ECDSA_SHA512.equals(method)) {
                java.security.Signature verifier = java.security.Signature.getInstance("SHA512withECDSAinP1363Format");
                verifier.initVerify(certificate.getPublicKey());
                verifier.update(data);
                return verifier.verify(value);
            }
            if (SpKey.SLH_DSA_SHAKE_128S.equals(method)) {
                byte[] raw = org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(certificate.getPublicKey().getEncoded()).getPublicKeyData().getOctets();
                return JwsAlgorithms.verifySlhDsa("SLH-DSA-SHAKE-128s", raw, data, value);
            }
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
        throw new IllegalStateException("no independent verifier for " + method);
    }

    /** Every SignatureMethod offered has a passing sign-and-verify case on every message (the guard). */
    @Test
    void everyOfferedMethodSignsEveryMessage() throws Exception {
        assertEquals(SpKey.ALGORITHMS.size(), KEY_TYPE.size());
        Path out = System.getenv("OUTBOUND_ARTIFACTS") == null ? null : Path.of(System.getenv("OUTBOUND_ARTIFACTS"));
        List<String> failed = new ArrayList<>();
        Map<String, Pair> pairs = new LinkedHashMap<>();
        for (String method : SpKey.ALGORITHMS) {
            Pair pair = pairs.computeIfAbsent(KEY_TYPE.get(method), SigningAlgorithmsTest::pair);
            ServiceProvider sp = ServiceProvider.create(config(pair, method));
            String certPem = Keys.certificatePem(pair.certificate());
            LoginOptions redirect = new LoginOptions();
            redirect.requestBinding = "redirect";
            redirect.relayState = "rs-" + method.length();
            LoginRequest viaRedirect = sp.login(redirect);
            if (!redirectVerifies(viaRedirect.url, method, pair.certificate())) failed.add("redirect " + method);
            LoginOptions post = new LoginOptions();
            post.requestBinding = "post";
            LoginRequest viaPost = sp.login(post);
            if (!envelopedVerifies(viaPost.xml, method, pair.certificate())) failed.add("post " + method);
            // ArtifactResolve: the same signEnveloped call Artifact.resolveArtifact makes.
            String resolve = "<samlp:ArtifactResolve xmlns:samlp=\"" + Xml.SAMLP + "\" xmlns:saml=\"" + Xml.SAML + "\" ID=\"_ar1\" Version=\"2.0\" IssueInstant=\"2026-12-12T00:00:00Z\""
                + " Destination=\"https://as.example.test/saml2/artifact\"><saml:Issuer>" + StubIdp.SP_ENTITY + "</saml:Issuer><samlp:Artifact>AAQAAA</samlp:Artifact></samlp:ArtifactResolve>";
            Config.Resolved resolved = Config.resolveConfig(config(pair, method), null);
            String signedResolve = XmlSignature.signEnveloped(resolve, "_ar1", resolved.signingKey, resolved.signatureAlgorithm, resolved.certificate);
            if (!envelopedVerifies(signedResolve, method, pair.certificate())) failed.add("artifact-resolve " + method);
            if (out != null) {
                String name = method.substring(method.indexOf('#') + 1);
                Map<String, Object> r = new LinkedHashMap<>();
                r.put("kind", "saml_redirect");
                r.put("query", viaRedirect.url.substring(viaRedirect.url.indexOf('?') + 1));
                r.put("message_field", "SAMLRequest");
                r.put("root", "AuthnRequest");
                r.put("sp_certificate_pem", certPem);
                r.put("expect", "accepted");
                write(out, "saml-redirect--" + name, r);
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("kind", "saml_post");
                p.put("xml", viaPost.xml);
                p.put("root", "AuthnRequest");
                p.put("sp_certificate_pem", certPem);
                p.put("expect", "accepted");
                write(out, "saml-post--" + name, p);
                Map<String, Object> a = new LinkedHashMap<>(p);
                a.put("xml", signedResolve);
                a.put("root", "ArtifactResolve");
                write(out, "saml-artifact-resolve--" + name, a);
            }
        }
        assertEquals(List.of(), failed);
    }

    @Test
    void theMethodFollowsTheKeyAndTheOptionMustFitIt() {
        Pair p384 = pair("ec-p384");
        assertEquals(SpKey.ECDSA_SHA384, Config.resolveConfig(config(p384, null), null).signatureAlgorithm);
        assertEquals(SpKey.ECDSA_SHA256, Config.resolveConfig(config(p384, SpKey.ECDSA_SHA256), null).signatureAlgorithm);
        Pair rsa = pair("rsa");
        assertEquals(SpKey.RSA_SHA256, Config.resolveConfig(config(rsa, null), null).signatureAlgorithm, "the default stays rsa-sha256");
        SamlError wrong = assertThrows(SamlError.class, () -> Config.resolveConfig(config(rsa, SpKey.ML_DSA_65), null));
        assertTrue(wrong.getMessage().contains("does not fit the RSA key"), wrong.getMessage());
        SamlError small = assertThrows(SamlError.class, () -> Config.resolveConfig(config(new Pair(Keys.generate("rsa", 1024).privateKeyPem(), rsa.certificate()), null), null));
        assertTrue(small.getMessage().contains("at least 2048"), small.getMessage());
        SamlError kem = assertThrows(SamlError.class, () -> SpKey.fromPem(Keys.generate("ml-kem-768", 0).privateKeyPem()));
        assertTrue(kem.getMessage().contains("cannot sign"), kem.getMessage());
        SamlError mismatch = assertThrows(SamlError.class, () -> Config.resolveConfig(config(new Pair(pair("ml-dsa-44").keyPem(), rsa.certificate()), null), null));
        assertTrue(mismatch.getMessage().contains("not for the private key"), mismatch.getMessage());
    }

    @Test
    void metadataPublishesTheEncryptionCertificateByKeyType() throws Exception {
        Pair signing = pair("ml-dsa-65");
        Map<String, Object> pq = config(signing, null);
        String noEncryption = ServiceProvider.create(pq).metadata();
        assertFalse(noEncryption.contains("use=\"encryption\""), "a post-quantum signing key decrypts nothing");
        SpKey issuer = SpKey.fromPem(signing.keyPem());
        Keys.CertificateSubject subject = new Keys.CertificateSubject("sp enc", "", List.of());
        Keys.Generated kem = Keys.generate("ml-kem-768", 0);
        X509Certificate kemCert = Keys.certificate(kem.subjectPublicKeyInfo(), subject, issuer, subject, 30, true);
        assertTrue(kemCert.getKeyUsage()[2] && !kemCert.getKeyUsage()[0], "keyEncipherment only");
        pq.put("encryptionKey", kem.privateKeyPem());
        pq.put("encryptionCertificate", Keys.certificatePem(kemCert));
        String withKem = ServiceProvider.create(pq).metadata();
        assertTrue(withKem.contains("use=\"encryption\""));
        assertTrue(withKem.contains(XmlEncryption.ML_KEM_768));
        assertFalse(withKem.contains("rsa-oaep"));
        assertFalse(withKem.contains("aes256-cbc"));
        Keys.Generated ec = Keys.generate("ec-p256", 0);
        pq.put("encryptionKey", ec.privateKeyPem());
        pq.put("encryptionCertificate", Keys.certificatePem(Keys.certificate(ec.subjectPublicKeyInfo(), subject, issuer, subject, 30, true)));
        pq.put("allowCbcDecryption", true);
        assertFalse(ServiceProvider.create(pq).metadata().contains("use=\"encryption\""), "an EC encryption key is not published (rcbj/iya-sts#2710)");
        pq.put("encryptionCertificate", Keys.certificatePem(kemCert));
        assertTrue(assertThrows(SamlError.class, () -> ServiceProvider.create(pq)).getMessage().contains("not for encryptionKey"));
        Map<String, Object> rsa = config(pair("rsa"), null);
        rsa.put("allowCbcDecryption", true);
        String rsaMetadata = ServiceProvider.create(rsa).metadata();
        assertTrue(rsaMetadata.contains("rsa-oaep") && rsaMetadata.contains("aes256-cbc"), "RSA still decrypts; CBC is advertised only with the opt-in");
        assertNull(Config.resolveConfig(config(signing, null), null).privateKey, "the JDK holds no ML-DSA key on bytecode 17");
    }

    @Test
    void generateKeysMakesAPostQuantumPairAndAnMlKemEncryptionCertificate(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        Path key = dir.resolve("sp.key");
        Path cert = dir.resolve("sp.crt");
        Cli.run(new String[] {"generate-keys", "--key", key.toString(), "--cert", cert.toString(), "--key-type", "ml-dsa-65",
            "--encryption", "ml-kem-768", "--entity-id", "https://sp.example/metadata"});
        Map<String, Object> raw = new LinkedHashMap<>();
        raw.put("entityId", "https://sp.example/metadata");
        raw.put("acsUrl", StubIdp.ACS);
        raw.put("privateKey", key.toString());
        raw.put("certificate", cert.toString());
        raw.put("encryptionKey", dir.resolve("sp-enc.key").toString());
        raw.put("encryptionCertificate", dir.resolve("sp-enc.crt").toString());
        raw.put("idpMetadata", StubIdp.idpMetadata(null));
        Config.Resolved resolved = Config.resolveConfig(raw, dir.toString());
        assertEquals(SpKey.ML_DSA_65, resolved.signatureAlgorithm);
        assertEquals("ML-KEM-768", resolved.decryptionKey.type());
        String plain = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_g\"/>";
        byte[] spki = org.bouncycastle.asn1.x509.Certificate.getInstance(resolved.encryptionCertificate.getEncoded()).getSubjectPublicKeyInfo().getEncoded();
        String xml = TestXmlEnc.mlKem(spki, XmlEncryption.ML_KEM_768, XmlEncryption.AES256_GCM, plain);
        assertEquals(plain, XmlEncryption.decryptElement(Xml.parse(xml, "x").getDocumentElement(), resolved.decryptionKey, false));
        assertTrue(Files.readString(key).contains("BEGIN PRIVATE KEY"));
    }

    static void write(Path dir, String name, Map<String, Object> artifact) throws Exception {
        Files.createDirectories(dir);
        Files.writeString(dir.resolve(name + ".json"), Json.stringify(artifact));
    }
}
