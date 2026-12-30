// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The XML interop vectors in src/test/resources/sig-interop-vectors/xml (SAML assertions
 * and responses signed by iya-sts) through XmlSignature.verifySigned, with the certificate the relying
 * party configured (never the one in KeyInfo).
 */
class XmlSignatureVectorsTest {
    private static final String DS = "http://www.w3.org/2000/09/xmldsig#";

    static X509Certificate certificate(String pem) {
        try {
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception err) {
            throw new IllegalStateException(err);
        }
    }

    static String xmlOf(Map<String, Object> vector) {
        Object xml = vector.get("assertion_xml") != null ? vector.get("assertion_xml") : vector.get("response_xml");
        return String.valueOf(xml);
    }

    static String verify(String xml, List<X509Certificate> certs) {
        Element root = Xml.parse(xml, "the vector").getDocumentElement();
        return XmlSignature.verifySigned(root, certs, "the " + root.getLocalName());
    }

    /** Runs every XML vector and returns the SignatureMethod URIs whose valid vector verified. */
    private static Set<String> runVectors(List<String> failures) {
        Set<String> verified = new TreeSet<>();
        for (Map<String, Object> vector : SignatureVectorsTest.vectors("xml")) {
            String file = String.valueOf(vector.get("file"));
            List<X509Certificate> certs = List.of(certificate(String.valueOf(vector.get("certificate_pem"))));
            try {
                String signed = verify(xmlOf(vector), certs);
                if (!"valid".equals(vector.get("expect"))) failures.add(file + ": accepted, expected a refusal");
                else if (signed == null || !signed.contains("Assertion")) failures.add(file + ": no signed content was returned");
                else verified.add(String.valueOf(vector.get("method_uri")));
            } catch (SamlError err) {
                if ("valid".equals(vector.get("expect"))) failures.add(file + ": " + err.getMessage());
                else if (!"signature".equals(err.code)) failures.add(file + ": refused with code " + err.code);
            }
        }
        return verified;
    }

    @Test
    void everyXmlVectorGetsTheExpectedVerdict() {
        List<String> failures = new ArrayList<>();
        runVectors(failures);
        assertEquals(List.of(), failures);
    }

    @Test
    void everyAcceptedSignatureMethodHasAPassingVector() {
        List<String> failures = new ArrayList<>();
        Set<String> verified = runVectors(failures);
        for (String method : XmlSignature.SIGNATURE_ALGORITHMS.keySet()) {
            assertTrue(verified.contains(method), method + " is accepted and no vector verifies with it");
        }
        assertEquals(List.of(), failures);
    }

    @Test
    void postQuantumAndEcCertificatesAreReadFromMetadata() {
        for (String name : List.of("ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "ecdsa-sha256", "ecdsa-sha384", "rsa-sha512")) {
            Map<String, Object> vector = SignatureVectorsTest.load("xml/" + name + ".json");
            String body = String.valueOf(vector.get("certificate_pem"))
                    .replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
            List<X509Certificate> certs = Metadata.readIdpMetadata("<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" xmlns:ds=\"" + DS
                    + "\" entityID=\"https://sts.example.test/realms/interop\"><md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">"
                    + "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" + body
                    + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
                    + "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://sts.example.test/sso\"/>"
                    + "</md:IDPSSODescriptor></md:EntityDescriptor>", null).signingCertificates;
            assertEquals(1, certs.size(), name);
            assertNotNull(verify(xmlOf(vector), certs), name);
            Map<String, Object> tampered = SignatureVectorsTest.load("xml/" + name + "--tampered.json");
            assertThrows(SamlError.class, () -> verify(xmlOf(tampered), certs), name);
        }
    }

    @Test
    void anEcdsaSignatureValueInDerIsAlsoRead() {
        for (String name : List.of("ecdsa-sha256", "ecdsa-sha384")) {
            Map<String, Object> vector = SignatureVectorsTest.load("xml/" + name + ".json");
            String xml = xmlOf(vector);
            int start = xml.indexOf("SignatureValue>") + "SignatureValue>".length();
            int end = xml.indexOf("</", start);
            byte[] raw = Base64.getMimeDecoder().decode(xml.substring(start, end));
            String der = Base64.getEncoder().encodeToString(der(raw));
            String rewritten = xml.substring(0, start) + der + xml.substring(end);
            List<X509Certificate> certs = List.of(certificate(String.valueOf(vector.get("certificate_pem"))));
            assertNotNull(verify(rewritten, certs), name);
        }
    }

    @Test
    void aCertificateOfAnotherAlgorithmIsRefused() {
        Map<String, Object> mlDsa = SignatureVectorsTest.load("xml/ml-dsa-44.json");
        Map<String, Object> other = SignatureVectorsTest.load("xml/ml-dsa-65.json");
        List<X509Certificate> wrong = List.of(certificate(String.valueOf(other.get("certificate_pem"))));
        assertEquals("signature", assertThrows(SamlError.class, () -> verify(xmlOf(mlDsa), wrong)).code);
        Map<String, Object> ecdsa = SignatureVectorsTest.load("xml/ecdsa-sha256.json");
        assertEquals("signature", assertThrows(SamlError.class, () -> verify(xmlOf(mlDsa),
                List.of(certificate(String.valueOf(ecdsa.get("certificate_pem")))))).code);
    }

    @Test
    void aSha1SignatureMethodIsRefused() {
        Map<String, Object> vector = SignatureVectorsTest.load("xml/rsa-sha256.json");
        String xml = xmlOf(vector).replace("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2000/09/xmldsig#rsa-sha1");
        List<X509Certificate> certs = List.of(certificate(String.valueOf(vector.get("certificate_pem"))));
        assertTrue(assertThrows(SamlError.class, () -> verify(xml, certs)).getMessage().contains("is refused"));
    }

    /** A second element carrying the signed element's ID is refused before anything is verified. */
    @Test
    void aDuplicateIdIsRefused() {
        Map<String, Object> vector = SignatureVectorsTest.load("xml/rsa-sha256.json");
        String xml = xmlOf(vector).replaceFirst("^<\\?xml[^>]*\\?>", "");
        List<X509Certificate> certs = List.of(certificate(String.valueOf(vector.get("certificate_pem"))));
        Element wrapper = Xml.parse("<w>" + xml + xml + "</w>", "the wrapper").getDocumentElement();
        Element first = null;
        for (org.w3c.dom.Node node = wrapper.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element element) {
                first = element;
                break;
            }
        }
        Element signed = first;
        SamlError refused = assertThrows(SamlError.class, () -> XmlSignature.verifySigned(signed, certs, "the assertion"));
        assertEquals("signature", refused.code);
        assertTrue(refused.getMessage().contains("two elements carry the ID"), refused.getMessage());
    }

    private static byte[] der(byte[] raw) {
        int half = raw.length / 2;
        byte[] r = new BigInteger(1, Arrays.copyOfRange(raw, 0, half)).toByteArray();
        byte[] s = new BigInteger(1, Arrays.copyOfRange(raw, half, raw.length)).toByteArray();
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x02);
        body.write(r.length);
        body.writeBytes(r);
        body.write(0x02);
        body.write(s.length);
        body.writeBytes(s);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x30);
        out.write(body.size());
        out.writeBytes(body.toByteArray());
        return out.toByteArray();
    }
}
