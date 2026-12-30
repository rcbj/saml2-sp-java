// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * XML decryption (issue #78): every iya-sts XML Encryption vector
 * ({@code library/src/test/resources/outbound-vectors/xmlenc}, data only) decrypts, the same
 * ciphertext under another key of the same type fails with the one uniform error, and the
 * cases the vectors do not cover (made by {@link TestXmlEnc}) decrypt: OAEP with a digest other
 * than its MGF1 hash, AES-192-GCM, AES-CBC with arbitrary padding octets (only with the opt-in),
 * ECDH-ES on P-384, ML-KEM with every cipher.
 */
class XmlEncryptionTest {
    private static final String PLAIN = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_t\"><saml:Issuer>x</saml:Issuer></saml:Assertion>";
    private static final Map<String, String> TYPES = Map.of("rsa", "rsa", "ec-p256", "ec-p256", "ml-kem-512", "ml-kem-512", "ml-kem-768", "ml-kem-768", "ml-kem-1024", "ml-kem-1024");

    private static List<Map<String, Object>> vectors() throws Exception {
        List<Map<String, Object>> out = new ArrayList<>();
        try (Stream<Path> files = Files.list(Path.of("src/test/resources/outbound-vectors/xmlenc"))) {
            for (Path file : files.sorted().toList()) {
                @SuppressWarnings("unchecked")
                Map<String, Object> vector = (Map<String, Object>) Json.parse(Files.readString(file));
                vector.put("file", file.getFileName().toString());
                out.add(vector);
            }
        }
        return out;
    }

    private static Element element(String xml) {
        return Xml.parse(xml, "the test XML").getDocumentElement();
    }

    private static String recipientType(Map<String, Object> vector) {
        String recipient = String.valueOf(vector.get("recipient"));
        if (recipient.startsWith("ml-kem")) return recipient;
        return recipient.contains("ec") ? "ec-p256" : "rsa";
    }

    @Test
    void everyVectorDecryptsAndFailsUniformlyUnderAnotherKey() throws Exception {
        List<Map<String, Object>> vectors = vectors();
        assertEquals(7, vectors.size());
        for (Map<String, Object> vector : vectors) {
            String file = String.valueOf(vector.get("file"));
            XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem")));
            String plain = XmlEncryption.decryptElement(element(String.valueOf(vector.get("encrypted_xml"))), key, false);
            assertEquals(vector.get("plaintext_xml"), plain, file);
            XmlEncryption.DecryptionKey other = XmlEncryption.DecryptionKey.fromPem(Keys.generate(recipientType(vector), 2048).privateKeyPem());
            SamlError wrong = assertThrows(SamlError.class, () -> XmlEncryption.decryptElement(element(String.valueOf(vector.get("encrypted_xml"))), other, false), file);
            assertEquals(XmlEncryption.FAILED, wrong.getMessage(), file);
            assertEquals("decryption", wrong.code);
        }
    }

    /** Every key method and every GCM cipher the library accepts has a passing case (the guard). */
    @Test
    void everyAcceptedMethodHasAPassingCase() throws Exception {
        Set<String> passed = new LinkedHashSet<>();
        for (Map<String, Object> vector : vectors()) {
            String xml = String.valueOf(vector.get("encrypted_xml"));
            Element encrypted = element(xml);
            XmlEncryption.decryptElement(encrypted, XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem"))), false);
            for (String uri : uris(xml)) passed.add(uri);
        }
        for (String type : List.of("ml-kem-512", "ml-kem-768", "ml-kem-1024")) {
            Keys.Generated kem = Keys.generate(type, 0);
            XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(kem.privateKeyPem());
            for (String cipher : XmlEncryption.GCM_CIPHERS) {
                String uri = XmlEncryption.KEY_METHODS.get(type.toUpperCase()).get(0);
                String xml = TestXmlEnc.mlKem(kem.subjectPublicKeyInfo(), uri, cipher, PLAIN);
                assertEquals(PLAIN, XmlEncryption.decryptElement(element(xml), key, false), type + " " + cipher);
                passed.addAll(uris(xml));
            }
        }
        Set<String> accepted = new LinkedHashSet<>(XmlEncryption.GCM_CIPHERS);
        XmlEncryption.KEY_METHODS.values().forEach(accepted::addAll);
        accepted.removeAll(passed);
        assertEquals(Set.of(), accepted, "accepted with no passing case");
    }

    private static List<String> uris(String xml) {
        List<String> out = new ArrayList<>();
        var matcher = java.util.regex.Pattern.compile("Algorithm=\"([^\"]+)\"").matcher(xml);
        while (matcher.find()) out.add(matcher.group(1));
        return out;
    }

    @Test
    void oaepDigestAndMgfAreIndependent() throws Exception {
        Keys.Generated rsa = Keys.generate("rsa", 2048);
        XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(rsa.privateKeyPem());
        String[][] pairs = {
            {"http://www.w3.org/2001/04/xmlenc#sha256", "http://www.w3.org/2009/xmlenc11#mgf1sha1"},
            {"http://www.w3.org/2001/04/xmlenc#sha512", "http://www.w3.org/2009/xmlenc11#mgf1sha256"},
            {"http://www.w3.org/2000/09/xmldsig#sha1", "http://www.w3.org/2009/xmlenc11#mgf1sha384"},
        };
        for (String[] pair : pairs) {
            String xml = TestXmlEnc.rsaOaep(rsa.subjectPublicKeyInfo(), pair[0], pair[1], XmlEncryption.AES192_GCM, PLAIN);
            assertEquals(PLAIN, XmlEncryption.decryptElement(element(xml), key, false), pair[0] + " / " + pair[1]);
        }
    }

    @Test
    void cbcOnlyWithTheOptInAndOnlyTheLastPaddingOctetCounts() throws Exception {
        Keys.Generated rsa = Keys.generate("rsa", 2048);
        XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(rsa.privateKeyPem());
        for (String cipher : XmlEncryption.CBC_CIPHERS) {
            String xml = TestXmlEnc.rsaCbc(rsa.subjectPublicKeyInfo(), cipher, PLAIN, 0x5a);
            SamlError refused = assertThrows(SamlError.class, () -> XmlEncryption.decryptElement(element(xml), key, false));
            assertTrue(refused.getMessage().contains("allowCbcDecryption"), refused.getMessage());
            // XML Encryption section 5.2: the padding octets before the last are arbitrary.
            assertEquals(PLAIN, XmlEncryption.decryptElement(element(xml), key, true), cipher);
        }
        // A tampered last block gives the same message as a wrong key: no padding oracle.
        String xml = TestXmlEnc.rsaCbc(rsa.subjectPublicKeyInfo(), XmlEncryption.AES256_CBC, PLAIN, -1);
        Element encrypted = element(xml);
        Element value = (Element) encrypted.getElementsByTagNameNS("http://www.w3.org/2001/04/xmlenc#", "CipherValue").item(1);
        byte[] blob = java.util.Base64.getDecoder().decode(value.getTextContent());
        Set<String> messages = new LinkedHashSet<>();
        for (int flip = 0; flip < 64; flip++) {
            byte[] tampered = blob.clone();
            tampered[tampered.length - 17] ^= (byte) flip;
            value.setTextContent(java.util.Base64.getEncoder().encodeToString(tampered));
            try {
                XmlEncryption.decryptElement(encrypted, key, true);
            } catch (SamlError err) {
                messages.add(err.getMessage());
            }
        }
        assertEquals(Set.of(XmlEncryption.FAILED), messages);
    }

    @Test
    void ecdhEsOnEveryCurveAndTheKeyChecks() throws Exception {
        Map<String, String> curves = Map.of("ec-p256", "urn:oid:1.2.840.10045.3.1.7", "ec-p384", "urn:oid:1.3.132.0.34", "ec-p521", "urn:oid:1.3.132.0.35");
        for (Map.Entry<String, String> curve : curves.entrySet()) {
            Keys.Generated ec = Keys.generate(curve.getKey(), 0);
            XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(ec.privateKeyPem());
            String xml = TestXmlEnc.ecdhEs(ec.subjectPublicKeyInfo(), curve.getValue(), XmlEncryption.AES128_GCM, PLAIN);
            assertEquals(PLAIN, XmlEncryption.decryptElement(element(xml), key, false), curve.getKey());
        }
        // A key of another type is named, not tried.
        Keys.Generated ec = Keys.generate("ec-p256", 0);
        String xml = TestXmlEnc.ecdhEs(ec.subjectPublicKeyInfo(), curves.get("ec-p256"), XmlEncryption.AES256_GCM, PLAIN);
        XmlEncryption.DecryptionKey rsa = XmlEncryption.DecryptionKey.fromPem(Keys.generate("rsa", 2048).privateKeyPem());
        SamlError mismatch = assertThrows(SamlError.class, () -> XmlEncryption.decryptElement(element(xml), rsa, false));
        assertTrue(mismatch.getMessage().contains("needs a EC decryption key"), mismatch.getMessage());
        // RSA under 2048 bits, and a signing-only key, are refused as decryption keys.
        SamlError small = assertThrows(SamlError.class, () -> XmlEncryption.DecryptionKey.fromPem(Keys.generate("rsa", 1024).privateKeyPem()));
        assertTrue(small.getMessage().contains("at least 2048"), small.getMessage());
        assertThrows(SamlError.class, () -> XmlEncryption.DecryptionKey.fromPem(Keys.generate("ml-dsa-65", 0).privateKeyPem()));
        assertFalse(XmlEncryption.DecryptionKey.fromPem(ec.privateKeyPem()).matches(Keys.createSelfSigned("x", 1, 2048).certificate()));
    }

    @Test
    void mlKemRefusesAWrongInfoOrKeyLength() throws Exception {
        Keys.Generated kem = Keys.generate("ml-kem-768", 0);
        XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(kem.privateKeyPem());
        String xml = TestXmlEnc.mlKem(kem.subjectPublicKeyInfo(), XmlEncryption.ML_KEM_768, XmlEncryption.AES256_GCM, PLAIN);
        String otherCipher = xml.replace("<dsig-more:KeyLength>32<", "<dsig-more:KeyLength>16<");
        assertTrue(assertThrows(SamlError.class, () -> XmlEncryption.decryptElement(element(otherCipher), key, false)).getMessage().contains("KeyLength"));
        String shortCiphertext = xml.replaceFirst("(<xenc:EncryptedKey>.*?<xenc:CipherValue>)[^<]+", "$1AAAA");
        assertEquals(XmlEncryption.FAILED, assertThrows(SamlError.class, () -> XmlEncryption.decryptElement(element(shortCiphertext), key, false)).getMessage());
        assertEquals("ML-KEM-768", key.type());
        assertTrue(new String(xml.getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8).contains(XmlEncryption.HKDF));
    }

    /** A CipherReference is never followed: the content and the key must be a CipherValue. */
    @Test
    void aCipherReferenceIsRefusedWithTheOneError() throws Exception {
        String xenc = "http://www.w3.org/2001/04/xmlenc#";
        for (Map<String, Object> vector : vectors()) {
            XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem")));
            for (String owner : List.of("EncryptedData", "EncryptedKey")) {
                Element encrypted = element(String.valueOf(vector.get("encrypted_xml")));
                Element cipherData = null;
                for (org.w3c.dom.Node node = encrypted.getElementsByTagNameNS(xenc, owner).item(0).getFirstChild(); node != null; node = node.getNextSibling()) {
                    if (node instanceof Element child && "CipherData".equals(child.getLocalName())) cipherData = child;
                }
                Element value = (Element) cipherData.getElementsByTagNameNS(xenc, "CipherValue").item(0);
                Element reference = cipherData.getOwnerDocument().createElementNS(xenc, "xenc:CipherReference");
                reference.setAttribute("URI", "#elsewhere");
                cipherData.replaceChild(reference, value);
                Element changed = encrypted;
                SamlError refused = assertThrows(SamlError.class, () -> XmlEncryption.decryptElement(changed, key, false),
                    vector.get("file") + " " + owner);
                assertEquals(XmlEncryption.FAILED, refused.getMessage(), vector.get("file") + " " + owner);
            }
        }
    }

    @Test
    void anEncryptionMethodOrCipherDataOutsideItsPlaceIsRefusedWithTheOneError() throws Exception {
        String xenc = "http://www.w3.org/2001/04/xmlenc#";
        String cbc = xenc + "aes128-cbc";
        for (Map<String, Object> vector : vectors()) {
            XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem")));
            for (String owner : List.of("EncryptedData", "EncryptedKey")) {
                for (String extra : List.of("EncryptionMethod", "CipherData")) {
                    Element encrypted = element(String.valueOf(vector.get("encrypted_xml")));
                    Element target = (Element) encrypted.getElementsByTagNameNS(xenc, owner).item(0);
                    org.w3c.dom.Document document = target.getOwnerDocument();
                    Element holder = document.createElementNS("urn:test", "t:Extra");
                    if ("EncryptionMethod".equals(extra)) {
                        Element method = document.createElementNS(xenc, "xenc:EncryptionMethod");
                        method.setAttribute("Algorithm", "EncryptedData".equals(owner) ? cbc : xenc + "rsa-1_5");
                        holder.appendChild(method);
                        target.insertBefore(holder, target.getFirstChild());
                    } else {
                        Element cipherData = document.createElementNS(xenc, "xenc:CipherData");
                        Element reference = document.createElementNS(xenc, "xenc:CipherReference");
                        reference.setAttribute("URI", "#elsewhere");
                        cipherData.appendChild(reference);
                        holder.appendChild(cipherData);
                        target.appendChild(holder);
                    }
                    String label = vector.get("file") + " " + owner + " " + extra;
                    for (boolean allowCbc : List.of(false, true)) {
                        SamlError refused = assertThrows(SamlError.class, () -> XmlEncryption.decryptElement(encrypted, key, allowCbc), label);
                        assertEquals(XmlEncryption.FAILED, refused.getMessage(), label);
                    }
                }
            }
        }
    }

    /** What Santuario alone decrypts, with none of this library's checks. */
    private static String santuarioAlone(Element encrypted, java.security.PrivateKey jdk) throws Exception {
        org.apache.xml.security.Init.init();
        String xenc = "http://www.w3.org/2001/04/xmlenc#";
        org.w3c.dom.Document document = encrypted.getOwnerDocument();
        Element data = (Element) encrypted.getElementsByTagNameNS(xenc, "EncryptedData").item(0);
        Element keyElement = (Element) encrypted.getElementsByTagNameNS(xenc, "EncryptedKey").item(0);
        org.apache.xml.security.encryption.XMLCipher reader = org.apache.xml.security.encryption.XMLCipher.getInstance();
        reader.init(org.apache.xml.security.encryption.XMLCipher.DECRYPT_MODE, null);
        String contentAlg = reader.loadEncryptedData(document, data).getEncryptionMethod().getAlgorithm();
        org.apache.xml.security.encryption.XMLCipher unwrap = org.apache.xml.security.encryption.XMLCipher.getInstance();
        unwrap.init(org.apache.xml.security.encryption.XMLCipher.UNWRAP_MODE, jdk);
        java.security.Key cek = unwrap.decryptKey(unwrap.loadEncryptedKey(document, keyElement), contentAlg);
        org.apache.xml.security.encryption.XMLCipher decrypt = org.apache.xml.security.encryption.XMLCipher.getInstance();
        decrypt.init(org.apache.xml.security.encryption.XMLCipher.DECRYPT_MODE, cek);
        return new String(decrypt.decryptToByteArray(data), StandardCharsets.UTF_8);
    }

    @Test
    void decoysThatSantuarioAloneWouldDecryptAreRefused() throws Exception {
        Keys.Generated rsa = Keys.generate("rsa", 2048);
        XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(rsa.privateKeyPem());
        String body = rsa.privateKeyPem().replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s+", "");
        java.security.PrivateKey jdk = java.security.KeyFactory.getInstance("RSA")
            .generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(java.util.Base64.getDecoder().decode(body)));
        String real = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_real\"/>";
        String decoy = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_decoy\"/>";
        for (String kind : List.of("content", "key")) {
            String xml = TestXmlEnc.rsaOaepWithDecoy(rsa.subjectPublicKeyInfo(), kind, real, decoy);
            assertEquals(decoy, santuarioAlone(element(xml), jdk), "control (" + kind + "): Santuario alone decrypts the decoy");
            for (boolean allowCbc : List.of(false, true)) {
                SamlError refused = assertThrows(SamlError.class, () -> XmlEncryption.decryptElement(element(xml), key, allowCbc), kind);
                assertEquals(XmlEncryption.FAILED, refused.getMessage(), kind);
            }
        }
    }

    @Test
    void anEncryptedKeyOutsideTheEncryptedDataKeyInfoIsRefused() throws Exception {
        String xenc = "http://www.w3.org/2001/04/xmlenc#";
        for (Map<String, Object> vector : vectors()) {
            XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem")));
            for (String place : List.of("inside-the-key", "after-the-cipher-data")) {
                Element encrypted = element(String.valueOf(vector.get("encrypted_xml")));
                Element data = (Element) encrypted.getElementsByTagNameNS(xenc, "EncryptedData").item(0);
                Element encryptedKey = (Element) data.getElementsByTagNameNS(xenc, "EncryptedKey").item(0);
                Element copy = (Element) encryptedKey.cloneNode(true);
                if ("inside-the-key".equals(place)) encryptedKey.appendChild(copy);
                else data.appendChild(copy);
                String label = vector.get("file") + " " + place;
                SamlError refused = assertThrows(SamlError.class, () -> XmlEncryption.decryptElement(encrypted, key, false), label);
                assertEquals(XmlEncryption.FAILED, refused.getMessage(), label);
            }
        }
    }
}

