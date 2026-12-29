// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.saml.crypto.IyaXmlProvider;
import com.iyasec.saml.crypto.SantuarioXmlProvider;
import com.iyasec.saml.ssf.Jws;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.xml.security.algorithms.SignatureAlgorithm;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * The public crypto providers repeat the facades' policy, so a caller of
 * {@code com.iyasec.saml.crypto} directly gets the same refusals. Each refusal has a control
 * showing the input is otherwise good.
 */
class CryptoProviderPolicyTest {
    private static final String RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    private static final String XENC = "http://www.w3.org/2001/04/xmlenc#";

    @SuppressWarnings("unchecked")
    static Map<String, Object> weakKeys() throws Exception {
        try (InputStream in = CryptoProviderPolicyTest.class.getResourceAsStream("/weak-keys.json")) {
            return (Map<String, Object>) Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    private static PublicKey publicKey(String pem) throws Exception {
        String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s+", "");
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(body)));
    }

    private static AsymmetricKeyParameter privateKey(String pem) throws Exception {
        String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s+", "");
        return PrivateKeyFactory.createKey(Base64.getDecoder().decode(body));
    }

    private static Document document() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        return factory.newDocumentBuilder().newDocument();
    }

    /** What Santuario alone says: no allow-list, no key size. */
    private static boolean santuarioAlone(String method, PublicKey key, byte[] data, byte[] signature) throws Exception {
        SignatureAlgorithm algorithm = new SignatureAlgorithm(document(), method);
        algorithm.initVerify(key);
        algorithm.update(data);
        return algorithm.verify(signature);
    }

    @Test
    void verifyValueRefusesAMethodOrKeyTheLibraryRefuses() throws Exception {
        SantuarioXmlProvider.init();
        Map<String, Object> weak = weakKeys();
        byte[] data = Base64.getDecoder().decode(String.valueOf(weak.get("data_b64")));
        PublicKey rsa1024 = publicKey(String.valueOf(weak.get("rsa1024_public_key_pem")));
        byte[] by1024 = Base64.getDecoder().decode(String.valueOf(weak.get("rsa_sha256_by_rsa1024_b64")));
        assertTrue(santuarioAlone(XmlSignature.RSA_SHA256, rsa1024, data, by1024), "control: the value is a real signature");
        assertFalse(SantuarioXmlProvider.INSTANCE.verifyValue(XmlSignature.RSA_SHA256, rsa1024, data, by1024));
        assertFalse(IyaXmlProvider.INSTANCE.verifyValue(XmlSignature.RSA_SHA256, rsa1024, data, by1024));
        PublicKey rsa2048 = publicKey(String.valueOf(weak.get("rsa2048_public_key_pem")));
        byte[] sha1 = Base64.getDecoder().decode(String.valueOf(weak.get("rsa_sha1_by_rsa2048_b64")));
        assertTrue(santuarioAlone(RSA_SHA1, rsa2048, data, sha1), "control: the value is a real signature");
        assertFalse(SantuarioXmlProvider.INSTANCE.verifyValue(RSA_SHA1, rsa2048, data, sha1));
    }

    @Test
    void aSecurityEventTokenSignedWithA1024BitKeyIsRefused() throws Exception {
        Map<String, Object> weak = weakKeys();
        @SuppressWarnings("unchecked")
        Map<String, Object> jwk = (Map<String, Object>) weak.get("jwk");
        String token = String.valueOf(weak.get("token"));
        String[] parts = token.split("\\.");
        byte[] input = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        PublicKey rsa1024 = publicKey(String.valueOf(weak.get("rsa1024_public_key_pem")));
        assertTrue(santuarioAlone(XmlSignature.RSA_SHA256, rsa1024, input, Base64.getUrlDecoder().decode(parts[2])), "control: the token is really signed");
        SamlError refused = assertThrows(SamlError.class, () -> Jws.verifyCompact(token, List.of(jwk)));
        assertEquals("signature", refused.code);
        assertFalse(JwsAlgorithms.verify(jwk, "RS256", input, Base64.getUrlDecoder().decode(parts[2])));
    }

    @Test
    void verifyEnvelopedChecksWhatSantuarioLoaded() throws Exception {
        SantuarioXmlProvider.init();
        Map<String, Object> vector = SignatureVectorsTest.load("xml/rsa-sha256.json");
        X509Certificate certificate = XmlSignatureVectorsTest.certificate(String.valueOf(vector.get("certificate_pem")));
        PublicKey key = certificate.getPublicKey();
        String xml = XmlSignatureVectorsTest.xmlOf(vector);
        // The signed element inside a wrapper, with and without a second element carrying its ID.
        for (boolean duplicate : List.of(false, true)) {
            Element root = Xml.parse(xml, "the vector").getDocumentElement();
            Document wrapped = document();
            Element wrapper = wrapped.createElementNS("urn:test", "t:w");
            wrapped.appendChild(wrapper);
            Element target = (Element) wrapped.importNode(root, true);
            wrapper.appendChild(target);
            if (duplicate) {
                Element other = wrapped.createElementNS("urn:test", "t:other");
                other.setAttributeNS(null, "ID", target.getAttribute("ID"));
                wrapper.appendChild(other);
            }
            Element signature = (Element) target.getElementsByTagNameNS(Xml.DS, "Signature").item(0);
            assertEquals(!duplicate, SantuarioXmlProvider.INSTANCE.verifyEnveloped(signature, target, XmlSignature.RSA_SHA256, key), "duplicate " + duplicate);
            if (!duplicate) {
                assertFalse(SantuarioXmlProvider.INSTANCE.verifyEnveloped(signature, target, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", key),
                    "the loaded SignatureMethod must be the one the caller accepted");
                assertFalse(SantuarioXmlProvider.INSTANCE.verifyEnveloped(signature, target, RSA_SHA1, key));
                assertFalse(SantuarioXmlProvider.INSTANCE.verifyEnveloped(signature, wrapper, XmlSignature.RSA_SHA256, key), "the Signature must be the target's child");
            }
        }
    }

    @Test
    void theEcdhEsUnwrapChecksTheCurveAndTheDigest() throws Exception {
        Keys.Generated p256 = Keys.generate("ec-p256", 0);
        Keys.Generated p384 = Keys.generate("ec-p384", 0);
        String xml = TestXmlEnc.ecdhEs(p256.subjectPublicKeyInfo(), "urn:oid:1.2.840.10045.3.1.7", XmlEncryption.AES256_GCM, "<x/>");
        String kw = XENC + "kw-aes256";
        Element encryptedKey = (Element) Xml.parse(xml, "test").getDocumentElement().getElementsByTagNameNS(XENC, "EncryptedKey").item(0);
        assertEquals(32, IyaXmlProvider.INSTANCE.contentKey(encryptedKey, kw, XmlEncryption.AES256_GCM, 32, null, privateKey(p256.privateKeyPem())).length,
            "control: the right key unwraps it");
        SamlError curve = assertThrows(SamlError.class,
            () -> IyaXmlProvider.INSTANCE.contentKey(encryptedKey, kw, XmlEncryption.AES256_GCM, 32, null, privateKey(p384.privateKeyPem())));
        assertEquals("the originator key is not on the decryption key's curve", curve.getMessage());
        for (String digest : List.of("http://www.w3.org/2000/09/xmldsig#sha1", "urn:iyasec:test:no-such-digest")) {
            Element changed = (Element) Xml.parse(xml, "test").getDocumentElement().getElementsByTagNameNS(XENC, "EncryptedKey").item(0);
            Element method = (Element) changed.getElementsByTagNameNS(Xml.DS, "DigestMethod").item(0);
            method.setAttribute("Algorithm", digest);
            SamlError refused = assertThrows(SamlError.class,
                () -> IyaXmlProvider.INSTANCE.contentKey(changed, kw, XmlEncryption.AES256_GCM, 32, null, privateKey(p256.privateKeyPem())), digest);
            assertTrue(refused.getMessage().startsWith("the ConcatKDF digest "), refused.getMessage());
        }
    }

    private static java.security.PrivateKey jdkRsa(String pem) throws Exception {
        String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s+", "");
        return KeyFactory.getInstance("RSA").generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(Base64.getDecoder().decode(body)));
    }

    private static Element first(Element root, String local) {
        return (Element) root.getElementsByTagNameNS(XENC, local).item(0);
    }

    private static void removeDecoys(Element root) {
        org.w3c.dom.NodeList extras = root.getElementsByTagNameNS("urn:test", "Extra");
        for (int index = extras.getLength() - 1; index >= 0; index--) extras.item(index).getParentNode().removeChild(extras.item(index));
    }

    /** What Santuario alone unwraps, with none of this library's checks. */
    private static byte[] santuarioUnwrap(Element encryptedKey, java.security.PrivateKey key, String contentAlg) throws Exception {
        org.apache.xml.security.encryption.XMLCipher cipher = org.apache.xml.security.encryption.XMLCipher.getInstance();
        cipher.init(org.apache.xml.security.encryption.XMLCipher.UNWRAP_MODE, key);
        return cipher.decryptKey(cipher.loadEncryptedKey(encryptedKey.getOwnerDocument(), encryptedKey), contentAlg).getEncoded();
    }

    /** What Santuario alone decrypts, with none of this library's checks. */
    private static String santuarioDecrypt(Element encryptedData, byte[] key) throws Exception {
        org.apache.xml.security.encryption.XMLCipher cipher = org.apache.xml.security.encryption.XMLCipher.getInstance();
        cipher.init(org.apache.xml.security.encryption.XMLCipher.DECRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "AES"));
        return new String(cipher.decryptToByteArray(encryptedData), StandardCharsets.UTF_8);
    }

    /** SantuarioXmlProvider called directly: the structure, the OAEP parameters and the RSA key size. */
    @Test
    void santuarioDecryptionCalledDirectlyRepeatsThePolicy() throws Exception {
        SantuarioXmlProvider.init();
        Keys.Generated rsa = Keys.generate("rsa", 2048);
        java.security.PrivateKey jdk = jdkRsa(rsa.privateKeyPem());
        String oaep = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
        String gcm = XmlEncryption.AES256_GCM;
        String real = "<real/>";
        // A second wrapped key inside the EncryptedKey: refused, where the clean key unwraps.
        Element keyDecoy = Xml.parse(TestXmlEnc.rsaOaepWithDecoy(rsa.subjectPublicKeyInfo(), "key", real, "<decoy/>"), "test").getDocumentElement();
        byte[] decoyKey = santuarioUnwrap(first(keyDecoy, "EncryptedKey"), jdk, gcm);
        assertEquals(32, decoyKey.length, "control: Santuario alone unwraps the decoy");
        SamlError structure = assertThrows(SamlError.class,
            () -> SantuarioXmlProvider.INSTANCE.contentKey(first(keyDecoy, "EncryptedKey"), oaep, gcm, 32, jdk, null));
        assertEquals(XmlEncryption.FAILED, structure.getMessage());
        removeDecoys(keyDecoy);
        byte[] realKey = SantuarioXmlProvider.INSTANCE.contentKey(first(keyDecoy, "EncryptedKey"), oaep, gcm, 32, jdk, null);
        assertEquals(32, realKey.length, "control");
        assertFalse(java.util.Arrays.equals(realKey, decoyKey), "control: what Santuario alone unwrapped was the decoy's key");
        // A CBC decoy in the EncryptedData: refused, where the same content key decrypts the clean element.
        Element contentDecoy = Xml.parse(TestXmlEnc.rsaOaepWithDecoy(rsa.subjectPublicKeyInfo(), "content", real, "<decoy/>"), "test").getDocumentElement();
        byte[] cek = SantuarioXmlProvider.INSTANCE.contentKey(first(contentDecoy, "EncryptedKey"), oaep, gcm, 32, jdk, null);
        assertEquals("<decoy/>", santuarioDecrypt(first(contentDecoy, "EncryptedData"), cek), "control: Santuario alone decrypts the decoy");
        SamlError content = assertThrows(SamlError.class,
            () -> SantuarioXmlProvider.INSTANCE.decryptContent(first(contentDecoy, "EncryptedData"), gcm, cek));
        assertEquals(XmlEncryption.FAILED, content.getMessage());
        removeDecoys(contentDecoy);
        assertEquals(real, new String(SantuarioXmlProvider.INSTANCE.decryptContent(first(contentDecoy, "EncryptedData"), gcm, cek), StandardCharsets.UTF_8), "control");
        // An OAEP digest the library does not accept.
        Element digest = Xml.parse(TestXmlEnc.rsaOaepWithDecoy(rsa.subjectPublicKeyInfo(), "key", real, "<decoy/>"), "test").getDocumentElement();
        removeDecoys(digest);
        Element digestMethod = (Element) first(digest, "EncryptedKey").getElementsByTagNameNS(Xml.DS, "DigestMethod").item(0);
        digestMethod.setAttribute("Algorithm", "http://www.w3.org/2001/04/xmldsig-more#md5");
        SamlError parameters = assertThrows(SamlError.class,
            () -> SantuarioXmlProvider.INSTANCE.contentKey(first(digest, "EncryptedKey"), oaep, gcm, 32, jdk, null));
        assertTrue(parameters.getMessage().startsWith("the OAEP digest "), parameters.getMessage());
        // A 1024-bit RSA key, refused before it is used (built from numbers alone; it decrypts nothing).
        byte[] modulus = new byte[128];
        new java.security.SecureRandom().nextBytes(modulus);
        modulus[0] |= (byte) 0x80;
        modulus[127] |= 1;
        java.security.PrivateKey small = KeyFactory.getInstance("RSA").generatePrivate(
            new java.security.spec.RSAPrivateKeySpec(new java.math.BigInteger(1, modulus), java.math.BigInteger.valueOf(65537)));
        IllegalArgumentException size = assertThrows(IllegalArgumentException.class,
            () -> SantuarioXmlProvider.INSTANCE.contentKey(first(keyDecoy, "EncryptedKey"), oaep, gcm, 32, small, null));
        assertEquals("RSA-OAEP needs an RSA key of at least 2048 bits", size.getMessage());
    }
}
