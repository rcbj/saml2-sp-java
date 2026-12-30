// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import com.iyasec.saml.Caught;
import com.iyasec.saml.JwsAlgorithms;
import com.iyasec.saml.SpKey;
import com.iyasec.saml.Xml;
import com.iyasec.saml.XmlEncryption;
import com.iyasec.saml.XmlSignature;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.util.Base64;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.xml.security.Init;
import org.apache.xml.security.algorithms.SignatureAlgorithm;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.CipherData;
import org.apache.xml.security.encryption.EncryptedData;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.signature.Reference;
import org.apache.xml.security.signature.SignedInfo;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.signature.XMLSignatureInput;
import org.apache.xml.security.transforms.Transforms;
import org.apache.xml.security.utils.SignerOutputStream;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * The standard XML provider: Apache Santuario (xmlsec) for XML Signature (RSA PKCS#1 v1.5
 * and ECDSA with SHA-2, SHA-2 digests, enveloped-signature and the canonicalizations) and
 * XML Encryption (RSA-OAEP key transport, AES-GCM and AES-CBC content; it also unwraps ECDH-ES
 * with ConcatKDF, for the day {@link AlgorithmTable} routes that row here).
 *
 * <p>Validation is always Santuario's secure validation. The post-quantum SignatureMethods
 * are this library's own {@code SignatureAlgorithmSpi}s ({@link IyaXmlProvider}), registered
 * once, when this class is initialised, for every {@link Provider#IYA} SignatureMethod row of
 * {@link AlgorithmTable}; Santuario then parses, canonicalizes and digests those too. The
 * registry is process-global and is never changed after that; the SPIs work only inside this
 * library's calls ({@link IyaXmlProvider#registerSignatureMethods}).
 *
 * <p>Every method repeats the policy of the facades ({@code XmlSignature}, {@code XmlEncryption})
 * before Santuario runs, so a caller of this public class directly gets the same refusals.
 */
public final class SantuarioXmlProvider implements XmlProvider {
    public static final SantuarioXmlProvider INSTANCE;
    private static final String EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
    private static final String ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
    private static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    private static final DocumentBuilderFactory FACTORY = DocumentBuilderFactory.newInstance();

    static {
        // Class initialisation runs once, under the JVM's lock: no call registers anything.
        Init.init();
        FACTORY.setNamespaceAware(true);
        IyaXmlProvider.registerSignatureMethods();
        INSTANCE = new SantuarioXmlProvider();
    }

    private SantuarioXmlProvider() {}

    /** Makes sure Santuario is initialised and this library's SignatureMethods are registered. */
    public static void init() {
        // Touching INSTANCE runs the static initialiser exactly once.
        if (INSTANCE == null) throw new IllegalStateException("xmlsec is not initialised");
    }

    /** A new empty document, for a {@link SignatureAlgorithm} that signs or verifies octets. */
    static Document emptyDocument() throws Exception {
        return scratch();
    }

    /** Fails unless an {@link Provider#IYA} SignatureMethod is still this library's implementation. */
    private static void checkOurs(String method) {
        if (AlgorithmTable.provider(AlgorithmTable.Kind.XML_SIGNATURE_METHOD, method) == Provider.IYA) IyaXmlProvider.ours(method);
    }

    private static Document scratch() throws Exception {
        synchronized (FACTORY) {
            return FACTORY.newDocumentBuilder().newDocument();
        }
    }

    @Override
    public boolean verifyValue(String method, PublicKey key, byte[] data, byte[] signature) {
        try {
            // The policy again, so a direct caller gets the checks the facade makes.
            if (!XmlSignature.keyFitsMethod(key, method)) return false;
            checkOurs(method);
            return IyaXmlProvider.within(() -> {
                SignatureAlgorithm algorithm = new SignatureAlgorithm(scratch(), method);
                algorithm.initVerify(key);
                algorithm.update(data);
                return algorithm.verify(signature);
            });
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    @Override
    public byte[] signValue(String method, Key key, byte[] data) throws Exception {
        if (!SpKey.ALGORITHMS.contains(method)) throw new IllegalArgumentException("the SignatureMethod " + method + " is not offered");
        checkOurs(method);
        return IyaXmlProvider.within(() -> {
            SignatureAlgorithm algorithm = new SignatureAlgorithm(scratch(), method);
            algorithm.initSign(key);
            algorithm.update(data);
            return algorithm.sign();
        });
    }

    /**
     * {@inheritDoc}
     *
     * <p>The policy is checked again here, against what Santuario loaded: the method (equal to
     * {@code method}, accepted, and the key fits it), the CanonicalizationMethod, exactly one
     * Reference whose URI is {@code #} and the target's ID, its DigestMethod and Transforms,
     * and unique IDs in the document. The target's {@code ID} attribute is registered as an
     * ID on the caller's DOM, which stays.
     */
    @Override
    public boolean verifyEnveloped(Element signature, Element target, String method, PublicKey key) {
        try {
            if (signature.getParentNode() != target || !XmlSignature.keyFitsMethod(key, method)) return false;
            String id = target.getAttributeNS(null, "ID");
            if (id.isEmpty()) return false;
            Xml.assertUniqueIds(target.getOwnerDocument());
            target.setIdAttributeNS(null, "ID", true);
            checkOurs(method);
            return IyaXmlProvider.within(() -> {
                XMLSignature xml = new XMLSignature(signature, "", true);
                SignedInfo signedInfo = xml.getSignedInfo();
                if (!method.equals(signedInfo.getSignatureMethodURI())) return false;
                if (!XmlSignature.CANONICALIZATIONS.contains(signedInfo.getCanonicalizationMethodURI())) return false;
                if (signedInfo.getLength() != 1) return false;
                Reference reference = signedInfo.item(0);
                if (!("#" + id).equals(reference.getURI())) return false;
                if (!XmlSignature.DIGEST_ALGORITHMS.containsKey(reference.getMessageDigestAlgorithm().getAlgorithmURI())) return false;
                Transforms transforms = reference.getTransforms();
                for (int index = 0; transforms != null && index < transforms.getLength(); index++) {
                    if (!XmlSignature.TRANSFORMS.contains(transforms.item(index).getURI())) return false;
                }
                if (!xml.checkSignatureValue(key)) return false;
                // Use only what Santuario verified: the one Reference must have resolved to the
                // element being consumed, not to another element with the same ID.
                XMLSignatureInput input = reference.getContentsBeforeTransformation();
                return input != null && input.getSubNode() == target;
            });
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    @Override
    public Element signEnveloped(Element target, String id, Node before, String method, String digestMethod, Key key) throws Exception {
        if (!SpKey.ALGORITHMS.contains(method)) throw new IllegalArgumentException("the SignatureMethod " + method + " is not offered");
        if (!XmlSignature.DIGEST_ALGORITHMS.containsKey(digestMethod)) throw new IllegalArgumentException("the DigestMethod " + digestMethod + " is not offered");
        checkOurs(method);
        return IyaXmlProvider.within(() -> signEnvelopedWithin(target, id, before, method, digestMethod, key));
    }

    private static Element signEnvelopedWithin(Element target, String id, Node before, String method, String digestMethod, Key key) throws Exception {
        Document document = target.getOwnerDocument();
        XMLSignature xml = new XMLSignature(document, "", method, EXC_C14N);
        target.insertBefore(xml.getElement(), before);
        Transforms transforms = new Transforms(document);
        transforms.addTransform(ENVELOPED);
        transforms.addTransform(EXC_C14N);
        xml.addDocument("#" + id, transforms, digestMethod);
        // XMLSignature.sign(key), with one difference: xmlsec writes base64 in 76-column MIME
        // lines (CRLF) unless a JVM-wide system property says otherwise, so a SHA-512
        // DigestValue would carry a line break. The digest is written as one line before
        // SignedInfo is canonicalized and signed, as this library always wrote it.
        SignedInfo signedInfo = xml.getSignedInfo();
        signedInfo.generateDigestValues();
        NodeList digests = signedInfo.getElement().getElementsByTagNameNS(DS, "DigestValue");
        for (int index = 0; index < digests.getLength(); index++) {
            Node digest = digests.item(index);
            digest.setTextContent(digest.getTextContent().replaceAll("\\s+", ""));
        }
        SignatureAlgorithm algorithm = signedInfo.getSignatureAlgorithm();
        algorithm.initSign(key);
        try (SignerOutputStream out = new SignerOutputStream(algorithm)) {
            signedInfo.signInOctetStream(out);
        }
        byte[] value = algorithm.sign();
        Element element = xml.getElement();
        Node signatureValue = element.getElementsByTagNameNS(DS, "SignatureValue").item(0);
        signatureValue.setTextContent(Base64.getEncoder().encodeToString(value));
        return element;
    }

    @Override
    public byte[] contentKey(Element encryptedKey, String method, String contentCipher, int keyLength,
                             PrivateKey jdkKey, AsymmetricKeyParameter key) throws Exception {
        // The policy again, so a direct caller gets the checks the facade makes.
        XmlEncryption.checkStructure(encryptedKey);
        if (AlgorithmTable.provider(AlgorithmTable.Kind.XML_CONTENT_CIPHER, contentCipher) != Provider.STANDARD) {
            throw new IllegalArgumentException("the content cipher " + contentCipher + " is not routed here");
        }
        if (AlgorithmTable.provider(AlgorithmTable.Kind.XML_KEY_TRANSPORT, method) == Provider.STANDARD) {
            if (!(jdkKey instanceof RSAPrivateKey rsa) || rsa.getModulus().bitLength() < JwsAlgorithms.MIN_RSA_BITS) {
                throw new IllegalArgumentException("RSA-OAEP needs an RSA key of at least " + JwsAlgorithms.MIN_RSA_BITS + " bits");
            }
            XmlEncryption.checkKeyTransport(encryptedKey);
        } else if (AlgorithmTable.provider(AlgorithmTable.Kind.XML_KEY_WRAP, method) == Provider.STANDARD) {
            if (!(jdkKey instanceof ECPrivateKey) || !(key instanceof ECPrivateKeyParameters ec)) throw new IllegalArgumentException("ECDH-ES needs an EC key");
            XmlEncryption.checkKeyAgreement(encryptedKey, ec);
        } else {
            throw new IllegalArgumentException("the key method " + method + " is not routed here");
        }
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.setSecureValidation(true);
        cipher.init(XMLCipher.UNWRAP_MODE, jdkKey);
        EncryptedKey loaded = cipher.loadEncryptedKey(encryptedKey.getOwnerDocument(), encryptedKey);
        // The method is pinned: Santuario reads it from the same element, and it must be the
        // one the caller's allow-list routed here (so RSA PKCS#1 v1.5 can never be chosen).
        if (!method.equals(loaded.getEncryptionMethod().getAlgorithm())) {
            throw new IllegalArgumentException("the key method is not " + method);
        }
        if (loaded.getCipherData().getDataType() != CipherData.VALUE_TYPE) {
            throw new IllegalArgumentException("the EncryptedKey carries no CipherValue");
        }
        Key unwrapped = cipher.decryptKey(loaded, contentCipher);
        return unwrapped.getEncoded();
    }

    @Override
    public byte[] decryptContent(Element encryptedData, String contentCipher, byte[] contentKey) throws Exception {
        XmlEncryption.checkStructure(encryptedData);
        if (AlgorithmTable.provider(AlgorithmTable.Kind.XML_CONTENT_CIPHER, contentCipher) != Provider.STANDARD) {
            throw new IllegalArgumentException("the content cipher " + contentCipher + " is not routed here");
        }
        XMLCipher cipher = XMLCipher.getInstance(contentCipher);
        cipher.setSecureValidation(true);
        cipher.init(XMLCipher.DECRYPT_MODE, new SecretKeySpec(contentKey, "AES"));
        // What Santuario will read, checked against what the caller's allow-list routed here.
        EncryptedData loaded = cipher.loadEncryptedData(encryptedData.getOwnerDocument(), encryptedData);
        if (!contentCipher.equals(loaded.getEncryptionMethod().getAlgorithm())) {
            throw new IllegalArgumentException("the content cipher is not " + contentCipher);
        }
        if (loaded.getCipherData().getDataType() != CipherData.VALUE_TYPE) {
            throw new IllegalArgumentException("the EncryptedData carries no CipherValue");
        }
        return cipher.decryptToByteArray(encryptedData);
    }
}
