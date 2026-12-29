// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import com.iyasec.saml.crypto.AlgorithmTable;
import com.iyasec.saml.crypto.SantuarioXmlProvider;
import com.iyasec.saml.crypto.XmlProvider;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.PrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.apache.xml.security.c14n.Canonicalizer;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * XML signatures: the policy, over Apache Santuario.
 *
 * <p>This class decides what is accepted and checks it before any cryptography: the
 * SignatureMethod, DigestMethod, canonicalization and Transform allow-lists, exactly one
 * Reference and that it is {@code #ID} of the element being consumed, unique IDs in the
 * document, the key's kind and size (RSA of 2048 bits or more, EC on P-256 or larger, a
 * post-quantum certificate carrying the method's OID). Santuario then verifies with secure
 * validation ({@code crypto.SantuarioXmlProvider}), and only a signature whose one Reference
 * Santuario resolved to that same element counts; the content returned is that element's.
 * The post-quantum methods are this library's own SPIs registered with Santuario
 * ({@code crypto.IyaXmlProvider}); {@code crypto.AlgorithmTable} is where each is routed.
 */
public final class XmlSignature {
    public static final String EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
    public static final String EXC_C14N_COMMENTS = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
    public static final String C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    public static final String C14N_COMMENTS = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
    public static final String ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
    public static final String RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    public static final String SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";

    public static final String ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    public static final String ECDSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
    // draft-eastlake-rfc9231bis-xmlsec-uris-11 (an individual draft; iya-sts emits these).
    public static final String ML_DSA_44 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";
    public static final String ML_DSA_65 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";
    public static final String ML_DSA_87 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87";
    public static final String SLH_DSA_SHA2_128S = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s";

    /**
     * The SignatureMethod URIs accepted on an XML signature, and what verifies each:
     * a JDK RSA or ECDSA name, or the ML-DSA / SLH-DSA parameter set (pure, empty context).
     */
    public static final Map<String, String> SIGNATURE_ALGORITHMS = Map.ofEntries(
        Map.entry(RSA_SHA256, "SHA256withRSA"),
        Map.entry("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", "SHA384withRSA"),
        Map.entry("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", "SHA512withRSA"),
        Map.entry(ECDSA_SHA256, "SHA256withECDSA"),
        Map.entry(ECDSA_SHA384, "SHA384withECDSA"),
        Map.entry(ML_DSA_44, "ML-DSA-44"),
        Map.entry(ML_DSA_65, "ML-DSA-65"),
        Map.entry(ML_DSA_87, "ML-DSA-87"),
        Map.entry(SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128s")
    );
    /**
     * The SigAlg values accepted on an HTTP-Redirect query signature: the same map as
     * {@link #SIGNATURE_ALGORITHMS}, verified by the same {@code verifyValue}, so the two
     * bindings cannot drift.
     */
    public static final Map<String, String> QUERY_ALGORITHMS = SIGNATURE_ALGORITHMS;
    static final String ACCEPTED = "accepted: rsa-sha256/384/512, ecdsa-sha256/384, ml-dsa-44/65/87, slh-dsa-sha2-128s; SHA-1 is not";
    private static final Map<String, String> PUBLIC_KEY_OIDS = Map.of(
        "ML-DSA-44", "2.16.840.1.101.3.4.3.17",
        "ML-DSA-65", "2.16.840.1.101.3.4.3.18",
        "ML-DSA-87", "2.16.840.1.101.3.4.3.19",
        "SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20",
        "SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.26"
    );
    public static final Map<String, String> DIGEST_ALGORITHMS = Map.of(
        SHA256, "SHA-256",
        "http://www.w3.org/2001/04/xmldsig-more#sha384", "SHA-384",
        "http://www.w3.org/2001/04/xmlenc#sha512", "SHA-512"
    );
    private static final Map<String, String> URIS = new HashMap<>();
    private static final Set<String> TRANSFORMS = Set.of(ENVELOPED, EXC_C14N, EXC_C14N_COMMENTS, C14N, C14N_COMMENTS);
    private static final Set<String> CANONICALIZATIONS = TRANSFORMS.stream().filter(item -> !item.equals(ENVELOPED)).collect(java.util.stream.Collectors.toUnmodifiableSet());

    static {
        SantuarioXmlProvider.init();
        SIGNATURE_ALGORITHMS.forEach((uri, name) -> URIS.put(name, uri));
        // Methods this library signs with and does not accept on a received message; a caller's
        // allow-list (SIGNATURE_ALGORITHMS) is checked before verifyValue.
        URIS.put("SHA512withECDSA", SpKey.ECDSA_SHA512);
        URIS.put("SLH-DSA-SHAKE-128s", SpKey.SLH_DSA_SHAKE_128S);
    }

    private XmlSignature() {}

    public static boolean isSigned(Element element) {
        return !Xml.children(element, Xml.DS, "Signature").isEmpty();
    }

    /**
     * Verifies the one enveloped signature of an element against the trusted certificates.
     *
     * <p><b>The caller's DOM is changed by this call</b>: the element's {@code ID} attribute is
     * registered as an ID ({@code setIdAttributeNS}), which stays, so Santuario's secure
     * validation can resolve the Reference; and an ECDSA SignatureValue sent DER-encoded is
     * replaced by its raw r||s form while it is checked and put back afterwards, so a caller
     * that reads the same DOM from another thread during the call may see the raw form.
     *
     * @param element the signed element; its one Signature must reference it and nothing else
     * @param certs the certificates whose keys may have signed it
     * @param what the element's name in an error message
     * @return the signed content: the element, serialized; null when it carries no Signature
     * @throws SamlError when it is not signed, or not by one of the certificates
     */
    public static String verifySigned(Element element, List<X509Certificate> certs, String what) {
        Element signature = Xml.child(element, Xml.DS, "Signature");
        if (signature == null) return null;
        String elementId = Xml.attr(element, "ID");
        if (elementId == null || elementId.isEmpty()) {
            throw new SamlError("signature", what + " is signed but has no ID for the signature to refer to");
        }
        Element signedInfo = Xml.child(signature, Xml.DS, "SignedInfo");
        if (signedInfo == null) throw new SamlError("signature", what + "'s signature has no SignedInfo");
        String c14nAlg = algorithm(signedInfo, "CanonicalizationMethod");
        if (!CANONICALIZATIONS.contains(c14nAlg)) {
            throw new SamlError("signature", what + "'s signature uses the canonicalization " + (c14nAlg.isEmpty() ? "(none)" : c14nAlg) + ", which is refused");
        }
        String sigAlg = algorithm(signedInfo, "SignatureMethod");
        String javaAlg = SIGNATURE_ALGORITHMS.get(sigAlg);
        if (javaAlg == null) {
            throw new SamlError("signature", what + "'s signature uses " + (sigAlg.isEmpty() ? "(none)" : sigAlg) + ", which is refused (" + ACCEPTED + ")");
        }
        List<Element> refs = Xml.children(signedInfo, Xml.DS, "Reference");
        if (refs.size() != 1) {
            throw new SamlError("signature", what + "'s signature has " + refs.size() + " references; exactly one is accepted");
        }
        Element ref = refs.get(0);
        String uri = Xml.attr(ref, "URI");
        if (uri == null || !uri.equals("#" + elementId)) {
            throw new SamlError("signature", what + "'s signature refers to " + (uri == null || uri.isEmpty() ? "(nothing)" : uri) + ", not to " + what + " itself (#" + elementId + ")");
        }
        String digestAlg = algorithm(ref, "DigestMethod");
        String digestName = DIGEST_ALGORITHMS.get(digestAlg);
        if (digestName == null) {
            throw new SamlError("signature", what + "'s signature digests with " + (digestAlg.isEmpty() ? "(none)" : digestAlg) + ", which is refused");
        }
        Element transforms = Xml.child(ref, Xml.DS, "Transforms");
        List<Element> transformEls = transforms == null ? List.of() : Xml.children(transforms, Xml.DS, "Transform");
        for (Element transform : transformEls) {
            String alg = Xml.attr(transform, "Algorithm");
            if (alg == null || !TRANSFORMS.contains(alg)) {
                throw new SamlError("signature", what + "'s signature uses the transform " + (alg == null || alg.isEmpty() ? "(none)" : alg) + ", which is refused");
            }
        }
        if (certs == null || certs.isEmpty()) {
            throw new SamlError("signature", "no signing certificate is known for the identity provider, so " + what + " cannot be verified");
        }
        // A second element with this ID could be what a Reference resolves to.
        Xml.assertUniqueIds(element.getOwnerDocument());
        Element valueElement = Xml.child(signature, Xml.DS, "SignatureValue");
        String valueText = valueElement == null ? "" : valueElement.getTextContent();
        byte[] sigBytes;
        try {
            sigBytes = Base64.getMimeDecoder().decode(compact(valueElement));
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("signature", what + "'s signature does not verify against the identity provider's certificate: the signature value is not base64", err);
        }
        element.setIdAttributeNS(null, "ID", true);
        XmlProvider provider = AlgorithmTable.xml(AlgorithmTable.Kind.XML_SIGNATURE_METHOD, sigAlg);
        boolean verified = false;
        for (X509Certificate cert : certs) {
            PublicKey key = cert.getPublicKey();
            byte[] value = keyFits(key, javaAlg) ? encoded(key, javaAlg, sigBytes) : null;
            if (value == null || provider == null || valueElement == null) continue;
            boolean rewritten = value != sigBytes;
            if (rewritten) valueElement.setTextContent(Base64.getEncoder().encodeToString(value));
            try {
                if (provider.verifyEnveloped(signature, element, key)) {
                    verified = true;
                    break;
                }
            } finally {
                if (rewritten) valueElement.setTextContent(valueText);
            }
        }
        if (!verified) {
            throw new SamlError("signature", what + "'s signature does not verify against the identity provider's certificate: the signature does not verify");
        }
        return signedContent(element);
    }

    /**
     * Verifies a SignatureValue over the canonical SignedInfo with the configured
     * certificate's key (also the HTTP-Redirect query signature, Bindings.readRedirect).
     * Each method runs only with a key of its own kind. RSA needs at least 2048 bits. ECDSA is raw r||s (XML Signature
     * 1.1), and DER is also read, on P-256 or stronger. ML-DSA and SLH-DSA are pure with
     * an empty context, and the certificate's key must carry the method's OID.
     */
    static boolean verifyValue(X509Certificate cert, String method, byte[] data, byte[] sig) {
        try {
            String uri = URIS.get(method);
            PublicKey key = cert.getPublicKey();
            if (uri == null || sig == null || !keyFits(key, method)) return false;
            byte[] value = encoded(key, method, sig);
            XmlProvider provider = AlgorithmTable.xml(AlgorithmTable.Kind.XML_SIGNATURE_METHOD, uri);
            return value != null && provider != null && provider.verifyValue(uri, key, data, value);
        } catch (Exception err) {
            Caught.warn(err);
            return false;
        }
    }

    /**
     * Whether a key may verify the method: an RSA key of {@link JwsAlgorithms#MIN_RSA_BITS} or
     * more for {@code rsa-sha*}, an EC key on a curve of 256 bits or more for {@code ecdsa-sha*},
     * and for ML-DSA and SLH-DSA a SubjectPublicKeyInfo with the method's OID and no parameters.
     */
    private static boolean keyFits(PublicKey key, String method) {
        if (method.endsWith("withRSA")) {
            return key instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() >= JwsAlgorithms.MIN_RSA_BITS;
        }
        if (method.endsWith("withECDSA")) {
            return key instanceof ECPublicKey ec && ec.getParams().getCurve().getField().getFieldSize() >= 256;
        }
        String oid = PUBLIC_KEY_OIDS.get(method);
        if (oid == null || key == null || key.getEncoded() == null) return false;
        try {
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(key.getEncoded());
            return oid.equals(spki.getAlgorithm().getAlgorithm().getId()) && spki.getAlgorithm().getParameters() == null;
        } catch (RuntimeException err) {
            Caught.warn(err);
            return false;
        }
    }

    /**
     * The SignatureValue as the method's encoding: ECDSA is raw {@code r || s} (XML Signature
     * 1.1), and a DER Ecdsa-Sig-Value is also read, by rewriting it as raw. Other methods as given.
     *
     * @return the value, or null when an ECDSA value is neither
     */
    private static byte[] encoded(PublicKey key, String method, byte[] sig) {
        if (!method.endsWith("withECDSA")) return sig;
        int size = (((ECPublicKey) key).getParams().getCurve().getField().getFieldSize() + 7) / 8;
        if (sig.length == 2 * size) return sig;
        try {
            ASN1Sequence sequence = ASN1Sequence.getInstance(sig);
            if (sequence.size() != 2 || !java.util.Arrays.equals(sequence.getEncoded("DER"), sig)) return null;
            BigInteger r = ASN1Integer.getInstance(sequence.getObjectAt(0)).getPositiveValue();
            BigInteger s = ASN1Integer.getInstance(sequence.getObjectAt(1)).getPositiveValue();
            if (r.bitLength() > 8 * size || s.bitLength() > 8 * size) return null;
            byte[] out = new byte[2 * size];
            System.arraycopy(SpKey.fixed(r, size), 0, out, 0, size);
            System.arraycopy(SpKey.fixed(s, size), 0, out, size, size);
            return out;
        } catch (Exception err) {
            Caught.warn(err);
            return null;
        }
    }

    public static String signEnveloped(String xml, String elementId, PrivateKey key, X509Certificate certificate) {
        SpKey signer = SpKey.of(key);
        return signEnveloped(xml, elementId, signer, signer.choose(null), certificate);
    }

    /**
     * Signs the element with this ID: an enveloped signature placed after its Issuer, one
     * Reference ({@code #ID}, enveloped-signature and exclusive C14N), exclusive C14N of
     * SignedInfo, the digest {@link SpKey#digestFor} names, and the certificate in KeyInfo.
     *
     * @param method the SignatureMethod URI ({@link SpKey#choose})
     */
    public static String signEnveloped(String xml, String elementId, SpKey key, String method, X509Certificate certificate) {
        Document document = Xml.parse(xml, "the message to sign");
        Element target = elementById(document.getDocumentElement(), elementId);
        if (target == null) throw new SamlError("signature", "no element has ID " + elementId);
        if (!key.algorithms().contains(method)) throw new SamlError("signature", "the " + key.describe() + " key does not sign with " + method);
        for (String name : new String[] {"ID", "Id", "id"}) {
            if (elementId.equals(target.getAttribute(name))) {
                target.setIdAttributeNS(null, name, true);
                break;
            }
        }
        Element issuer = null;
        for (Element candidate : Xml.children(target, Xml.SAML, "Issuer")) {
            issuer = candidate;
            break;
        }
        Node before = issuer != null ? issuer.getNextSibling() : target.getFirstChild();
        XmlProvider provider = AlgorithmTable.xml(AlgorithmTable.Kind.XML_SIGNATURE_METHOD, method);
        Element signature;
        try {
            if (provider == null) throw new IllegalArgumentException(method + " has no provider");
            signature = provider.signEnveloped(target, elementId, before, method, SpKey.digestFor(method), key.signingKey());
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("signature", "the message could not be signed with " + method, err);
        }
        // The SignatureValue is outside SignedInfo: one line of base64, as before.
        Element value = Xml.children(signature, Xml.DS, "SignatureValue").get(0);
        value.setTextContent(compact(value));
        signature.appendChild(keyInfo(document, certificate));
        return Xml.serialize(document.getDocumentElement());
    }

    private static String signedContent(Element element) {
        Node removed = null;
        Node anchor = null;
        for (Element signature : Xml.children(element, Xml.DS, "Signature")) {
            anchor = signature.getNextSibling();
            removed = signature;
            element.removeChild(signature);
            break;
        }
        try {
            return new String(canonicalize(element, EXC_C14N, null), StandardCharsets.UTF_8);
        } finally {
            if (removed != null) element.insertBefore(removed, anchor);
        }
    }

    private static String inclusive(Element transform) {
        for (Node node = transform.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element child && "InclusiveNamespaces".equals(child.getLocalName())) {
                String list = child.getAttribute("PrefixList");
                return list == null || list.isEmpty() ? null : list;
            }
        }
        return null;
    }

    static byte[] canonicalize(Node node, String algorithm, String inclusive) {
        try {
            Canonicalizer canonicalizer = Canonicalizer.getInstance(algorithm);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            if (inclusive == null || inclusive.isEmpty()) canonicalizer.canonicalizeSubtree(node, out);
            else canonicalizer.canonicalizeSubtree(node, inclusive, out);
            return out.toByteArray();
        } catch (SamlError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("signature", "the message could not be canonicalized: " + err.getMessage(), err);
        }
    }

    private static Element elementById(Element root, String elementId) {
        if (matches(root, elementId)) return root;
        for (Node node = root.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element child) {
                Element found = elementById(child, elementId);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static boolean matches(Element element, String elementId) {
        for (String name : new String[] {"ID", "Id", "id"}) {
            if (element.hasAttribute(name) && elementId.equals(element.getAttribute(name))) return true;
        }
        return false;
    }

    private static String algorithm(Element parent, String local) {
        Element found = Xml.child(parent, Xml.DS, local);
        if (found == null) return "";
        String value = Xml.attr(found, "Algorithm");
        return value == null ? "" : value;
    }

    private static String compact(Element element) {
        if (element == null) return "";
        return element.getTextContent().replaceAll("\\s+", "");
    }

    private static Element keyInfo(Document document, X509Certificate certificate) {
        Element keyInfo = el(document, "KeyInfo");
        Element data = el(document, "X509Data");
        Element cert = el(document, "X509Certificate");
        cert.setTextContent(Xml.pemBody(Keys.certificatePem(certificate)));
        data.appendChild(cert);
        keyInfo.appendChild(data);
        return keyInfo;
    }

    private static Element el(Document document, String local) {
        return document.createElementNS(Xml.DS, "ds:" + local);
    }

}
