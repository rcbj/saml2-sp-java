// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The one place a provider is chosen for an algorithm: every JWS {@code alg}, every XML
 * SignatureMethod, DigestMethod and Transform, every XML Encryption key transport, key
 * agreement, key derivation, key wrap and content cipher this library accepts or uses.
 *
 * <p>An {@link Provider#IYA} row names the first release of the standard library expected
 * to support it ({@link Row#expectedIn}); moving it is changing its provider here, once that
 * release passes the interoperability vectors ({@code AlgorithmTableTest} lists the rows).
 * Nothing outside this table decides which implementation runs. What is accepted at all is
 * the facades' policy ({@code JwsAlgorithms.ASYMMETRIC}, {@code XmlSignature.SIGNATURE_ALGORITHMS},
 * {@code XmlEncryption.KEY_METHODS}), which does not change with the provider.
 *
 * <p>This library signs no JWS and decrypts no JWE, so it has no JWE rows.
 */
public final class AlgorithmTable {
    /** What a row's name is. */
    public enum Kind {
        JWS_ALG, XML_SIGNATURE_METHOD, XML_DIGEST_METHOD, XML_TRANSFORM,
        XML_KEY_TRANSPORT, XML_KEY_AGREEMENT, XML_KEY_DERIVATION, XML_KEY_WRAP, XML_KEM, XML_CONTENT_CIPHER
    }

    /**
     * One algorithm.
     *
     * @param expectedIn for an {@link Provider#IYA} row, the standard library release expected to
     *     add it ({@code "none announced"} when there is none); null for a standard row
     */
    public record Row(Kind kind, String name, Provider provider, String expectedIn) {}

    static final String NIMBUS_TINK = "nimbus-jose-jwt with its optional Tink dependency (not added: Tink and protobuf for one curve); a JCA EdDSA verifier: none announced";
    static final String NIMBUS_11 = "nimbus-jose-jwt 11.0 (unreleased)";
    static final String NIMBUS_NONE = "none announced (draft-ietf-jose-pq-composite-sigs)";
    static final String XMLSEC_MLDSA = "xmlsec 4.1.0 (ML-DSA is on its unreleased main branch)";
    static final String XMLSEC_NONE = "none announced";
    static final String XMLSEC_ECDH = "xmlsec: a release whose ConcatKDF accepts the empty bit string \"00\" (4.0.4 refuses it): none announced";

    private static final String MORE = "http://www.w3.org/2001/04/xmldsig-more#";
    private static final String PQ = "http://www.w3.org/2026/08/xmldsig-more#";
    private static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
    private static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";

    private static final Map<String, Row> ROWS;

    static {
        Map<String, Row> rows = new LinkedHashMap<>();
        for (String alg : List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K")) {
            put(rows, Kind.JWS_ALG, alg, Provider.STANDARD, null);
        }
        put(rows, Kind.JWS_ALG, "EdDSA", Provider.IYA, NIMBUS_TINK + "; Ed448 in " + NIMBUS_11);
        put(rows, Kind.JWS_ALG, "Ed25519", Provider.IYA, NIMBUS_TINK);
        for (String alg : List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")) put(rows, Kind.JWS_ALG, alg, Provider.IYA, NIMBUS_11);
        for (String alg : List.of("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")) put(rows, Kind.JWS_ALG, alg, Provider.IYA, "none announced");
        for (String alg : List.of("ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
                "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448")) {
            put(rows, Kind.JWS_ALG, alg, Provider.IYA, NIMBUS_NONE);
        }

        for (String method : List.of("rsa-sha256", "rsa-sha384", "rsa-sha512", "ecdsa-sha256", "ecdsa-sha384", "ecdsa-sha512")) {
            put(rows, Kind.XML_SIGNATURE_METHOD, MORE + method, Provider.STANDARD, null);
        }
        for (String method : List.of("ml-dsa-44", "ml-dsa-65", "ml-dsa-87")) {
            put(rows, Kind.XML_SIGNATURE_METHOD, PQ + method, Provider.IYA, XMLSEC_MLDSA);
        }
        for (String method : List.of("slh-dsa-sha2-128s", "slh-dsa-shake-128s")) {
            put(rows, Kind.XML_SIGNATURE_METHOD, PQ + method, Provider.IYA, XMLSEC_NONE);
        }
        for (String digest : List.of(XENC + "sha256", MORE + "sha384", XENC + "sha512")) {
            put(rows, Kind.XML_DIGEST_METHOD, digest, Provider.STANDARD, null);
        }
        for (String transform : List.of("http://www.w3.org/2000/09/xmldsig#enveloped-signature",
                "http://www.w3.org/2001/10/xml-exc-c14n#", "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
                "http://www.w3.org/TR/2001/REC-xml-c14n-20010315", "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments")) {
            put(rows, Kind.XML_TRANSFORM, transform, Provider.STANDARD, null);
        }

        put(rows, Kind.XML_KEY_TRANSPORT, XENC + "rsa-oaep-mgf1p", Provider.STANDARD, null);
        put(rows, Kind.XML_KEY_TRANSPORT, XENC11 + "rsa-oaep", Provider.STANDARD, null);
        // Santuario 4.0.4 does ECDH-ES, and refuses a ConcatKDFParams bit string "00" (an empty
        // value with its padding octet), which iya-sts writes for PartyUInfo and PartyVInfo.
        put(rows, Kind.XML_KEY_AGREEMENT, XENC11 + "ECDH-ES", Provider.IYA, XMLSEC_ECDH);
        put(rows, Kind.XML_KEY_DERIVATION, XENC11 + "ConcatKDF", Provider.IYA, XMLSEC_ECDH);
        // Used only under ECDH-ES, so they follow its row.
        for (String wrap : List.of("kw-aes128", "kw-aes192", "kw-aes256")) put(rows, Kind.XML_KEY_WRAP, XENC + wrap, Provider.IYA, XMLSEC_ECDH);
        for (String kem : List.of("ml-kem-512", "ml-kem-768", "ml-kem-1024")) put(rows, Kind.XML_KEM, PQ + kem, Provider.IYA, XMLSEC_NONE);
        // HKDF as ML-KEM's key derivation; Santuario 4.0.4 has HKDF only under ECDH-ES.
        put(rows, Kind.XML_KEY_DERIVATION, "http://www.w3.org/2021/04/xmldsig-more#hkdf", Provider.IYA, XMLSEC_NONE + " (with ML-KEM)");
        for (String cipher : List.of(XENC11 + "aes128-gcm", XENC11 + "aes192-gcm", XENC11 + "aes256-gcm",
                XENC + "aes128-cbc", XENC + "aes192-cbc", XENC + "aes256-cbc")) {
            put(rows, Kind.XML_CONTENT_CIPHER, cipher, Provider.STANDARD, null);
        }
        ROWS = Collections.unmodifiableMap(rows);
    }

    private AlgorithmTable() {}

    private static void put(Map<String, Row> rows, Kind kind, String name, Provider provider, String expectedIn) {
        if (rows.put(key(kind, name), new Row(kind, name, provider, expectedIn)) != null) {
            throw new IllegalStateException("two rows for " + name);
        }
    }

    private static String key(Kind kind, String name) {
        return kind + " " + name;
    }

    /** @return the row, or null when the algorithm has none (it is then never used) */
    public static Row row(Kind kind, String name) {
        return name == null ? null : ROWS.get(key(kind, name));
    }

    /** @return the provider of the algorithm, or null when it has no row */
    public static Provider provider(Kind kind, String name) {
        Row row = row(kind, name);
        return row == null ? null : row.provider();
    }

    /** @return every row, in table order */
    public static List<Row> rows() {
        return List.copyOf(ROWS.values());
    }

    /** @return every row of one kind with this provider, in table order */
    public static List<Row> rows(Kind kind, Provider provider) {
        List<Row> out = new ArrayList<>();
        for (Row row : ROWS.values()) {
            if (row.kind() == kind && row.provider() == provider) out.add(row);
        }
        return out;
    }

    /** @return the JOSE provider for a JWS algorithm, or null when it has no row */
    public static JoseProvider jose(String alg) {
        Provider provider = provider(Kind.JWS_ALG, alg);
        if (provider == null) return null;
        return provider == Provider.STANDARD ? NimbusJoseProvider.INSTANCE : IyaJoseProvider.INSTANCE;
    }

    /** @return the XML provider for an XML algorithm of this kind, or null when it has no row */
    public static XmlProvider xml(Kind kind, String uri) {
        Provider provider = provider(kind, uri);
        if (provider == null) return null;
        return provider == Provider.STANDARD ? SantuarioXmlProvider.INSTANCE : IyaXmlProvider.INSTANCE;
    }
}
