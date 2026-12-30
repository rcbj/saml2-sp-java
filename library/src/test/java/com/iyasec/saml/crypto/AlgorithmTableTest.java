// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.iyasec.saml.JwsAlgorithms;
import com.iyasec.saml.SpKey;
import com.iyasec.saml.XmlEncryption;
import com.iyasec.saml.XmlSignature;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * The algorithm table: every accepted algorithm has exactly one row, every row this library
 * implements itself names the standard library release expected to take it over (the
 * migration checklist, printed), and docs/algorithms.md names the same provider as the table.
 */
class AlgorithmTableTest {
    private static final Path DOCS = Path.of("../docs/algorithms.md");

    @Test
    void everyIyaRowNamesTheReleaseExpectedToAddIt() {
        List<String> checklist = new ArrayList<>();
        for (AlgorithmTable.Row row : AlgorithmTable.rows()) {
            if (row.provider() == Provider.IYA) {
                assertNotNull(row.expectedIn(), row.name());
                assertTrue(!row.expectedIn().isBlank(), row.name());
                checklist.add(row.kind() + " " + row.name() + " -> " + row.expectedIn());
            } else {
                assertNull(row.expectedIn(), row.name() + " is standard and names no release");
            }
        }
        // The checklist for moving a row: switch its provider once that release passes the vectors.
        System.out.println("Algorithms on this library's own code:\n  " + String.join("\n  ", checklist));
        assertTrue(!checklist.isEmpty());
    }

    @Test
    void everyIyaRowHasCodeAndEveryStandardRowIsLeftToTheLibrary() {
        for (AlgorithmTable.Row row : AlgorithmTable.rows(AlgorithmTable.Kind.JWS_ALG, Provider.IYA)) {
            assertTrue(IyaJoseProvider.implemented(row.name()), row.name());
        }
        for (AlgorithmTable.Row row : AlgorithmTable.rows(AlgorithmTable.Kind.XML_SIGNATURE_METHOD, Provider.IYA)) {
            assertTrue(IyaXmlProvider.signatureMethods().contains(row.name()), row.name());
        }
        assertEquals(NimbusJoseProvider.INSTANCE, AlgorithmTable.jose("RS256"));
        assertEquals(IyaJoseProvider.INSTANCE, AlgorithmTable.jose("ML-DSA-44"));
        assertNull(AlgorithmTable.jose("none"));
        assertNull(AlgorithmTable.jose("HS256"));
    }

    @Test
    void everyAcceptedAlgorithmHasARow() {
        for (String alg : JwsAlgorithms.ASYMMETRIC) assertNotNull(AlgorithmTable.row(AlgorithmTable.Kind.JWS_ALG, alg), alg);
        for (String uri : XmlSignature.SIGNATURE_ALGORITHMS.keySet()) {
            assertNotNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_SIGNATURE_METHOD, uri), uri);
        }
        for (String uri : SpKey.ALGORITHMS) assertNotNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_SIGNATURE_METHOD, uri), uri);
        for (String uri : XmlSignature.DIGEST_ALGORITHMS.keySet()) {
            assertNotNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_DIGEST_METHOD, uri), uri);
        }
        for (String uri : XmlEncryption.GCM_CIPHERS) assertNotNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_CONTENT_CIPHER, uri), uri);
        for (String uri : XmlEncryption.CBC_CIPHERS) assertNotNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_CONTENT_CIPHER, uri), uri);
        assertNotNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_KEY_TRANSPORT, XmlEncryption.RSA_OAEP));
        assertNotNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_KEY_TRANSPORT, XmlEncryption.RSA_OAEP_MGF1P));
        assertNotNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_KEY_AGREEMENT, XmlEncryption.ECDH_ES));
        for (String uri : List.of(XmlEncryption.ML_KEM_512, XmlEncryption.ML_KEM_768, XmlEncryption.ML_KEM_1024)) {
            assertNotNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_KEM, uri), uri);
        }
        // Refused algorithms have no row, so no provider can ever be chosen for them.
        assertNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_KEY_TRANSPORT, "http://www.w3.org/2001/04/xmlenc#rsa-1_5"));
        assertNull(AlgorithmTable.row(AlgorithmTable.Kind.XML_SIGNATURE_METHOD, "http://www.w3.org/2000/09/xmldsig#rsa-sha1"));
    }

    /**
     * docs/algorithms.md's Verified, key management and content encryption tables carry a
     * Provider column; each row's algorithm has a table row with that provider.
     */
    @Test
    void theDocumentationNamesTheTablesProvider() throws Exception {
        List<String> lines = Files.readAllLines(DOCS);
        Pattern row = Pattern.compile("^\\| `([^`]+)`.*\\| (Nimbus JOSE\\+JWT|Apache Santuario|this library) \\|\\s*$");
        int checked = 0;
        for (String line : lines) {
            Matcher match = row.matcher(line);
            if (!match.matches()) continue;
            String name = match.group(1);
            Provider documented = "this library".equals(match.group(2)) ? Provider.IYA : Provider.STANDARD;
            Provider actual = null;
            for (AlgorithmTable.Kind kind : AlgorithmTable.Kind.values()) {
                Provider found = AlgorithmTable.provider(kind, name);
                if (found != null) actual = found;
            }
            assertEquals(documented, actual, name);
            checked++;
        }
        // Every JWS alg, every verified SignatureMethod, four key methods, six content ciphers.
        assertTrue(checked >= JwsAlgorithms.ASYMMETRIC.size() + 9 + 4 + 2, "rows checked: " + checked);
    }
}
