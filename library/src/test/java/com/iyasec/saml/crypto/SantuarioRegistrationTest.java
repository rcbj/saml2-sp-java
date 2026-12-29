// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPairGenerator;
import java.security.PublicKey;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.xml.security.algorithms.SignatureAlgorithm;
import org.apache.xml.security.algorithms.implementations.SignatureBaseRSA;
import org.apache.xml.security.signature.XMLSignatureException;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

/**
 * This library's post-quantum SignatureMethods in Santuario's process-wide table: they work
 * only inside the library's own calls, and a URI another implementation holds is refused.
 */
class SantuarioRegistrationTest {
    private static final String ML_DSA_44 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";

    private static Document document() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        return factory.newDocumentBuilder().newDocument();
    }

    private static PublicKey anyKey() throws Exception {
        return KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic();
    }

    @Test
    void theSpisRefuseToInitialiseOutsideTheLibrary() throws Exception {
        SantuarioXmlProvider.init();
        SignatureAlgorithm algorithm = new SignatureAlgorithm(document(), ML_DSA_44);
        assertEquals(IyaXmlProvider.SPI_PROVIDER_NAME, algorithm.getJCEProviderName());
        XMLSignatureException outside = assertThrows(XMLSignatureException.class, () -> algorithm.initVerify(anyKey()));
        assertTrue(String.valueOf(outside.getMessage()).contains("available only to com.iyasec.saml"), outside.getMessage());
        // Inside a call of the library the gate is open, and the key check comes next.
        XMLSignatureException inside = assertThrows(XMLSignatureException.class,
            () -> IyaXmlProvider.within(() -> {
                new SignatureAlgorithm(document(), ML_DSA_44).initVerify(anyKey());
                return null;
            }));
        assertTrue(String.valueOf(inside.getMessage()).contains("is not an ML-DSA-44 key"), inside.getMessage());
    }

    @Test
    void aUriAnotherImplementationHoldsIsRefused() throws Exception {
        SantuarioXmlProvider.init();
        String foreign = "urn:iyasec:test:signature-method-held-elsewhere";
        SignatureAlgorithm.register(foreign, SignatureBaseRSA.SignatureRSASHA256.class);
        assertFalse(IyaXmlProvider.register(foreign, IyaXmlProvider.MlDsa44.class));
        IllegalStateException refused = assertThrows(IllegalStateException.class, () -> IyaXmlProvider.ours(foreign));
        assertTrue(refused.getMessage().contains("registered with Santuario by another component"), refused.getMessage());
        String own = "urn:iyasec:test:signature-method-of-this-library";
        assertTrue(IyaXmlProvider.register(own, IyaXmlProvider.MlDsa44.class));
        assertTrue(IyaXmlProvider.register(own, IyaXmlProvider.MlDsa44.class), "registering again is the same implementation");
        IyaXmlProvider.ours(own);
        for (AlgorithmTable.Row row : AlgorithmTable.rows(AlgorithmTable.Kind.XML_SIGNATURE_METHOD, Provider.IYA)) IyaXmlProvider.ours(row.name());
    }
}
