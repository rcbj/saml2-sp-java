// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Collection;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A generated SP key pair is named for what it is, never a bare host (the Rust reference's sp_test). */
class KeysTest {
    @Test
    void aGeneratedSpCertificateNamesTheDemoAndItsEntityId() throws Exception {
        Keys.CertificateSubject subject = Keys.serviceProviderSubject("saml2-sp-java demo SP", "http://localhost:3000/saml/metadata");
        X509Certificate cert = Keys.createSelfSigned(subject, 1, 2048).certificate();
        assertEquals("CN=saml2-sp-java demo SP, O=saml2-sp", cnFirst(cert.getSubjectX500Principal().getName("RFC1779")));
        assertEquals(List.of(List.of(6, "http://localhost:3000/saml/metadata")), sans(cert));
        assertEquals(cert.getSubjectX500Principal(), cert.getIssuerX500Principal());
        Keys.CertificateSubject fallback = Keys.serviceProviderSubject(" ", "not a uri");
        assertEquals("saml2-sp service provider", fallback.commonName());
        assertTrue(fallback.uris().isEmpty());
        assertFalse(Keys.createSelfSigned("x", 1, 2048).certificatePem().isEmpty(), "the old entry point still works");
        assertNull(Keys.createSelfSigned("x", 1, 2048).certificate().getSubjectAlternativeNames());
    }

    @Test
    void generateKeysNamesTheCertificateFromTheConfigurationNotItsHost() throws Exception {
        Path dir = Files.createTempDirectory("saml-keys-");
        Path config = dir.resolve("saml.json");
        Files.writeString(config, "{\"entityId\":\"http://localhost:3000/saml/metadata\",\"privateKey\":\"generated/sp.key\",\"certificate\":\"generated/sp.crt\"}");
        Cli.run(new String[] {"generate-keys", "--config", config.toString(), "--bits", "2048"});
        X509Certificate plain = Keys.loadCertificate(Files.readString(dir.resolve("generated/sp.crt")));
        assertEquals("CN=saml2-sp service provider, O=saml2-sp", cnFirst(plain.getSubjectX500Principal().getName("RFC1779")));
        assertEquals(List.of(List.of(6, "http://localhost:3000/saml/metadata")), sans(plain));
        Cli.run(new String[] {"generate-keys", "--config", config.toString(), "--bits", "2048", "--force",
            "--cn", "saml2-sp-java demo SP", "--entity-id", "https://sp.example/saml/metadata"});
        X509Certificate named = Keys.loadCertificate(Files.readString(dir.resolve("generated/sp.crt")));
        assertEquals("CN=saml2-sp-java demo SP, O=saml2-sp", cnFirst(named.getSubjectX500Principal().getName("RFC1779")));
        assertEquals(List.of(List.of(6, "https://sp.example/saml/metadata")), sans(named));
    }

    @Test
    void metadataIgnoresAMissingSsfClientCertificate() throws Exception {
        Path dir = Files.createTempDirectory("saml-meta-");
        Keys.KeyPair pair = Keys.createSelfSigned(Keys.serviceProviderSubject("sp", "http://localhost:3000/saml/metadata"), 1, 2048);
        Files.writeString(dir.resolve("sp.key"), pair.privateKeyPem());
        Files.writeString(dir.resolve("sp.crt"), pair.certificatePem());
        Path config = dir.resolve("saml.json");
        Files.writeString(config, "{\"entityId\":\"http://localhost:3000/saml/metadata\",\"acsUrl\":\"http://localhost:3000/saml/acs\","
            + "\"privateKey\":\"sp.key\",\"certificate\":\"sp.crt\",\"idpMetadata\":\"https://idp.example/metadata\","
            + "\"ssf\":{\"clientKey\":\"generated/missing.key\",\"clientCertificate\":\"generated/missing.crt\",\"pollIntervalMs\":3000}}");
        Path out = dir.resolve("sp-metadata.xml");
        Cli.run(new String[] {"metadata", "--config", config.toString(), "--out", out.toString()});
        assertTrue(Files.readString(out).contains("EntityDescriptor"));
        assertTrue(Files.readString(config).contains("generated/missing.key"));
    }

    @Test
    void aPkcs8EcKeyAndAnRsaKeyBothLoad() throws Exception {
        Keys.KeyPair rsa = Keys.createSelfSigned("sp", 1, 2048);
        assertTrue(Keys.loadPrivateKey(rsa.privateKeyPem()) instanceof RSAPrivateCrtKey);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        String pem = Keys.privateKeyPem(generator.generateKeyPair().getPrivate());
        assertTrue(Keys.loadPrivateKey(pem) instanceof ECPrivateKey);
    }

    /** The JDK writes RFC 1779 names most-significant last; the certificate has CN first. */
    private static String cnFirst(String rfc1779) {
        List<String> parts = new java.util.ArrayList<>(List.of(rfc1779.split(",\\s*")));
        java.util.Collections.reverse(parts);
        return String.join(", ", parts);
    }

    private static List<List<?>> sans(X509Certificate cert) throws Exception {
        Collection<List<?>> names = cert.getSubjectAlternativeNames();
        return names == null ? List.of() : List.copyOf(names);
    }
}
