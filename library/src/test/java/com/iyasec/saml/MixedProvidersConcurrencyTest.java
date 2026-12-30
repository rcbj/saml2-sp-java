// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.iyasec.saml.ssf.Jws;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * Standard (Nimbus, Santuario) and this library's own (post-quantum) algorithms, verified and
 * decrypted on many threads that a barrier starts together, in a fresh order per thread: the
 * process-global registries are set once, and nothing is shared between calls.
 */
class MixedProvidersConcurrencyTest {
    private static final int THREADS = 16;
    private static final int ROUNDS = 6;

    private static X509Certificate certificate(Map<String, Object> vector) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(
            new ByteArrayInputStream(String.valueOf(vector.get("certificate_pem")).getBytes(StandardCharsets.US_ASCII)));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> xmlenc(String file) throws Exception {
        return (Map<String, Object>) Json.parse(Files.readString(Path.of("src/test/resources/outbound-vectors/xmlenc", file)));
    }

    @Test
    void mixedProvidersVerifyAndDecryptInParallel() throws Exception {
        List<Callable<String>> tasks = new ArrayList<>();
        for (String alg : List.of("RS256", "ES256K", "ML-DSA-44", "ML-DSA-44-ES256-draft07", "EdDSA-ed25519")) {
            Map<String, Object> vector = SignatureVectorsTest.load("jws/" + alg + ".json");
            Map<String, Object> altered = SignatureVectorsTest.load("jws/" + alg + "--payload-altered.json");
            tasks.add(() -> {
                Object jti = Jws.verifyCompact(String.valueOf(vector.get("token")), SignatureVectorsTest.keys(vector)).payload().get("jti");
                try {
                    Jws.verifyCompact(String.valueOf(altered.get("token")), SignatureVectorsTest.keys(altered));
                    return alg + ": an altered token verified";
                } catch (SamlError expected) {
                    return String.valueOf(jti).isEmpty() ? alg + ": no jti" : null;
                }
            });
        }
        for (String name : List.of("rsa-sha256", "ecdsa-sha384", "ml-dsa-44", "slh-dsa-sha2-128s")) {
            Map<String, Object> vector = SignatureVectorsTest.load("xml/" + name + ".json");
            X509Certificate cert = certificate(vector);
            tasks.add(() -> {
                String xml = XmlSignatureVectorsTest.xmlOf(vector);
                String signed = XmlSignature.verifySigned(Xml.parse(xml, "v").getDocumentElement(), List.of(cert), "the vector");
                return signed != null && signed.contains("Assertion") ? null : name + ": nothing verified";
            });
        }
        for (String file : List.of("enc-rsa__aes256-gcm__rsa-oaep.json", "enc-ec-p256__aes256-gcm.json", "ml-kem-768__aes256-gcm.json")) {
            Map<String, Object> vector = xmlenc(file);
            XmlEncryption.DecryptionKey key = XmlEncryption.DecryptionKey.fromPem(String.valueOf(vector.get("recipient_private_key_pem")));
            tasks.add(() -> {
                String plain = XmlEncryption.decryptElement(
                    Xml.parse(String.valueOf(vector.get("encrypted_xml")), "v").getDocumentElement(), key, false);
                return plain.equals(vector.get("plaintext_xml")) ? null : file + ": wrong plaintext";
            });
        }
        CyclicBarrier barrier = new CyclicBarrier(THREADS);
        ConcurrentLinkedQueue<String> failures = new ConcurrentLinkedQueue<>();
        ExecutorService pool = Executors.newFixedThreadPool(THREADS);
        try {
            List<Future<?>> running = new ArrayList<>();
            for (int thread = 0; thread < THREADS; thread++) {
                int offset = thread;
                running.add(pool.submit(() -> {
                    barrier.await(30, TimeUnit.SECONDS);
                    for (int round = 0; round < ROUNDS; round++) {
                        for (int index = 0; index < tasks.size(); index++) {
                            try {
                                String failure = tasks.get((index + offset + round) % tasks.size()).call();
                                if (failure != null) failures.add(failure);
                            } catch (Exception err) {
                                failures.add(err.toString());
                            }
                        }
                    }
                    return null;
                }));
            }
            for (Future<?> future : running) future.get(5, TimeUnit.MINUTES);
        } finally {
            pool.shutdownNow();
        }
        assertEquals(List.of(), new ArrayList<>(failures));
    }
}
