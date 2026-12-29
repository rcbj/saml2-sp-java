// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.encodings.OAEPEncoding;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.RFC3394WrapEngine;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.util.PublicKeyFactory;

/**
 * A test-only XML Encryption encryptor (never in the library): it makes the EncryptedAssertion
 * shapes OUTBOUND_SPEC.md section 10 describes, for the cases the iya-sts vectors do not cover
 * (OAEP with a digest other than its MGF1 hash, AES-192-GCM, AES-CBC with arbitrary padding
 * octets, ECDH-ES on P-384, every ML-KEM with every cipher).
 */
final class TestXmlEnc {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
    private static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";

    private TestXmlEnc() {}

    static AsymmetricKeyParameter publicKey(byte[] spki) throws Exception {
        try {
            return PublicKeyFactory.createKey(SubjectPublicKeyInfo.getInstance(spki));
        } catch (Exception err) {
            return org.bouncycastle.pqc.crypto.util.PublicKeyFactory.createKey(SubjectPublicKeyInfo.getInstance(spki));
        }
    }

    static int keyLength(String cipher) {
        return cipher.contains("128") ? 16 : cipher.contains("192") ? 24 : 32;
    }

    /** RSA-OAEP ({@code xmlenc11#rsa-oaep}) with the digest and MGF1 hash named by their URIs. */
    static String rsaOaep(byte[] spki, String digestUri, String mgfUri, String cipher, String plaintext) throws Exception {
        byte[] cek = random(keyLength(cipher));
        OAEPEncoding oaep = new OAEPEncoding(new RSABlindedEngine(), XmlEncryption.digest(hash(digestUri)), XmlEncryption.digest(hash(mgfUri)), new byte[0]);
        oaep.init(true, new ParametersWithRandom(publicKey(spki), RANDOM));
        byte[] wrapped = oaep.processBlock(cek, 0, cek.length);
        String method = "<xenc:EncryptionMethod Algorithm=\"" + XENC11 + "rsa-oaep\"><ds:DigestMethod Algorithm=\"" + digestUri + "\"/>"
            + "<xenc11:MGF xmlns:xenc11=\"" + XENC11 + "\" Algorithm=\"" + mgfUri + "\"/></xenc:EncryptionMethod>";
        return wrap(cipher, method + cipherData(wrapped), cek, plaintext, -1);
    }

    /** ECDH-ES with ConcatKDF SHA-256 and kw-aes256, as iya-sts sends it. */
    static String ecdhEs(byte[] spki, String curveUri, String cipher, String plaintext) throws Exception {
        ECPublicKeyParameters recipient = (ECPublicKeyParameters) publicKey(spki);
        ECKeyPairGenerator generator = new ECKeyPairGenerator();
        ECNamedDomainParameters domain = (ECNamedDomainParameters) recipient.getParameters();
        generator.init(new ECKeyGenerationParameters(domain, RANDOM));
        var ephemeral = generator.generateKeyPair();
        ECDHBasicAgreement ecdh = new ECDHBasicAgreement();
        ecdh.init(ephemeral.getPrivate());
        byte[] z = SpKey.fixed(ecdh.calculateAgreement(recipient), (domain.getCurve().getFieldSize() + 7) / 8);
        String wrapUri = XENC + "kw-aes256";
        byte[] algId = wrapUri.getBytes(StandardCharsets.US_ASCII);
        SHA256Digest sha = new SHA256Digest();
        sha.update(new byte[] {0, 0, 0, 1}, 0, 4);
        sha.update(z, 0, z.length);
        sha.update(algId, 0, algId.length);
        byte[] kek = new byte[32];
        sha.doFinal(kek, 0);
        byte[] cek = random(keyLength(cipher));
        RFC3394WrapEngine kw = new RFC3394WrapEngine(AESEngine.newInstance());
        kw.init(true, new KeyParameter(kek));
        byte[] wrapped = kw.wrap(cek, 0, cek.length);
        byte[] point = ((ECPublicKeyParameters) ephemeral.getPublic()).getQ().getEncoded(false);
        String keyInfo = "<ds:KeyInfo><xenc:AgreementMethod Algorithm=\"" + XENC11 + "ECDH-ES\">"
            + "<xenc11:KeyDerivationMethod xmlns:xenc11=\"" + XENC11 + "\" Algorithm=\"" + XENC11 + "ConcatKDF\">"
            + "<xenc11:ConcatKDFParams AlgorithmID=\"00" + java.util.HexFormat.of().withUpperCase().formatHex(algId) + "\" PartyUInfo=\"00\" PartyVInfo=\"00\">"
            + "<ds:DigestMethod Algorithm=\"" + XENC + "sha256\"/></xenc11:ConcatKDFParams></xenc11:KeyDerivationMethod>"
            + "<xenc:OriginatorKeyInfo><ds:KeyValue><dsig11:ECKeyValue xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">"
            + "<dsig11:NamedCurve URI=\"" + curveUri + "\"/><dsig11:PublicKey>" + b64(point) + "</dsig11:PublicKey></dsig11:ECKeyValue>"
            + "</ds:KeyValue></xenc:OriginatorKeyInfo></xenc:AgreementMethod></ds:KeyInfo>";
        return wrap(cipher, "<xenc:EncryptionMethod Algorithm=\"" + wrapUri + "\"/>" + keyInfo + cipherData(wrapped), cek, plaintext, -1);
    }

    /** ML-KEM with HKDF-SHA256 (OUTBOUND_SPEC.md section 10); the HKDF output is the content key. */
    static String mlKem(byte[] spki, String kemUri, String cipher, String plaintext) throws Exception {
        SecretWithEncapsulation encapsulated = new MLKEMGenerator(RANDOM).generateEncapsulated(publicKey(spki));
        byte[] info = (kemUri + "|" + cipher).getBytes(StandardCharsets.US_ASCII);
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(encapsulated.getSecret(), null, info));
        byte[] cek = new byte[keyLength(cipher)];
        hkdf.generateBytes(cek, 0, cek.length);
        String dsMore = "http://www.w3.org/2021/04/xmldsig-more#";
        String method = "<xenc:EncryptionMethod Algorithm=\"" + kemUri + "\"><xenc11:KeyDerivationMethod xmlns:xenc11=\"" + XENC11 + "\" Algorithm=\"" + dsMore + "hkdf\">"
            + "<dsig-more:HKDFParams xmlns:dsig-more=\"" + dsMore + "\"><dsig-more:PRF Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>"
            + "<dsig-more:Info>" + b64(info) + "</dsig-more:Info><dsig-more:KeyLength>" + cek.length + "</dsig-more:KeyLength></dsig-more:HKDFParams>"
            + "</xenc11:KeyDerivationMethod></xenc:EncryptionMethod>";
        return wrap(cipher, method + cipherData(encapsulated.getEncapsulation()), cek, plaintext, -1);
    }

    /** RSA-OAEP SHA-256 content in AES-CBC whose padding octets before the last are {@code filler}. */
    static String rsaCbc(byte[] spki, String cipher, String plaintext, int filler) throws Exception {
        byte[] cek = random(keyLength(cipher));
        OAEPEncoding oaep = new OAEPEncoding(new RSABlindedEngine(), new SHA256Digest(), new SHA256Digest(), new byte[0]);
        oaep.init(true, new ParametersWithRandom(publicKey(spki), RANDOM));
        byte[] wrapped = oaep.processBlock(cek, 0, cek.length);
        String method = "<xenc:EncryptionMethod Algorithm=\"" + XENC11 + "rsa-oaep\"><ds:DigestMethod Algorithm=\"" + XENC + "sha256\"/>"
            + "<xenc11:MGF xmlns:xenc11=\"" + XENC11 + "\" Algorithm=\"" + XENC11 + "mgf1sha256\"/></xenc:EncryptionMethod>";
        return wrap(cipher, method + cipherData(wrapped), cek, plaintext, filler);
    }

    /**
     * RSA-OAEP (SHA-256, MGF1-SHA-256) and AES-256-GCM content of {@code realPlain}, with decoys
     * a reader of the first EncryptionMethod and the last CipherData below each element would
     * decrypt to {@code decoyPlain}:
     * {@code "content"} puts an aes256-cbc EncryptionMethod first and a CipherData holding a
     * real CBC encryption of the decoy under the same content key last in EncryptedData;
     * {@code "key"} puts a CipherData holding a second wrapped content key last in the
     * EncryptedKey, and a CipherData holding a GCM encryption of the decoy under that key last
     * in EncryptedData.
     */
    static String rsaOaepWithDecoy(byte[] spki, String kind, String realPlain, String decoyPlain) throws Exception {
        String gcm = XENC11 + "aes256-gcm";
        byte[] cek = random(32);
        String method = "<xenc:EncryptionMethod Algorithm=\"" + XENC11 + "rsa-oaep\"><ds:DigestMethod Algorithm=\"" + XENC + "sha256\"/>"
            + "<xenc11:MGF xmlns:xenc11=\"" + XENC11 + "\" Algorithm=\"" + XENC11 + "mgf1sha256\"/></xenc:EncryptionMethod>";
        String extraOpen = "<t:Extra xmlns:t=\"urn:test\">";
        String keyDecoy = "";
        String contentDecoyFirst = "";
        String contentDecoyLast;
        if ("content".equals(kind)) {
            contentDecoyFirst = extraOpen + "<xenc:EncryptionMethod Algorithm=\"" + XENC + "aes256-cbc\"/></t:Extra>";
            contentDecoyLast = extraOpen + cipherData(encrypt(XENC + "aes256-cbc", cek, decoyPlain.getBytes(StandardCharsets.UTF_8), -1)) + "</t:Extra>";
        } else {
            byte[] second = random(32);
            keyDecoy = extraOpen + cipherData(oaep(spki, second)) + "</t:Extra>";
            contentDecoyLast = extraOpen + cipherData(encrypt(gcm, second, decoyPlain.getBytes(StandardCharsets.UTF_8), -1)) + "</t:Extra>";
        }
        byte[] content = encrypt(gcm, cek, realPlain.getBytes(StandardCharsets.UTF_8), -1);
        return "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><xenc:EncryptedData xmlns:xenc=\"" + XENC + "\" Type=\"" + XENC + "Element\">"
            + contentDecoyFirst + "<xenc:EncryptionMethod Algorithm=\"" + gcm + "\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey>"
            + method + cipherData(oaep(spki, cek)) + keyDecoy + "</xenc:EncryptedKey></ds:KeyInfo>" + cipherData(content) + contentDecoyLast
            + "</xenc:EncryptedData></saml:EncryptedAssertion>";
    }

    private static byte[] oaep(byte[] spki, byte[] cek) throws Exception {
        OAEPEncoding oaep = new OAEPEncoding(new RSABlindedEngine(), new SHA256Digest(), new SHA256Digest(), new byte[0]);
        oaep.init(true, new ParametersWithRandom(publicKey(spki), RANDOM));
        return oaep.processBlock(cek, 0, cek.length);
    }

    private static String wrap(String cipher, String encryptedKeyBody, byte[] cek, String plaintext, int filler) throws Exception {
        byte[] content = encrypt(cipher, cek, plaintext.getBytes(StandardCharsets.UTF_8), filler);
        return "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><xenc:EncryptedData xmlns:xenc=\"" + XENC + "\" Type=\"" + XENC + "Element\">"
            + "<xenc:EncryptionMethod Algorithm=\"" + cipher + "\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey>"
            + encryptedKeyBody + "</xenc:EncryptedKey></ds:KeyInfo>" + cipherData(content) + "</xenc:EncryptedData></saml:EncryptedAssertion>";
    }

    private static byte[] encrypt(String cipher, byte[] key, byte[] plain, int filler) throws Exception {
        if (cipher.endsWith("gcm")) {
            byte[] iv = random(12);
            GCMBlockCipher gcm = (GCMBlockCipher) GCMBlockCipher.newInstance(AESEngine.newInstance());
            gcm.init(true, new AEADParameters(new KeyParameter(key), 128, iv));
            byte[] out = new byte[gcm.getOutputSize(plain.length)];
            int n = gcm.processBytes(plain, 0, plain.length, out, 0);
            gcm.doFinal(out, n);
            return concat(iv, out);
        }
        byte[] iv = random(16);
        int pad = 16 - plain.length % 16;
        byte[] padded = Arrays.copyOf(plain, plain.length + pad);
        for (int i = plain.length; i < padded.length - 1; i++) padded[i] = (byte) (filler < 0 ? pad : filler);
        padded[padded.length - 1] = (byte) pad;
        var cbc = CBCBlockCipher.newInstance(AESEngine.newInstance());
        cbc.init(true, new ParametersWithIV(new KeyParameter(key), iv));
        byte[] out = new byte[padded.length];
        for (int offset = 0; offset < padded.length; offset += 16) cbc.processBlock(padded, offset, out, offset);
        return concat(iv, out);
    }

    private static String hash(String uri) {
        if (uri.endsWith("sha1")) return "SHA-1";
        if (uri.endsWith("384")) return "SHA-384";
        if (uri.endsWith("512")) return "SHA-512";
        return "SHA-256";
    }

    private static String cipherData(byte[] value) {
        return "<xenc:CipherData><xenc:CipherValue>" + b64(value) + "</xenc:CipherValue></xenc:CipherData>";
    }

    private static String b64(byte[] value) {
        return Base64.getEncoder().encodeToString(value);
    }

    private static byte[] random(int length) {
        byte[] out = new byte[length];
        RANDOM.nextBytes(out);
        return out;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
