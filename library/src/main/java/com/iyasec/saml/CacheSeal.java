// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The cache's envelope and slot keys (docs/token-cache.md), on the JDK's
 * own AES/GCM/NoPadding and HmacSHA256; no cipher is written here.
 *
 * <p>An envelope is the JSON {@code {"v":1,"kid":...,"nonce":...,"ct":...}}
 * (nonce and ciphertext-with-tag base64url). The additional authenticated
 * data binds it to its place: each of {@code "iya-token-cache/v1"}, the
 * store's namespace, the slot and the kid, as a four-byte big-endian length
 * and the UTF-8 bytes. An envelope copied into another slot or store does
 * not open.
 */
public final class CacheSeal {
    /** The format label in the additional authenticated data. */
    public static final String LABEL = "iya-token-cache/v1";
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private CacheSeal() {}

    /**
     * The store slot for an identifier: base64url HMAC-SHA-256 under the
     * provider's index key, or plain SHA-256 when there is no provider. The
     * namespace is part of the input, so a session id and a subject never
     * share a slot.
     *
     * @param provider the key provider, or null
     * @param namespace what kind of identifier this is
     * @param id the identifier
     * @return the slot
     */
    public static String slot(CacheKeyProvider provider, String namespace, String id) {
        byte[] input = framed(namespace, id);
        try {
            if (provider == null) return b64(sha256(input));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(provider.indexKey());
            return b64(mac.doFinal(input));
        } catch (GeneralSecurityException err) {
            Caught.error(err);
            throw new SamlError("session", "the cache could not compute a slot", err);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /**
     * Seals a plaintext under the provider's current key, with a fresh
     * random nonce. The caller wipes the plaintext afterwards.
     *
     * @param provider the key provider
     * @param namespace the store's namespace
     * @param slot the slot the envelope is written to
     * @param plaintext the entry
     * @return the envelope's JSON
     */
    public static String seal(CacheKeyProvider provider, String namespace, String slot, byte[] plaintext) {
        CacheKeyProvider.CacheKey key = provider.current();
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key.key(), new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad(namespace, slot, key.kid()));
            byte[] ct = cipher.doFinal(plaintext);
            Map<String, Object> envelope = new LinkedHashMap<>();
            envelope.put("v", 1);
            envelope.put("kid", key.kid());
            envelope.put("nonce", b64(nonce));
            envelope.put("ct", b64(ct));
            return Json.stringify(envelope);
        } catch (GeneralSecurityException err) {
            Caught.error(err);
            throw new SamlError("session", "the cache could not seal an entry", err);
        }
    }

    /**
     * Opens an envelope. Anything that is not an envelope this provider can
     * open in this slot (a legacy plaintext entry, another kid, a changed
     * byte, another slot) is null, never an exception.
     *
     * @param provider the key provider
     * @param namespace the store's namespace
     * @param slot the slot the envelope was read from
     * @param envelope the envelope's JSON
     * @return the plaintext, which the caller wipes, or null
     */
    public static byte[] open(CacheKeyProvider provider, String namespace, String slot, String envelope) {
        if (provider == null || envelope == null || !envelope.startsWith("{")) return null;
        try {
            if (!(Json.parse(envelope) instanceof Map<?, ?> parsed)) return null;
            if (!(parsed.get("v") instanceof Number version) || version.longValue() != 1 || version.doubleValue() != 1) return null;
            if (!(parsed.get("kid") instanceof String kid) || !(parsed.get("nonce") instanceof String nonce)
                    || !(parsed.get("ct") instanceof String ct)) {
                return null;
            }
            SecretKey key = provider.byId(kid);
            if (key == null) return null;
            byte[] iv = Base64.getUrlDecoder().decode(nonce);
            if (iv.length != NONCE_BYTES) return null;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad(namespace, slot, kid));
            return cipher.doFinal(Base64.getUrlDecoder().decode(ct));
        } catch (GeneralSecurityException | RuntimeException err) {
            // Not an envelope that opens here: the caller treats it as absent
            // and deletes it. Nothing about the entry is logged.
            return null;
        }
    }

    static byte[] aad(String namespace, String slot, String kid) {
        return framed(LABEL, namespace, slot, kid);
    }

    static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (GeneralSecurityException err) {
            Caught.error(err);
            throw new SamlError("session", "SHA-256 is not available", err);
        }
    }

    private static byte[] framed(String... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String part : parts) {
            byte[] bytes = (part == null ? "" : part).getBytes(StandardCharsets.UTF_8);
            out.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());
            out.writeBytes(bytes);
        }
        return out.toByteArray();
    }
}
