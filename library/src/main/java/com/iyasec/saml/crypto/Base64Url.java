// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import java.util.Base64;

/**
 * Strict base64url (RFC 7515 section 2, RFC 4648 section 5): the URL-safe alphabet, no
 * padding, no other characters, and the one canonical encoding, so the unused bits of the
 * last character must be zero. Every JWS segment and every JWK member is decoded here, for
 * the standard and this library's own providers alike, before Nimbus sees the token.
 */
public final class Base64Url {
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();

    private Base64Url() {}

    /**
     * @return the octets
     * @throws IllegalArgumentException when the text is not canonical unpadded base64url
     */
    public static byte[] decode(String text) {
        if (text == null || !text.matches("[A-Za-z0-9_-]*") || text.length() % 4 == 1) {
            throw new IllegalArgumentException("not base64url");
        }
        byte[] out = DECODER.decode(text);
        if (!ENCODER.encodeToString(out).equals(text)) throw new IllegalArgumentException("not canonical base64url");
        return out;
    }

    /** @return whether the text is canonical unpadded base64url */
    public static boolean isStrict(String text) {
        try {
            decode(text);
            return true;
        } catch (IllegalArgumentException err) {
            return false;
        }
    }
}
