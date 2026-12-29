// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * XML Signature and XML Encryption for the algorithms {@link AlgorithmTable} routes to one
 * provider. The callers ({@code XmlSignature}, {@code XmlEncryption}) hold the policy and
 * check everything first: the method, digest and transform allow-lists, one Reference to
 * the element being consumed, unique IDs, the key's type and size, the key transport and
 * content cipher allow-lists, the CBC opt-in, and the one decryption error. Each
 * implementation repeats those checks (all but the CBC opt-in, which is the caller's
 * configuration), so a direct caller of this public interface gets the same refusals.
 */
public interface XmlProvider {
    /**
     * Verifies a SignatureValue over octets: the HTTP-Redirect query signature (and any
     * value whose input is not an XML Signature's SignedInfo).
     *
     * @return whether it verifies; a malformed signature or a key of the wrong kind is false
     */
    boolean verifyValue(String method, PublicKey key, byte[] data, byte[] signature);

    /** Signs octets with the SignatureMethod (the HTTP-Redirect query signature). */
    byte[] signValue(String method, Key key, byte[] data) throws Exception;

    /**
     * Verifies an enveloped XML Signature: the SignatureValue over the canonical SignedInfo and
     * the one Reference's digest.
     *
     * @param signature the {@code ds:Signature} element, a child of {@code target}
     * @param target the element the one Reference must resolve to (its ID attribute is
     *     registered as an ID on the caller's DOM, which stays)
     * @param method the SignatureMethod the caller accepted; the loaded one must equal it
     * @return true only when both verify AND the Reference resolved to {@code target} itself
     */
    boolean verifyEnveloped(Element signature, Element target, String method, PublicKey key);

    /**
     * Signs {@code target} with an enveloped signature inserted before {@code before} (or as
     * its last child when null): one Reference {@code #id} with the enveloped-signature and
     * exclusive C14N transforms, exclusive C14N of SignedInfo.
     *
     * @return the new {@code ds:Signature} element, with SignedInfo and SignatureValue and no KeyInfo
     */
    Element signEnveloped(Element target, String id, Node before, String method, String digestMethod, Key key) throws Exception;

    /**
     * The content-encryption key an {@code xenc:EncryptedKey} carries (key transport, key
     * agreement with key wrap, or a KEM with its key derivation).
     *
     * @param jdkKey the decryption key as a JDK key (RSA or EC), or null
     * @param key the same key in Bouncy Castle's lightweight form (every type)
     * @throws Exception on any cryptographic failure; the caller makes it the one error
     */
    byte[] contentKey(Element encryptedKey, String method, String contentCipher, int keyLength,
                      PrivateKey jdkKey, AsymmetricKeyParameter key) throws Exception;

    /** Decrypts an {@code xenc:EncryptedData}'s CipherValue with the content key. */
    byte[] decryptContent(Element encryptedData, String contentCipher, byte[] contentKey) throws Exception;
}
