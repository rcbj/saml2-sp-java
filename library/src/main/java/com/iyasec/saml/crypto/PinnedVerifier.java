// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;
import java.util.Set;

/**
 * A verifier bound to one algorithm: whatever its delegate supports (Nimbus's
 * {@code RSASSAVerifier} takes every RS* and PS*), it verifies only a header whose
 * {@code alg} is that one, and never one with {@code crit} or {@code b64} (RFC 7797).
 * Every verifier the providers hand out is one of these.
 */
final class PinnedVerifier implements JWSVerifier {
    private final JWSVerifier delegate;
    private final JWSAlgorithm alg;

    PinnedVerifier(JWSVerifier delegate, String alg) {
        this.delegate = delegate;
        this.alg = new JWSAlgorithm(alg);
    }

    @Override
    public boolean verify(JWSHeader header, byte[] signingInput, Base64URL signature) throws JOSEException {
        if (header == null || !alg.equals(header.getAlgorithm())) return false;
        if (header.getCriticalParams() != null && !header.getCriticalParams().isEmpty()) return false;
        if (header.getIncludedParams().contains("b64")) return false;
        return delegate.verify(header, signingInput, signature);
    }

    @Override
    public Set<JWSAlgorithm> supportedJWSAlgorithms() {
        return Set.of(alg);
    }

    @Override
    public JCAContext getJCAContext() {
        return delegate.getJCAContext();
    }
}
