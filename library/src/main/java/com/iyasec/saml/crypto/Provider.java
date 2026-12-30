// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.crypto;

/** Who implements an algorithm: a maintained standard library, or this library's own code. */
public enum Provider {
    /** Nimbus JOSE+JWT for JWS, Apache Santuario for XML Signature and XML Encryption. */
    STANDARD,
    /**
     * This library's own code (Bouncy Castle's lightweight API), for an algorithm no released
     * version of the standard library supports yet. It plugs in through the standard library's
     * extension point where there is one.
     */
    IYA
}
