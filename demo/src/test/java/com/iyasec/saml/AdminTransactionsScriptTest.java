// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The install script's Iya-Transaction-ID handling (scripts/admin_transactions.py), run through
 * its unit tests against a stubbed HTTP layer (scripts/test_admin_transactions.py).
 */
class AdminTransactionsScriptTest {
    @Test
    void theInstallScriptSendsATransactionIdentifierOnMarkedCalls() throws Exception {
        Path errors = Files.createTempFile("stderr-", ".txt");
        Process process = new ProcessBuilder(List.of("python3", "-m", "unittest", "-v", "test_admin_transactions"))
                .directory(TrustChainTest.ROOT.resolve("scripts").toFile())
                .redirectError(errors.toFile())
                .start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS), "python3 did not finish");
        assertEquals(0, process.exitValue(), output + Files.readString(errors));
    }
}
