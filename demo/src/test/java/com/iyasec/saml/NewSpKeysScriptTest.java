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
 * The install script names the SP key pair (SP_CERT_CN and the entityID) and
 * --new-sp-keys retires the old certificate's fingerprint before the pair is
 * regenerated, as the Rust reference's configure_test.
 */
class NewSpKeysScriptTest {
    @Test
    void newSpKeysRetiresTheOldCertificateAndNamesTheNewPair() throws Exception {
        Path dir = Files.createTempDirectory("saml-new-sp-keys-");
        Path generated = Files.createDirectories(dir.resolve("generated"));
        Path config = dir.resolve("saml.json");
        Files.writeString(config, "{\"entityId\":\"http://localhost:3000/saml/metadata\",\"privateKey\":\"generated/sp.key\",\"certificate\":\"generated/sp.crt\"}");
        Keys.KeyPair pair = Keys.createSelfSigned(Keys.serviceProviderSubject("old", "http://localhost:3000/saml/metadata"), 1, 2048);
        Files.writeString(generated.resolve("sp.crt"), pair.certificatePem());
        String sha = pair.fingerprint256().replace(":", "").toLowerCase(java.util.Locale.ROOT);
        String code = String.join("\n",
                "import sys",
                "sys.path.insert(0, 'scripts')",
                "import configure_iya_sts as mod",
                "config, folder, sp_sha = sys.argv[1], sys.argv[2], sys.argv[3]",
                "from pathlib import Path",
                "retired = Path(folder) / mod.RETIRED_SP_CERTS",
                "mod.retire_current_sp_certificate(config, str(Path(folder) / 'generated/sp.crt'))",
                "assert retired.read_text() == sp_sha + '\\n', retired.read_text()",
                "mod.retire_current_sp_certificate(config, str(Path(folder) / 'generated/sp.crt'))",
                "assert retired.read_text() == sp_sha + '\\n', 'once'",
                "mod.retire_current_sp_certificate(config, str(Path(folder) / 'generated/none.crt'))",
                "assert retired.read_text() == sp_sha + '\\n', 'no certificate, nothing retired'",
                "ran = []",
                "mod._cli = lambda args: ran.append(args)",
                "mod._generate_keys(config, 'http://localhost:3000/saml/metadata', force=True)",
                "mod._generate_keys(config)",
                "assert ran == [['generate-keys', '--config', config, '--cn', 'saml2-sp-java demo SP', '--entity-id', 'http://localhost:3000/saml/metadata', '--force'],",
                "               ['generate-keys', '--config', config, '--cn', 'saml2-sp-java demo SP']], ran",
                "assert mod.SP_CERT_CN == 'saml2-sp-java demo SP'",
                "assert mod.parse_args(['--new-sp-keys'], {}).new_sp_keys is True and mod.parse_args([], {}).new_sp_keys is False",
                "assert '--new-sp-keys' in mod.usage()",
                "print('ok')");
        assertEquals("ok", python("-c", code, config.toString(), dir.toString(), sha).strip());
    }

    private static String python(String... args) throws Exception {
        Path errors = Files.createTempFile("stderr-", ".txt");
        List<String> command = new java.util.ArrayList<>(List.of("python3"));
        command.addAll(List.of(args));
        Process process = new ProcessBuilder(command).directory(TrustChainTest.ROOT.toFile()).redirectError(errors.toFile()).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS), "python3 did not finish");
        assertEquals(0, process.exitValue(), output + Files.readString(errors));
        return output;
    }
}
