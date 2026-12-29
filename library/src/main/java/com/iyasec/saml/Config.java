// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml;

import com.iyasec.saml.pep.PepSection;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** The configuration: seven settings, four of them with defaults. The rest is in the identity provider's metadata. */
public final class Config {
    private static final Set<String> REQUEST = Set.of("redirect", "post");
    private static final Set<String> RESPONSE = Set.of("post", "redirect", "artifact");

    /**
     * The configuration with its files read and its defaults filled in.
     * {@code signals} is present only when CAEP and RISC are off. Omitted means on.
     */
    public static final class Resolved {
        public final String entityId;
        public final String acsUrl;
        public final PrivateKey privateKey;
        public final String privateKeyPem;
        public final X509Certificate certificate;
        public final String certificatePem;
        public final String idpMetadata;
        public final String requestBinding;
        public final String responseBinding;
        public final int clockSkewMs;
        public final boolean wantAssertionsSigned;
        public final boolean wantAssertionsEncrypted;
        public final boolean allowUnsolicited;
        public final String idpCa;
        public final String idpEntityId;
        public final String nameIdFormat;
        /** Null when the receiver stays on. {@code false} when it is off. */
        public final Boolean signals;
        /** The {@code pep} section with this library's defaults filled in, or null when there is none. */
        public final Map<String, Object> pep;
        /** The receiver's own TLS client certificate (PEM), or null to use the SP certificate. */
        public final String ssfClientCertificate;
        /** The receiver's own TLS client key (PEM), or null to use the SP key. */
        public final String ssfClientKey;
        /** The service provider's signing key (RSA, EC, ML-DSA or SLH-DSA); {@link #privateKey} is its JDK form, null for a post-quantum key. */
        public final SpKey signingKey;
        /** The SignatureMethod URI every AuthnRequest, Redirect query and ArtifactResolve is signed with. */
        public final String signatureAlgorithm;
        /** The key that decrypts assertions, NameIDs and attributes, or null when there is none. */
        public final XmlEncryption.DecryptionKey decryptionKey;
        /** The certificate SP metadata publishes as {@code use="encryption"}, or null. */
        public final X509Certificate encryptionCertificate;
        /** Whether AES-CBC encrypted content is accepted (off by default: it has no integrity of its own). */
        public final boolean allowCbcDecryption;
        /**
         * {@code tokenCache.idleTimeoutSec} and {@code tokenCache.absoluteLifetimeSec}:
         * the session index's lifetimes, checked at read (docs/token-cache.md).
         * 0 (off) and 2592000 unless set; 0 turns that one off. The idle
         * timeout is off unless the block sets it, so a revocation event still
         * finds a session the application never touches.
         */
        public final TokenCache tokenCache;

        Resolved(String entityId, String acsUrl, PrivateKey privateKey, String privateKeyPem, X509Certificate certificate,
                 String certificatePem, String idpMetadata, String requestBinding, String responseBinding, int clockSkewMs,
                 boolean wantAssertionsSigned, boolean wantAssertionsEncrypted, boolean allowUnsolicited, String idpCa,
                 String idpEntityId, String nameIdFormat, Boolean signals, Map<String, Object> pep,
                 String ssfClientCertificate, String ssfClientKey, SpKey signingKey, String signatureAlgorithm,
                 XmlEncryption.DecryptionKey decryptionKey, X509Certificate encryptionCertificate, boolean allowCbcDecryption,
                 TokenCache tokenCache) {
            this.tokenCache = tokenCache;
            this.signingKey = signingKey;
            this.signatureAlgorithm = signatureAlgorithm;
            this.decryptionKey = decryptionKey;
            this.encryptionCertificate = encryptionCertificate;
            this.allowCbcDecryption = allowCbcDecryption;
            this.entityId = entityId;
            this.acsUrl = acsUrl;
            this.privateKey = privateKey;
            this.privateKeyPem = privateKeyPem;
            this.certificate = certificate;
            this.certificatePem = certificatePem;
            this.idpMetadata = idpMetadata;
            this.requestBinding = requestBinding;
            this.responseBinding = responseBinding;
            this.clockSkewMs = clockSkewMs;
            this.wantAssertionsSigned = wantAssertionsSigned;
            this.wantAssertionsEncrypted = wantAssertionsEncrypted;
            this.allowUnsolicited = allowUnsolicited;
            this.idpCa = idpCa;
            this.idpEntityId = idpEntityId;
            this.nameIdFormat = nameIdFormat;
            this.signals = signals;
            this.pep = pep;
            this.ssfClientCertificate = ssfClientCertificate;
            this.ssfClientKey = ssfClientKey;
        }

        public boolean contains(String key) {
            return "signals".equals(key) && signals != null;
        }
    }

    /**
     * The {@code tokenCache} block: the session index's idle timeout and
     * absolute lifetime in seconds, 0 meaning off for that one.
     *
     * @param idleTimeoutSec how long a session may go unused (default 0, off)
     * @param absoluteLifetimeSec how long a session may last (default 2592000)
     */
    public record TokenCache(long idleTimeoutSec, long absoluteLifetimeSec) {
        public static final long DEFAULT_IDLE_TIMEOUT_SEC = 0;
        public static final long DEFAULT_ABSOLUTE_LIFETIME_SEC = 2_592_000;
        public static final TokenCache DEFAULTS = new TokenCache(DEFAULT_IDLE_TIMEOUT_SEC, DEFAULT_ABSOLUTE_LIFETIME_SEC);

        public TokenCache {
            if (idleTimeoutSec < 0 || absoluteLifetimeSec < 0) {
                throw new SamlError("config", "tokenCache lifetimes must be 0 (off) or a number of seconds");
            }
        }

        static TokenCache from(Object block) {
            if (block == null) return DEFAULTS;
            if (!(block instanceof Map<?, ?> map)) throw new SamlError("config", "tokenCache must be an object");
            return new TokenCache(seconds(map, "idleTimeoutSec", DEFAULT_IDLE_TIMEOUT_SEC),
                seconds(map, "absoluteLifetimeSec", DEFAULT_ABSOLUTE_LIFETIME_SEC));
        }

        private static long seconds(Map<?, ?> map, String key, long fallback) {
            Object raw = map.get(key);
            if (raw == null) return fallback;
            if (!(raw instanceof Number number) || raw instanceof Boolean || number.doubleValue() < 0
                    || number.doubleValue() != Math.rint(number.doubleValue()) || !Double.isFinite(number.doubleValue())) {
                throw new SamlError("config", "tokenCache." + key + " must be 0 (off) or a whole number of seconds");
            }
            return number.longValue();
        }
    }

    private Config() {}

    public static Resolved resolveConfig(Map<String, Object> config, String baseDir) {
        if (config == null) throw new SamlError("config", "the configuration must be an object");
        String base = baseDir == null || baseDir.isEmpty() ? Path.of("").toAbsolutePath().toString() : baseDir;
        Object entityRaw = config.get("entityId");
        if (!(entityRaw instanceof String entityId) || entityId.isBlank()) throw new SamlError("config", "entityId is required");
        String acsUrl = absoluteUrl(config.get("acsUrl"), "acsUrl");
        if (!(config.get("privateKey") instanceof String) || !(config.get("certificate") instanceof String)) {
            throw new SamlError("config", "privateKey and certificate are required: every AuthnRequest is signed");
        }
        SpKey signingKey;
        X509Certificate certificate;
        try {
            String keyPem = material((String) config.get("privateKey"), base, "privateKey");
            String certPem = material((String) config.get("certificate"), base, "certificate");
            signingKey = SpKey.fromPem(keyPem);
            certificate = Keys.loadCertificate(certPem);
        } catch (SamlError err) {
            throw err;
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", "the private key or certificate cannot be read: " + err.getMessage(), err);
        }
        if (!signingKey.matches(certificate)) throw new SamlError("config", "the certificate is not for the private key");
        PrivateKey privateKey = signingKey.jdkPrivateKey();
        Object algRaw = config.get("signatureAlgorithm");
        if (algRaw != null && !(algRaw instanceof String)) throw new SamlError("config", "signatureAlgorithm must be a SignatureMethod URI");
        String signatureAlgorithm = signingKey.choose((String) algRaw);
        XmlEncryption.DecryptionKey decryptionKey = null;
        X509Certificate encryptionCertificate = null;
        boolean encKey = config.get("encryptionKey") instanceof String;
        boolean encCert = config.get("encryptionCertificate") instanceof String;
        if (encKey != encCert) throw new SamlError("config", "encryptionKey and encryptionCertificate go together: set both or neither");
        if (encKey) {
            try {
                decryptionKey = XmlEncryption.DecryptionKey.fromPem(material((String) config.get("encryptionKey"), base, "encryptionKey"));
                encryptionCertificate = Keys.loadCertificate(material((String) config.get("encryptionCertificate"), base, "encryptionCertificate"));
            } catch (SamlError err) {
                throw err;
            } catch (Exception err) {
                Caught.error(err);
                throw new SamlError("config", "the encryption key or certificate cannot be read: " + err.getMessage(), err);
            }
            if (!decryptionKey.matches(encryptionCertificate)) throw new SamlError("config", "encryptionCertificate is not for encryptionKey");
        } else if ("RSA".equals(signingKey.describe())) {
            // An RSA signing key also decrypts (RSA-OAEP), as before; any other signing key does not.
            decryptionKey = XmlEncryption.DecryptionKey.fromPem(signingKey.pem());
            encryptionCertificate = certificate;
        }
        if (privateKey == null && config.get("ssf") instanceof Map<?, ?> && ssfClient(config.get("ssf"), base) == null) {
            throw new SamlError("config", "the " + signingKey.describe() + " privateKey cannot be a TLS client key: set ssf.clientCertificate and ssf.clientKey");
        }
        Object idpRaw = config.get("idpMetadata");
        if (!(idpRaw instanceof String idpMetadata) || idpMetadata.isBlank()) throw new SamlError("config", "idpMetadata is required");
        idpMetadata = expand(idpMetadata.strip());
        if (!idpMetadata.matches("(?i)https?://.*") && !idpMetadata.startsWith("<")) {
            Path path = Path.of(idpMetadata);
            idpMetadata = path.isAbsolute() ? path.toString() : Path.of(base).resolve(path).normalize().toAbsolutePath().toString();
        }
        Object skewRaw = config.containsKey("clockSkewSeconds") && config.get("clockSkewSeconds") != null ? config.get("clockSkewSeconds") : 60;
        if (!(skewRaw instanceof Number skew) || skew.doubleValue() < 0 || skew.doubleValue() > 600 || !Double.isFinite(skew.doubleValue())) {
            throw new SamlError("config", "clockSkewSeconds must be a number from 0 to 600");
        }
        if (config.containsKey("signals") && !(config.get("signals") instanceof Boolean)) {
            throw new SamlError("config", "signals must be true or false");
        }
        Boolean signals = Boolean.FALSE.equals(config.get("signals")) ? Boolean.FALSE : null;
        String idpCa = config.get("idpCa") instanceof String ca && !ca.isBlank() ? material(ca, base, "idpCa") : null;
        String idpEntityId = config.get("idpEntityId") instanceof String id && !id.isBlank() ? id : null;
        String nameIdFormat = config.get("nameIdFormat") instanceof String format && !format.isBlank() ? format : null;
        String[] ssfClient = ssfClient(config.get("ssf"), base);
        Map<String, Object> pep = PepSection.section(config, base, idpCa == null ? "" : idpCa);
        return new Resolved(
            entityId, acsUrl, privateKey, privateKey == null ? signingKey.pem() : Keys.privateKeyPem(privateKey), certificate, Keys.certificatePem(certificate),
            idpMetadata, oneOf(config.get("requestBinding"), REQUEST, "redirect", "requestBinding"),
            oneOf(config.get("responseBinding"), RESPONSE, "post", "responseBinding"), skew.intValue() * 1000,
            flag(config, "wantAssertionsSigned", true), flag(config, "wantAssertionsEncrypted", false),
            flag(config, "allowUnsolicited", false), idpCa, idpEntityId, nameIdFormat, signals, pep,
            ssfClient == null ? null : ssfClient[0], ssfClient == null ? null : ssfClient[1],
            signingKey, signatureAlgorithm, decryptionKey, encryptionCertificate, flag(config, "allowCbcDecryption", false),
            TokenCache.from(config.get("tokenCache"))
        );
    }

    public static Resolved readConfigFile(String path, Map<String, Object> overrides) {
        Object parsed;
        try {
            parsed = Json.parse(Files.readString(Path.of(path), StandardCharsets.UTF_8));
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", path + " cannot be read as JSON: " + err.getMessage(), err);
        }
        if (!(parsed instanceof Map<?, ?> object)) throw new SamlError("config", "the configuration must be an object");
        Map<String, Object> merged = new LinkedHashMap<>();
        object.forEach((key, value) -> merged.put(String.valueOf(key), value));
        if (overrides != null) {
            for (Map.Entry<String, Object> entry : overrides.entrySet()) {
                if (entry.getValue() != null) merged.put(entry.getKey(), entry.getValue());
            }
        }
        return resolveConfig(merged, Path.of(path).toAbsolutePath().getParent().toString());
    }

    /** An {@code env:} or {@code file:} placeholder, followed at most four times. */
    public static String expand(String value) {
        int seen = 0;
        while (value.startsWith("env:") || value.startsWith("file:")) {
            seen += 1;
            if (seen > 4) throw new SamlError("config", "the placeholder " + value + " is nested too deeply");
            if (value.startsWith("env:")) {
                String name = value.substring(4);
                String got = name.isEmpty() ? null : System.getenv(name);
                if (got == null) throw new SamlError("config", "environment variable " + (name.isEmpty() ? value : name) + " is not set");
                value = got;
                continue;
            }
            value = value.substring(5);
        }
        return value;
    }

    static String material(String value, String baseDir, String what) {
        value = expand(value);
        if (value.contains("-----BEGIN ")) return value;
        Path path = Path.of(value);
        Path resolved = path.isAbsolute() ? path : Path.of(baseDir).resolve(path).normalize().toAbsolutePath();
        try {
            return Files.readString(resolved, StandardCharsets.UTF_8);
        } catch (Exception err) {
            Caught.error(err);
            throw new SamlError("config", what + " is neither a PEM nor a readable file (" + resolved + ")", err);
        }
    }

    /**
     * {@code ssf.clientCertificate} and {@code ssf.clientKey}: both or neither.
     * PEM text, a path relative to the configuration, or a placeholder. The pair
     * must parse as a certificate and a PKCS#8 key (RSA or EC). A key that is
     * not the certificate's is refused by the TLS handshake, not here.
     */
    private static String[] ssfClient(Object ssf, String base) {
        if (!(ssf instanceof Map<?, ?> block)) return null;
        for (String name : new String[] {"clientCertificate", "clientKey"}) {
            if (block.containsKey(name) && block.get(name) != null && !(block.get(name) instanceof String)) {
                throw new SamlError("config", "ssf." + name + " must be a PEM, a file path or a placeholder");
            }
        }
        String cert = text(block, "clientCertificate");
        String key = text(block, "clientKey");
        if (cert == null && key == null) return null;
        if (cert == null || key == null) {
            throw new SamlError("config", "ssf.clientCertificate and ssf.clientKey go together: give both, or neither to use the SP key pair");
        }
        String certPem = material(cert, base, "ssf.clientCertificate");
        String keyPem = material(key, base, "ssf.clientKey");
        requireTlsClientIdentity(certPem, keyPem);
        return new String[] {certPem, keyPem};
    }

    private static String text(Map<?, ?> block, String name) {
        Object value = block.get(name);
        if (!(value instanceof String text) || text.isBlank()) return null;
        return text.strip();
    }

    private static void requireTlsClientIdentity(String certPem, String keyPem) {
        try {
            var certificates = CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(certPem.getBytes(StandardCharsets.UTF_8)));
            if (certificates.isEmpty()) throw new IllegalArgumentException("no certificate");
            Keys.loadPrivateKey(keyPem);
        } catch (SamlError err) {
            throw err;
        } catch (Exception err) {
            throw new SamlError("config", "ssf.clientCertificate and ssf.clientKey are not a usable TLS client identity: " + err.getMessage(), err);
        }
    }

    private static String absoluteUrl(Object value, String what) {
        if (!(value instanceof String text) || text.isBlank()) throw new SamlError("config", what + " is required");
        if (!text.matches("(?i)https?://.*")) throw new SamlError("config", what + " must be an absolute http(s) URL, not " + text);
        return text;
    }

    private static String oneOf(Object value, Set<String> allowed, String fallback, String what) {
        if (value == null || "".equals(value)) return fallback;
        if (!allowed.contains(String.valueOf(value))) {
            throw new SamlError("config", what + " must be one of " + String.join(", ", allowed) + ", not " + value);
        }
        return String.valueOf(value);
    }

    private static boolean flag(Map<String, Object> config, String key, boolean fallback) {
        if (!config.containsKey(key) || config.get(key) == null) return fallback;
        Object value = config.get(key);
        if (!(value instanceof Boolean)) throw new SamlError("config", key + " must be true or false");
        return (Boolean) value;
    }
}
