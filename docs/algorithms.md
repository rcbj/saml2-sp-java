---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

This library verifies every signature iya-sts can put on what it receives: the JWS on each Security Event Token (`ssf.Jws.verifyCompact`, which `SignalsReceiver` runs on every polled SET), the XML Signature on a Response, on its assertion and on an ArtifactResponse (`XmlSignature.verifySigned`, which `ResponseValidator` and `Artifact` run; each element that carries a signature is verified), and the query signature on an HTTP-Redirect Response (`Bindings.readRedirect`). The algorithm is taken from the library's own list and must fit the key, never from the message alone. `JwsAlgorithms.ASYMMETRIC` is the JWS list, `XmlSignature.SIGNATURE_ALGORITHMS` the XML list, and `XmlSignature.QUERY_ALGORITHMS`, the HTTP-Redirect list, is that same list.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 SHA-256 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 SHA-384 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 SHA-512 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `PS256` | JWS, RSASSA-PSS SHA-256 | Security Event Tokens | MGF1 with the same hash, salt = hash length; 2048 bits or more |
| `PS384` | JWS, RSASSA-PSS SHA-384 | Security Event Tokens | as `PS256` |
| `PS512` | JWS, RSASSA-PSS SHA-512 | Security Event Tokens | as `PS256` |
| `ES256` | JWS, ECDSA P-256 SHA-256 | Security Event Tokens | `EC` key with `crv` `P-256`; signature raw `r \|\| s` |
| `ES384` | JWS, ECDSA P-384 SHA-384 | Security Event Tokens | `crv` `P-384`; raw `r \|\| s` |
| `ES512` | JWS, ECDSA P-521 SHA-512 | Security Event Tokens | `crv` `P-521`; raw `r \|\| s` |
| `ES256K` | JWS, ECDSA secp256k1 SHA-256 (RFC 8812) | Security Event Tokens | `crv` `secp256k1`; raw `r \|\| s` |
| `EdDSA` | JWS, PureEdDSA (RFC 8037) | Security Event Tokens | `OKP` key; its `crv` decides: Ed25519, or Ed448 with an empty context |
| `Ed25519` | JWS, PureEdDSA on Ed25519 | Security Event Tokens | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP`, `alg` `ML-DSA-65` |
| `ML-DSA-87` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP`, `alg` `ML-DSA-87` |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP`, `alg` `SLH-DSA-SHA2-128s`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP`, `alg` `SLH-DSA-SHAKE-128s`; pure, empty context |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA-44 + ECDSA P-256 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA-65 + ECDSA P-256 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA-65 + ECDSA P-384 | Security Event Tokens | -07; both halves must verify |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA-87 + ECDSA P-384 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA-44 + Ed25519 | Security Event Tokens | -03 and -07; both halves must verify |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA-65 + Ed25519 | Security Event Tokens | -03 name; both halves must verify |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA-87 + Ed448 | Security Event Tokens | -03 name; SHAKE256 pre-hash of 64 octets; both halves must verify |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS#1 v1.5 SHA-256 (RFC 9231) | Response, Assertion, ArtifactResponse, HTTP-Redirect query | RSA certificate of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA SHA-384 | Response, Assertion, ArtifactResponse, HTTP-Redirect query | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA SHA-512 | Response, Assertion, ArtifactResponse, HTTP-Redirect query | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA SHA-256 | Response, Assertion, ArtifactResponse, HTTP-Redirect query | EC certificate, P-256, P-384 or P-521; SignatureValue raw `r \|\| s` (DER is also read). See the iya-sts#2692 note below |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA SHA-384 | Response, Assertion, ArtifactResponse, HTTP-Redirect query | as `ecdsa-sha256` |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44 | Response, Assertion, ArtifactResponse, HTTP-Redirect query | certificate key id-ml-dsa-44 (`2.16.840.1.101.3.4.3.17`, RFC 9881); pure, empty context, over the canonical SignedInfo |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65 | Response, Assertion, ArtifactResponse, HTTP-Redirect query | id-ml-dsa-65 (`2.16.840.1.101.3.4.3.18`) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87 | Response, Assertion, ArtifactResponse, HTTP-Redirect query | id-ml-dsa-87 (`2.16.840.1.101.3.4.3.19`) |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s | Response, Assertion, ArtifactResponse, HTTP-Redirect query | id-slh-dsa-sha2-128s (`2.16.840.1.101.3.4.3.20`, RFC 9909); pure, empty context |

- **Certificates.** XML signatures are verified against the identity provider's signing certificates, configured or read from its SAML metadata; the KeyInfo certificate is never trusted on its own. The key types that verify are RSA of 2048 bits or more, EC on P-256, P-384 or P-521, ML-DSA-44/65/87 and SLH-DSA-SHA2-128s (the certificate's algorithm OID must be the method's, with no parameters). A certificate of any other type is read from metadata but verifies nothing. The DigestMethod is SHA-256, SHA-384 or SHA-512.
- **HTTP-Redirect binding.** A signed HTTP-Redirect Response is checked with the same method set as XML signatures: its `SigAlg` must be one of the XML SignatureMethod URIs in the table, and the signature over the raw `SAMLResponse=..&RelayState=..&SigAlg=..` octets is verified by the same code as an XML SignatureValue, against the identity provider's configured certificates only. The key type is bound to the method: `rsa-sha*` needs an RSA key of 2048 bits or more, `ecdsa-sha256`/`ecdsa-sha384` an EC key on P-256 or stronger (raw `r || s`, DER also read), and `ml-dsa-44/65/87` and `slh-dsa-sha2-128s` a certificate whose key carries that exact OID. Any other `SigAlg`, SHA-1 included, is refused. The library itself signs its HTTP-Redirect AuthnRequest queries and its SOAP ArtifactResolve with RSA-SHA256 (exclusive c14n, SHA-256 digest).
- **Composites.** draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are both accepted: the ECDSA half reads the -07 form (`0x04 || x || y` key, DER signature) and the -03 form (`x || y`, raw `r || s`). Both the ML-DSA half (with the composite's Label as context) and the traditional half must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964), as are `ES256K` (RFC 8812) and `EdDSA` (RFC 8037); the `SLH-DSA-*` JWS names and the seven composite names are draft names. The post-quantum XML URIs come from an individual Internet-Draft, draft-eastlake-rfc9231bis-xmlsec-uris-11, and may change.
- **Keys.** A SET's key comes from the transmitter's JWKS, chosen by `kid`, and must fit the algorithm: `kty` (`RSA`, `EC`, `OKP`, `AKP`), the EC curve, the OKP `crv`, and an `AKP` key's `alg`; a key whose `use` is not `sig` or whose `alg` names another algorithm is skipped. RSA under 2048 bits is refused, in JWS and in XML.
- **Refused.** A SET with no `alg`, with `none`, with `HS256`/`HS384`/`HS512`, with an RFC 9864 name other than `Ed25519` (`Ed448`, `ESP256`, `ESP384`, `ESP512`), or with a `crit` header. In XML, any method not in the table, including every SHA-1 method, and an assertion that is unsigned when `wantAssertionsSigned` is on or when neither the Response nor the binding authenticated it.
- **Canonicalization.** A Reference that lists no canonicalization Transform is canonicalized with inclusive Canonical XML 1.0, as XML Signature 1.1 (section 4.4.3.2) requires; a listed exclusive or inclusive c14n Transform is used as given.
- **iya-sts ECDSA assertions (rcbj/iya-sts#2692).** Until that defect is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in a Response, because iya-sts lists only `enveloped-signature` and omits the exclusive-c14n Transform, so the assertion is canonicalized inclusively with the Response's namespaces. An ECDSA signature on the Response itself (the document root) verifies. This library follows XML Signature and does not work around it.
- **Runtime.** Java 17 or later (bytecode 17). RSA, ECDSA on the NIST curves and EdDSA run on the JDK. ES256K, ML-DSA, SLH-DSA, the composites and SHAKE256 run on Bouncy Castle's lightweight API (`org.bouncycastle:bcprov-jdk18on` 1.87, the MIT-style Bouncy Castle Licence), with no security provider registered: the JDK no longer has secp256k1, has ML-DSA only from JDK 24 and without the context string composites need, and has no SLH-DSA. Canonicalization is Apache Santuario (`org.apache.santuario:xmlsec` 4.0.4, Apache-2.0). Nimbus JOSE (`com.nimbusds:nimbus-jose-jwt` 10.11, Apache-2.0) only parses JSON; it verifies no signature.
- **Interop.** `SignatureVectorsTest` and `XmlSignatureVectorsTest` run the vectors produced by iya-sts's own signer (`library/src/test/resources/sig-interop-vectors`, data only): every valid vector must verify and every altered one must be refused, and `everyListedAlgorithmHasAPassingVector` and `everyAcceptedSignatureMethodHasAPassingVector` fail if an allowed algorithm has no passing vector.

### Signed by the library

Every request the service provider sends is signed with its own key, `privateKey` (PKCS#8, PKCS#1 RSA or SEC 1 EC PEM), which must match `certificate` (`Config`; every AuthnRequest is signed, so both are required). `SpKey` reads the key and signs on Bouncy Castle's lightweight API (no provider registered). The SignatureMethod comes from the key; `signatureAlgorithm` (a SignatureMethod URI) picks another one the same key makes and is refused when the key cannot make it.

| Key (`privateKey`) | SignatureMethods (`signatureAlgorithm`); the first is the default | DigestMethod |
|---|---|---|
| RSA, 2048 bits or more (smaller is refused; iya-sts product mode needs 3072, `generate-keys`' default) | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`, `#rsa-sha384`, `#rsa-sha512` (PKCS#1 v1.5) | `http://www.w3.org/2001/04/xmlenc#sha256`; `http://www.w3.org/2001/04/xmldsig-more#sha384` with `rsa-sha384`; `http://www.w3.org/2001/04/xmlenc#sha512` with `rsa-sha512` |
| EC P-256 / P-384 / P-521, named by its curve OID (another curve is refused) | `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` / `#ecdsa-sha384` / `#ecdsa-sha512` by curve (the other two may be chosen); the SignatureValue is raw `r \|\| s` (XML Signature 1.1) | as the hash |
| ML-DSA-44 / -65 / -87 (RFC 9881 certificate) | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` / `#ml-dsa-65` / `#ml-dsa-87` (pure, empty context; draft-eastlake-rfc9231bis-xmlsec-uris) | SHA-256 / SHA-384 / SHA-512 |
| SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s (RFC 9909 certificate) | `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` / `#slh-dsa-shake-128s` (pure, empty context) | SHA-256 |

An ML-KEM key, an Ed25519/Ed448 key and a composite key are refused as `privateKey`. There is no composite XML SignatureMethod.

| What is signed | How | Config option |
|---|---|---|
| `AuthnRequest` on HTTP-POST (`ServiceProvider.login` → `XmlSignature.signEnveloped`) | enveloped XML Signature: the SignatureMethod above; CanonicalizationMethod `http://www.w3.org/2001/10/xml-exc-c14n#`; one Reference to the request's `ID` with Transforms `http://www.w3.org/2000/09/xmldsig#enveloped-signature` then `http://www.w3.org/2001/10/xml-exc-c14n#`; the DigestMethod above; KeyInfo carries `certificate` as `X509Certificate`; the Signature is placed after `Issuer` | `requestBinding` `post`, `signatureAlgorithm` |
| `AuthnRequest` on HTTP-Redirect (`Bindings.redirectQuery`) | query signature, `SigAlg=<the SignatureMethod>` over the percent-encoded `SAMLRequest=…[&RelayState=…]&SigAlg=…` (SAML Bindings §3.4.4.1), standard base64; the request XML itself carries no Signature | `requestBinding` `redirect`, `signatureAlgorithm` |
| `ArtifactResolve` on the SOAP back channel (`Artifact.resolveArtifact` → `XmlSignature.signEnveloped`) | as the HTTP-POST row | `responseBinding` `artifact`, `signatureAlgorithm` |
| The service-provider certificate (`Cli generate-keys`: `Keys.createSelfSigned` for RSA, `Keys.certificate` otherwise) | self-signed with the new key's default SignatureMethod (`sha256WithRSAEncryption`, `ecdsa-with-SHA256/384/512`, `id-ml-dsa-*`, `id-slh-dsa-*`); key usage `digitalSignature` | `--key-type` (`rsa` default with `--bits` 2048/3072/4096, default 3072; `ec-p256`, `ec-p384`, `ec-p521`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-shake-128s`) |
| The ML-KEM encryption certificate (`Cli generate-keys --encryption ml-kem-768`, `Keys.certificate`) | issued by the new signing key (ML-KEM cannot sign); key usage `keyEncipherment` (RFC 9935) | `--encryption ml-kem-512`/`-768`/`-1024`, `--enc-key`, `--enc-cert` |
| TLS client authentication on the Shared Signals stream (the artifact back channel sends no client certificate) | the JDK TLS stack signs the handshake; the library does not | `ssf.clientKey` (PKCS#8 RSA or EC, PKCS#1 RSA, SEC 1 EC P-256) or, without it, `privateKey` (RSA or EC only: a post-quantum `privateKey` needs `ssf.clientCertificate` and `ssf.clientKey`) |

- **Interop with iya-sts:** `SigningAlgorithmsTest` signs a Redirect AuthnRequest, a POST AuthnRequest and an ArtifactResolve with every SignatureMethod above and verifies each with the certificate (the guard: it fails when an offered method has no passing case). With `OUTBOUND_ARTIFACTS=<dir>` it writes them in iya-sts's harness format; iya-sts's own verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`) accepts all 33 in development and product mode (with a 3072-bit RSA key). CI cannot run it.
- The library sends no LogoutRequest or LogoutResponse, and the SP metadata `Metadata.writeSpMetadata` writes is unsigned (it declares `AuthnRequestsSigned="true"`).
- The embedded PEP (a `pep` section) signs its own RFC 7523 assertion and DPoP proofs in the optional `com.iyasec:iya-pep` package, not here: `ES256` for its P-256 key, `RS256` for an RSA key of 2048 bits or more, from `pep.assertionKey`. `SamlPep` refuses a PEP key that is `privateKey`.

## Encryption algorithms

The library decrypts; it never encrypts. Decryption is `XmlEncryption.decryptElement` with the decryption key: `encryptionKey` with `encryptionCertificate` (both or neither; RSA 2048 bits or more, EC P-256/P-384/P-521 or ML-KEM-512/768/1024), else an RSA `privateKey` (the signing key also decrypts, as before), else none (an encrypted response is then refused). This follows OUTBOUND_SPEC.md section 10, what iya-sts sends.

| Key management (in `xenc:EncryptedKey`) | Decryption key | Notes |
|---|---|---|
| `http://www.w3.org/2009/xmlenc11#rsa-oaep` with DigestMethod `http://www.w3.org/2000/09/xmldsig#sha1`, `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512` (SHA-1 when absent) and MGF `http://www.w3.org/2009/xmlenc11#mgf1sha1`/`mgf1sha256`/`mgf1sha384`/`mgf1sha512` (SHA-1 when absent), chosen independently; `OAEPparams` honoured | RSA | iya-sts's default for an RSA certificate in product |
| `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (MGF1 SHA-1; any DigestMethod above) | RSA | |
| `http://www.w3.org/2001/04/xmlenc#kw-aes128`/`kw-aes192`/`kw-aes256` with `xenc:AgreementMethod` `http://www.w3.org/2009/xmlenc11#ECDH-ES` and `http://www.w3.org/2009/xmlenc11#ConcatKDF` (SHA-256/384/512; AlgorithmID, PartyUInfo, PartyVInfo, SuppPubInfo, SuppPrivInfo), the originator key a `dsig11:ECKeyValue` on the decryption key's curve | EC | iya-sts uses `kw-aes256` and SHA-256 |
| `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024`, with `http://www.w3.org/2021/04/xmldsig-more#hkdf` (PRF `hmac-sha256`/`384`/`512`, no salt, Info `"<kem URI>\|<content cipher URI>"`, KeyLength the cipher's): the HKDF output is the content key | ML-KEM of that size | |

| Content encryption (`xenc:EncryptedData`) | Accepted |
|---|---|
| `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (96-bit IV, 128-bit tag) | always |
| `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` | only with `allowCbcDecryption: true` (default `false`): CBC has no integrity of its own. Only the last padding octet is read, as XML Encryption section 5.2 defines; the other padding octets are not checked |

- **One error.** Every failure of the cryptography itself (a wrong key, a GCM tag or AES key wrap that does not check, a CBC padding count out of range, a ciphertext of the wrong length) is the one `decryption` error `the encrypted content could not be decrypted` (`XmlEncryption.FAILED`), so no failure tells a sender which step failed. An unsupported algorithm or a key of the wrong type is named.
- **Refused:** RSA PKCS#1 v1.5 key transport (`xmlenc#rsa-1_5`), DH and other key agreements, AES key wrap without ECDH-ES, 3DES and any other content algorithm, AES-CBC without the opt-in, an RSA key under 2048 bits, an EC key on another curve, an ML-KEM HKDF with another KDF, PRF, Info or KeyLength. Where it is found: `saml:EncryptedAssertion` in a Response, `saml:EncryptedID` in the assertion's Subject, `saml:EncryptedAttribute` (`ResponseValidator`); the first `xenc:EncryptedKey` is used. `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion.
- **HPKE:** XML Encryption has no HPKE; iya-sts sends none to a SAML SP, so no HPKE suite is left out.
- **Published encryption key.** `Metadata.writeSpMetadata` (`Cli metadata`) publishes the encryption certificate in `KeyDescriptor use="encryption"` by key type, with `EncryptionMethod`s for exactly what is accepted (`Metadata.encryptionMethods`: the GCM ciphers, the CBC ones only with `allowCbcDecryption`, then the key methods of that type). An RSA or ML-KEM certificate is published. **An EC encryption certificate is not**: iya-sts refuses the whole SP metadata when it holds an EC encryption key (rcbj/iya-sts#2710), so register an EC certificate on iya-sts as the SP's `samlEncryptionCertificate` by hand until that is fixed. iya-sts picks the algorithm from the key type and ignores `md:EncryptionMethod`.
- **Making an ML-KEM key:** `saml2-sp generate-keys --config saml.json --key-type ml-dsa-65 --encryption ml-kem-768` writes the signing pair and an ML-KEM key with a certificate issued by the signing key, then set `encryptionKey` and `encryptionCertificate`. With OpenSSL 3.5 instead: `openssl genpkey -algorithm ML-KEM-768 -out sp-enc.key`, then issue a certificate for it with any CA you control (`openssl x509 -new -force_pubkey`, since ML-KEM cannot sign its own request).
- **Tests:** `XmlEncryptionTest` decrypts every iya-sts vector in `library/src/test/resources/outbound-vectors/xmlenc` (ML-KEM-512/768/1024, RSA `rsa-oaep` and `rsa-oaep-mgf1p`, ECDH-ES P-256; data only), checks each fails with the one error under another key, and fails when an accepted method has no passing case; it also covers OAEP with mixed hashes, AES-192-GCM, CBC with the opt-in and arbitrary padding octets, ECDH-ES on P-384 and P-521, and the refusals.
- No JWE is sent or accepted. TLS is the JDK's (`javax.net.ssl`, `Backchannel`).

**Other cryptography:** request and `ArtifactResolve` IDs are `_` + 20 bytes from `java.security.SecureRandom`; the artifact's SourceID is checked as the SHA-1 of the identity provider's entityID (SAML Bindings §3.6.4, an identifier, compared with `MessageDigest.isEqual`); assertion ids are remembered until they expire (`MemoryReplayCache`, no hashing).
