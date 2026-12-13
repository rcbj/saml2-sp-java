# saml2-sp

Server-side SAML 2.0 service provider for Java. It sends a signed `AuthnRequest` on HTTP-Redirect or HTTP-POST, accepts a `Response` on HTTP-POST, HTTP-Redirect, or HTTP-Artifact, verifies XML signatures, decrypts encrypted assertions, and can poll a Shared Signals transmitter for CAEP and RISC events.

License: MIT. `develop` is ahead of `origin/main`. A pull request merged into `main` publishes the library (`library/` only; the demo never) to Maven Central after the test workflow succeeds on that commit. A direct push does not. `publish.yml` runs `mvn -Prelease -f library/pom.xml deploy` in the Maven container: the `release` profile adds the sources and javadoc jars, a GPG signature on every file, and the Central publishing plugin, which uploads, publishes and waits until the release is live. Maven Central has no trusted publishing, so the job uses four repository secrets: `CENTRAL_TOKEN_USERNAME` and `CENTRAL_TOKEN_PASSWORD` (a Central Portal user token) and `GPG_PRIVATE_KEY` and `GPG_PASSPHRASE` (the release signing key, whose public half is on a public key server). A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `-Dcentral.skipPublishing=true` builds and signs everything and uploads nothing.

## Usage

```java
ServiceProvider sp = ServiceProvider.fromFile("saml.json");
LoginRequest request = sp.login(options); // options.relayState = "/home"
SamlLogin who = sp.acs(method, url, body, request.id);
```

`saml.json` uses the same keys as the Node service provider: `entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, and the optional `requestBinding`, `responseBinding`, `idpCa`, `idpEntityId`, `nameIdFormat`, `clockSkewSeconds`, `wantAssertionsSigned`, `wantAssertionsEncrypted`, `allowUnsolicited`, and `signals`, plus `signatureAlgorithm` ([Signed by the library](#signed-by-the-library)), `encryptionKey` and `encryptionCertificate` (a separate decryption key pair) and `allowCbcDecryption` (default `false`) ([Encryption algorithms](#encryption-algorithms)). A value may be PEM text, a file path, or an `env:` / `file:` placeholder. `signals` omitted or `true` leaves the Shared Signals receiver available. `false` turns it off and does not require transmitter metadata. Any other value is a configuration error: `signals must be true or false`. The resolved configuration omits `signals` when the receiver is on and includes `signals: false` when it is off. SAML does not send OAuth scopes, so the flag does not change the `AuthnRequest`.

Methods match the TypeScript names: `fromFile`, `login`, `acs`, `postFormHtml`. Group `com.iyasec`, artifact `saml2-sp`, packages under `com.iyasec.saml`.

```bash
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-java-demo \
  java -cp 'saml2-sp.jar:dependency/*' \
  com.iyasec.saml.Cli generate-keys --config demo/saml.json
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-java-demo \
  java -cp 'saml2-sp.jar:dependency/*' \
  com.iyasec.saml.Cli metadata --config demo/saml.json
```

`postFormHtml` builds the HTTP-POST form. The SP signs HTTP-Redirect queries with RSA-SHA256 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`); what it verifies is in [Signature algorithms](#signature-algorithms). Success is `urn:oasis:names:tc:SAML:2.0:status:Success`. `generate-keys` writes a self-signed RSA certificate.

## Shared Signals

```java
SignalsReceiver receiver = new SignalsReceiver("https://idp.example", this::end);
receiver.track(localId, login);
receiver.start();
```

The receiver lives in `com.iyasec.saml.ssf`. It discovers the transmitter, keeps one poll stream (`urn:ietf:rfc:8936`), and verifies each Security Event Token against the published JWKS. By default a session ends on `session-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, and `sessions-revoked`.

With `ssf.clientCertificate` and `ssf.clientKey` (both, or neither), the receiver presents that pair. Without them it presents the service provider's key pair. `ssf.addSubjects` defaults to true: each `track` queues Add Subject, and the last local session for a person queues Remove Subject.

## Embedded PEP

Ask iya-sts whether a signed-in person may act on a resource. The PEP is [`com.iyasec:iya-pep`](https://github.com/rcbj/iya-pep-java) 0.1.0 (iya-sts [#1206](https://github.com/rcbj/iya-sts/issues/1206)). **[docs/remote-pep.md](docs/remote-pep.md)** is the guide: setting up iya-sts, `central` or `local`, configuration, obligations, policy-change events and troubleshooting.

```json
"pep": { "name": "pep-orders", "mode": "local", "assertionKey": "pep-key.pem" }
```

```java
Decision decision = sp.decideSession(receiver.sessionIndex(), localId, login, Access.of("read", "order", "42"));
int status = decision.httpStatus(); // 200 for a Permit, 403 for anything else
```

The section is off unless present. `com.iyasec:iya-pep` is an optional dependency: add it to an application that configures a `pep` section; without it the library works and a `pep` section is refused. A missing `mode` is `local`. `pdpUrl` defaults to the identity provider's entityID and `application` to `entityId`. The subject's id is `SamlLogin.username()`, else the NameID. `decideSession` denies an untracked or expired session without asking the engine. `SignalsReceiver.pep` asks the stream for `pep-policies-changed` when the PEP wants events, and tells the PEP whether the stream is up. The demo protects `GET /attribute-protected` and `/orders/<id>` with `httpStatus()`: 401 signed out, 403 on a Deny or any failure.

```bash
docker compose build
docker run --rm --network host --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" -e ADMIN_API_CLIENT_SECRET -e IYA_STS_URL \
  saml2-sp-java-demo python3 scripts/configure_iya_sts.py --pep local
docker compose up --build
```

`--pep` with no mode is `local`. `--pep central` switches the mode and keeps the account, the key (`demo/generated/pep-key.pem`, 0600) and the application's own policy. The realm root is not changed. `GET /orders/42` is allowed when the sign-in carried an AuthnContextClassRef. Any other method on that order is denied. `GET /attribute-protected` is allowed when the directory attribute `attr1` is `abc123`.

## Credentials

Every key, certificate and secret the demo and its install script use, with who makes each one, where it is kept, and what it proves. No value appears here. Paths under `demo/generated/` are relative to the checkout. That directory is never committed, and only `idp-ca.pem` from it goes into the demo image.

### The application's own credentials

| Credential | Type | Made or issued by | Where it lives | Used for | How iya-sts learns of it | Rotation |
|---|---|---|---|---|---|---|
| SP key pair | RSA-3072 key (the CLI default), self-signed certificate valid 1095 days, subject `CN=saml2-sp-java demo SP, O=saml2-sp` (the install script's name; the CLI's default common name is `saml2-sp service provider`) with the entityID as a subjectAltName URI | `com.iyasec.saml.Cli generate-keys`, run by the install script inside the demo image | `privateKey` → `demo/generated/sp.key` (0600), `certificate` → `demo/generated/sp.crt` | Signing the AuthnRequest and the `ArtifactResolve`; decrypting the encrypted assertion (AES-256-GCM, the key wrapped with RSA-OAEP) | In the SP metadata the install script registers | `python3 scripts/configure_iya_sts.py --new-sp-keys` replaces the pair, registers the new metadata, and takes the old certificate's trust anchor and stored copy off iya-sts (its fingerprint waits in `demo/generated/retired-sp-certificates.txt` until they are gone) |
| Shared Signals client certificate | EC P-256 key and a certificate from the realm's TLS client Issuing CA, named `urn:sts:application:<entityID>` | iya-sts: `/admin-api/applications/issue-tls-client-certificate` (`keyAlg` `ec-p256`). The key comes back once, encrypted, and the script opens it with `openssl pkey -passin env:` | `ssf.clientKey` → `demo/generated/ssf-client.key` (0600, never printed), `ssf.clientCertificate` → `demo/generated/ssf-client.crt` | Mutual TLS for the receiver's calls to `/ssf/*` | iya-sts issued it and lists it on the application. Nothing is added to the process-wide client-certificate truststore | Kept while the application's page lists it valid. Otherwise the next run issues a new one |
| Fallback for Shared Signals | The SP key pair | — | — | Without `ssf.clientCertificate` and `ssf.clientKey`, the demo presents the SP key pair | The install script removes an anchor and stored copy an earlier run added | — |
| Test user's password | Password | `$SAML_DEMO_USER_PASSWORD`, or iya-sts generates one when the user is created | Generated: beside the key pair, `demo/generated/<user>.password` (created 0600). Only the path is printed | Signing in to the demo as `saml-demo-user` | iya-sts holds the user | Set `SAML_DEMO_USER_PASSWORD` and run the script again |
| Demo session key | Random bytes, or `$SESSION_SECRET` | The demo, at start | In memory | HMAC on the demo's `aset` cookie | iya-sts never sees it | A restart makes a new one, unless `SESSION_SECRET` is set |

### The embedded PEP's credentials

| Credential | Type | Made or issued by | Where it lives | Used for | Rotation |
|---|---|---|---|---|---|
| Service account `pep-saml2-sp-java-demo` (`--pep-name`) | A directory account with no password, owned by `admin-write`, in the group `remote-peps` | The install script (`/admin-api/users/create` when unknown; `/admin-api/groups/add-member`) | iya-sts | The PEP's identity. Its key is bound to it, and through it to the application (the entityID) | Delete it in iya-sts and run the script again |
| PEP key | EC P-256 key | `openssl genpkey` in the install script, only when the file is missing | `pep.assertionKey` → `demo/generated/pep-key.pem` (0600, never printed, kept out of the image) | The PEP's RFC 7523 self-assertion and each DPoP proof | Certified by `/admin-api/xacml/issue-pep-credential` when the key or the account is new. Otherwise `/admin-api/xacml/set-pep-application` binds the kept key. Delete the file and run the script again for a new key |

`ServiceProvider` refuses a PEP key whose JWK thumbprint equals `privateKey` or `ssf.clientKey`. `SignalsReceiver.start` refuses when the TLS client key it presents is that same key.

### Install-time only

| Credential | Type | Where it lives | Used for |
|---|---|---|---|
| Management client secret | `ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET` | The environment, never a file this script writes | Minting the token for `/admin-api`. Defining `attr1` uses a separate token with `admin:read admin:security` for that call alone |
| One-time key password | Random, for the issued SSF client key and not stored | Passed to `openssl` through the environment | Opening the encrypted PKCS#8 once. It is never printed |

### Trust material

| Material | Where it lives | Used for |
|---|---|---|
| iya-sts listener CA chain | `idpCa` → `demo/generated/idp-ca.pem` (the one generated file the image copies in) | TLS to iya-sts for metadata, artifact resolution, Shared Signals and the PEP (`tlsCa` defaults to this PEM) |
| Transmitter JWKS | Fetched, not stored | Verifying Security Event Tokens, including `pep-policies-changed` |

### Development and product iya-sts

The PEP's credential is the same in both: a certified key and a DPoP-bound token. The receiver's realm-issued TLS client certificate is checked the same way. The install script's `--idp` is the realm URL (`https://host/realm/<id>` or the default realm).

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

## Errors

A caught exception is written to `java.lang.System.Logger` with its stack. The JDK sends that logger to `java.util.logging` unless the application installs a `System.LoggerFinder`. Where this library already threw `SamlError`, it still throws `SamlError`, and the caught exception is the cause.

A catch that recovers does not throw. It is still logged. A poll is retried, the next signing key is tried, an HTTP error body is read, sign-out still finishes after a revoke fails, and a Shared Signals handler that throws does not stop acknowledgement of that event. Passing a `SamlError` through is not logged again: the foreign exception was logged where it was caught.

## Thread safety

One `ServiceProvider`, one `MemoryReplayCache`, one `MemorySessionIndex` and one `SignalsReceiver` are meant to be shared by every request thread of an application, and each is safe to call from several threads at once:

- `ServiceProvider`: `login`, `acs`, `metadata`, `decide`, `decideSession` and `refreshMetadata` may run concurrently. A metadata refresh publishes the new identity provider metadata whole; a sign-in in progress uses either the old or the new.
- `MemoryReplayCache.checkAndRecord` is atomic: of several threads presenting one assertion at once, exactly one is accepted.
- `MemorySessionIndex` holds one lock for every method, so adding, removing and finding sessions from request threads and the receiver's thread is safe.
- `SignalsReceiver`: `track`, `untrack`, `pollOnce`, `verify`, `start` and `stop` may be called from any thread. `track` and `untrack` update the index and queue Add/Remove Subject under one lock, so the last call queued for a person matches whether they still have a session. Concurrent `pollOnce` calls share one poll. `start` starts once however many threads call it; `stop` cancels the next poll and shuts down the receiver's thread once a poll in progress finishes, and a later `start` makes a new one.

Not shared, or set up before sharing:

- The `SignalsReceiver` builder setters (`tls`, `headers`, `eventsRequested`, `endOn`, `sessionIndex`, `subjectAttribute`, `pollIntervalMs`, `pep`, `addSubjects`, `log`, ...) configure it; call them before `start()` and not afterwards. `on(...)` may be called at any time.
- `SamlLogin`, `LoginRequest`, `LoginOptions` and `SignalEvent` are plain values for one request or one event; do not change one another thread is reading.
- Your `EndSessions` callback and event handlers run on the receiver's thread (or the thread calling `pollOnce`) while request threads serve pages, so the state they touch must be thread-safe.

`ConcurrencySignInTest`, `ssf/ConcurrencySignalsTest` and the demo's `ConcurrencyDemoTest` hold this: several users signing in at once, one assertion presented by many threads, the stores under concurrent use, a revocation for one user among several, sign-out racing sign-in, poll versus stop, and several browsers using the demo at once.

## Tests

```bash
docker build --target test .
```

The suite runs in a container. The tests sign, encrypt, and decrypt with the JDK and Apache Santuario exclusive canonicalization. Security Event Tokens are verified by `JwsAlgorithms` ([Signature algorithms](#signature-algorithms)); Nimbus JOSE only parses JSON. They include a stub identity provider and a stub transmitter. The stub tests do not start iya-sts. Java 17.

The suite includes `TrustChainTest`, which runs the install script's trust-chain code (Python and the openssl CLI, installed in the `test` stage) against an HTTPS stub on a four-certificate chain, and checks the library trusts the stub through the file it wrote, trusts a reissued leaf from the same CA, and refuses a forged leaf followed by the real CA certificates and the right chain under the wrong host name.

`python3 scripts/live_iya_sts.py` is the live half. It starts the latest main branch of iya-sts in memory mode with persistence and clustering off when `IYA_STS_URL` is unset (or from `IYA_STS_IMAGE`), copies the checkout to a scratch build context without `demo/generated`, builds the demo image, runs the install script with host `python3 scripts/configure_iya_sts.py` (its Java CLI runs in that image; it writes the key pair, the metadata and `idpCa`'s chain), builds the image again so it carries that chain, checks the image holds the chain and no key, and runs the demo with only `sp.key`, `sp.crt` and `idp-metadata.xml` mounted. It then signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. It never binds 3000, 8081 or 18481-18495; its defaults are 18555 (`LIVE_STS_PORT`) and 18655 (`LIVE_DEMO_PORT`). Secrets go to docker as `-e NAME` only, and each sign-in request is logged by a fixed label rather than its URL. The nightly workflow runs the unit suite and this script once every 24 hours. Push CI stays the unit suite.

## Layout

- `library/` the library, `com.iyasec:saml2-sp`, nothing else in its jar: `library/src/main/java/com/iyasec/saml/` (`ServiceProvider`, metadata, bindings, signatures, encryption, the replay cache, `ssf/`)
- `library/src/test/java/com/iyasec/saml/` JUnit 5; `library/src/test-fixtures/java/com/iyasec/saml/StubIdp.java` the stub identity provider, shared with the demo's tests
- `demo/` the demo module, never published: `demo/src/main/java/com/iyasec/saml/demo/Demo.java`
- `scripts/configure_iya_sts.py` registers that demo with iya-sts and writes `idpCa`
- `scripts/trust_chain.py` fetches and saves the iya-sts listener CA trust chain
- `scripts/live_iya_sts.py` signs the demo in to iya-sts and checks `GET /live-status`
- `Dockerfile` and `docker-compose.yml` run the demo (`network_mode: host`, `PORT` defaults to 3000)
- `.github/workflows/nightly.yml` runs the unit suite and the live script once every 24 hours

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

```bash
docker compose up --build
```

`PORT` defaults to 3000. `GET /healthz` returns `200` and the body `ok` even when the identity provider metadata is not on disk yet. The home page offers sign-in. `/login` answers a signed AuthnRequest (redirect, or a POST form). `/saml/acs` is the assertion consumer. `/saml/metadata` is this service provider's metadata. Once signed in, the page links `/attribute-protected` and `/orders/42`. Those pages are 401 without a sign-in and otherwise the PEP's `httpStatus()` (200 only for a Permit, 403 on a Deny or any failure). `GET /live-status` does not need an account id. It is JSON: `signedIn` (true when any local account session exists), `subject`, the receiver state, and the Shared Signals events this process has accepted (`type` and `jti` only). A `pep` section adds `pep`, the PEP's status. `GET /pep-status` is that status as JSON and needs a sign-in. No tokens. If the assertion SessionIndex is not the CAEP session id, a `session-revoked` event that matches no tracked session ends the local sessions whose person (`iss_sub`) or email matches the event's subject, and no others; an event naming nobody signed in here ends nothing. Every signed-in browser sees every event on its events tab. Sign-ins that one browser starts at once share one attempt in the `saml_pending` cookie: the first to reach `/saml/acs` signs in, and the others are discarded and leave the browser's accounts as they were. `session-revoked` leaves `signedIn` false. A loopback `entityId` and assertion consumer URL follow `PORT`. Any other host stays as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path; the default `http://localhost:3000` is not treated as an explicit public URL. The live script never binds port 3000 or 8081.

`demo/saml.json` points at `file:` paths under `demo/generated/` and does not contain a key. Generate the key pair and, against a running iya-sts, register the application with:

```bash
python3 scripts/configure_iya_sts.py
```

The container's `PORT` wins over the shell's `PORT` when that script chooses the entityID and assertion consumer URL. A password it generates for the test user goes to `demo/generated/<user>.password` (mode 0600), never to the output.

## The iya-sts trust chain (`idpCa`)

`idpCa` (demo default `file:generated/idp-ca.pem`, relative to `demo/`) is the iya-sts TLS listener CA trust chain the library trusts for the metadata fetch, artifact resolution and Shared Signals. `scripts/configure_iya_sts.py`, the install script, writes it on every run: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that is missing (`scripts/trust_chain.py`). It prints the path, the anchor's subject and its SHA-256; compare the anchor with the Root CA on iya-sts's PKI page. The library makes every certificate in the file a PKIX trust anchor, so a reissued listener certificate from the same CA is trusted; a certificate that merely appears in the presented chain proves nothing, and the host name is checked against the leaf's subject alternative names.

**Plain http.** Identity-provider metadata from a URL, artifact resolution and every Shared Signals transmitter call use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys, an `ArtifactResolve` returns the assertion, and Shared Signals carry SETs and the bearer token. A redirect gets the same check. A URL with userinfo is never loopback, and a URL (or redirect target) holding whitespace or a control character is refused outright, so no two parsers can disagree about its host. The `SamlError` keeps the fetch's code (`metadata`, `artifact`, `ssf`) and its message names the scheme and host only. There is no opt-out, as in saml2-sp-nodejs, saml2-sp-rust, saml2-sp-go and saml2-sp-c. The SP's own entityID and ACS URL may stay http: they are never fetched.

The demo image build copies that file in (`COPY demo demo`, after the compile; `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated`), so a demo image built after the install script trusts that iya-sts with no mount and no fetch. Run the install script before you build the image, and rebuild the image after running it against a different iya-sts. A build with no chain file (a fresh clone, CI) still succeeds. The SP's key, certificate and both metadata documents never enter the image: `docker-compose.yml` mounts `demo/generated` at run time. The shipped demo leaves `signals` unset, so the receiver stays on when `ssf.transmitter` is set.
