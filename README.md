# saml2-sp

Server-side SAML 2.0 service provider for Java. It sends a signed `AuthnRequest` on HTTP-Redirect or HTTP-POST, accepts a `Response` on HTTP-POST, HTTP-Redirect, or HTTP-Artifact, verifies XML signatures, decrypts encrypted assertions, and can poll a Shared Signals transmitter for CAEP and RISC events.

License: MIT. `develop` is ahead of `origin/main`. A pull request merged into `main` publishes the library (`library/` only; the demo never) to Maven Central after the test workflow succeeds on that commit. A direct push does not. `publish.yml` runs `mvn -Prelease -f library/pom.xml deploy` in the Maven container: the `release` profile adds the sources and javadoc jars, a GPG signature on every file, and the Central publishing plugin, which uploads, publishes and waits until the release is live. Maven Central has no trusted publishing, so the job uses four repository secrets: `CENTRAL_TOKEN_USERNAME` and `CENTRAL_TOKEN_PASSWORD` (a Central Portal user token) and `GPG_PRIVATE_KEY` and `GPG_PASSPHRASE` (the release signing key, whose public half is on a public key server). A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `-Dcentral.skipPublishing=true` builds and signs everything and uploads nothing.

## Usage

```java
ServiceProvider sp = ServiceProvider.fromFile("saml.json");
LoginRequest request = sp.login(options); // options.relayState = "/home"
SamlLogin who = sp.acs(method, url, body, request.id);
```

`saml.json` uses the same keys as the Node service provider: `entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, and the optional `requestBinding`, `responseBinding`, `idpCa`, `idpEntityId`, `nameIdFormat`, `clockSkewSeconds`, `wantAssertionsSigned`, `wantAssertionsEncrypted`, `allowUnsolicited`, and `signals`. A value may be PEM text, a file path, or an `env:` / `file:` placeholder. `signals` omitted or `true` leaves the Shared Signals receiver available. `false` turns it off and does not require transmitter metadata. Any other value is a configuration error: `signals must be true or false`. The resolved configuration omits `signals` when the receiver is on and includes `signals: false` when it is off. SAML does not send OAuth scopes, so the flag does not change the `AuthnRequest`.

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

`postFormHtml` builds the HTTP-POST form. HTTP-Redirect signatures use RSA-SHA256 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`). Success is `urn:oasis:names:tc:SAML:2.0:status:Success`. `generate-keys` writes a self-signed RSA certificate.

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

Every Security Event Token is verified with a key from the published JWKS, chosen by `kid`, and the key must fit the algorithm: an `EC` key on the algorithm's curve, an `OKP` key on Ed25519 or Ed448, an `AKP` key (RFC 9964) whose `alg` is the algorithm. `none` is refused and so is HMAC.

| Family | `alg` |
|---|---|
| RSA (2048 bits or more) | `RS256` `RS384` `RS512` `PS256` `PS384` `PS512` |
| ECDSA (raw `r\|\|s`) | `ES256` `ES384` `ES512`, and `ES256K` (secp256k1, RFC 8812) |
| EdDSA | `EdDSA` on Ed25519 or Ed448 (the key's `crv` decides, RFC 8037), and `Ed25519` |
| ML-DSA (FIPS 204, RFC 9964) | `ML-DSA-44` `ML-DSA-65` `ML-DSA-87` |
| SLH-DSA (FIPS 205) | `SLH-DSA-SHA2-128s` `SLH-DSA-SHAKE-128s` |
| Composite ML-DSA (draft-ietf-jose-pq-composite-sigs-07; both halves must verify) | `ML-DSA-44-ES256` `ML-DSA-65-ES256` `ML-DSA-65-ES384` `ML-DSA-87-ES384` `ML-DSA-44-Ed25519`, and from -03 `ML-DSA-65-Ed25519` `ML-DSA-87-Ed448`. The ECDSA composites read the -07 form (`0x04\|\|x\|\|y`, DER signature) and the -03 form (`x\|\|y`, `r\|\|s`) |

XML signatures on assertions and responses accept these SignatureMethods. ML-DSA and SLH-DSA are pure, with an empty context, over the canonical SignedInfo; their URIs come from draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft, and are the ones iya-sts emits.

| Method | URI |
|---|---|
| rsa-sha256, rsa-sha384, rsa-sha512 (2048 bits or more) | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` (`-sha384`, `-sha512`) |
| ecdsa-sha256, ecdsa-sha384 (P-256 or stronger; raw `r\|\|s`, DER also read) | `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` (`#ecdsa-sha384`) |
| ml-dsa-44, ml-dsa-65, ml-dsa-87 | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` (`#ml-dsa-65`, `#ml-dsa-87`) |
| slh-dsa-sha2-128s | `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` |

The identity provider's certificate (configured, or read from its metadata) may carry an RSA, EC, ML-DSA (`2.16.840.1.101.3.4.3.17`-`.19`) or SLH-DSA (`2.16.840.1.101.3.4.3.20`) key, and the key must be the one the method names. The certificate in KeyInfo is never trusted on its own. SHA-1 is refused. A Reference with no canonicalization Transform (iya-sts's ECDSA signatures list only `enveloped-signature`) is canonicalized with inclusive Canonical XML 1.0, as XML Signature requires; so an ECDSA-signed assertion that iya-sts embeds in a Response declaring other namespaces does not verify (a known iya-sts finding: its ECDSA signer omits the exclusive-c14n Transform).

RSA, ECDSA on the NIST curves and EdDSA run on the JDK. ES256K, ML-DSA, SLH-DSA and the composites run on Bouncy Castle's lightweight API (`org.bouncycastle:bcprov-jdk18on` 1.87, the MIT-style Bouncy Castle Licence), so no security provider is registered: the JDK no longer has secp256k1, has ML-DSA only from JDK 24 and without the context string composites need, and has no SLH-DSA, and this library's bytecode is 17. `JwsAlgorithms.ASYMMETRIC` is the list. The suite runs the interop vectors iya-sts signed (`library/src/test/resources/sig-interop-vectors`) and fails when a listed algorithm has no vector that verifies.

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

The suite runs in a container. The tests sign, encrypt, and decrypt with the JDK and Apache Santuario exclusive canonicalization. Security Event Token checks use Nimbus JOSE only for the JWS. They include a stub identity provider and a stub transmitter. The stub tests do not start iya-sts. Java 17.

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
