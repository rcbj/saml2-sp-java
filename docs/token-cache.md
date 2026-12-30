---
title: Replay cache and session index security
---

# Replay cache and session index security

The service provider keeps two kinds of state between requests: the **replay
cache** (`MemoryReplayCache`), which remembers every accepted assertion until
it expires so that none is accepted twice, and the **session index**
(`ssf.MemorySessionIndex`), which maps the application's local session ids to
the person, the address and the identity provider's `SessionIndex` so that a
Shared Signals event can end the right sessions. Both now keep their entries in
a `CacheStore` and protect them as described below. The library keeps no other
session or login state: pending `AuthnRequest` IDs and the application's own
sessions belong to the application.

Everything here works with no external service, account, key store or extra
configuration key. A fresh install behaves as before, with the protections
marked **on** below.

## What is on by default

| Protection | Default | Option |
|---|---|---|
| Session index entries sealed with AES-256-GCM | **on**: a random 32-byte key made with the `MemoryCacheStore` and held on it, only in memory, never exported or printed; every cache over one built-in store shares it | `new MemorySessionIndex(store, keyProvider)` for a shared store |
| Hashed slot keys | **on**: every key is `base64url(HMAC-SHA-256(indexKey, length-prefixed namespace and id))`; plain SHA-256 when an application store has no key provider | the provider's `indexKey()` |
| Absolute session lifetime checked at read | **on**: 30 days | `tokenCache.absoluteLifetimeSec` (2592000); `0` turns it off |
| Idle timeout checked at read | **off** | `tokenCache.idleTimeoutSec` (default `0`); a number of seconds turns it on |
| Atomic compare-and-set in the built-in store | **on** (`MemoryCacheStore`: one lock per namespace, insertion-ordered) | your `CacheStore.compareAndSet` |
| Removal on Shared Signals events | **on when you configured and started a `SignalsReceiver`**; no receiver, nothing changes | `SignalsReceiver.endOn(...)` |
| Redaction in `toString` and log lines | **on** | none |
| Wiping key and plaintext bytes after use | **on** where Java allows (see below) | none |
| A key provider for a shared or persistent store | **off**: an application store without one holds plaintext entries and logs one warning | `CacheKeyProvider.of(keys, currentKid, indexKey)` or your own `CacheKeyProvider` |
| Process hardening (no core dumps) | **off**: an operator's choice | see *Wiping and dumps* |

## The envelope

A sealed entry is the JSON `{"v":1,"kid":"…","nonce":"…","ct":"…"}`: a fresh
12-byte random nonce per write and the AES-GCM ciphertext with its 128-bit
tag, both base64url. The additional authenticated data is each of
`iya-token-cache/v1`, the namespace, the slot and the `kid`, as a four-byte
big-endian length and the UTF-8 bytes, so an entry copied into another slot or
another store does not open. The cipher is the JDK's `AES/GCM/NoPadding`.

`CacheSeal.open` answers one of three things (`CacheSeal.Opened.Status`):
`OPENED`; `NO_KEY`, when the envelope names a kid the provider does not hold;
or `INVALID`, when the envelope is malformed, is a plaintext entry under a
configured key, or its tag fails under a key the provider holds. An exception
from the provider's `byId` (a key service that is down) propagates and deletes
nothing.

An entry sealed under a kid this process lacks (another process has already
made a newer key current) is **kept** and treated as absent here: the process
that holds the key still reads it. Such a process also refuses to rewrite a
list it cannot read, so a sign-in there fails with `SamlError` rather than
dropping other sessions from the list. To rotate, give every process the new
key first and make it current afterwards.

An `INVALID` entry is **deleted and treated as absent**:
the session is not found, and the person signs in again. It is never an error
the application has to handle.

## Namespaces

| Namespace | Slot of | Holds | Sealed |
|---|---|---|---|
| `saml-replay` | the identity provider's entityID, a space and the assertion ID | `<expiry ms>` without a provider; `<expiry ms>.<envelope>` with one, the expiry also bound into the envelope's AAD | the envelope, when a provider is configured (always for the built-in store); the expiry stays readable |
| `saml-session` | the local session id | the local id, person, address, identity-provider `SessionIndex`, `expiresAt`, `createdAt`, `lastUsedAt` | yes |
| `saml-session-person`, `saml-session-email`, `saml-session-idp` | the person, the lower-cased address, the `SessionIndex` | the list of session slots | yes |

## Key providers

`CacheKeyProvider` has `current()` (the kid and key new entries are sealed
with), `byId(kid)` (the key an envelope names) and `indexKey()` (the HMAC key
for slots, which must not change when the sealing key rotates).

- `CacheKeyProvider.random()` is what the built-in `MemoryCacheStore` holds
  (`keyProvider()`): one random sealing key and one random index key per
  store, used by every index and replay cache built over it without a
  provider of its own.
- `CacheKeyProvider.of(Map<String, byte[]> keys, String currentKid, byte[] indexKey)`
  takes 32-byte keys the application holds, for a store several processes
  share. To rotate, add the new key, make it current, and keep the old one
  until the entries it sealed have expired.
- Your own implementation can ask a KMS. No KMS SDK is a dependency of this
  library.

```java
CacheKeyProvider keys = CacheKeyProvider.of(Map.of("2026-12", sealKey), "2026-12", indexKey);
MemoryReplayCache replay = new MemoryReplayCache(redisStore, keys);
ServiceProvider sp = ServiceProvider.fromFile("saml.json", Map.of(), replay);
MemorySessionIndex sessions = new MemorySessionIndex(redisStore, keys).lifetimes(sp.config);
SignalsReceiver receiver = new SignalsReceiver(transmitter, this::end).sessionIndex(sessions);
```

## Your own store

`CacheStore` is `get`, `put`, `remove` and `slots` by namespace and slot,
plus `size`, `oldest` and `compareAndSet(namespace, slot, expected, next)` (`expected`
null means absent, `next` null removes). The default `compareAndSet` is a
synchronized get, compare and put on the store object: atomic within one
process, **not across processes**. A store several processes share should
override it with its own conditional write (Redis `WATCH`/`MULTI` or a Lua
script, an SQL `UPDATE … WHERE value = ?`), or two processes may both accept
one assertion.

Without a key provider an application store holds the session index in
plaintext JSON, with SHA-256 slots, and the index logs one `WARNING` through
`System.Logger` naming the constructor to use. The replay cache logs nothing
in that case: it holds only expiry times.

## Lifetimes

A session index entry ends when any of these is true, checked when it is read
(no timer runs):

- its own `expiresAt` (the application's, or the assertion's
  `SessionNotOnOrAfter`) has passed;
- `absoluteLifetimeSec` has passed since it was added;
- when the idle timeout is on, `idleTimeoutSec` has passed since it was last used (`contains`, which
  `ServiceProvider.decideSession` calls). The last use is written back at most
  once a minute, by compare-and-set.

An ended entry is deleted and reported as absent. Set the lifetimes with a
`tokenCache` block in `saml.json` and `index.lifetimes(sp.config)`, or with
`idleTimeoutSec(long)` and `absoluteLifetimeSec(long)`:

```json
{ "tokenCache": { "idleTimeoutSec": 3600, "absoluteLifetimeSec": 43200 } }
```

**The idle timeout is off by default**, and only an explicit
`tokenCache.idleTimeoutSec` (or `idleTimeoutSec(long)`) turns it on: the
index's own default and the configuration's default are both `0`, so
`lifetimes(sp.config)` with no `tokenCache.idleTimeoutSec` leaves it off. The
reason is revocation: a session the application never checks with `contains`
(a background job, an API session) would otherwise vanish after a day of
quiet, and a later `session-revoked` or `account-disabled` would no longer find
it to end. The absolute lifetime stays on at 30 days.

At the size bound a new session evicts the oldest session slots through
`CacheStore.oldest` (insertion order, which carries no identifier), opening
only the entry it evicts. A store whose `oldest` returns null (the default)
keeps no order and is not evicted by the index; bound it in the store.

A lookup by person, address or SessionIndex drops a listed session whose entry
is gone from its list, but only after seeing it gone for a minute: a sign-in
writes the lists before the session, so a session absent for a moment may be
one being added.

**The replay cache fails closed, and still frees space without a key.** A
value carries its expiry in plaintext in front of the envelope, and the
envelope's additional authenticated data binds that expiry. A value whose
envelope does not open (a kid the provider no longer holds, a changed byte or
prefix) still records its assertion until its plaintext expiry; a value with
no readable expiry records it until it is evicted; an exception from the
provider refuses the assertion with `SamlError`. At the size bound the sweep
reads only the plaintext expiries, so values sealed under a key since dropped
are freed once they expire, and values with no readable expiry go next. A
value that is still live is never dropped, so a replay inside its window is
always refused.

**The replay decision does not authenticate the expiry prefix.** The cache
opens the envelope, but whether or not it opens, the value counts until the
expiry written in front of it. And anyone who can write the store can always
delete a value. A shared replay store must therefore be trusted for
integrity: sealing keeps its values confidential and its slots unlinkable to
assertion IDs, but does not make them tamper-proof. Use a store only this
service's processes can write.

The replay cache's entries keep the assertion's own lifetime (its
`NotOnOrAfter` plus the clock skew) and nothing else: forgetting an assertion
earlier would let it be replayed. The size bounds (10,000 assertions, 100,000
sessions) are still checked at insert.

## Shared Signals

With a receiver configured and started, these events end the sessions they
name, through the store, so every process sharing it sees the removal; the
receiver also calls your `EndSessions` callback and queues Remove Subject as
before:

- CAEP `session-revoked`: the session whose identity-provider `SessionIndex`
  the event names, or every session of the person when it names none;
- every other event below is account-wide: it ends every session of the
  person (or, without one, of the address), even when the subject also names a
  session. When the subject names only an identity-provider session, it ends
  every session of the people who own that session's local sessions, or only
  that session's own when no owner is known;
- RISC `sessions-revoked`, `account-disabled`, `account-purged`,
  `credential-compromise`, and `identifier-changed` when `endOn` names it.

`identifier-changed` is handled when it is delivered, but is neither requested
nor ending by default, so an existing receiver's stream is not changed on
upgrade. Name it in `endOn(...)` to end sessions on it; a type `endOn` names is
requested as well.
CAEP `credential-change` and `token-claims-change` are delivered with the
sessions they name in `SignalEvent.sessions` but do not end them by default: a
SAML session has no token to refresh, so removing it would sign the person
out. Add them with `endOn(...)` to sign out on them.

### When a removal fails here

The receiver removes the sessions from the index first, then calls your
`EndSessions` callback with every session it removed, even when another
removal for the same event failed. A callback that throws is logged, and the
SET is still acknowledged: the sessions are already gone from the index. A
`VirtualMachineError` from the callback stops the receiver and the SET is not
acknowledged, but its sessions are already removed, so the redelivery finds
nothing to report to the callback.

A removal pass goes on past an entry it cannot read or remove, and the failure
is reported once at the end. A revocation deletes only the version of a session
it read; when the key provider fails it deletes nothing and tries again later.
A session listed for the subject that this process cannot read (its key
provider fails, or it was sealed under a key this process does not hold) is not
deleted while the SET can still be redelivered: the removal fails and the SET
comes back. An owner whose session cannot be read yet is found again on
redelivery. Past the bound, the retry deletes, without reading them, only the
entries it could not read at the first failure, and only while each still
carries the sign-in marker it had then; a newer sign-in in the same slot, or an
unreadable entry it did not see then, is kept. When the list of the subject's
sessions itself cannot be read here, the SET also comes back; if it still
cannot be read at the bound, nothing is captured, and the retry deletes nothing
and stays pending until a delivery or a retry can read the list. The first
listing read is the capture, and an entry listed after it is kept. A later
delivery within the bound that reads the list replaces a first capture whose
list could not be read.

`untrack` deletes the session even when it cannot read it. When Add/Remove
Subject is on, it keeps the sealed entry in memory (at most 1,000, the oldest
dropped and logged, none past the absolute lifetime) and reads at most 100 of
them, or for 2 seconds, at each poll; once one can be read, Remove Subject is
still sent if that was the person's last session. Such a failure is local (a key provider outage, a
store that cannot be reached), not a fault in the SET, so the SET is neither
acknowledged nor refused, and the transmitter delivers it again. Only a SET
whose signature or contents do not check out is refused.

Redelivery is bounded: 15 minutes from the SET's first failure here, measured
per `jti` (at most 10,000 `jti`s are remembered; one that is pushed out counts
as past the bound and is refused at its next delivery, never given a fresh
window). A SET whose `iat` is more than 15 minutes old is past the bound at its
first failure. After that the SET is refused,
so it stops coming back, and each removal it still owes is kept on a retry
list: the event type, the subject, and a bound, the earlier of the SET's `iat`
and its first failure here. Each poll tries the list again, at most 100 entries
or 2 seconds per poll, in turn, so every entry gets its turn; a poll whose
budget runs out before the list does logs that once. A retry removes
only sessions created at or before the bound plus 60 seconds of clock skew, so a
person who signed in again after the event keeps the new session; a session
that records no creation time counts as covered and is removed. The list holds
at most 10,000 entries, dropping and logging the oldest, and an entry is dropped
once it is older than the index's absolute lifetime (30 days when that is off).
`SignalsReceiver.retriesPending()` says how many wait. The list is in this
process's memory only.

### One identity provider per index

A session index, and the receiver over it, serve one identity provider: people
are named by what that provider asserts, and SessionIndex values are its own,
with no issuer stored beside them. Use an index and a receiver per identity
provider.

## Redaction

No `toString()` prints a key, a private key, an assertion, a response body,
a RelayState, a NameID, a `SessionIndex`, a local session id, a person or an
address: `CacheKeyProvider`, `CacheKey`, `MemoryReplayCache`,
`MemorySessionIndex` and its `Tracked`, `MemoryCacheStore`, `SamlLogin`,
`Keys.KeyPair`, `Keys.Generated`, `Backchannel.Answer`,
`ResponseValidator.Received`, `Artifact.Resolved` and `ssf.Jws.Verified`
print `<redacted>` for those fields. An entry that does not open is not
logged.

## Wiping and dumps

Key bytes passed to `CacheKeyProvider.of` are copied, and the random keys'
bytes are zeroed once the key objects exist; plaintext bytes are zeroed with
`Arrays.fill` after sealing and opening. Java cannot wipe a `String`, and the
JDK's `SecretKeySpec` keeps its own copy, so the identifiers and the key
material remain on the heap until collected. A process that must not leave
them in a core file should be run without one, which is the operator's
choice rather than the library's: `ulimit -c 0` before starting the JVM and
`-XX:-CreateCoredumpOnCrash` (no `hs_err` core on a crash).

## Upgrading

Slots are now keyed hashes, so an index or replay cache over a persistent
store written by an earlier version finds none of its old entries: sessions
tracked there sign in once more. The built-in in-memory store is empty at
every start, so nothing changes for it.
