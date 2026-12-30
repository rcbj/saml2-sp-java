// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.saml.ssf;

import com.iyasec.saml.CacheKeyProvider;
import com.iyasec.saml.CacheSeal;
import com.iyasec.saml.CacheStore;
import com.iyasec.saml.Caught;
import com.iyasec.saml.Config;
import com.iyasec.saml.Json;
import com.iyasec.saml.MemoryCacheStore;
import com.iyasec.saml.SamlError;
import com.iyasec.saml.SamlLogin;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Which of the application's own sessions belong to which person and
 * identity-provider session (docs/token-cache.md).
 *
 * <p>Each session is one entry in a {@link CacheStore}, at a slot that is
 * an HMAC of the local session id ({@link CacheSeal#slot}); the person, the
 * address and the identity provider's SessionIndex each have a secondary
 * entry at their own slot, listing the session slots. Every entry is
 * sealed with AES-256-GCM ({@link CacheSeal}) under a {@link
 * CacheKeyProvider}: by default a {@link MemoryCacheStore} and the random key
 * it holds ({@link MemoryCacheStore#keyProvider()}), only in memory. An
 * application's shared store is used with the provider it gives; without
 * one its entries are plaintext JSON, slots are SHA-256, and one warning is
 * logged. An entry that does not open under a key the provider holds is
 * deleted and treated as absent; one sealed under a kid the provider lacks is
 * kept (another process rotated first) and treated as absent here.
 *
 * <p>A session entry starts with its sign-in marker, a random value set once
 * at sign-in, kept by every later write of that sign-in, readable without the
 * key and bound into the seal. A revocation that could not read an entry
 * deletes it later only while it still carries the marker seen then, so a
 * newer sign-in in the same slot is kept.
 *
 * <p>One index serves one identity provider: a person is named by the
 * {@code sub} or attribute that provider asserts, and SessionIndex values are
 * that provider's, with no issuer recorded beside them. An application that
 * signs in through several identity providers uses an index (and a receiver)
 * per provider.
 *
 * <p>Besides its own {@code expiresAt}, a session ends when it has been idle
 * for {@link #idleTimeoutSec} (off unless set) or has lasted {@link #absoluteLifetimeSec}
 * (Config's {@code tokenCache} block); both are checked when the entry is
 * read, an ended entry is deleted, and {@link #contains} writes the last
 * use back at most once a minute by compare-and-set. No timer runs.
 */
public final class MemorySessionIndex {
    public static final String DEFAULT_SUBJECT_ATTRIBUTE = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";
    public static final List<String> MAIL_ATTRIBUTES = List.of(
        "urn:oid:0.9.2342.19200300.100.1.3",
        "mail",
        "email",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
    );
    public static final String EMAIL_NAMEID = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

    static final String SESSIONS = "saml-session";
    static final String BY_PERSON = "saml-session-person";
    static final String BY_EMAIL = "saml-session-email";
    static final String BY_IDP = "saml-session-idp";
    private static final long TOUCH_MS = 60_000;
    private static final System.Logger LOG = System.getLogger(MemorySessionIndex.class.getName());

    private final CacheStore store;
    private final CacheKeyProvider keys;
    private final int max;
    /**
     * How long a listed slot must have been seen without its session before
     * find() prunes it: add() lists a session before writing it, so a slot
     * absent for a moment may be a sign-in in progress.
     */
    static final long PRUNE_GRACE_MS = 60_000;
    static final int MAX_SUSPECTS = 10_000;
    // List slot and session slot (both HMACs) -> when find() first saw the
    // session absent. This process's only, access-ordered and bounded at
    // suspectBound (see suspect()); guarded by itself.
    private final LinkedHashMap<String, Long> suspects = new LinkedHashMap<>(16, 0.75f, true);
    private int suspectBound = MAX_SUSPECTS;
    private volatile Clock clock = Clock.systemUTC();
    private volatile long idleMs = Config.TokenCache.DEFAULT_IDLE_TIMEOUT_SEC * 1000;
    private volatile long absoluteMs = Config.TokenCache.DEFAULT_ABSOLUTE_LIFETIME_SEC * 1000;

    /** An in-memory index of at most 100,000 sessions, sealed under a random per-process key. */
    public MemorySessionIndex() { this(100_000); }

    /**
     * An in-memory index sealed under a random per-process key.
     *
     * @param max the bound checked at insert
     */
    public MemorySessionIndex(int max) { this(new MemoryCacheStore(), null, max); }

    /**
     * An index over the application's store.
     *
     * @param store the store, possibly shared by several processes
     * @param keys the provider every process sharing the store uses
     *             ({@link CacheKeyProvider#of}), or null: plaintext entries and
     *             one warning
     */
    public MemorySessionIndex(CacheStore store, CacheKeyProvider keys) { this(store, keys, 100_000); }

    /**
     * @param store the store
     * @param keys the key provider, or null
     * @param max the bound checked at insert
     */
    public MemorySessionIndex(CacheStore store, CacheKeyProvider keys, int max) {
        if (store == null) throw new SamlError("config", "the session index needs a store");
        this.store = store;
        // The built-in store's own random provider: every cache over one
        // MemoryCacheStore reads every other's entries.
        if (keys == null && store instanceof MemoryCacheStore memory) keys = memory.keyProvider();
        this.keys = keys;
        this.max = max;
        if (keys == null) {
            LOG.log(System.Logger.Level.WARNING, "the session index's store holds plaintext entries: pass a CacheKeyProvider "
                + "(new MemorySessionIndex(store, CacheKeyProvider.of(keys, currentKid, indexKey))) to seal them");
        }
    }

    /**
     * Seconds a session may go unused before it ends; 0 turns this off.
     *
     * @param seconds the idle timeout (default 0: off, so a revocation event
     *                still finds a session the application never touches)
     * @return this index
     */
    public MemorySessionIndex idleTimeoutSec(long seconds) {
        if (seconds < 0) throw new SamlError("config", "tokenCache.idleTimeoutSec must be 0 (off) or a number of seconds");
        this.idleMs = seconds * 1000;
        return this;
    }

    /** The clock lifetimes and the pruning grace are measured on (tests). */
    MemorySessionIndex clock(Clock clock) {
        this.clock = clock;
        return this;
    }

    /**
     * Seconds a session may last from its sign-in; 0 turns this off.
     *
     * @param seconds the absolute lifetime (default 2592000)
     * @return this index
     */
    public MemorySessionIndex absoluteLifetimeSec(long seconds) {
        if (seconds < 0) throw new SamlError("config", "tokenCache.absoluteLifetimeSec must be 0 (off) or a number of seconds");
        this.absoluteMs = seconds * 1000;
        return this;
    }

    /**
     * Both lifetimes from a resolved configuration's {@code tokenCache} block.
     *
     * @param config the service provider's configuration
     * @return this index
     */
    public MemorySessionIndex lifetimes(Config.Resolved config) {
        Config.TokenCache cache = config == null || config.tokenCache == null ? Config.TokenCache.DEFAULTS : config.tokenCache;
        return idleTimeoutSec(cache.idleTimeoutSec()).absoluteLifetimeSec(cache.absoluteLifetimeSec());
    }

    public void add(Tracked session) {
        Tracked lowered = session.email == null ? session : session.withEmail(session.email.toLowerCase());
        String slot = slot(SESSIONS, lowered.localId);
        long now = clock.millis();
        Entry next = new Entry(lowered, now, now);
        String marker = newMarker();
        // The lists first, then the session: a revocation that can read the
        // session can also find it through every list it belongs to.
        index(BY_PERSON, lowered.person, slot);
        index(BY_EMAIL, lowered.email, slot);
        index(BY_IDP, lowered.idpSession, slot);
        Entry replaced;
        while (true) {
            String held = store.get(SESSIONS, slot);
            replaced = held == null ? null : open(SESSIONS, slot, held);
            if (held == null) makeRoom();
            if (store.compareAndSet(SESSIONS, slot, held, writeSession(slot, marker, next.json()))) break;
        }
        if (replaced != null && replaced != UNREADABLE) unindex(replaced.session, slot, lowered);
        // Again after the write: a find() that pruned this slot while the
        // session was still absent has unlisted it. Listing is idempotent.
        index(BY_PERSON, lowered.person, slot);
        index(BY_EMAIL, lowered.email, slot);
        index(BY_IDP, lowered.idpSession, slot);
    }

    public void remove(String localId) {
        take(localId);
    }

    /**
     * Removes {@code localId} and returns it, even when it has already
     * expired. An entry sealed under a key this process does not hold is
     * removed too (this is a sign-out), and null is returned, as is one
     * whose key provider fails: it is removed without being read.
     */
    public Tracked take(String localId) {
        return take(localId, false);
    }

    /**
     * {@link #take(String)}; with {@code keepUnread}, an entry removed
     * without being read is kept (sealed, in memory) for {@link
     * #reopenRemoved} to read later.
     */
    Tracked take(String localId, boolean keepUnread) {
        if (localId == null) return null;
        String slot = slot(SESSIONS, localId);
        while (true) {
            String held = store.get(SESSIONS, slot);
            if (held == null) return null;
            Entry entry;
            try {
                entry = open(SESSIONS, slot, held);
            } catch (RuntimeException err) {
                // The key provider failed: the session is removed without
                // being read (compare-and-set on what was held), and its
                // names are left for find() to prune, so a removal never
                // fails on a key problem.
                Caught.warn(err);
                if (store.compareAndSet(SESSIONS, slot, held, null)) {
                    if (keepUnread) removedUnread(slot, held);
                    return null;
                }
                continue;
            }
            if (store.compareAndSet(SESSIONS, slot, held, null)) {
                if (entry == UNREADABLE && keepUnread) removedUnread(slot, held);
                if (entry == null || entry == UNREADABLE) return null;
                unindex(entry.session, slot, null);
                return entry.session;
            }
        }
    }

    /**
     * Removes {@code localId} for a revocation: only the version it read and
     * opened is deleted (compare-and-set on it), a few attempts at most. A
     * key provider that fails, an entry sealed under a key this process
     * lacks, or an entry that keeps changing throws, so the revocation is
     * tried again; nothing is deleted unread. Null when already gone.
     */
    Tracked takeChecked(String localId) {
        if (localId == null) return null;
        String slot = slot(SESSIONS, localId);
        for (int attempt = 0; attempt < TAKE_ATTEMPTS; attempt++) {
            String held = store.get(SESSIONS, slot);
            if (held == null) return null;
            Entry entry = open(SESSIONS, slot, held);
            if (entry == UNREADABLE) throw new IllegalStateException("a session is sealed under a key this process does not hold");
            if (entry == null) return null;
            if (store.compareAndSet(SESSIONS, slot, held, null)) {
                unindex(entry.session, slot, null);
                return entry.session;
            }
        }
        throw new IllegalStateException("a session changed while it was being removed");
    }

    /** How many times {@link #takeChecked} reads a session that changes under it. */
    static final int TAKE_ATTEMPTS = 3;

    /**
     * Deletes the entry in {@code slot} only while it still carries the
     * sign-in marker captured earlier, without reading it: a session that
     * could not be read at a revocation. A newer sign-in in the same slot
     * carries a new marker and is kept. Answers whether the slot no longer
     * holds that sign-in (deleted now, gone already, or replaced).
     */
    boolean takeCaptured(String slot, String marker) {
        for (int attempt = 0; attempt < TAKE_ATTEMPTS; attempt++) {
            String held = store.get(SESSIONS, slot);
            if (held == null || !marker.equals(marker(held))) return true;
            if (store.compareAndSet(SESSIONS, slot, held, null)) return true;
        }
        return false;
    }

    /** At most this many sessions removed unread are kept to be read later; the oldest goes first. */
    static final int REMOVED_UNREAD_MAX = 1000;
    /** At most this many of them are read again per call, and for at most this long. */
    static final int REOPEN_PER_CALL = 100;
    static final long REOPEN_BUDGET_MS = 2_000;
    /** How long one is kept when the index has no absolute lifetime. */
    private static final long REOPEN_FALLBACK_MS = 30L * 24 * 3600 * 1000;

    /** A sealed entry take() removed without reading, and when. */
    private record Unread(String held, long removedAt) {
        @Override
        public String toString() {
            return "Unread[held=<redacted>, removedAt=" + removedAt + "]";
        }
    }

    /** Slot to the sealed entry take() removed without reading; ciphertext only, in memory; in turn order. */
    private final LinkedHashMap<String, Unread> removedUnread = new LinkedHashMap<>();
    private long removedUnreadDropped;

    private void removedUnread(String slot, String held) {
        synchronized (removedUnread) {
            removedUnread.remove(slot);
            removedUnread.put(slot, new Unread(held, clock.millis()));
            while (removedUnread.size() > REMOVED_UNREAD_MAX) {
                removedUnread.remove(removedUnread.keySet().iterator().next());
                removedUnreadDropped++;
            }
        }
    }

    /** How many sessions removed unread were dropped at the bound, ever (the receiver logs when it grows). */
    long removedUnreadDropped() {
        synchronized (removedUnread) {
            return removedUnreadDropped;
        }
    }

    /** How many sessions removed unread wait to be read (tests). */
    int removedUnreadPending() {
        synchronized (removedUnread) {
            return removedUnread.size();
        }
    }

    /**
     * The sessions take() removed without reading that can be read now: at
     * most {@link #REOPEN_PER_CALL} tried, for at most {@link
     * #REOPEN_BUDGET_MS}, the least recently tried first, stopping at the
     * first key provider failure. One read, or one that does not open, is
     * forgotten; one older than the absolute lifetime is dropped; one whose
     * key this process lacks goes to the back.
     */
    List<Tracked> reopenRemoved() {
        List<Map.Entry<String, Unread>> turn = new ArrayList<>();
        synchronized (removedUnread) {
            for (Map.Entry<String, Unread> item : removedUnread.entrySet()) {
                if (turn.size() >= REOPEN_PER_CALL) break;
                turn.add(Map.entry(item.getKey(), item.getValue()));
            }
        }
        List<Tracked> out = new ArrayList<>();
        long started = clock.millis();
        long keep = absoluteMs > 0 ? absoluteMs : REOPEN_FALLBACK_MS;
        for (Map.Entry<String, Unread> item : turn) {
            long now = clock.millis();
            if (now - started >= REOPEN_BUDGET_MS) break;
            boolean done = now - item.getValue().removedAt() >= keep;
            if (!done) {
                Plain plain;
                try {
                    plain = read(SESSIONS, item.getKey(), item.getValue().held());
                } catch (RuntimeException err) {
                    // The provider is still failing: the rest wait too.
                    Caught.warn(err);
                    break;
                }
                if (!plain.noKey()) {
                    Entry entry = plain.json() == null ? null : Entry.parse(plain.json());
                    if (entry != null) out.add(entry.session);
                    done = true;
                }
            }
            synchronized (removedUnread) {
                if (removedUnread.get(item.getKey()) != item.getValue()) continue;
                removedUnread.remove(item.getKey());
                if (!done) removedUnread.put(item.getKey(), item.getValue());
            }
        }
        return out;
    }

    /**
     * Whether {@code localId} is tracked and has not ended. Does not remove a
     * live session; records its use, at most once a minute.
     */
    public boolean contains(String localId) {
        if (localId == null) return false;
        String slot = slot(SESSIONS, localId);
        String held = store.get(SESSIONS, slot);
        if (held == null) return false;
        long now = clock.millis();
        Entry entry = live(slot, held, now);
        if (entry == null) return false;
        if (now - entry.lastUsedAt >= TOUCH_MS) {
            // Lost to a concurrent writer: that write is at least as recent.
            store.compareAndSet(SESSIONS, slot, held, writeSession(slot, marker(held), new Entry(entry.session, entry.createdAt, now).json()));
        }
        return true;
    }

    public List<String> byPerson(String person) {
        return person == null ? List.of() : find(BY_PERSON, person, found -> person.equals(found.person), Long.MAX_VALUE).orThrow();
    }

    public List<String> byEmail(String email) {
        if (email == null) return List.of();
        String wanted = email.toLowerCase();
        return find(BY_EMAIL, wanted, found -> wanted.equals(found.email), Long.MAX_VALUE).orThrow();
    }

    public List<String> byIdpSession(String idpSession) {
        return idpSession == null ? List.of() : find(BY_IDP, idpSession, found -> idpSession.equals(found.idpSession), Long.MAX_VALUE).orThrow();
    }

    /** Which kind of identifier {@link #lookup} is given. */
    enum Kind { PERSON, EMAIL, IDP_SESSION }

    /**
     * What a lookup found, and the first failure it went on past (an entry it
     * could not read). The receiver acts on what was found and leaves the
     * rest for redelivery.
     *
     * @param ids the local session ids found
     * @param failure the first entry or list that could not be read, or null
     * @param sessions the sessions found, in the order of {@code ids}
     * @param unreadable the listed entries this process could not read (its
     *     key provider failed, or it lacks their key): slot to sign-in marker
     * @param entryFailure the first key provider failure on such an entry, or null
     * @param listRead whether the list itself was read (false when it is
     *     sealed under a key this process lacks, or could not be fetched)
     */
    record Found(List<String> ids, RuntimeException failure, List<Tracked> sessions, Map<String, String> unreadable,
            RuntimeException entryFailure, boolean listRead) {
        Found(List<String> ids, RuntimeException failure) {
            this(ids, failure, List.of(), Map.of(), null, failure == null);
        }

        @Override
        public String toString() {
            return "Found[ids=" + ids.size() + ", unreadable=" + unreadable.size() + ", failure="
                + (failure == null ? null : failure.getClass().getName()) + "]";
        }

        List<String> orThrow() {
            if (failure != null) throw failure;
            if (entryFailure != null) throw entryFailure;
            return ids;
        }
    }

    /**
     * The live sessions of {@code value} created at or before
     * {@code createdAtOrBefore} (epoch ms; {@code Long.MAX_VALUE} for all). A
     * session whose creation time is unknown counts as created before.
     */
    Found lookup(Kind kind, String value, long createdAtOrBefore) {
        if (value == null) return new Found(List.of(), null);
        return switch (kind) {
            case PERSON -> find(BY_PERSON, value, found -> value.equals(found.person), createdAtOrBefore);
            case EMAIL -> {
                String wanted = value.toLowerCase();
                yield find(BY_EMAIL, wanted, found -> wanted.equals(found.email), createdAtOrBefore);
            }
            case IDP_SESSION -> find(BY_IDP, value, found -> value.equals(found.idpSession), createdAtOrBefore);
        };
    }

    /** The absolute lifetime in milliseconds, 0 when off. */
    long absoluteLifetimeMs() {
        return absoluteMs;
    }

    /**
     * The live sessions a list names. A listed slot whose session is absent is
     * pruned from the list only once find() has seen it absent for {@link
     * #PRUNE_GRACE_MS}: add() lists a session before writing it, so a slot
     * absent for a moment may be a sign-in in progress, and pruning it at once
     * would hide that session from a revocation. A list this process cannot
     * open is left alone. An entry that cannot be read (its key provider
     * failed) does not stop the pass: the first such failure is returned with
     * what was found.
     */
    private Found find(String namespace, String value, java.util.function.Predicate<Tracked> match, long createdAtOrBefore) {
        String listSlot = slot(namespace, value);
        long now = clock.millis();
        List<String> out = new ArrayList<>();
        List<Tracked> sessions = new ArrayList<>();
        Map<String, String> unreadable = new LinkedHashMap<>();
        RuntimeException entryFailure = null;
        // A listed session that could not be fetched leaves the listing
        // incomplete: it is not counted as read.
        boolean fetched = true;
        List<String> listed;
        try {
            listed = list(namespace, listSlot, store.get(namespace, listSlot));
        } catch (RuntimeException err) {
            Caught.warn(err);
            return new Found(out, err);
        }
        if (listed == null) return new Found(out, null, List.of(), Map.of(), null, false);
        RuntimeException failure = null;
        List<String> absent = new ArrayList<>();
        for (String slot : listed) {
            String held = null;
            try {
                held = store.get(SESSIONS, slot);
                if (held == null) {
                    absent.add(slot);
                    continue;
                }
                cleared(listSlot + " " + slot);
                Entry opened = open(SESSIONS, slot, held);
                if (opened == UNREADABLE) {
                    if (marker(held) != null) unreadable.put(slot, marker(held));
                    continue;
                }
                Entry entry = alive(slot, held, opened, now);
                if (entry != null && match.test(entry.session) && (entry.createdAt < 0 || entry.createdAt <= createdAtOrBefore)) {
                    out.add(entry.session.localId);
                    sessions.add(entry.session);
                }
            } catch (RuntimeException err) {
                // Went on past it. A session that could not be fetched
                // leaves the listing incomplete, and the caller hears of the
                // first such failure. One that was fetched is reported as
                // unreadable with its marker; one fetched without a marker
                // is not a session entry this index wrote, and is skipped.
                Caught.warn(err);
                if (held == null) {
                    fetched = false;
                    if (failure == null) failure = err;
                } else if (marker(held) != null) {
                    unreadable.put(slot, marker(held));
                    if (entryFailure == null) entryFailure = err;
                }
            }
        }
        for (String slot : absent) {
            String suspect = listSlot + " " + slot;
            Long first = suspect(suspect, now);
            if (first == null || now - first < PRUNE_GRACE_MS) continue;
            cleared(suspect);
            if (store.get(SESSIONS, slot) != null) continue;
            try {
                unlist(namespace, value, slot);
                if (store.get(SESSIONS, slot) != null) index(namespace, value, slot);
            } catch (RuntimeException err) {
                Caught.warn(err);
                if (failure == null) failure = err;
            }
        }
        return new Found(out, failure, sessions, unreadable, entryFailure, fetched);
    }

    /**
     * When find() first saw {@code suspect} absent, or null after recording
     * it now. At the bound, entries older than twice the grace go first (a
     * slot never looked up again); if none are, the least recently seen one
     * does, so the map never stops admitting and pruning never stops.
     */
    private Long suspect(String suspect, long now) {
        synchronized (suspects) {
            Long first = suspects.get(suspect);
            if (first != null) return first;
            if (suspects.size() >= suspectBound) {
                suspects.values().removeIf(at -> now - at >= 2 * PRUNE_GRACE_MS);
                if (suspects.size() >= suspectBound) suspects.remove(suspects.keySet().iterator().next());
            }
            suspects.put(suspect, now);
            return null;
        }
    }

    private void cleared(String suspect) {
        synchronized (suspects) {
            if (!suspects.isEmpty()) suspects.remove(suspect);
        }
    }

    /** How many suspects one index remembers (tests). */
    MemorySessionIndex suspectBound(int bound) {
        synchronized (suspects) {
            this.suspectBound = bound;
        }
        return this;
    }

    /** How many suspects are remembered now (tests). */
    int suspects() {
        synchronized (suspects) {
            return suspects.size();
        }
    }

    /**
     * The entry if it opens and has not ended. One that ended is deleted; one
     * that did not open is deleted by {@link #open}; one sealed under a key
     * this process lacks is kept. All three are null here.
     */
    private Entry live(String slot, String held, long now) {
        return alive(slot, held, open(SESSIONS, slot, held), now);
    }

    /** {@link #live} of an entry already opened. */
    private Entry alive(String slot, String held, Entry entry, long now) {
        if (entry == null || entry == UNREADABLE) return null;
        boolean ended = (entry.session.expiresAt != null && entry.session.expiresAt.toEpochMilli() <= now)
            || (absoluteMs > 0 && (entry.createdAt < 0 || now - entry.createdAt >= absoluteMs))
            || (idleMs > 0 && now - entry.lastUsedAt >= idleMs);
        if (!ended) return entry;
        if (store.compareAndSet(SESSIONS, slot, held, null)) unindex(entry.session, slot, null);
        return null;
    }

    /**
     * At the bound, evicts the store's oldest session slots ({@link
     * CacheStore#oldest}), opening only the entry evicted. A store that keeps
     * no order returns null and bounds itself.
     */
    private void makeRoom() {
        for (int tries = 0; tries < 64 && store.size(SESSIONS) >= max; tries++) {
            String oldest = store.oldest(SESSIONS);
            if (oldest == null) return;
            String held = store.get(SESSIONS, oldest);
            if (held == null) continue;
            Entry entry = open(SESSIONS, oldest, held);
            if (store.compareAndSet(SESSIONS, oldest, held, null) && entry != null && entry != UNREADABLE) {
                unindex(entry.session, oldest, null);
            }
        }
    }

    private void index(String namespace, String value, String sessionSlot) {
        if (value == null || value.isEmpty()) return;
        String listSlot = slot(namespace, value);
        while (true) {
            String held = store.get(namespace, listSlot);
            List<String> slots = list(namespace, listSlot, held);
            if (slots == null) {
                // Sealed under a key this process lacks: rewriting the list
                // would drop the sessions it names. Give every process the
                // new key before any process makes it current.
                throw new SamlError("session", "the session index is sealed under a key this process does not hold");
            }
            if (slots.contains(sessionSlot)) return;
            slots.add(sessionSlot);
            if (store.compareAndSet(namespace, listSlot, held, write(namespace, listSlot, Json.stringify(slots)))) return;
        }
    }

    private void unlist(String namespace, String value, String sessionSlot) {
        if (value == null || value.isEmpty()) return;
        String listSlot = slot(namespace, value);
        while (true) {
            String held = store.get(namespace, listSlot);
            if (held == null) return;
            List<String> slots = list(namespace, listSlot, held);
            if (slots == null) return;
            if (!slots.remove(sessionSlot) && !slots.isEmpty()) return;
            String next = slots.isEmpty() ? null : write(namespace, listSlot, Json.stringify(slots));
            if (store.compareAndSet(namespace, listSlot, held, next)) return;
        }
    }

    /** Takes a removed session out of each list it was in, except where {@code kept} still belongs. */
    private void unindex(Tracked gone, String slot, Tracked kept) {
        if (kept == null || !Objects.equals(gone.person, kept.person)) unlist(BY_PERSON, gone.person, slot);
        if (kept == null || !Objects.equals(gone.email, kept.email)) unlist(BY_EMAIL, gone.email, slot);
        if (kept == null || !Objects.equals(gone.idpSession, kept.idpSession)) unlist(BY_IDP, gone.idpSession, slot);
    }

    private String slot(String namespace, String id) {
        return CacheSeal.slot(keys, namespace, id);
    }

    /**
     * A session entry: its sign-in marker, readable without the key, then the
     * value sealed with the marker bound into it. The marker is set once, at
     * sign-in, and kept by every later write of the same sign-in.
     */
    private String writeSession(String slot, String marker, String json) {
        return marker + "." + write(SESSIONS, slot + "." + marker, json);
    }

    /** A session entry as this index writes it (tests). */
    static String sealedSession(CacheKeyProvider keys, String slot, String json) {
        String marker = newMarker();
        if (keys == null) return marker + "." + json;
        return marker + "." + CacheSeal.seal(keys, SESSIONS, slot + "." + marker, json.getBytes(StandardCharsets.UTF_8));
    }

    private static final java.security.SecureRandom MARKERS = new java.security.SecureRandom();
    private static final java.util.regex.Pattern MARKER = java.util.regex.Pattern.compile("[A-Za-z0-9_-]{22}");

    private static String newMarker() {
        byte[] bytes = new byte[16];
        MARKERS.nextBytes(bytes);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** The sign-in marker of a session entry, or null when it carries none. */
    static String marker(String held) {
        if (held == null) return null;
        int dot = held.indexOf('.');
        if (dot != 22) return null;
        String marker = held.substring(0, dot);
        return MARKER.matcher(marker).matches() ? marker : null;
    }

    private String write(String namespace, String slot, String json) {
        if (keys == null) return json;
        byte[] plain = json.getBytes(StandardCharsets.UTF_8);
        try {
            return CacheSeal.seal(keys, namespace, slot, plain);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** An entry's plaintext, or null when it did not open; {@link #NO_KEY} when this process lacks its key. */
    private record Plain(String json, boolean noKey) {}

    private static final Plain NO_KEY = new Plain(null, true);
    private static final Plain NOT_OPENED = new Plain(null, false);

    private Plain read(String namespace, String slot, String held) {
        if (held == null) return NOT_OPENED;
        if (SESSIONS.equals(namespace)) {
            // A session entry is <marker>.<value>; the marker is bound into
            // the seal, so it cannot be moved onto another entry.
            String marker = marker(held);
            if (marker == null) return NOT_OPENED;
            held = held.substring(marker.length() + 1);
            slot = slot + "." + marker;
        }
        if (keys == null) return new Plain(held, false);
        CacheSeal.Opened opened = CacheSeal.open(keys, namespace, slot, held);
        if (opened.status() == CacheSeal.Opened.Status.NO_KEY) return NO_KEY;
        if (opened.status() != CacheSeal.Opened.Status.OPENED) return NOT_OPENED;
        byte[] plain = opened.plaintext();
        try {
            return new Plain(new String(plain, StandardCharsets.UTF_8), false);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /**
     * The entry; {@link #UNREADABLE} (kept) when this process lacks its key;
     * null, after deleting it, when it does not open or parse.
     */
    private Entry open(String namespace, String slot, String held) {
        Plain plain = read(namespace, slot, held);
        if (plain.noKey()) return UNREADABLE;
        Entry entry = plain.json() == null ? null : Entry.parse(plain.json());
        if (entry == null) store.compareAndSet(namespace, slot, held, null);
        return entry;
    }

    /** The slots a list holds; null (kept) when this process lacks its key; empty, after deleting it, when it does not open. */
    private List<String> list(String namespace, String slot, String held) {
        List<String> out = new ArrayList<>();
        if (held == null) return out;
        Plain plain = read(namespace, slot, held);
        if (plain.noKey()) return null;
        String json = plain.json();
        Object parsed = null;
        if (json != null && json.startsWith("[")) {
            try {
                parsed = Json.parse(json);
            } catch (IllegalArgumentException err) {
                // Not a list this index wrote: dropped below, like one that does not open.
                Caught.warn(err);
            }
        }
        if (!(parsed instanceof List<?> items)) {
            store.compareAndSet(namespace, slot, held, null);
            return out;
        }
        for (Object item : items) if (item instanceof String text) out.add(text);
        return out;
    }

    @Override
    public String toString() {
        return "MemorySessionIndex[max=" + max + ", sessions=" + store.size(SESSIONS) + ", sealed=" + (keys != null) + ", entries=<redacted>]";
    }

    public static Tracked trackedFrom(String localId, SamlLogin login, String subjectAttribute, Instant expiresAt) {
        String attribute = subjectAttribute == null || subjectAttribute.isEmpty() ? DEFAULT_SUBJECT_ATTRIBUTE : subjectAttribute;
        String person = first(login, attribute);
        String email = null;
        for (String name : MAIL_ATTRIBUTES) {
            String value = first(login, name);
            if (value != null) {
                email = value;
                break;
            }
        }
        if (email == null && EMAIL_NAMEID.equals(login.nameIdFormat)) email = login.nameId;
        return new Tracked(localId, person, email, login.sessionIndex, expiresAt != null ? expiresAt : login.sessionNotOnOrAfter);
    }

    private static String first(SamlLogin login, String name) {
        if (login.attributes == null) return null;
        List<String> values = login.attributes.get(name);
        return values == null || values.isEmpty() ? null : values.get(0);
    }

    /** One tracked session. {@link #toString()} names none of its identifiers. */
    public record Tracked(String localId, String person, String email, String idpSession, Instant expiresAt) {
        Tracked withEmail(String lowered) {
            return new Tracked(localId, person, lowered, idpSession, expiresAt);
        }

        @Override
        public String toString() {
            return "Tracked[localId=<redacted>, person=<redacted>, email=<redacted>, idpSession=<redacted>, expiresAt=" + expiresAt + "]";
        }
    }

    /** An entry sealed under a key this process does not hold: kept, and treated as absent. */
    private static final Entry UNREADABLE = new Entry(null, 0, 0);

    /**
     * The creation time of an entry that does not record one. Under an
     * absolute lifetime such an entry has ended; without one, a removal
     * bounded by creation time counts it as covered.
     */
    private static final long UNKNOWN = -1;

    /** What a session entry's plaintext holds. */
    private record Entry(Tracked session, long createdAt, long lastUsedAt) {
        String json() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("localId", session.localId);
            if (session.person != null) out.put("person", session.person);
            if (session.email != null) out.put("email", session.email);
            if (session.idpSession != null) out.put("idpSession", session.idpSession);
            if (session.expiresAt != null) out.put("expiresAt", session.expiresAt.toEpochMilli());
            if (createdAt >= 0) out.put("createdAt", createdAt);
            out.put("lastUsedAt", lastUsedAt);
            return Json.stringify(out);
        }

        static Entry parse(String json) {
            try {
                if (!(Json.parse(json) instanceof Map<?, ?> map) || !(map.get("localId") instanceof String localId)
                        || !(map.get("lastUsedAt") instanceof Number used)) {
                    return null;
                }
                Instant expires = map.get("expiresAt") instanceof Number at ? Instant.ofEpochMilli(at.longValue()) : null;
                return new Entry(new Tracked(localId, text(map.get("person")), text(map.get("email")), text(map.get("idpSession")), expires),
                    map.get("createdAt") instanceof Number created ? created.longValue() : UNKNOWN, used.longValue());
            } catch (IllegalArgumentException err) {
                // Not an entry this index wrote: the caller deletes it.
                Caught.warn(err);
                return null;
            }
        }

        private static String text(Object value) {
            return value instanceof String text ? text : null;
        }

        @Override
        public String toString() {
            return "Entry[session=<redacted>, createdAt=" + createdAt + ", lastUsedAt=" + lastUsedAt + "]";
        }
    }
}
