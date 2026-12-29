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
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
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
 * CacheKeyProvider}: by default a {@link MemoryCacheStore} and a random key
 * made when this index is built and held only in its memory. An
 * application's shared store is used with the provider it gives; without
 * one its entries are plaintext JSON, slots are SHA-256, and one warning is
 * logged. An entry that does not open is deleted and treated as absent.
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
    private volatile long idleMs = Config.TokenCache.DEFAULT_IDLE_TIMEOUT_SEC * 1000;
    private volatile long absoluteMs = Config.TokenCache.DEFAULT_ABSOLUTE_LIFETIME_SEC * 1000;

    /** An in-memory index of at most 100,000 sessions, sealed under a random per-process key. */
    public MemorySessionIndex() { this(100_000); }

    /**
     * An in-memory index sealed under a random per-process key.
     *
     * @param max the bound checked at insert
     */
    public MemorySessionIndex(int max) { this(new MemoryCacheStore(), CacheKeyProvider.random(), max); }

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
        if (keys == null && store instanceof MemoryCacheStore) keys = CacheKeyProvider.random();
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
        long now = Instant.now().toEpochMilli();
        Entry next = new Entry(lowered, now, now);
        Entry replaced;
        while (true) {
            String held = store.get(SESSIONS, slot);
            replaced = held == null ? null : open(SESSIONS, slot, held);
            if (held == null && store.size(SESSIONS) >= max) makeRoom(now);
            if (store.compareAndSet(SESSIONS, slot, held, write(SESSIONS, slot, next.json()))) break;
        }
        if (replaced != null) unindex(replaced.session, slot, lowered);
        index(BY_PERSON, lowered.person, slot);
        index(BY_EMAIL, lowered.email, slot);
        index(BY_IDP, lowered.idpSession, slot);
    }

    public void remove(String localId) {
        take(localId);
    }

    /** Removes {@code localId} and returns it, even when it has already expired. */
    public Tracked take(String localId) {
        if (localId == null) return null;
        String slot = slot(SESSIONS, localId);
        while (true) {
            String held = store.get(SESSIONS, slot);
            if (held == null) return null;
            Entry entry = open(SESSIONS, slot, held);
            if (store.compareAndSet(SESSIONS, slot, held, null)) {
                if (entry == null) return null;
                unindex(entry.session, slot, null);
                return entry.session;
            }
        }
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
        long now = Instant.now().toEpochMilli();
        Entry entry = live(slot, held, now);
        if (entry == null) return false;
        if (now - entry.lastUsedAt >= TOUCH_MS) {
            // Lost to a concurrent writer: that write is at least as recent.
            store.compareAndSet(SESSIONS, slot, held, write(SESSIONS, slot, new Entry(entry.session, entry.createdAt, now).json()));
        }
        return true;
    }

    public List<String> byPerson(String person) {
        return person == null ? List.of() : find(BY_PERSON, person, found -> person.equals(found.person));
    }

    public List<String> byEmail(String email) {
        if (email == null) return List.of();
        String wanted = email.toLowerCase();
        return find(BY_EMAIL, wanted, found -> wanted.equals(found.email));
    }

    public List<String> byIdpSession(String idpSession) {
        return idpSession == null ? List.of() : find(BY_IDP, idpSession, found -> idpSession.equals(found.idpSession));
    }

    private List<String> find(String namespace, String value, java.util.function.Predicate<Tracked> match) {
        String listSlot = slot(namespace, value);
        long now = Instant.now().toEpochMilli();
        List<String> out = new ArrayList<>();
        List<String> stale = new ArrayList<>();
        for (String slot : list(namespace, listSlot, store.get(namespace, listSlot))) {
            String held = store.get(SESSIONS, slot);
            Entry entry = held == null ? null : live(slot, held, now);
            if (entry != null && match.test(entry.session)) out.add(entry.session.localId);
            else if (entry == null) stale.add(slot);
        }
        for (String slot : stale) unlist(namespace, value, slot);
        return out;
    }

    /** The entry if it opens and has not ended; otherwise it is deleted and this is null. */
    private Entry live(String slot, String held, long now) {
        Entry entry = open(SESSIONS, slot, held);
        boolean ended = entry == null
            || (entry.session.expiresAt != null && entry.session.expiresAt.toEpochMilli() <= now)
            || (absoluteMs > 0 && now - entry.createdAt >= absoluteMs)
            || (idleMs > 0 && now - entry.lastUsedAt >= idleMs);
        if (!ended) return entry;
        if (store.compareAndSet(SESSIONS, slot, held, null) && entry != null) unindex(entry.session, slot, null);
        return null;
    }

    private void makeRoom(long now) {
        List<Entry> alive = new ArrayList<>();
        for (String slot : store.slots(SESSIONS)) {
            String held = store.get(SESSIONS, slot);
            Entry entry = held == null ? null : live(slot, held, now);
            if (entry != null) alive.add(entry);
        }
        alive.sort(Comparator.comparingLong(entry -> entry.createdAt));
        for (Entry oldest : alive) {
            if (store.size(SESSIONS) < max) break;
            take(oldest.session.localId);
        }
    }

    private void index(String namespace, String value, String sessionSlot) {
        if (value == null || value.isEmpty()) return;
        String listSlot = slot(namespace, value);
        while (true) {
            String held = store.get(namespace, listSlot);
            List<String> slots = list(namespace, listSlot, held);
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

    private String write(String namespace, String slot, String json) {
        if (keys == null) return json;
        byte[] plain = json.getBytes(StandardCharsets.UTF_8);
        try {
            return CacheSeal.seal(keys, namespace, slot, plain);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private String read(String namespace, String slot, String held) {
        if (held == null) return null;
        if (keys == null) return held;
        byte[] plain = CacheSeal.open(keys, namespace, slot, held);
        if (plain == null) return null;
        try {
            return new String(plain, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private Entry open(String namespace, String slot, String held) {
        String json = read(namespace, slot, held);
        Entry entry = json == null ? null : Entry.parse(json);
        if (entry == null) store.compareAndSet(namespace, slot, held, null);
        return entry;
    }

    private List<String> list(String namespace, String slot, String held) {
        List<String> out = new ArrayList<>();
        if (held == null) return out;
        String json = read(namespace, slot, held);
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

    /** What a session entry's plaintext holds. */
    private record Entry(Tracked session, long createdAt, long lastUsedAt) {
        String json() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("localId", session.localId);
            if (session.person != null) out.put("person", session.person);
            if (session.email != null) out.put("email", session.email);
            if (session.idpSession != null) out.put("idpSession", session.idpSession);
            if (session.expiresAt != null) out.put("expiresAt", session.expiresAt.toEpochMilli());
            out.put("createdAt", createdAt);
            out.put("lastUsedAt", lastUsedAt);
            return Json.stringify(out);
        }

        static Entry parse(String json) {
            try {
                if (!(Json.parse(json) instanceof Map<?, ?> map) || !(map.get("localId") instanceof String localId)
                        || !(map.get("createdAt") instanceof Number created) || !(map.get("lastUsedAt") instanceof Number used)) {
                    return null;
                }
                Instant expires = map.get("expiresAt") instanceof Number at ? Instant.ofEpochMilli(at.longValue()) : null;
                return new Entry(new Tracked(localId, text(map.get("person")), text(map.get("email")), text(map.get("idpSession")), expires),
                    created.longValue(), used.longValue());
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
