/**
 * SilentChat - IndexedDB Storage Service
 * v3: at-rest encryption, peer history and outgoing message indexes
 */

import { hiddenMessageKey, signatureKey } from './messages.js';
import { identity } from './silent.js';
import { encryptAtRest, decryptAtRest } from './crypto.js';

const DB_NAME = 'SilentChatDB';
const DB_VERSION = 3;
const PEER_KEY_PINS_KEY = 'peerKeyPins';

class StorageService {
    constructor() {
        this.db = null;
        this.initPromise = null;
    }

    _resetConnection() {
        const old = this.db;
        this.db = null;
        this.initPromise = null;
        if (old) {
            try {
                old.onclose = null;
                old.onversionchange = null;
                old.close();
            } catch {
                // Ignore already-closed handles
            }
        }
    }

    static _isClosingError(err) {
        if (!err) return false;
        if (err.name === 'InvalidStateError') return true;
        const msg = String(err.message || '');
        return /database connection is closing|connection.*clos/i.test(msg);
    }

    async init() {
        // This document is discarded after logout. Pending saves and uploads
        // must never reopen the database in the meantime.
        if (this.signingOut) throw new DOMException('Signed out', 'AbortError');
        if (this.db) return this.db;
        if (this.initPromise) return this.initPromise;

        this.initPromise = new Promise((resolve, reject) => {
            const request = indexedDB.open(DB_NAME, DB_VERSION);

            request.onerror = e => {
                this.initPromise = null;
                reject(e.target.error);
            };

            request.onblocked = () => {
                console.warn('[Storage] IndexedDB open blocked by another connection');
            };

            request.onupgradeneeded = e => {
                const db = e.target.result;

                if (!db.objectStoreNames.contains('config')) {
                    db.createObjectStore('config', { keyPath: 'key' });
                }

                if (!db.objectStoreNames.contains('messages')) {
                    const store = db.createObjectStore('messages', { keyPath: 'id', autoIncrement: true });
                    store.createIndex('peer', 'peer', { unique: false });
                    store.createIndex('timestamp', 'timestamp', { unique: false });
                    store.createIndex('peer_timestamp', ['peer', 'timestamp'], { unique: false });
                    store.createIndex('msgId', 'msgId', { unique: false });
                } else if (e.oldVersion < 2) {
                    const store = e.target.transaction.objectStore('messages');
                    if (!store.indexNames.contains('peer_timestamp')) {
                        store.createIndex('peer_timestamp', ['peer', 'timestamp'], { unique: false });
                    }
                    if (!store.indexNames.contains('msgId')) {
                        store.createIndex('msgId', 'msgId', { unique: false });
                    }
                }
                if (e.oldVersion < 3) {
                    const store = e.target.transaction.objectStore('messages');
                    store.createIndex('peer_client', ['peer', 'clientMsgId']);
                    // A v2 socket may have moved this cursor past missing messages.
                    // Replay once on upgrade, reusing stored signatures and IDs.
                    e.target.transaction.objectStore('config').delete('lastMessageId');
                }
            };

            request.onsuccess = e => {
                const database = e.target.result;
                database.onclose = () => {
                    console.warn('[Storage] IndexedDB connection closed unexpectedly; will reopen on next transaction');
                    if (this.db === database) {
                        this.db = null;
                        this.initPromise = null;
                    }
                };
                database.onversionchange = event => {
                    // deleteDatabase notifies every other tab before the wipe.
                    // A fresh open from the reloaded tab queues behind deletion.
                    if (event.newVersion === null) {
                        this.signingOut = true;
                        database.close();
                        window.location.reload();
                        return;
                    }
                    console.warn('[Storage] IndexedDB versionchange received; closing stale connection');
                    if (this.db === database) {
                        this.db = null;
                        this.initPromise = null;
                    }
                    try {
                        database.close();
                    } catch {
                        // Ignore close errors
                    }
                };
                this.db = database;
                this.initPromise = null;
                resolve(database);
            };
        });

        return this.initPromise;
    }

    async setConfig(key, value) {
        return this.runTransaction('config', 'readwrite', store => store.put({ key, value }));
    }

    async getConfig(key) {
        const result = await this.runTransaction('config', 'readonly', store => store.get(key));
        return result ? result.value : null;
    }

    async getSalt(alias = null) {
        if (alias) {
            const scoped = await this.getConfig(`atRestSalt_${alias}`);
            if (scoped) return scoped;
        }
        return this.getConfig('atRestSalt');
    }

    async addMessage(msg, atRestKey) {
        const { peer, timestamp, msgId = null, orderId, id: _id, file: _file, ...body } = msg;
        // Only our own authenticated self-copy can identify a local send.
        const clientMsgId = msg.sender === 'Me' ? msg.clientMsgId : null;
        const isFailed = body.status === 'failed';
        const stored = atRestKey
            ? {
                peer,
                timestamp,
                orderId,
                msgId,
                clientMsgId,
                ...(isFailed ? { failed: true } : {}),
                encrypted: await encryptAtRest(atRestKey, body),
            }
            : {
                peer,
                timestamp,
                orderId,
                msgId,
                clientMsgId,
                ...body,
                ...(isFailed ? { failed: true } : {}),
            };

        // A single readwrite transaction serializes concurrent poll/socket delivery,
        // including deliveries in different tabs. Resolve only after commit.
        return this.withTransaction('messages', 'readwrite', (tx, resolve, reject) => {
            const store = tx.objectStore('messages');
            let inserted = false;
            const insert = () => {
                store.add(stored);
                inserted = true;
            };
            const checkClient = () => {
                if (!clientMsgId) return insert();
                const req = store.index('peer_client').get([peer, clientMsgId]);
                req.onsuccess = () => {
                    const existing = req.result;
                    if (existing === undefined) {
                        insert();
                    } else if (existing.failed) {
                        // Replace a persisted failed attempt on retry or self-sync confirmation.
                        store.put({ ...stored, id: existing.id });
                        inserted = !isFailed;
                    }
                };
            };
            tx.oncomplete = () => resolve(inserted);
            tx.onabort = () => reject(tx.error || new Error('Message write aborted'));
            if (msgId == null) return checkClient();
            const req = store.index('msgId').getKey(msgId);
            req.onsuccess = () => {
                if (req.result === undefined) checkClient();
            };
        });
    }

    async getMessagesByPeer(peer, atRestKey, { limit = 100, before = Date.now() + 1e12, hidden } = {}) {
        await this.init();

        // Collect records inside IDB transaction (no async inside cursor)
        const records = await this.withTransaction('messages', 'readonly', (tx, resolve, reject) => {
            const store = tx.objectStore('messages');
            const index = store.index('peer_timestamp');
            const boundary = typeof before === 'object' ? before : null;
            const range = IDBKeyRange.bound([peer, 0], [peer, boundary?.timestamp ?? before], false, !boundary);
            const results = [];

            const req = index.openCursor(range, 'prev');
            req.onsuccess = e => {
                const cursor = e.target.result;
                if (!cursor || results.length >= limit) {
                    resolve(results.reverse()); // chronological order for display
                    return;
                }
                // Equal timestamps are ordered by IndexedDB primary key.
                if (!boundary || cursor.key[1] !== boundary.timestamp || cursor.primaryKey < boundary.id) {
                    if (!hidden?.has(hiddenMessageKey(cursor.value))) results.push(cursor.value);
                }
                cursor.continue();
            };
            req.onerror = () => reject(req.error);
            tx.onabort = () => reject(tx.error || req.error || new Error('IndexedDB transaction aborted'));
        });

        return decryptStoredMessages(records, atRestKey);
    }

    async getAllMessages() {
        return this.runTransaction('messages', 'readonly', store => store.getAll());
    }

    async migrateToEncrypted(atRestKey) {
        await this.init();
        const records = await this.getAllMessages();
        const plaintext = records.filter(r => !r.encrypted);
        if (plaintext.length > 0) {
            console.log(`[Storage] Migrating ${plaintext.length} messages to encrypted storage`);
            for (const record of plaintext) {
                const { id, peer, timestamp, msgId, orderId, clientMsgId, failed, ...rest } = record;
                const encrypted = await encryptAtRest(atRestKey, rest);
                await this.runTransaction('messages', 'readwrite', store =>
                    store.put({
                        id,
                        peer,
                        timestamp,
                        orderId,
                        msgId: msgId || null,
                        clientMsgId: clientMsgId || null,
                        ...(failed ? { failed: true } : {}),
                        encrypted,
                    })
                );
            }
        }
        // Also encrypt any pre-existing plaintext sensitive config entries
        for (const cfgKey of [PEER_KEY_PINS_KEY, 'token', 'seenSignatures']) {
            const val = await this.getConfig(cfgKey);
            if (val !== null && val !== undefined && !val.encrypted) {
                const encrypted = await encryptAtRest(atRestKey, val);
                await this.setConfig(cfgKey, { encrypted });
            }
        }
        console.log('[Storage] Migration complete');
    }

    async clearSession() {
        this.signingOut = true;
        this._resetConnection();
        // Delete all aliases, including legacy keys, salts, pins and messages.
        // IndexedDB waits for transactions already in progress before deleting.
        return new Promise((resolve, reject) => {
            const request = indexedDB.deleteDatabase(DB_NAME);
            request.onsuccess = () => resolve();
            request.onerror = () => reject(request.error);
            request.onblocked = () => {
                window.alert('Close any other SilentChat tabs to finish deleting local data.');
            };
        });
    }

    async withTransaction(storeName, mode, executor) {
        for (let attempt = 0; attempt < 2; attempt++) {
            const database = await this.init();
            try {
                return await new Promise((resolve, reject) => {
                    let tx;
                    try {
                        tx = database.transaction(storeName, mode);
                    } catch (err) {
                        reject(err);
                        return;
                    }
                    executor(tx, resolve, reject);
                });
            } catch (err) {
                if (attempt === 0 && StorageService._isClosingError(err)) {
                    console.warn('[Storage] Reopening IndexedDB after closing-connection error:', err?.message || err);
                    this._resetConnection();
                    continue;
                }
                throw err;
            }
        }
    }

    runTransaction(storeName, mode, op) {
        return this.withTransaction(storeName, mode, (tx, resolve, reject) => {
            const store = tx.objectStore(storeName);
            const request = op(store);
            let result;
            let hasResult = false;
            request.onsuccess = () => {
                result = request.result;
                hasResult = true;
                if (mode === 'readonly') {
                    resolve(result);
                }
            };
            request.onerror = () => reject(request.error);
            tx.oncomplete = () => resolve(hasResult ? result : undefined);
            tx.onerror = () => reject(tx.error || request.error);
            tx.onabort = () => reject(tx.error || request.error || new Error('IndexedDB transaction aborted'));
        });
    }
}

export const db = new StorageService();

export async function decryptStoredMessages(records, atRestKey) {
    if (!atRestKey) return records;

    const decrypted = await Promise.all(records.map(async record => {
        if (!record.encrypted) return record; // legacy unencrypted
        try {
            const data = await decryptAtRest(atRestKey, record.encrypted);
            // Migrated plaintext rows may only have the client ID in the index.
            return {
                ...data, clientMsgId: data.clientMsgId ?? record.clientMsgId,
                peer: record.peer, timestamp: record.timestamp, msgId: record.msgId,
                orderId: record.orderId, id: record.id
            };
        } catch {
            console.error('[Storage] Failed to decrypt message id:', record.id);
            return null;
        }
    }));

    return decrypted.filter(Boolean);
}

export async function loadPeerMessages(peer, atRestKey, { limit = 100, before, hidden } = {}) {
    let visible = [];
    while (visible.length < limit) {
        const remaining = limit - visible.length;
        const records = await db.getMessagesByPeer(peer, null, { limit: remaining, before, hidden });
        const page = await decryptStoredMessages(records, atRestKey);
        // Older encrypted records only expose the client ID after decryption.
        // Keep paging so a run of hidden messages never cuts off older history.
        visible = page.filter(msg => !hidden?.has(hiddenMessageKey(msg))).concat(visible);
        if (records.length < remaining) break;
        before = { timestamp: records[0].timestamp, id: records[0].id };
    }
    return visible;
}

async function loadPeerPreview(peer, atRestKey, hidden) {
    const options = { limit: 1, hidden };
    let [latest] = await db.getMessagesByPeer(peer, null, options);
    if (!latest?.encrypted) return latest;

    // Only legacy rows can have a hidden client ID missing from the index.
    if (hidden.size && latest.clientMsgId === undefined) {
        [latest] = await loadPeerMessages(peer, atRestKey, options);
        if (!latest) return;
    }
    const { id, timestamp, msgId, clientMsgId } = latest;
    return { peer, id, timestamp, msgId, clientMsgId, encrypted: true, text: '[encrypted]' };
}

function peerPinsConfigKey(alias) {
    return alias ? `${PEER_KEY_PINS_KEY}_${alias}` : PEER_KEY_PINS_KEY;
}

async function readPeerKeyPins(atRestKey, alias = null) {
    const scoped = await db.getConfig(peerPinsConfigKey(alias));
    // Legacy unscoped records may belong to a prior identity. An unreadable
    // record still needs explicit recovery, never a silent first-use reset.
    const stored = scoped ?? (alias ? await db.getConfig(PEER_KEY_PINS_KEY) : null);
    if (!stored) return {};

    if (!stored.encrypted) return stored;
    if (!atRestKey) throw new Error('Unlock peer key pins before messaging');
    try {
        return await decryptAtRest(atRestKey, stored.encrypted);
    } catch (cause) {
        const error = new Error('Cannot unlock saved contact fingerprints on this device.', { cause });
        error.code = 'PIN_STORE_LOCKED';
        throw error;
    }
}

async function writePeerKeyPins(pins, atRestKey, alias = null) {
    const key = peerPinsConfigKey(alias);
    if (atRestKey) {
        const encrypted = await encryptAtRest(atRestKey, pins);
        await db.setConfig(key, { encrypted });
        return;
    }
    await db.setConfig(key, pins);
}

// Only after explicit confirmation. Never reset a readable pin set (including
// a real fingerprint mismatch), or one belonging to a newer session.
export async function resetUnreadablePins(alias, atRestKey, keyPair) {
    await navigator.locks.request(`silentchat-peer-key-pins-${alias}`, async () => {
        const identity = await db.getConfig(`keys_${alias}`);
        const saved = await decryptAtRest(atRestKey, identity.encrypted);
        if (saved.alias !== alias || saved.secret !== keyPair.secret) throw new Error('Identity changed');
        try {
            await readPeerKeyPins(atRestKey, alias);
        } catch (error) {
            if (error.code !== 'PIN_STORE_LOCKED') throw error;
            await writePeerKeyPins({}, atRestKey, alias);
        }
    });
}

export async function getPinnedPeerKeyFingerprint(peer, atRestKey, alias = null) {
    const pins = await readPeerKeyPins(atRestKey, alias);
    return pins?.[peer]?.fingerprint || null;
}

export async function pinPeerKeyFingerprint(peer, fingerprint, atRestKey, alias = null) {
    if (!peer || !fingerprint) return;
    const lockName = alias ? `silentchat-peer-key-pins-${alias}` : 'silentchat-peer-key-pins';
    await navigator.locks.request(lockName, async () => {
        const pins = await readPeerKeyPins(atRestKey, alias);
        if (Object.hasOwn(pins, peer)) {
            if (pins[peer].fingerprint !== fingerprint) {
                const error = new Error(`Security warning: @${peer}'s public key changed. Messages were blocked.`);
                error.code = 'KEY_PIN_MISMATCH';
                error.peer = peer;
                error.expected = pins[peer].fingerprint;
                error.received = fingerprint;
                throw error;
            }
            return;
        }
        await writePeerKeyPins({ ...pins, [peer]: { fingerprint, pinnedAt: Date.now() } }, atRestKey, alias);
    });
}

// ========================================
// Identity Keys (libsilent v2)
// ========================================

export async function saveKeys(alias, keyPair, atRestKey, salt) {
    if (!keyPair || !alias) return;
    if (!atRestKey) {
        throw new Error('Refusing to persist identity keys without at-rest encryption');
    }
    if (!keyPair.secret || !keyPair.secret.startsWith('sc2:')) {
        throw new Error('Unsupported identity key format');
    }

    const encrypted = await encryptAtRest(atRestKey, { alias, secret: keyPair.secret });
    await db.withTransaction('config', 'readwrite', (tx, resolve, reject) => {
        const store = tx.objectStore('config');
        store.put({ key: `keys_${alias}`, value: { encrypted } });
        store.put({ key: `atRestSalt_${alias}`, value: salt });
        store.put({ key: 'alias', value: alias });
        tx.oncomplete = () => resolve();
        tx.onabort = () => reject(tx.error);
    });
    console.log('[Storage] Saved encrypted keys for:', alias);
}

export async function loadKeys(alias, atRestKey) {
    let stored = await db.getConfig(`keys_${alias}`);

    // Migration from old per-alias unkeyed format
    if (!stored) {
        const oldKeys = await db.getConfig('keys');
        if (oldKeys && (oldKeys.alias === alias || oldKeys.encrypted)) {
            stored = oldKeys;
            await db.setConfig(`keys_${alias}`, stored);
            console.log('[Storage] Migrated keys to per-alias format');
        }
    }

    if (!stored) return null;

    try {
        let keys;
        if (atRestKey && stored.encrypted) {
            keys = await decryptAtRest(atRestKey, stored.encrypted);
        } else if (!stored.encrypted) {
            keys = stored; // legacy unencrypted
        } else {
            throw new Error('KEYS_ENCRYPTED');
        }

        if (!keys?.secret || !keys.secret.startsWith('sc2:')) {
            const legacyErr = new Error('Unsupported legacy identity. Clear site data to register a new post-quantum identity.');
            legacyErr.code = 'UNSUPPORTED_IDENTITY';
            throw legacyErr;
        }

        const keyPair = await identity(keys.secret);
        return { keyPair, publicKeyPem: keyPair.public };
    } catch (error) {
        if (error.message === 'KEYS_ENCRYPTED' || error.message === 'WRONG_PASSPHRASE' || error.code === 'UNSUPPORTED_IDENTITY') {
            throw error;
        }
        if (error.name === 'OperationError') throw new Error('WRONG_PASSPHRASE', { cause: error });
        throw new Error('Could not read the stored identity', { cause: error });
    }
}

// ========================================
// State Persistence
// ========================================

async function encryptConfig(key, value, atRestKey) {
    if (atRestKey) {
        const encrypted = await encryptAtRest(atRestKey, value);
        await db.setConfig(key, { encrypted });
    } else {
        await db.setConfig(key, value);
    }
}

async function decryptConfig(key, atRestKey, fallback = null) {
    const stored = await db.getConfig(key);
    if (stored === null || stored === undefined) return fallback;
    if (atRestKey && stored?.encrypted) {
        return decryptAtRest(atRestKey, stored.encrypted);
    }
    return stored; // legacy plaintext
}

// Keep suppression local and independent of the sync cursor and session
// snapshots. Serialize changes across tabs and commit before hiding the row.
export async function hideLocalMessage(alias, atRestKey, key) {
    if (!alias || !atRestKey) throw new Error('Unlock before hiding messages');
    const configKey = `hiddenMessages_${alias}`;
    await navigator.locks.request(configKey, async () => {
        const hidden = new Set(await decryptConfig(configKey, atRestKey, []));
        hidden.add(key);
        await encryptConfig(configKey, [...hidden], atRestKey);
    });
}

// Correct old arrival/device times before the timestamp index is paged. Leave
// unmatched local rows and failed drafts alone. This never decrypts file bodies.
async function repairMessageTimes(records, token, lookup) {
    const legacy = records.filter(row => row.orderId === undefined && !row.failed && (row.msgId || row.clientMsgId));
    if (!legacy.length) return;
    const signal = AbortSignal.timeout(3000);
    for (let i = 0; i < legacy.length; i += 250) {
        const batch = legacy.slice(i, i + 250);
        const times = await lookup(batch, token, signal);
        const received = new Map();
        const sent = new Map();
        for (const time of times) {
            if (time.clientMsgId) sent.set(JSON.stringify([time.peer, time.clientMsgId]), time);
            else received.set(time.id, time);
        }
        await db.withTransaction('messages', 'readwrite', (tx, resolve, reject) => {
            const store = tx.objectStore('messages');
            tx.oncomplete = () => resolve();
            tx.onabort = () => reject(tx.error);
            for (const row of batch) {
                const time = sent.get(JSON.stringify([row.peer, row.clientMsgId])) ?? received.get(row.msgId);
                const timestamp = Date.parse(time?.serverTimestamp);
                const matched = Number.isFinite(timestamp) && (time.peer === row.peer || time.type === 'SELF_SYNC');
                const req = store.get(row.id);
                req.onsuccess = () => {
                    const current = req.result;
                    if (!current || current.orderId !== undefined || current.failed) return;
                    // null records that a legacy row has no matching receipt.
                    current.orderId = matched ? time.id : null;
                    if (matched) current.timestamp = timestamp;
                    store.put(current);
                };
            }
        });
    }
}

export async function loadState(atRestKey, lookupTimes) {
    await db.init();

    const alias = await db.getConfig('alias');
    if (!alias) return null;

    try {
        const token = await decryptConfig('token', atRestKey, null);
        const lastMessageId = await db.getConfig('lastMessageId') || 0;
        const hiddenMessages = new Set(await decryptConfig(`hiddenMessages_${alias}`, atRestKey, []));
        const unreadPeers = new Set(await decryptConfig('unreadPeers', atRestKey, []));
        const seenSigsArr = await decryptConfig('seenSignatures', atRestKey, []);
        const allRecords = await db.getAllMessages();
        if (token && lookupTimes) {
            // Offline users can still unlock. Unfinished batches retry on next unlock.
            await repairMessageTimes(allRecords, token, lookupTimes)
                .catch(error => console.warn('[Storage] Deferring timestamp repair:', error));
        }
        const seenSignatures = new Set();
        if (allRecords.length) {
            for (const sig of seenSigsArr) {
                if (typeof sig !== 'string') continue;
                seenSignatures.add(sig.startsWith('sha256:') ? sig : await signatureKey(sig));
            }
        }

        const peers = [...new Set(allRecords.map(r => r.peer))];
        const messages = {};
        const peerLastMessage = {};
        for (const peer of peers) {
            messages[peer] = []; // empty placeholder for each peer
            const preview = await loadPeerPreview(peer, atRestKey, hiddenMessages);
            if (preview) peerLastMessage[peer] = preview;
            else unreadPeers.delete(peer);
        }

        return { alias, token, lastMessageId: allRecords.length ? lastMessageId : 0, seenSignatures, unreadPeers, hiddenMessages, messages, peerLastMessage };
    } catch (e) {
        if (e.message?.includes('decryption') || e.name === 'OperationError') {
            throw new Error('WRONG_PASSPHRASE');
        }
        throw e;
    }
}

export async function saveState(state, atRestKey) {
    if (state.alias) await db.setConfig('alias', state.alias);
    if (state.token) await encryptConfig('token', state.token, atRestKey);
    await encryptConfig('unreadPeers', [...state.unreadPeers], atRestKey);
    await encryptConfig('seenSignatures', [...state.seenSignatures], atRestKey);
    if (state.currentPeer) await encryptConfig('currentPeer', state.currentPeer, atRestKey);
}
