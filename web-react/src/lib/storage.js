import { identity } from './silent.js';
/**
 * SilentChat - IndexedDB Storage Service
 * v2: at-rest encryption, compound [peer,timestamp] index
 */

import { encryptAtRest, decryptAtRest } from './crypto.js';

const DB_NAME = 'SilentChatDB';
const DB_VERSION = 2;
const PEER_KEY_PINS_KEY = 'peerKeyPins';

class StorageService {
    constructor() {
        this.db = null;
    }

    async init() {
        if (this.db) return;
        return new Promise((resolve, reject) => {
            const request = indexedDB.open(DB_NAME, DB_VERSION);

            request.onerror = e => reject(e.target.error);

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
            };

            request.onsuccess = e => {
                this.db = e.target.result;
                resolve();
            };
        });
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

    async setSalt(salt, alias = null) {
        if (alias) {
            return this.setConfig(`atRestSalt_${alias}`, salt);
        }
        return this.setConfig('atRestSalt', salt);
    }

    async addMessage(msg, atRestKey) {
        await this.init();

        const { peer, timestamp, msgId } = msg;

        // Dedup by msgId using index instead of full scan
        if (msgId) {
            const existing = await this.runTransaction('messages', 'readonly', store =>
                store.index('msgId').get(msgId)
            );
            if (existing) {
                console.log('[Storage] Skipping duplicate msgId:', msgId);
                return;
            }
        }

        let stored;
        if (atRestKey) {
            const { peer: _p, timestamp: _t, msgId: _m, id: _id, ...rest } = msg;
            const encrypted = await encryptAtRest(atRestKey, rest);
            stored = { peer, timestamp: timestamp || Date.now(), msgId: msgId || null, encrypted };
        } else {
            stored = msg;
        }

        return this.runTransaction('messages', 'readwrite', store => store.add(stored));
    }

    async getMessagesByPeer(peer, atRestKey, { limit = 100, before = Date.now() + 1e12 } = {}) {
        await this.init();

        // Collect records inside IDB transaction (no async inside cursor)
        const records = await new Promise((resolve, reject) => {
            const tx = this.db.transaction('messages', 'readonly');
            const store = tx.objectStore('messages');
            const index = store.index('peer_timestamp');
            const range = IDBKeyRange.bound([peer, 0], [peer, before], false, true);
            const results = [];

            const req = index.openCursor(range, 'prev');
            req.onsuccess = e => {
                const cursor = e.target.result;
                if (!cursor || results.length >= limit) {
                    resolve(results.reverse()); // chronological order for display
                    return;
                }
                results.push(cursor.value);
                cursor.continue();
            };
            req.onerror = () => reject(req.error);
        });

        if (!atRestKey) return records;

        // Decrypt outside IDB transaction
        const decrypted = await Promise.all(records.map(async record => {
            if (!record.encrypted) return record; // legacy unencrypted
            try {
                const data = await decryptAtRest(atRestKey, record.encrypted);
                return { ...data, peer: record.peer, timestamp: record.timestamp, msgId: record.msgId, id: record.id };
            } catch {
                console.error('[Storage] Failed to decrypt message id:', record.id);
                return null;
            }
        }));

        return decrypted.filter(Boolean);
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
                const { id, peer, timestamp, msgId, ...rest } = record;
                const encrypted = await encryptAtRest(atRestKey, rest);
                await this.runTransaction('messages', 'readwrite', store =>
                    store.put({ id, peer, timestamp, msgId: msgId || null, encrypted })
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
        console.log('[Storage] Clearing session...');
        await this.runTransaction('messages', 'readwrite', store => store.clear());

        return new Promise((resolve, reject) => {
            const tx = this.db.transaction('config', 'readwrite');
            const store = tx.objectStore('config');
            const request = store.openCursor();

            request.onsuccess = event => {
                const cursor = event.target.result;
                if (cursor) {
                    const key = cursor.key;
                    if (!key.startsWith('keys_') && !key.startsWith('atRestSalt_') &&
                        !key.startsWith(`${PEER_KEY_PINS_KEY}_`) &&
                        key !== 'atRestSalt' && key !== PEER_KEY_PINS_KEY) {
                        cursor.delete();
                    }
                    cursor.continue();
                }
            };

            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
        });
    }

    runTransaction(storeName, mode, op) {
        return new Promise((resolve, reject) => {
            const tx = this.db.transaction(storeName, mode);
            const store = tx.objectStore(storeName);
            const request = op(store);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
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
            return { ...data, peer: record.peer, timestamp: record.timestamp, msgId: record.msgId, id: record.id };
        } catch {
            console.error('[Storage] Failed to decrypt message id:', record.id);
            return null;
        }
    }));

    return decrypted.filter(Boolean);
}

export async function loadPeerMessages(peer, atRestKey, { limit = 100, before = Date.now() + 1e12 } = {}) {
    const records = await db.getMessagesByPeer(peer, null, { limit, before });
    return decryptStoredMessages(records, atRestKey);
}

function peerPinsConfigKey(alias) {
    return alias ? `${PEER_KEY_PINS_KEY}_${alias}` : PEER_KEY_PINS_KEY;
}

async function readPeerKeyPins(atRestKey, alias = null) {
    const key = peerPinsConfigKey(alias);
    let stored = await db.getConfig(key);
    if (!stored && alias) {
        // Legacy fallback only if unscoped pins are unencrypted or decryptable with this key
        const legacy = await db.getConfig(PEER_KEY_PINS_KEY);
        if (legacy) {
            if (!legacy.encrypted) return legacy;
            if (atRestKey) {
                try {
                    return await decryptAtRest(atRestKey, legacy.encrypted);
                } catch {
                    return {};
                }
            }
        }
    }
    if (!stored) return {};

    if (!stored.encrypted) return stored;
    if (!atRestKey) throw new Error('Unlock peer key pins before messaging');
    return decryptAtRest(atRestKey, stored.encrypted);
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

export async function saveKeys(alias, keyPair, atRestKey) {
    if (!keyPair || !alias) return;
    if (!atRestKey) {
        throw new Error('Refusing to persist identity keys without at-rest encryption');
    }
    if (!keyPair.secret || !keyPair.secret.startsWith('sc2:')) {
        throw new Error('Unsupported identity key format');
    }

    const encrypted = await encryptAtRest(atRestKey, { alias, secret: keyPair.secret });
    await db.setConfig(`keys_${alias}`, { encrypted });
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

export async function loadState(atRestKey) {
    await db.init();

    const alias = await db.getConfig('alias');
    if (!alias) return null;

    try {
        const token = await decryptConfig('token', atRestKey, null);
        const lastMessageId = await db.getConfig('lastMessageId') || 0;
        const seenSigsArr = await decryptConfig('seenSignatures', atRestKey, []);
        const seenSignatures = new Set(seenSigsArr);

        // Load only peer list (keys from DB) but NOT their messages — decrypt on demand per peer
        const allRecords = await db.getAllMessages();
        const peers = [...new Set(allRecords.map(r => r.peer))];
        const messages = {};
        const peerLastMessage = {};
        
        for (const peer of peers) {
            messages[peer] = []; // empty placeholder for each peer
            // Get the latest message per peer (without decrypting) to use for sidebar sorting
            const latestRecord = await new Promise((resolve, reject) => {
                const tx = db.db.transaction('messages', 'readonly');
                const store = tx.objectStore('messages');
                const index = store.index('peer_timestamp');
                const range = IDBKeyRange.bound([peer, 0], [peer, Date.now() + 1e12], false, true);
                
                const req = index.openCursor(range, 'prev');
                req.onsuccess = e => {
                    const cursor = e.target.result;
                    resolve(cursor ? cursor.value : null);
                };
                req.onerror = () => reject(req.error);
            });
            if (latestRecord) {
                // Store encrypted message (or plaintext if unencrypted) for preview
                peerLastMessage[peer] = latestRecord.encrypted 
                    ? { ...latestRecord, text: '[encrypted]' }
                    : latestRecord;
            }
        }

        return { alias, token, lastMessageId, seenSignatures, messages, peerLastMessage };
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
    await encryptConfig('seenSignatures', Array.from(state.seenSignatures), atRestKey);
    await db.setConfig('lastMessageId', state.lastMessageId || 0);
    if (state.currentPeer) await encryptConfig('currentPeer', state.currentPeer, atRestKey);
}
