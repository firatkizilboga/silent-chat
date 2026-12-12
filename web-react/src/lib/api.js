/**
 * SilentChat - API Functions
 * Server communication with AbortController support
 * Updated for ID-based polling and FILE message type
 */

import * as silent from './silent.js';
import { hiddenMessageKey, signatureKey } from './messages.js';
import { SERVER_URL, WS_URL } from './config.js';
import { showNotification, arrayBufferToBase64, resolveAttachmentMimeType } from './utils.js';
import { isWebPushActive } from './push.js';
import { db, loadKeys, getPinnedPeerKeyFingerprint, pinPeerKeyFingerprint } from './storage.js';
const SELF_SYNC_TYPE = 'SELF_SYNC';

// ========================================
// Base API Request with AbortController and Auto-Refresh
// ========================================
export async function apiRequest(endpoint, options = {}, token = null, signal = null, refreshContext = null) {
    const url = `${SERVER_URL}${endpoint}`;
    const headers = { 'Content-Type': 'application/json', ...options.headers };

    if (token && !options.noAuth) {
        headers['Authorization'] = `Bearer ${token}`;
    }

    const fetchOptions = { ...options, headers };
    const timeout = AbortSignal.timeout?.(60000);
    fetchOptions.signal = signal && timeout && AbortSignal.any
        ? AbortSignal.any([signal, timeout])
        : signal || timeout;

    let response = await fetch(url, fetchOptions);

    // Auto-refresh logic
    if (response.status === 401 && refreshContext && !options.noAuth && !options._isRetry) {
        console.log(`[API] 401 on ${endpoint}, attempting refresh...`);
        try {
            const { alias, keyPair, dispatch } = refreshContext;
            const newToken = await refreshToken(alias, keyPair);
            
            // Update global state
            dispatch({ type: 'SET_TOKEN', token: newToken });

            // Retry original request
            const retryHeaders = { ...headers, 'Authorization': `Bearer ${newToken}` };
            response = await fetch(url, { ...fetchOptions, headers: retryHeaders, _isRetry: true });
        } catch (e) {
            console.error('[API] Refresh and retry failed:', e);
            // If refresh fails, let the original 401 stand or throw
        }
    }

    return response;
}

function buildRefreshContext(state, dispatch) {
    if (!state || !dispatch || !state.alias || !state.keyPair) return null;
    return { alias: state.alias, keyPair: state.keyPair, dispatch };
}

async function apiRequestWithState(endpoint, options = {}, state = null, dispatch = null, signal = null) {
    const token = state?.token || null;
    const refreshContext = buildRefreshContext(state, dispatch);
    return apiRequest(endpoint, options, token, signal, refreshContext);
}

async function signChallenge(pair, purpose, alias, nonce) {
    if (!pair?.secret) throw new Error('Invalid identity key');
    return silent.authSignature(pair, purpose, alias, nonce);
}

async function getPublicKeyFingerprint(bundle) {
    const { bytes } = await silent.decodePublicKey(bundle);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return arrayBufferToBase64(digest);
}

async function validateAndPinPeerKey(alias, pem, atRestKey = null, selfAlias = null) {
    const fingerprint = await getPublicKeyFingerprint(pem);
    const pinnedFingerprint = await getPinnedPeerKeyFingerprint(alias, atRestKey, selfAlias);

    if (!pinnedFingerprint) {
        await pinPeerKeyFingerprint(alias, fingerprint, atRestKey, selfAlias);
        console.log(`[KeyPin] Pinned public key for @${alias}`);
        return;
    }

    if (pinnedFingerprint !== fingerprint) {
        const error = new Error(`Security warning: @${alias}'s public key changed. Messages were blocked.`);
        error.code = 'KEY_PIN_MISMATCH';
        error.peer = alias;
        error.expected = pinnedFingerprint;
        error.received = fingerprint;
        throw error;
    }
}

function generateClientMsgId() {
    if (crypto?.randomUUID) return crypto.randomUUID();
    return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

async function readApiError(res, fallback) {
    try {
        const body = await res.json();
        if (typeof body?.detail === 'string' && body.detail.trim()) {
            return body.detail.trim();
        }
    } catch {
        // Ignore non-JSON error responses
    }
    return `${fallback} (HTTP ${res.status})`;
}

// ========================================
// Authentication
// ========================================
export async function registerAndLogin(alias, setStatus, importedIdentity = null) {
    const loadedKeys = importedIdentity || await loadKeys(alias);
    let keyPair, publicKeyPem;

    if (!loadedKeys) {
        setStatus?.("Generating encryption keys...");
        keyPair = await silent.identity();
        publicKeyPem = keyPair.public;

        // Do NOT persist unencrypted secret seeds to IndexedDB here; AppContext
        // saves keyPair encrypted once setupPassphrase() derives atRestKey.

        setStatus?.("Registering identity...");
        const chalRes = await apiRequest('/auth/register-challenge', {
            method: 'POST',
            body: JSON.stringify({ alias }),
            noAuth: true
        });

        if (!chalRes.ok) throw new Error(await readApiError(chalRes, "Failed to get registration challenge"));
        const { nonce } = await chalRes.json();

        const signedNonce = await signChallenge(keyPair, 'register', alias, nonce);

        const regRes = await apiRequest('/auth/register-complete', {
            method: 'POST',
            body: JSON.stringify({
                alias,
                nonce,
                publicKey: publicKeyPem,
                signedNonce
            }),
            noAuth: true
        });

        if (!regRes.ok && regRes.status !== 409) {
            throw new Error(await readApiError(regRes, "Registration failed"));
        }
    } else {
        keyPair = loadedKeys.keyPair;
        publicKeyPem = loadedKeys.publicKeyPem;
        setStatus?.("Using existing identity...");
    }

    setStatus?.("Logging in...");
    let loginChalRes = await apiRequest('/auth/login-challenge', {
        method: 'POST',
        body: JSON.stringify({ alias }),
        noAuth: true
    });

    if (loginChalRes.status === 404) {
        console.log("User not found on server, re-registering with existing keys...");
        setStatus?.("User not found, re-registering...");

        if (!publicKeyPem && keyPair) {
            publicKeyPem = keyPair.public;
        }

        const chalRes = await apiRequest('/auth/register-challenge', {
            method: 'POST',
            body: JSON.stringify({ alias }),
            noAuth: true
        });

        if (!chalRes.ok) throw new Error(await readApiError(chalRes, "Failed to get registration challenge"));
        const { nonce } = await chalRes.json();

        const signedNonce = await signChallenge(keyPair, 'register', alias, nonce);

        const regRes = await apiRequest('/auth/register-complete', {
            method: 'POST',
            body: JSON.stringify({
                alias,
                nonce,
                publicKey: publicKeyPem,
                signedNonce
            }),
            noAuth: true
        });

        if (!regRes.ok && regRes.status !== 409) {
            throw new Error(await readApiError(regRes, "Re-registration failed"));
        }

        setStatus?.("Logging in again...");
        loginChalRes = await apiRequest('/auth/login-challenge', {
            method: 'POST',
            body: JSON.stringify({ alias }),
            noAuth: true
        });
    }

    if (!loginChalRes.ok) throw new Error(await readApiError(loginChalRes, "Failed to get login challenge"));
    const loginData = await loginChalRes.json();
    const challenge = loginData.challenge || loginData.nonce;

    const signedChallenge = await signChallenge(keyPair, 'login', alias, challenge);

    const loginRes = await apiRequest('/auth/login-complete', {
        method: 'POST',
        body: JSON.stringify({ alias, nonce: challenge, signedChallenge }),
        noAuth: true
    });

    if (!loginRes.ok) throw new Error(await readApiError(loginRes, "Login failed"));
    const { token } = await loginRes.json();

    return { keyPair, publicKeyPem, token };
}

// ========================================
// Token Refresh (uses in-memory keypair — no IDB needed)
// ========================================
export async function refreshToken(alias, keyPair) {
    const chalRes = await apiRequest('/auth/login-challenge', {
        method: 'POST',
        body: JSON.stringify({ alias }),
        noAuth: true
    });
    if (!chalRes.ok) throw new Error(`Failed to get login challenge: ${chalRes.status}`);
    
    const { nonce } = await chalRes.json();
    const signedChallenge = await signChallenge(keyPair, 'login', alias, nonce);
    const loginRes = await apiRequest('/auth/login-complete', {
        method: 'POST',
        body: JSON.stringify({ alias, nonce, signedChallenge }),
        noAuth: true
    });
    
    if (!loginRes.ok) throw new Error(`Token refresh failed: ${loginRes.status}`);
    const { token } = await loginRes.json();
    return token;
}

// ========================================
// Key Exchange
// ========================================
export async function fetchPeerKey(targetAlias, state, dispatch = null) {
    if (state?.pinError) throw state.pinError;
    const peerPublicKeys = state?.peerPublicKeys || {};
    if (peerPublicKeys[targetAlias]) return peerPublicKeys[targetAlias];

    try {
        const res = await apiRequestWithState(`/keys/${targetAlias}`, {}, state, dispatch);
        if (!res.ok) return null;

        const { publicKey: pem } = await res.json();
        if (!state?.keyPair?.secret || typeof pem !== 'string' || !pem.startsWith('sc2:')) {
            return { incompatible: true };
        }
        await validateAndPinPeerKey(targetAlias, pem, state?.atRestKey, state?.alias);
        return { public: pem };
    } catch (e) {
        if (e?.code === 'PIN_STORE_LOCKED') {
            dispatch?.({ type: 'PIN_STORE_LOCKED', error: e, key: state.atRestKey });
            throw e;
        }
        if (e?.code === 'KEY_PIN_MISMATCH') {
            console.error('[KeyPin] Key mismatch detected:', e);
            throw e;
        }
        console.error("Failed to fetch peer key:", e);
        return null;
    }
}

async function prepareMessage(peerKey, type, plaintext, state) {
    if (peerKey.incompatible || !peerKey.public) {
        throw new Error('Incompatible peer public key');
    }
    if (!state?.keyPair?.secret) {
        throw new Error('Missing identity key');
    }
    return silent.seal(state.keyPair, peerKey.public, type, plaintext);
}

async function sendSelfSyncCopy(state, dispatch, payload) {
    if (!state?.keyPair?.secret) throw new Error('Missing identity key');
    const envelope = await silent.seal(state.keyPair, state.keyPair.public, SELF_SYNC_TYPE, JSON.stringify(payload));
    const res = await apiRequestWithState('/messages', {
        method: 'POST',
        body: JSON.stringify({
            recipientAlias: state.alias,
            type: SELF_SYNC_TYPE,
            ...(payload.clientMsgId ? { clientMsgId: payload.clientMsgId } : {}),
            ...envelope
        })
    }, state, dispatch);
    if (!res.ok) throw new Error('Self-sync upload failed');
}

// Keep the same ID across retries, even when encryption produces a fresh envelope.
export function sendMessage(peer, text, state, dispatch) {
    return sendOutgoing({ peer, text }, state, dispatch);
}

export function sendFile(peer, file, state, dispatch) {
    return sendOutgoing({ peer, text: '', file }, state, dispatch);
}

async function readAttachment(file) {
    const data = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = () => reject(reader.error);
        reader.readAsDataURL(file);
    });
    return { type: resolveAttachmentMimeType(file.type, file.name, data), name: file.name, size: file.size, data };
}

export async function sendOutgoing(draft, state, dispatch) {
    const { peer, text, file, attachment, clientMsgId = generateClientMsgId() } = draft;
    const timestamp = draft.timestamp ?? Math.max(Date.now(), state.peerLastMessage[peer]?.timestamp || 0);
    const message = { peer, sender: 'Me', text, clientMsgId, timestamp };
    if (attachment) message.attachment = attachment;
    const kind = file || attachment ? 'FILE' : 'TEXT';
    const update = message => dispatch({ type: 'ADD_MESSAGE', peer, message });
    update({ ...message, file, status: 'sending' });

    try {
        const peerKey = await fetchPeerKey(peer, state, dispatch);
        if (!peerKey) throw new Error("Could not fetch recipient's public key");
        dispatch({ type: 'SET_PEER_KEY', peer, key: peerKey });
        if (file && !message.attachment) message.attachment = await readAttachment(file);
        const plaintext = kind === 'FILE' ? JSON.stringify(message.attachment) : text;
        const envelope = await prepareMessage(peerKey, kind, plaintext, state);
        const response = await apiRequestWithState('/messages', {
            method: 'POST',
            body: JSON.stringify({ recipientAlias: peer, type: kind, clientMsgId, ...envelope })
        }, state, dispatch);
        if (!response.ok) throw new Error(await readApiError(response, 'Message upload failed'));
        // The relay's clock is shared by both participants. Retry responses
        // carry the original receipt even if the first response was lost.
        const receipt = await response.json().catch(() => null);
        const accepted = Date.parse(receipt?.serverTimestamp);
        if (Number.isFinite(accepted)) {
            message.timestamp = accepted;
            message.orderId = receipt.id;
        }
    } catch (error) {
        if (error.code === 'KEY_PIN_MISMATCH') alert(error.message);
        const failed = { ...message, status: 'failed', error: error.message };
        update({ ...failed, file });
        if (state?.atRestKey && (kind === 'TEXT' || message.attachment)) {
            try {
                await db.addMessage(failed, state.atRestKey);
            } catch (storageError) {
                console.error('[Storage] Could not persist failed message:', storageError);
            }
        }
        return;
    }

    // A failure saving history must never turn an accepted send into a resend.
    update(message);
    try {
        await db.addMessage(message, state.atRestKey);
    } catch (error) {
        console.error('[Storage] Could not save sent message:', error);
    }
    try {
        await sendSelfSyncCopy(state, dispatch, {
            kind, targetAlias: peer, text, attachment: message.attachment,
            timestamp: message.timestamp, orderId: message.orderId, clientMsgId
        });
    } catch (error) {
        console.error('[Sync] Failed to send self-copy:', error);
    }
}

export async function fetchMessageTimes(records, token, signal) {
    const response = await apiRequest('/messages/times', {
        method: 'POST',
        body: JSON.stringify({
            receivedIds: records.map(row => row.msgId).filter(Boolean),
            sentClientIds: records.map(row => row.clientMsgId).filter(Boolean)
        })
    }, token, signal);
    if (!response.ok) throw new Error(`History timing unavailable (HTTP ${response.status})`);
    return response.json();
}

// Only ordered HTTP batches can acknowledge progress. A socket message may
// arrive ahead of a whole page of missed messages, including during reconnect.
export async function pollMessages(state, dispatch, signal, receive) {
    let since = state.lastMessageId || 0;
    const limit = 100;
    while (!signal.aborted) {
        const res = await apiRequest(`/messages?since=${since}&limit=${limit}&timeout_seconds=0`, {}, state.token, signal);
        if (res.status === 401) throw new Error('AUTH_EXPIRED');
        if (!res.ok) throw new Error(`Sync failed (HTTP ${res.status})`);
        const messages = await res.json();
        let checkpoint = since;
        let failure;
        for (const msg of messages) {
            signal.throwIfAborted();
            try {
                await receive(msg);
                if (!failure) checkpoint = msg.id;
            } catch (error) {
                // Still display other messages from this batch, but never
                // acknowledge anything beyond the first outstanding download.
                // All contacts share this encrypted store. Retrying once per
                // message cannot fix it and must not advance the checkpoint.
                if (error.code === 'PIN_STORE_LOCKED') throw error;
                failure ??= error;
            }
        }
        if (checkpoint > since && !signal.aborted) {
            await db.setConfig('lastMessageId', checkpoint);
            dispatch({ type: 'SET_LAST_MESSAGE_ID', id: checkpoint });
        }
        if (failure) throw failure;
        if (messages.length < limit || checkpoint <= since) return;
        since = checkpoint;
    }
}

async function decodeMessage(msg, state, dispatch, signal) {
    const sender = msg.senderAlias;
    // A self-copy is authenticated against the unlocked identity itself.
    const peerKey = sender === state.alias
        ? { public: state.keyPair.public }
        : await fetchPeerKey(sender, state, dispatch);
    if (!peerKey) throw new Error(`No public key for @${sender}`);
    if (peerKey.incompatible) return null;
    dispatch({ type: 'SET_PEER_KEY', peer: sender, key: peerKey });

    let content = msg.encryptedMessage;
    if (msg.type === 'FILE') {
        const { fileId } = JSON.parse(content);
        const res = await apiRequestWithState(`/files/${fileId}`, {}, state, dispatch, signal);
        // The relay retains file references after the underlying data expires.
        if (res.status === 404 && Date.now() - Date.parse(msg.serverTimestamp) > 48 * 3600000) return null;
        if (!res.ok) throw new Error(`Download failed (HTTP ${res.status})`);
        content = (await res.json()).encryptedContent;
        if (!content) throw new Error('Empty file download');
    }

    const timestamp = Date.parse(msg.serverTimestamp) || msg.timestamp || Date.now();
    const base = { peer: sender, sender, timestamp, msgId: msg.id, orderId: msg.id };
    try {
        const plaintext = await silent.open(state.keyPair, peerKey.public, msg.type, msg.signature, content);
        if (msg.type === SELF_SYNC_TYPE) {
            const payload = JSON.parse(plaintext);
            if (!payload?.targetAlias || !['TEXT', 'FILE'].includes(payload.kind)) return null;
            return {
                ...base, peer: payload.targetAlias, sender: 'Me',
                text: payload.kind === 'TEXT' ? payload.text : '',
                attachment: payload.kind === 'FILE' ? payload.attachment : undefined,
                // A self-copy is uploaded separately, sometimes after a reply.
                // Legacy payload timestamps came from an unsynchronized device.
                timestamp: payload.orderId ? payload.timestamp : timestamp,
                orderId: payload.orderId ?? msg.id,
                clientMsgId: payload.clientMsgId
            };
        }
        return msg.type === 'FILE'
            ? { ...base, text: '', attachment: JSON.parse(plaintext) }
            : { ...base, text: plaintext };
    } catch (error) {
        // Invalid signed envelopes cannot be repaired by polling again.
        console.error('[Sync] Invalid message:', msg.id, error);
        return null;
    }
}

export async function handleIncomingMessage(msg, state, dispatch, signal) {
    if (msg.type === 'online_status') {
        dispatch({ type: 'SET_ONLINE_STATUS', peer: msg.user, status: msg.status });
        return;
    }
    if (!['TEXT', 'FILE', SELF_SYNC_TYPE].includes(msg.type) ||
        (msg.senderAlias === state.alias) !== (msg.type === SELF_SYNC_TYPE)) return;
    const signature = await signatureKey(msg.signature);
    if (state.seenSignatures.has(signature)) return;

    const message = await decodeMessage(msg, state, dispatch, signal);
    signal.throwIfAborted();
    if (!message) return;
    const inserted = await db.addMessage(message, state.atRestKey);
    signal.throwIfAborted();
    dispatch({ type: 'ADD_SEEN_SIGNATURE', signature });
    if (!inserted || state.hiddenMessages.has(hiddenMessageKey(message))) return;
    dispatch({ type: 'ADD_MESSAGE', peer: message.peer, message });
    if (document.hidden && !isWebPushActive() && msg.type !== SELF_SYNC_TYPE) {
        showNotification(`New message from ${message.peer}`, 'You have a new encrypted message');
    }
}

// ========================================
// WebSocket Connection
// ========================================
export function connectWebSocket(token, onMessage, onError, onClose) {
    const ws = new WebSocket(`${WS_URL}/ws?token=${token}`);

    ws.onopen = () => {
        console.log('[WS] Connected');
    };

    ws.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            onMessage(data);
        } catch (e) {
            console.error('[WS] Failed to parse message:', e);
        }
    };

    ws.onerror = (error) => {
        console.error('[WS] Error:', error);
        onError?.(error);
    };

    ws.onclose = (event) => {
        console.log('[WS] Closed:', event.code, event.reason);
        onClose?.(event);
    };

    return ws;
}

export function sendWebSocketCommand(ws, cmd, args = {}) {
    if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ cmd, arguments: args }));
    }
}

export function sendWebSocketPing(ws) {
    sendWebSocketCommand(ws, 'ping');
}
