import * as silent from './silent.js';
/**
 * SilentChat - API Functions
 * Server communication with AbortController support
 * Updated for ID-based polling and FILE message type
 */

import { SERVER_URL } from './config.js';
import { showNotification, arrayBufferToBase64 } from './utils.js';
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
    if (signal) {
        fetchOptions.signal = signal;
    }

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

        if (!chalRes.ok) throw new Error("Failed to get registration challenge");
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
            throw new Error("Registration failed");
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

        if (!chalRes.ok) throw new Error("Failed to get registration challenge");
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
            throw new Error("Re-registration failed");
        }

        setStatus?.("Logging in again...");
        loginChalRes = await apiRequest('/auth/login-challenge', {
            method: 'POST',
            body: JSON.stringify({ alias }),
            noAuth: true
        });
    }

    if (!loginChalRes.ok) throw new Error("Failed to get login challenge");
    const loginData = await loginChalRes.json();
    const challenge = loginData.challenge || loginData.nonce;

    const signedChallenge = await signChallenge(keyPair, 'login', alias, challenge);

    const loginRes = await apiRequest('/auth/login-complete', {
        method: 'POST',
        body: JSON.stringify({ alias, nonce: challenge, signedChallenge }),
        noAuth: true
    });

    if (!loginRes.ok) throw new Error("Login failed");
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
            ...envelope
        })
    }, state, dispatch);
    if (!res.ok) throw new Error('Self-sync upload failed');
}

// ========================================
// Message Sending (TEXT)
// ========================================
export async function sendMessage(targetAlias, text, state, dispatch) {
    const clientMsgId = generateClientMsgId();

    let peerKey = state.peerPublicKeys[targetAlias];
    if (!peerKey) {
        peerKey = await fetchPeerKey(targetAlias, state, dispatch);
        if (!peerKey) throw new Error("Could not fetch recipient's public key");
        dispatch({ type: 'SET_PEER_KEY', peer: targetAlias, key: peerKey });
    }

    const { encryptedMessage, signature } = await prepareMessage(peerKey, 'TEXT', text, state);

    const response = await apiRequestWithState('/messages', {
        method: 'POST',
        body: JSON.stringify({
            recipientAlias: targetAlias,
            type: 'TEXT',
            encryptedMessage,
            signature
        })
    }, state, dispatch);
    if (!response.ok) throw new Error('Message upload failed');

    let messageObj = {
        peer: targetAlias,
        sender: 'Me',
        text,
        timestamp: Date.now(),
        clientMsgId
    };

    dispatch({ type: 'ADD_MESSAGE', peer: targetAlias, message: messageObj });
    dispatch({ type: 'ADD_SEEN_SIGNATURE', signature });

    await db.addMessage(messageObj, state?.atRestKey);

    try {
        await sendSelfSyncCopy(state, dispatch, {
            kind: 'TEXT',
            targetAlias,
            text,
            timestamp: messageObj.timestamp,
            clientMsgId
        });
    } catch (e) {
        console.error('[Sync] Failed to send self-copy:', e);
    }

    return true;
}

// ========================================
// File Sending (FILE type)
// ========================================
export async function sendFile(targetAlias, file, state, dispatch) {
    const clientMsgId = generateClientMsgId();

    let peerKey = state.peerPublicKeys[targetAlias];
    if (!peerKey) {
        peerKey = await fetchPeerKey(targetAlias, state, dispatch);
        if (!peerKey) throw new Error("Could not fetch recipient's public key");
        dispatch({ type: 'SET_PEER_KEY', peer: targetAlias, key: peerKey });
    }

    // Read file as base64
    const fileData = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = reject;
        reader.readAsDataURL(file);
    });

    // Create attachment object and encrypt
    const attachment = {
        type: file.type || 'application/octet-stream',
        name: file.name,
        size: file.size,
        data: fileData
    };
    const { encryptedMessage: encryptedContent, signature } = await prepareMessage(peerKey, 'FILE', JSON.stringify(attachment), state);

    // Send as FILE type - server will store separately
    const response = await apiRequestWithState('/messages', {
        method: 'POST',
        body: JSON.stringify({
            recipientAlias: targetAlias,
            type: 'FILE',
            encryptedMessage: encryptedContent,
            signature
        })
    }, state, dispatch);
    if (!response.ok) throw new Error('Message upload failed');

    let messageObj = {
        peer: targetAlias,
        sender: 'Me',
        text: '',
        attachment,
        timestamp: Date.now(),
        clientMsgId
    };

    dispatch({ type: 'ADD_MESSAGE', peer: targetAlias, message: messageObj });
    dispatch({ type: 'ADD_SEEN_SIGNATURE', signature });

    await db.addMessage(messageObj, state?.atRestKey);

    try {
        await sendSelfSyncCopy(state, dispatch, {
            kind: 'FILE',
            targetAlias,
            attachment,
            timestamp: messageObj.timestamp,
            clientMsgId
        });
    } catch (e) {
        console.error('[Sync] Failed to send file self-copy:', e);
    }

    return true;
}

// ========================================
// Message Polling (ID-based)
// ========================================
export async function pollMessages(state, dispatch, signal) {
    try {
        // Use lastMessageId (integer) instead of timestamp
        let since = state.lastMessageId || 0;

        // If we have a watermark but NO local messages, reset it
        // This handles corrupt state where watermark was kept but messages lost
        const hasLocalMessages = Object.values(state.messages).some(arr => arr.length > 0);
        if (since > 0 && !hasLocalMessages) {
            console.log('[Poll] Resetting watermark - no local messages but id:', since);
            since = 0;
            dispatch({ type: 'SET_LAST_MESSAGE_ID', id: 0 });
            await db.setConfig('lastMessageId', 0);
        }

        console.log('[Poll] Requesting messages since id:', since);
        const res = await apiRequestWithState(`/messages?since=${since}`, {}, state, dispatch, signal);
        if (res.status === 401) {
            console.log('[Poll] Token expired (401)');
            throw new Error("AUTH_EXPIRED");
        }
        if (!res.ok) {
            console.log('[Poll] API request failed:', res.status);
            return [];
        }

        const messages = await res.json();
        const updatedPeers = new Set();
        let maxId = state.lastMessageId || 0;

        for (const msg of messages) {
            // Track max ID for watermark
            if (msg.id && msg.id > maxId) {
                maxId = msg.id;
            }

            const sig = msg.signature;
            if (state.seenSignatures.has(sig)) {
                continue;
            }

            const sender = msg.senderAlias || 'Unknown';
            if (sender === state.alias && msg.type !== SELF_SYNC_TYPE) {
                dispatch({ type: 'ADD_SEEN_SIGNATURE', signature: sig });
                continue;
            }

            console.log('[Poll] Processing new message from:', sender, 'type:', msg.type, 'id:', msg.id);

            if (document.hidden && (msg.type === 'TEXT' || msg.type === 'FILE')) {
                showNotification(`New message from ${sender}`, "You have a new encrypted message");
            }

            // Fetch sender's key if needed
            let peerKey = state.peerPublicKeys[sender];
            if (!peerKey) {
                peerKey = await fetchPeerKey(sender, state, dispatch);
                if (!peerKey) {
                    console.log('[Poll] Could not fetch key for:', sender, '- aborting batch');
                    break;
                }
                dispatch({ type: 'SET_PEER_KEY', peer: sender, key: peerKey });
            }

            if (peerKey.incompatible) continue;
            const peer = await processTextOrFileMessage(msg, sender, dispatch, state, peerKey, signal);
            if (peer) {
                updatedPeers.add(peer);
                dispatch({ type: 'ADD_SEEN_SIGNATURE', signature: sig });
            }
        }

        // Update watermark with max ID
        if (maxId > (state.lastMessageId || 0)) {
            dispatch({ type: 'SET_LAST_MESSAGE_ID', id: maxId });
            await db.setConfig('lastMessageId', maxId);
            console.log('[Poll] Updated watermark to id:', maxId);
        }

        return Array.from(updatedPeers);
    } catch (e) {
        if (e.name === 'AbortError') {
            console.log('[Poll] Request aborted');
            return [];
        }
        if (e.message === 'AUTH_EXPIRED') {
            throw e;
        }
        console.error("Poll error:", e);
        return [];
    }
}

// Helper to process TEXT/FILE/SELF_SYNC envelopes via libsilent
export async function processTextOrFileMessage(msg, sender, dispatch, state, peerKey, signal = null) {
    if (!state?.keyPair?.secret || !peerKey?.public) return null;
    if (msg.type === SELF_SYNC_TYPE && sender !== state.alias) return null;
    if (msg.type !== 'TEXT' && msg.type !== 'FILE' && msg.type !== SELF_SYNC_TYPE) return null;
    const decrypt = data => silent.open(state.keyPair, peerKey.public, msg.type, msg.signature, data);
    try {
        if (msg.type === SELF_SYNC_TYPE) {
            const decrypted = await decrypt(msg.encryptedMessage);
            const payload = JSON.parse(decrypted);
            const targetAlias = payload?.targetAlias;

            if (!targetAlias || !payload?.kind) {
                console.error('[Sync] Invalid self-copy payload');
                return null;
            }

            const messageObj = {
                peer: targetAlias,
                sender: 'Me',
                text: payload.kind === 'TEXT' ? (payload.text || '') : '',
                attachment: payload.kind === 'FILE' ? payload.attachment : undefined,
                timestamp: payload.timestamp || msg.timestamp || Date.now(),
                msgId: msg.id,
                clientMsgId: payload.clientMsgId || null
            };

            dispatch({ type: 'INIT_PEER', peer: targetAlias });
            dispatch({ type: 'ADD_MESSAGE', peer: targetAlias, message: messageObj });
            await db.addMessage(messageObj, state?.atRestKey);
            return targetAlias;
        } else if (msg.type === 'FILE') {
            const { fileId } = JSON.parse(msg.encryptedMessage);
            const fileRes = await apiRequestWithState(`/files/${fileId}`, {}, state, dispatch, signal);
            if (!fileRes.ok) return null;
            const { encryptedContent } = await fileRes.json();
            const decrypted = await decrypt(encryptedContent);
            const attachment = JSON.parse(decrypted);

            let messageObj = {
                peer: sender,
                sender,
                text: '',
                attachment,
                timestamp: msg.timestamp || Date.now(),
                msgId: msg.id
            };
            dispatch({ type: 'ADD_MESSAGE', peer: sender, message: messageObj });
            await db.addMessage(messageObj, state?.atRestKey);
            return sender;
        } else {
            const text = await decrypt(msg.encryptedMessage);
            let messageObj = {
                peer: sender,
                sender,
                text,
                timestamp: msg.timestamp || Date.now(),
                msgId: msg.id
            };
            dispatch({ type: 'ADD_MESSAGE', peer: sender, message: messageObj });
            await db.addMessage(messageObj, state?.atRestKey);
            return sender;
        }
    } catch (e) {
        console.error("[Process] Message failed:", e);
        return null;
    }
}

// Shared message handler for WebSocket and Polling
export async function handleIncomingMessage(msg, state, dispatch) {
    // Ignore server acknowledgments for commands
    if (msg.cmd) return;

    if (msg.type === 'online_status') {
        dispatch({ type: 'SET_ONLINE_STATUS', peer: msg.user, status: msg.status });
        return;
    }

    if (state.seenSignatures.has(msg.signature)) return;

    const sender = msg.senderAlias || 'Unknown';
    if (sender === state.alias && msg.type !== SELF_SYNC_TYPE) {
        dispatch({ type: 'ADD_SEEN_SIGNATURE', signature: msg.signature });
        return;
    }

    if (document.hidden && (msg.type === 'TEXT' || msg.type === 'FILE')) {
        showNotification(`New message from ${sender}`, "You have a new encrypted message");
    }

    let peerKey = state.peerPublicKeys[sender];
    if (!peerKey) {
        peerKey = await fetchPeerKey(sender, state, dispatch);
        if (!peerKey) {
            console.log('[MSG] Could not fetch key for:', sender);
            return;
        }
        dispatch({ type: 'SET_PEER_KEY', peer: sender, key: peerKey });
    }

    if (peerKey.incompatible) return;
    const peer = await processTextOrFileMessage(msg, sender, dispatch, state, peerKey);
    if (peer) {
        dispatch({ type: 'ADD_SEEN_SIGNATURE', signature: msg.signature });
        if (msg.id > (state.lastMessageId || 0)) {
            dispatch({ type: 'SET_LAST_MESSAGE_ID', id: msg.id });
            await db.setConfig('lastMessageId', msg.id);
        }
    }
}

// ========================================
// WebSocket Connection
// ========================================
import { WS_URL } from './config.js';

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
