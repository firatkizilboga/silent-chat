import { identity, releaseIdentity, releaseAllIdentities } from '../lib/silent.js';
/**
 * SilentChat - App Context
 * Global state management with React Context + useReducer
 */
/* eslint-disable react-refresh/only-export-components */

import { createContext, useContext, useReducer, useEffect, useLayoutEffect, useRef } from 'react';
import { loadState, saveState as persistState, db, loadKeys, saveKeys, loadPeerMessages } from '../lib/storage.js';
import { registerAndLogin, refreshToken, pollMessages, connectWebSocket, sendWebSocketPing, sendWebSocketCommand, handleIncomingMessage } from '../lib/api.js';
import { generateSalt, deriveAtRestKey } from '../lib/crypto.js';

export const AppContext = createContext(null);
const PAGE_SIZE = 20;

const initialState = {
    // Auth
    alias: null,
    token: null,
    keyPair: null,
    publicKeyPem: null,

    // At-rest encryption
    atRestKey: null,
    needsPassphrase: false,    // returning user: needs to unlock
    needsPassphraseSetup: false, // new user: needs to set passphrase
    savedAlias: null,

    // Peers
    peerPublicKeys: {},

    // UI
    currentPeer: null,
    messages: {},
    peerHistoryMeta: {},
    loadingMessagesPeer: null,
    peerLastMessage: {},  // latest message per peer for sidebar preview + sorting
    unreadPeers: new Set(),  // peers with unread/unopened messages
    seenSignatures: new Set(),
    lastMessageId: 0,

    // Status
    isLoggedIn: false,
    isLoading: true,
    isWsConnected: false,
    onlineStatus: {}, // { alias: 'ONLINE' | 'OFFLINE' }
    loginStatus: '',
    loginError: null
};

function getMessageKey(message) {
    if (message?.msgId !== undefined && message?.msgId !== null) return `msg:${message.msgId}`;
    if (message?.id !== undefined && message?.id !== null) return `id:${message.id}`;
    if (message?.clientMsgId) return `client:${message.clientMsgId}`;

    const attachmentKey = message?.attachment ? JSON.stringify(message.attachment) : '';
    return [
        message?.peer || '',
        message?.sender || '',
        message?.timestamp || 0,
        message?.text || '',
        attachmentKey
    ].join('|');
}

function mergePeerMessages(existingMessages = [], incomingMessages = []) {
    const merged = new Map();
    for (const message of existingMessages) {
        merged.set(getMessageKey(message), message);
    }
    for (const message of incomingMessages) {
        merged.set(getMessageKey(message), message);
    }
    return [...merged.values()].sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
}

function appReducer(state, action) {
    switch (action.type) {
        case 'SET_LOADING':
            return { ...state, isLoading: action.loading };

        case 'NEEDS_PASSPHRASE':
            return { ...state, isLoading: false, needsPassphrase: true, savedAlias: action.alias, loginError: null, loginStatus: '' };

        case 'NEEDS_PASSPHRASE_SETUP':
            return { ...state, needsPassphraseSetup: true };

        case 'SET_AT_REST_KEY':
            return { ...state, atRestKey: action.key, needsPassphrase: false, needsPassphraseSetup: false, loginStatus: '', loginError: null };

        case 'RESTORE_STATE':
            return {
                ...state,
                ...action.savedState,
                atRestKey: action.atRestKey,
                isLoggedIn: true,
                isLoading: false,
                needsPassphrase: false,
            };

        case 'SET_TOKEN':
            return { ...state, token: action.token };

        case 'SET_WS_CONNECTED':
            return { ...state, isWsConnected: action.connected };

        case 'SET_ONLINE_STATUS':
            return { 
                ...state, 
                onlineStatus: { 
                    ...state.onlineStatus, 
                    [action.peer]: action.status 
                } 
            };

        case 'LOGIN_SUCCESS':
            return {
                ...state,
                alias: action.alias,
                token: action.token,
                keyPair: action.keyPair,
                publicKeyPem: action.publicKeyPem,
                isLoggedIn: true,
                isLoading: false,
                loginStatus: '',
                loginError: null
            };

        case 'LOGIN_STATUS':
            return { ...state, loginStatus: action.status, loginError: null };

        case 'LOGIN_ERROR':
            return { ...state, loginError: action.error, loginStatus: '', isLoading: false };

        case 'LOGOUT':
            return { ...initialState, isLoading: false };

        case 'SELECT_PEER':
            return { ...state, currentPeer: action.peer };

        case 'SET_LOADING_MESSAGES_PEER':
            return { ...state, loadingMessagesPeer: action.peer };

        case 'SET_PEER_MESSAGES': {
            const messages = mergePeerMessages([], action.messages);
            return {
                ...state,
                messages: {
                    ...state.messages,
                    [action.peer]: messages
                },
                peerLastMessage: {
                    ...state.peerLastMessage,
                    [action.peer]: messages[messages.length - 1] || state.peerLastMessage[action.peer]
                },
                loadingMessagesPeer: state.loadingMessagesPeer === action.peer ? null : state.loadingMessagesPeer
            };
        }

        case 'SET_PEER_HISTORY_META':
            return {
                ...state,
                peerHistoryMeta: {
                    ...state.peerHistoryMeta,
                    [action.peer]: {
                        hasMore: action.hasMore,
                        oldestTimestamp: action.oldestTimestamp
                    }
                }
            };

        case 'MARK_PEER_UNREAD':
            return {
                ...state,
                unreadPeers: new Set([...state.unreadPeers, action.peer])
            };

        case 'MARK_PEER_READ':
            return {
                ...state,
                unreadPeers: new Set([...state.unreadPeers].filter(p => p !== action.peer))
            };

        case 'INIT_PEER':
            if (state.messages[action.peer]) return state;
            return {
                ...state,
                messages: { ...state.messages, [action.peer]: [] }
            };

        case 'ADD_MESSAGE': {
            const peerMsgs = state.messages[action.peer] || [];
            if (action.message.msgId && peerMsgs.some(m => m.msgId === action.message.msgId)) {
                return state;
            }
            if (action.message.clientMsgId && peerMsgs.some(m => m.clientMsgId === action.message.clientMsgId)) {
                return state;
            }
            // Mark peer as unread if it's not the currently selected peer
            const unreadUpdate = state.currentPeer !== action.peer
                ? new Set([...state.unreadPeers, action.peer])
                : state.unreadPeers;
            return {
                ...state,
                messages: { ...state.messages, [action.peer]: [...peerMsgs, action.message] },
                peerLastMessage: { ...state.peerLastMessage, [action.peer]: action.message },
                unreadPeers: unreadUpdate
            };
        }

        case 'SET_PEER_KEY':
            return { ...state, peerPublicKeys: { ...state.peerPublicKeys, [action.peer]: action.key } };

        case 'ADD_SEEN_SIGNATURE': {
            const newSigs = new Set(state.seenSignatures);
            newSigs.add(action.signature);
            return { ...state, seenSignatures: newSigs };
        }

        case 'SET_LAST_MESSAGE_ID':
            return { ...state, lastMessageId: action.id };

        default:
            return state;
    }
}

export function AppProvider({ children }) {
    const [state, dispatch] = useReducer(appReducer, initialState);
    const stateRef = useRef(state);
    const loadingPeerRef = useRef(null);
    const wsRef = useRef(null);

    useEffect(() => { stateRef.current = state; }, [state]);

    // Persist state on changes
    useEffect(() => {
        if (state.isLoggedIn && state.alias && state.atRestKey) {
            persistState(
                {
                    alias: state.alias,
                    token: state.token,
                    seenSignatures: state.seenSignatures,
                    lastMessageId: state.lastMessageId,
                    currentPeer: state.currentPeer
                },
                state.atRestKey
            );
        }
    }, [state.messages, state.alias, state.token, state.seenSignatures, state.lastMessageId, state.currentPeer, state.isLoggedIn, state.atRestKey]);

    useLayoutEffect(() => {
        if (!state.isLoggedIn || !state.atRestKey || !state.currentPeer) {
            loadingPeerRef.current = null;
            dispatch({ type: 'SET_LOADING_MESSAGES_PEER', peer: null });
            return;
        }

        const peer = state.currentPeer;
        const peerMessages = state.messages[peer] || [];
        
        // Mark peer as read when selected
        dispatch({ type: 'MARK_PEER_READ', peer });
        
        // Skip if already loading this peer
        if (loadingPeerRef.current === peer) {
            return;
        }
        
        // Skip if messages already decrypted (no encrypted placeholders and not empty, or just loaded)
        const hasEncrypted = peerMessages.some(message => message.encrypted);
        const isNewPeer = peerMessages.length === 0;
        if (!hasEncrypted && !isNewPeer) {
            loadingPeerRef.current = null;
            dispatch({ type: 'SET_LOADING_MESSAGES_PEER', peer: null });
            return;
        }

        let cancelled = false;
        loadingPeerRef.current = peer;
        dispatch({ type: 'SET_LOADING_MESSAGES_PEER', peer });

        (async () => {
            try {
                const decryptedMessages = await loadPeerMessages(peer, state.atRestKey, { limit: PAGE_SIZE + 1 });
                if (cancelled) return;
                const hasMore = decryptedMessages.length > PAGE_SIZE;
                const pageMessages = hasMore ? decryptedMessages.slice(1) : decryptedMessages;
                const latestMessages = (stateRef.current.messages[peer] || []).filter(message => !message.encrypted);
                const merged = mergePeerMessages(latestMessages, pageMessages);
                
                // Keep loading animation visible for at least 400ms for UX feedback
                await new Promise(resolve => setTimeout(resolve, 400));
                
                if (cancelled) return;
                
                dispatch({
                    type: 'SET_PEER_MESSAGES',
                    peer,
                    messages: merged
                });
                dispatch({
                    type: 'SET_PEER_HISTORY_META',
                    peer,
                    hasMore,
                    oldestTimestamp: merged[0]?.timestamp || null
                });
            } catch (e) {
                if (!cancelled) {
                    console.error('[Storage] Failed to load peer messages:', e);
                    dispatch({ type: 'SET_LOADING_MESSAGES_PEER', peer: null });
                }
            } finally {
                if (!cancelled && loadingPeerRef.current === peer) {
                    loadingPeerRef.current = null;
                }
            }
        })();

        return () => {
            cancelled = true;
            if (loadingPeerRef.current === peer) {
                loadingPeerRef.current = null;
            }
        };
    }, [state.currentPeer, state.atRestKey, state.isLoggedIn, state.messages]);

    const loadOlderMessages = async (peer) => {
        if (!peer || loadingPeerRef.current === peer) return;

        const meta = stateRef.current.peerHistoryMeta?.[peer];
        if (!meta?.hasMore || !meta.oldestTimestamp || !stateRef.current.atRestKey) return;

        loadingPeerRef.current = peer;
        dispatch({ type: 'SET_LOADING_MESSAGES_PEER', peer });

        try {
            const decryptedMessages = await loadPeerMessages(peer, stateRef.current.atRestKey, {
                limit: PAGE_SIZE + 1,
                before: meta.oldestTimestamp
            });
            const hasMore = decryptedMessages.length > PAGE_SIZE;
            const pageMessages = hasMore ? decryptedMessages.slice(1) : decryptedMessages;
            const currentMessages = (stateRef.current.messages[peer] || []).filter(message => !message.encrypted);
            const merged = mergePeerMessages(pageMessages, currentMessages);

            // Keep loading animation visible for at least 400ms for UX feedback
            await new Promise(resolve => setTimeout(resolve, 400));

            dispatch({ type: 'SET_PEER_MESSAGES', peer, messages: merged });
            dispatch({
                type: 'SET_PEER_HISTORY_META',
                peer,
                hasMore,
                oldestTimestamp: merged[0]?.timestamp || null
            });
        } catch (e) {
            console.error('[Storage] Failed to load older peer messages:', e);
            dispatch({ type: 'SET_LOADING_MESSAGES_PEER', peer: null });
        } finally {
            if (loadingPeerRef.current === peer) {
                loadingPeerRef.current = null;
            }
        }
    };

    // Load saved state on mount
    useEffect(() => {
        async function init() {
            try {
                await db.init();
                const alias = await db.getConfig('alias');
                if (alias) {
                    const salt = await db.getSalt(alias);
                    if (salt) {
                        // Encrypted data — wait for passphrase
                        dispatch({ type: 'NEEDS_PASSPHRASE', alias });
                    } else {
                        // Legacy unencrypted user — load plaintext state, then ask to set passphrase
                        const savedState = await loadState(null);
                        const loadedKeys = savedState ? await loadKeys(alias, null) : null;
                        if (savedState && loadedKeys) {
                            dispatch({
                                type: 'RESTORE_STATE',
                                atRestKey: null,
                                savedState: { ...savedState, keyPair: loadedKeys.keyPair, publicKeyPem: loadedKeys.publicKeyPem }
                            });
                            dispatch({ type: 'NEEDS_PASSPHRASE_SETUP' });
                        } else {
                            dispatch({ type: 'SET_LOADING', loading: false });
                        }
                    }
                    return;
                }
            } catch (e) {
                console.error('Failed to init storage:', e);
            }
            dispatch({ type: 'SET_LOADING', loading: false });
        }
        init();
    }, []);

    // Unlock for returning users
    const unlockWithPassphrase = async (passphrase) => {
        dispatch({ type: 'LOGIN_STATUS', status: 'Unlocking...' });
        try {
            await db.init();
            const pendingAlias = stateRef.current.alias || await db.getConfig('alias');
            const salt = await db.getSalt(pendingAlias);
            if (!salt) throw new Error('No encryption salt found — data may be corrupted.');
            const key = await deriveAtRestKey(passphrase, salt);
            const savedState = await loadState(key);
            if (!savedState) throw new Error('No saved state found.');
            const loadedKeys = await loadKeys(savedState.alias, key);
            if (!loadedKeys) throw new Error('Could not load encryption keys.');
            let token = savedState.token;
            if (!token) {
                token = await refreshToken(savedState.alias, loadedKeys.keyPair);
            }
            dispatch({
                type: 'RESTORE_STATE',
                atRestKey: key,
                savedState: { ...savedState, token, keyPair: loadedKeys.keyPair, publicKeyPem: loadedKeys.publicKeyPem }
            });
        } catch (e) {
            if (e.message === 'WRONG_PASSPHRASE') {
                dispatch({ type: 'LOGIN_ERROR', error: 'Wrong passphrase. Try again.' });
            } else {
                dispatch({ type: 'LOGIN_ERROR', error: e.message });
            }
        }
    };

    // Set passphrase for new users (after server login)
    const setupPassphrase = async (passphrase) => {
        dispatch({ type: 'LOGIN_STATUS', status: 'Encrypting your data...' });
        try {
            const alias = stateRef.current.alias;
            const salt = generateSalt();
            await db.setSalt(salt, alias);
            const key = await deriveAtRestKey(passphrase, salt);
            // Migrate any existing plaintext data
            await db.migrateToEncrypted(key);
            // Save identity keys encrypted
            await saveKeys(alias, stateRef.current.keyPair, key);
            dispatch({ type: 'SET_AT_REST_KEY', key });
        } catch (e) {
            dispatch({ type: 'LOGIN_ERROR', error: 'Failed to set passphrase: ' + e.message });
        }
    };

    const login = async (alias, importedIdentity = null) => {
        dispatch({ type: 'LOGIN_STATUS', status: 'Connecting...' });
        try {
            await db.init();
            // If encrypted keys exist locally for this alias (including legacy unkeyed 'keys'),
            // unlock with passphrase instead of re-registering or overwriting.
            const existingKeys = await db.getConfig(`keys_${alias}`);
            const legacyKeys = !existingKeys ? await db.getConfig('keys') : null;
            const hasEncrypted = Boolean(
                existingKeys?.encrypted ||
                (legacyKeys?.encrypted && (!legacyKeys.alias || legacyKeys.alias === alias))
            );
            const salt = await db.getSalt(alias);
            if (hasEncrypted && salt) {
                if (importedIdentity) {
                    throw new Error(`An encrypted identity for '${alias}' already exists. Unlock or clear it before importing.`);
                }
                await db.setConfig('alias', alias);
                dispatch({ type: 'NEEDS_PASSPHRASE', alias });
                return;
            }

            const { keyPair, publicKeyPem, token } = await registerAndLogin(
                alias,
                (status) => dispatch({ type: 'LOGIN_STATUS', status }),
                importedIdentity
            );

            // Keep keys strictly in memory until setupPassphrase() encrypts them to IndexedDB.
            dispatch({ type: 'LOGIN_SUCCESS', alias, token, keyPair, publicKeyPem });
            dispatch({ type: 'NEEDS_PASSPHRASE_SETUP' });
        } catch (e) {
            if (importedIdentity?.keyPair?.secret) {
                await releaseIdentity(importedIdentity.keyPair.secret).catch(() => {});
            }
            if (e.message === 'KEYS_ENCRYPTED') {
                await db.setConfig('alias', alias);
                dispatch({ type: 'NEEDS_PASSPHRASE', alias });
            } else {
                dispatch({ type: 'LOGIN_ERROR', error: e.message });
            }
        }
    };

    const logout = async () => {
        try {
            await releaseAllIdentities();
            await db.init();
            await db.clearSession();
        } catch (e) {
            console.error('Logout error:', e);
        }
        localStorage.clear();
        sessionStorage.clear();
        dispatch({ type: 'LOGOUT' });
    };

    // Connection effect - WebSocket + Polling fallback
    useEffect(() => {
        if (!state.isLoggedIn || !state.keyPair || !state.token || !state.atRestKey) return;

        let isMounted = true;
        let ws = null;
        let pingInterval = null;
        let pollInterval = null;
        let currentAbort = null;
        let reconnectTimeout = null;

        const refreshSessionOrLogout = async (scope, loginError = null) => {
            try {
                const { alias, keyPair } = stateRef.current;
                const token = await refreshToken(alias, keyPair);
                if (!isMounted) return false;
                dispatch({ type: 'SET_TOKEN', token });
                return true;
            } catch (refreshErr) {
                console.error(`[${scope}] Token refresh failed:`, refreshErr);
                await logout();
                if (loginError) {
                    dispatch({ type: 'LOGIN_ERROR', error: loginError });
                }
                return false;
            }
        };

        const startPolling = () => {
            if (pollInterval) return;
            console.log('[Conn] Falling back to polling');

            const poll = async () => {
                if (!isMounted) return;
                currentAbort = new AbortController();
                try {
                    await pollMessages(stateRef.current, dispatch, currentAbort.signal);
                } catch (e) {
                    if (e.message === 'AUTH_EXPIRED') {
                        console.log('[Conn] Session expired, refreshing token...');
                        stopPolling();
                        await refreshSessionOrLogout('Conn', 'Session expired. Please sign in again.');
                    } else if (e.name !== 'AbortError' && isMounted) {
                        console.error('Poll error:', e);
                    }
                }
            };

            poll();
            pollInterval = setInterval(poll, 3000);
        };

        const stopPolling = () => {
            if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }
            if (currentAbort) { currentAbort.abort(); currentAbort = null; }
        };

        const startPing = () => {
            stopPing();
            pingInterval = setInterval(() => sendWebSocketPing(ws), 30000);
        };

        const stopPing = () => {
            if (pingInterval) { clearInterval(pingInterval); pingInterval = null; }
        };

        const connect = () => {
            if (!isMounted) return;
            ws = connectWebSocket(
                state.token,
                (msg) => {
                    handleIncomingMessage(msg, stateRef.current, dispatch)
                        .catch((e) => {
                            if (e?.code === 'KEY_PIN_MISMATCH') {
                                console.error('[KeyPin] Incoming message blocked:', e.message);
                                return;
                            }
                            console.error('[WS] Message handling failed:', e);
                        });
                },
                () => {},
                () => {
                    if (!isMounted) return;
                    dispatch({ type: 'SET_WS_CONNECTED', connected: false });
                    wsRef.current = null;
                    stopPing();
                    startPolling();
                    reconnectTimeout = setTimeout(connect, 5000);
                }
            );
            wsRef.current = ws;

            const originalOpen = ws.onopen;
            ws.onopen = () => {
                if (originalOpen) originalOpen();
                if (!isMounted) return;
                dispatch({ type: 'SET_WS_CONNECTED', connected: true });
                wsRef.current = ws;
                stopPolling();
                
                const syncAbort = new AbortController();
                pollMessages(stateRef.current, dispatch, syncAbort.signal)
                    .catch(async (e) => {
                        if (e.message === 'AUTH_EXPIRED' && isMounted) {
                            console.log('[Sync] Token expired during sync, refreshing...');
                            await refreshSessionOrLogout('Sync');
                        } else {
                            console.error('[Sync] Failed:', e);
                        }
                    });
                startPing();
            };
        };

        connect();

        return () => {
            isMounted = false;
            if (ws) { ws.onclose = null; ws.close(); }
            wsRef.current = null;
            stopPing();
            stopPolling();
            if (reconnectTimeout) clearTimeout(reconnectTimeout);
        };
    }, [state.isLoggedIn, state.keyPair, state.token, state.atRestKey]);

    // Online status subscription effect
    useEffect(() => {
        const ws = wsRef.current;
        const peer = state.currentPeer;
        const isWsConnected = state.isWsConnected;

        if (!ws || !isWsConnected || !peer) return;

        console.log(`[Presence] Subscribing to ${peer}`);
        sendWebSocketCommand(ws, 'subscribe-to-online-status', { target_user: peer });

        return () => {
            console.log(`[Presence] Unsubscribing from ${peer}`);
            sendWebSocketCommand(ws, 'unsubscribe-from-online-status', { target_user: peer });
        };
    }, [state.currentPeer, state.isWsConnected]);

    const exportIdentity = async () => {
        const { alias, keyPair } = stateRef.current;
        if (!alias || !keyPair?.secret) return;
        const content = `# SilentChat identity: ${alias}\n${keyPair.secret}\n`;
        const blob = new Blob([content], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${alias}.pem`;
        a.click();
        URL.revokeObjectURL(url);
    };

    const importIdentity = async (fileContent) => {
        dispatch({ type: 'LOGIN_STATUS', status: 'Importing identity...' });
        try {
            const aliasMatch = fileContent.match(/^# SilentChat identity: (.+)$/m);
            if (!aliasMatch) throw new Error('Invalid identity file — missing alias comment.');
            const alias = aliasMatch[1].trim();

            const seed = fileContent.split(/\r?\n/)[1]?.trim();
            if (!seed?.startsWith('sc2:')) {
                throw new Error('Unsupported identity file — only post-quantum sc2: identities are supported.');
            }
            const pair = await identity(seed);
            // Keep imported v2 seed in memory only until passphrase encryption completes.
            await login(alias, { keyPair: pair, publicKeyPem: pair.public });
        } catch (e) {
            dispatch({ type: 'LOGIN_ERROR', error: e.message });
        }
    };

    const value = { state, dispatch, login, logout, unlockWithPassphrase, setupPassphrase, exportIdentity, importIdentity, loadOlderMessages };

    return (
        <AppContext.Provider value={value}>
            {children}
        </AppContext.Provider>
    );
}

export function useApp() {
    const context = useContext(AppContext);
    if (!context) throw new Error('useApp must be used within AppProvider');
    return context;
}
