/**
 * SilentChat - App Context
 * Global state management with React Context + useReducer
 */
/* eslint-disable react-refresh/only-export-components */

import { createContext, useContext, useReducer, useEffect, useLayoutEffect, useRef } from 'react';
import { hiddenMessageKey, mergeMessages } from '../lib/messages.js';
import { identity, releaseIdentity, releaseAllIdentities } from '../lib/silent.js';
import { loadState, saveState as persistState, db, loadKeys, saveKeys, hideLocalMessage, loadPeerMessages, resetUnreadablePins } from '../lib/storage.js';
import { registerAndLogin, refreshToken, fetchMessageTimes, pollMessages, connectWebSocket, sendWebSocketPing, sendWebSocketCommand, handleIncomingMessage } from '../lib/api.js';
import { disablePushNotifications, enablePushNotifications, syncExistingPushSubscription } from '../lib/push.js';
import { clearLocalMedia } from '../lib/mediaSw.js';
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
    pinError: null,

    // UI
    currentPeer: null,
    messages: {},
    hiddenMessages: new Set(),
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
    pushStatus: 'unsubscribed', // 'unsubscribed' | 'subscribed' | 'denied' | 'ios-install-required' | 'unsupported' | 'busy'
    loginStatus: '',
    loginError: null
};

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
            return initialState;

        case 'PIN_STORE_LOCKED':
            if (action.key !== state.atRestKey) return state;
            return { ...state, peerPublicKeys: {}, pinError: action.error, isWsConnected: false };

        case 'PINS_RECOVERED':
            return { ...state, pinError: null };

        case 'SELECT_PEER': {
            const unreadPeers = new Set(state.unreadPeers);
            unreadPeers.delete(action.peer);
            return { ...state, currentPeer: action.peer, unreadPeers, loadingMessagesPeer: null };
        }

        case 'SET_LOADING_MESSAGES_PEER':
            return { ...state, loadingMessagesPeer: action.peer };

        case 'HISTORY_PAGE': {
            const { peer, records } = action;
            const page = records.slice(-PAGE_SIZE);
            const first = page[0];
            // A message may have been hidden while this page was decrypting.
            const visible = page.filter(msg => !state.hiddenMessages.has(hiddenMessageKey(msg)));
            const messages = mergeMessages(visible, state.messages[peer] || []);
            const meta = {
                hasMore: records.length > PAGE_SIZE,
                before: first && { timestamp: first.timestamp, id: first.id }
            };
            return {
                ...state,
                messages: { ...state.messages, [peer]: messages },
                peerLastMessage: { ...state.peerLastMessage, [peer]: messages.at(-1) },
                peerHistoryMeta: { ...state.peerHistoryMeta, [peer]: meta },
                loadingMessagesPeer: state.loadingMessagesPeer === peer ? null : state.loadingMessagesPeer
            };
        }

        case 'INIT_PEER':
            if (state.messages[action.peer]) return state;
            return {
                ...state,
                messages: { ...state.messages, [action.peer]: [] }
            };

        case 'HIDE_MESSAGE': {
            const { alias, peer, key } = action;
            if (alias !== state.alias || state.hiddenMessages.has(key)) return state;
            const hiddenMessages = new Set(state.hiddenMessages).add(key);
            const messages = state.messages[peer]?.filter(msg => hiddenMessageKey(msg) !== key);
            if (!messages) return { ...state, hiddenMessages };

            const latest = state.peerLastMessage[peer];
            const preview = latest && hiddenMessageKey(latest) === key ? messages.at(-1) : latest;
            const unreadPeers = new Set(state.unreadPeers);
            if (!preview) unreadPeers.delete(peer);
            return {
                ...state, hiddenMessages, unreadPeers,
                messages: { ...state.messages, [peer]: messages },
                peerLastMessage: { ...state.peerLastMessage, [peer]: preview }
            };
        }

        case 'ADD_MESSAGE': {
            const { peer, message } = action;
            if (state.hiddenMessages.has(hiddenMessageKey(message))) return state;
            const messages = mergeMessages(state.messages[peer], [message]);
            return {
                ...state,
                messages: { ...state.messages, [peer]: messages },
                peerLastMessage: { ...state.peerLastMessage, [peer]: messages.at(-1) },
                unreadPeers: state.currentPeer !== peer && message.sender !== 'Me'
                    ? new Set([...state.unreadPeers, peer])
                    : state.unreadPeers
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

        case 'SET_PUSH_STATUS':
            return { ...state, pushStatus: action.status };

        default:
            return state;
    }
}

export function AppProvider({ children }) {
    const [state, dispatch] = useReducer(appReducer, initialState);
    const stateRef = useRef(state);
    const loadingPeerRef = useRef(null);
    const wsRef = useRef(null);

    useLayoutEffect(() => { stateRef.current = state; }, [state]);

    // Serialize encrypted snapshots so a slower earlier write cannot restore
    // stale unread indicators. Only the ordered poller writes lastMessageId.
    const saveQueue = useRef(Promise.resolve());
    const { alias, token, seenSignatures, unreadPeers, currentPeer, isLoggedIn, atRestKey } = state;
    useEffect(() => {
        if (!isLoggedIn || !alias || !atRestKey) return;
        saveQueue.current = saveQueue.current
            .then(() => persistState({ alias, token, seenSignatures, unreadPeers, currentPeer }, atRestKey))
            .catch(error => console.error('[Storage] Failed to save state:', error));
    }, [alias, token, seenSignatures, unreadPeers, currentPeer, isLoggedIn, atRestKey]);

    const hideChannel = useRef(null);
    useEffect(() => {
        if (!alias || !atRestKey || typeof BroadcastChannel === 'undefined') return;
        const channel = new BroadcastChannel('silentchat-hidden');
        hideChannel.current = channel;
        channel.onmessage = ({ data }) => {
            if (data?.alias === alias) dispatch({ type: 'HIDE_MESSAGE', alias, peer: data.peer, key: data.key });
        };
        return () => {
            hideChannel.current = null;
            channel.close();
        };
    }, [alias, atRestKey]);

    const hideMessage = async (message) => {
        if (!window.confirm(
            'Hide this message in this browser? There is no undo.\n\n' +
            'Other people and devices keep their copies. Signing out clears this preference, so the message may reappear.'
        )) return;
        const key = hiddenMessageKey(message);
        try {
            await hideLocalMessage(alias, atRestKey, key);
        } catch {
            alert('Could not hide this message. Please try again.');
            return;
        }
        if (stateRef.current.atRestKey !== atRestKey) return;
        const action = { type: 'HIDE_MESSAGE', alias, peer: message.peer, key };
        dispatch(action);
        hideChannel.current?.postMessage(action);
    };

    // Live messages can populate a peer before the first history read.
    // Only a completed page establishes that history has been loaded.
    const historyLoaded = !!state.peerHistoryMeta[currentPeer];
    useLayoutEffect(() => {
        if (!isLoggedIn || !atRestKey || !currentPeer || historyLoaded) return;
        let cancelled = false;
        dispatch({ type: 'SET_LOADING_MESSAGES_PEER', peer: currentPeer });
        loadPeerMessages(currentPeer, atRestKey, { limit: PAGE_SIZE + 1, hidden: state.hiddenMessages })
            .then(records => {
                if (!cancelled) dispatch({ type: 'HISTORY_PAGE', peer: currentPeer, records });
            })
            .catch(error => {
                if (cancelled) return;
                console.error('[Storage] Failed to load history:', error);
                dispatch({ type: 'SET_LOADING_MESSAGES_PEER', peer: null });
            });
        return () => { cancelled = true; };
    }, [currentPeer, atRestKey, isLoggedIn, historyLoaded, state.hiddenMessages]);

    const loadOlderMessages = async (peer) => {
        const meta = state.peerHistoryMeta[peer];
        if (!meta?.hasMore || !atRestKey || loadingPeerRef.current === peer) return;
        loadingPeerRef.current = peer;
        dispatch({ type: 'SET_LOADING_MESSAGES_PEER', peer });
        try {
            const records = await loadPeerMessages(peer, atRestKey, {
                limit: PAGE_SIZE + 1,
                hidden: state.hiddenMessages,
                before: meta.before
            });
            if (stateRef.current.atRestKey === atRestKey) dispatch({ type: 'HISTORY_PAGE', peer, records });
        } catch (error) {
            console.error('[Storage] Failed to load older messages:', error);
            if (stateRef.current.currentPeer === peer) dispatch({ type: 'SET_LOADING_MESSAGES_PEER', peer: null });
        } finally {
            if (loadingPeerRef.current === peer) loadingPeerRef.current = null;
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
            const savedState = await loadState(key, fetchMessageTimes);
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
            // Reimporting an identity from older versions may leave pins
            // encrypted under the previous salt. Preserve it for that alias.
            const salt = await db.getConfig(`atRestSalt_${alias}`) || generateSalt();
            const key = await deriveAtRestKey(passphrase, salt);
            // Migrate any existing plaintext data
            await db.migrateToEncrypted(key);
            // Save identity keys encrypted
            await saveKeys(alias, stateRef.current.keyPair, key, salt);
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
                    const overwrite = window.confirm(
                        `An encrypted identity for '@${alias}' already exists on this device.\n\n` +
                        'Replace it with the imported identity file?'
                    );
                    if (!overwrite) {
                        await releaseIdentity(importedIdentity.keyPair?.secret).catch(() => {});
                        dispatch({ type: 'LOGIN_STATUS', status: '' });
                        return;
                    }
                    // Keep the existing identity intact until login and encrypted setup succeed.
                } else {
                    await db.setConfig('alias', alias);
                    dispatch({ type: 'NEEDS_PASSPHRASE', alias });
                    return;
                }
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

    const recoverPins = async () => {
        const { alias, keyPair, atRestKey } = stateRef.current;
        if (!window.confirm(
            `Reset saved contact fingerprints for @${alias} on this device?\n\n` +
            'SilentChat will trust the next public key it receives for each contact. ' +
            'Verify contacts again before sharing sensitive information. Your identity and messages will stay on this device.'
        )) return;
        try {
            await resetUnreadablePins(alias, atRestKey, keyPair);
            dispatch({ type: 'PINS_RECOVERED' });
        } catch {
            alert('Could not reset contact fingerprints. Reload and unlock your identity again.');
        }
    };

    const logout = async () => {
        if (!window.confirm(
            'Sign out and erase all SilentChat data in this browser?\n\n' +
            'This deletes local identities for all accounts, messages and contact fingerprints. ' +
            'You need an identity backup to sign back in. Your passphrase alone cannot restore access.'
        )) return;

        const session = stateRef.current;
        dispatch({ type: 'LOGOUT' });
        try {
            // Local deletion must also work offline and while the app is locked.
            const cleared = db.clearSession();
            await Promise.all([
                cleared,
                Promise.allSettled([
                    disablePushNotifications(session, null, { signingOut: true }),
                    clearLocalMedia(),
                    releaseAllIdentities(),
                ]),
            ]);
            // Push preferences are removed by disablePushNotifications.
            // Leave unrelated storage on the same origin alone.
            window.location.reload();
        } catch (error) {
            console.error('Local data removal failed:', error);
            alert('SilentChat could not finish deleting local data. Clear site data for this app in your browser.');
            window.location.reload();
        }
    };

    // Sync Web Push subscription state once logged in and unlocked
    useEffect(() => {
        if (!state.isLoggedIn || !state.token || !state.atRestKey) return;
        let cancelled = false;
        syncExistingPushSubscription(stateRef.current, dispatch)
            .then((status) => {
                if (!cancelled) {
                    dispatch({ type: 'SET_PUSH_STATUS', status });
                }
            })
            .catch(() => {});
        return () => {
            cancelled = true;
        };
    }, [state.isLoggedIn, state.token, state.atRestKey]);

    const togglePushNotifications = async () => {
        const current = stateRef.current.pushStatus;
        if (current === 'busy') return;

        if (current === 'ios-install-required') {
            alert(
                'To enable push notifications on iPhone/iPad:\n\n' +
                '1. Tap the Share button in Safari\n' +
                '2. Tap "Add to Home Screen"\n' +
                '3. Open SilentChat from your Home Screen and tap the bell icon'
            );
            return;
        }

        if (current === 'denied') {
            alert('Notifications are blocked for this site. Re-enable them in your browser or device settings.');
            return;
        }

        if (current === 'unsupported') {
            alert('Push notifications are not supported in this browser context (HTTPS or localhost required).');
            return;
        }

        dispatch({ type: 'SET_PUSH_STATUS', status: 'busy' });
        try {
            if (current === 'subscribed') {
                const next = await disablePushNotifications(stateRef.current, dispatch);
                dispatch({ type: 'SET_PUSH_STATUS', status: next });
            } else {
                const next = await enablePushNotifications(stateRef.current, dispatch);
                dispatch({ type: 'SET_PUSH_STATUS', status: next });
            }
        } catch (e) {
            console.error('[Push] Toggle failed:', e);
            alert(e.message || 'Could not update notification settings.');
            const fallback = await syncExistingPushSubscription(stateRef.current, dispatch).catch(() => 'unsubscribed');
            dispatch({ type: 'SET_PUSH_STATUS', status: fallback });
        }
    };

    // WebSocket and polling share in-flight deliveries and a single sync loop.
    useEffect(() => {
        if (!isLoggedIn || !state.keyPair || !token || !atRestKey || state.pinError) return;

        const controller = new AbortController();
        const { signal } = controller;
        const inFlight = new Map();
        let syncing = false;
        let syncAgain = false;
        let syncTimer;
        let reconnectTimer;
        let pingTimer;
        let ws;

        const receive = (msg) => {
            if (msg.id == null) return handleIncomingMessage(msg, stateRef.current, dispatch, signal);
            if (!inFlight.has(msg.id)) {
                const task = handleIncomingMessage(msg, stateRef.current, dispatch, signal)
                    .finally(() => inFlight.delete(msg.id));
                inFlight.set(msg.id, task);
            }
            return inFlight.get(msg.id);
        };

        const sync = async () => {
            if (signal.aborted) return;
            if (syncing) {
                syncAgain = true;
                return;
            }
            clearTimeout(syncTimer);
            syncing = true;
            let retry = false;
            try {
                await pollMessages(stateRef.current, dispatch, signal, receive);
            } catch (error) {
                if (signal.aborted || error.code === 'PIN_STORE_LOCKED') return;
                retry = true;
                if (error.message === 'AUTH_EXPIRED') {
                    try {
                        const renewed = await refreshToken(alias, stateRef.current.keyPair);
                        if (!signal.aborted) dispatch({ type: 'SET_TOKEN', token: renewed });
                    } catch (refreshError) {
                        console.error('[Sync] Could not renew session:', refreshError);
                    }
                } else {
                    console.error('[Sync] Will retry:', error);
                }
            } finally {
                syncing = false;
                if (!signal.aborted) {
                    const delay = retry || ws?.readyState !== WebSocket.OPEN ? 3000 : 30000;
                    syncTimer = setTimeout(sync, syncAgain ? 0 : delay);
                    syncAgain = false;
                }
            }
        };

        const closeSocket = () => {
            clearInterval(pingTimer);
            clearTimeout(reconnectTimer);
            if (ws) {
                ws.onclose = ws.onmessage = ws.onopen = null;
                ws.close();
            }
            wsRef.current = null;
        };

        const connect = () => {
            closeSocket();
            dispatch({ type: 'SET_WS_CONNECTED', connected: false });
            ws = connectWebSocket(token, msg => {
                receive(msg).catch(error => {
                    if (signal.aborted || error.code === 'PIN_STORE_LOCKED') return;
                    console.error('[WS] Delivery failed, requesting sync:', error);
                    sync();
                });
            }, null, () => {
                clearInterval(pingTimer);
                wsRef.current = null;
                dispatch({ type: 'SET_WS_CONNECTED', connected: false });
                sync();
                reconnectTimer = setTimeout(connect, 5000);
            });
            ws.onopen = () => {
                wsRef.current = ws;
                dispatch({ type: 'SET_WS_CONNECTED', connected: true });
                pingTimer = setInterval(() => sendWebSocketPing(ws), 30000);
                sync();
            };
        };

        // A suspended phone can report OPEN for a socket that no longer works.
        const getConnectionKey = () => {
            const conn = navigator.connection;
            return conn ? `${conn.type || ''}|${conn.effectiveType || ''}` : '';
        };
        let lastConnectionKey = getConnectionKey();

        const resume = (event) => {
            if (document.hidden) return;
            if (event?.type === 'pageshow' && !event.persisted &&
                (ws?.readyState === WebSocket.OPEN || ws?.readyState === WebSocket.CONNECTING)) {
                return;
            }
            if (event?.type === 'change') {
                const nextKey = getConnectionKey();
                const typeChanged = nextKey !== lastConnectionKey;
                lastConnectionKey = nextKey;
                if (!typeChanged && ws?.readyState === WebSocket.OPEN) {
                    return;
                }
            }
            connect();
            sync();
        };
        document.addEventListener('visibilitychange', resume);
        window.addEventListener('pageshow', resume);
        window.addEventListener('online', resume);
        navigator.connection?.addEventListener('change', resume);
        connect();
        sync();

        return () => {
            controller.abort();
            clearTimeout(syncTimer);
            closeSocket();
            document.removeEventListener('visibilitychange', resume);
            window.removeEventListener('pageshow', resume);
            window.removeEventListener('online', resume);
            navigator.connection?.removeEventListener('change', resume);
        };
    }, [isLoggedIn, alias, state.keyPair, token, atRestKey, state.pinError]);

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
        const fileName = `${alias}-identity.txt`;

        // Prefer native Share Sheet ("Save to Files") on mobile / standalone iOS PWAs where <a download> can silently fail
        const useMobileShare =
            typeof window !== 'undefined' &&
            (Boolean(window.navigator.standalone) ||
                Boolean(window.matchMedia?.('(display-mode: standalone)')?.matches) ||
                /iPad|iPhone|iPod|Android/i.test(navigator.userAgent || ''));

        if (useMobileShare && typeof navigator !== 'undefined' && navigator.canShare && typeof File !== 'undefined') {
            try {
                const file = new File([content], fileName, { type: 'text/plain' });
                if (navigator.canShare({ files: [file] })) {
                    await navigator.share({
                        title: `SilentChat identity (${alias})`,
                        files: [file],
                    });
                    return;
                }
            } catch (err) {
                if (err?.name === 'AbortError') return;
                // Fall through to standard anchor download
            }
        }

        const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = fileName;
        a.rel = 'noopener';
        a.style.display = 'none';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        // Delay revoking Blob URL so Safari/iOS/Firefox finish reading the download asynchronously
        setTimeout(() => URL.revokeObjectURL(url), 60000);
    };

    const importIdentity = async (fileContent) => {
        dispatch({ type: 'LOGIN_STATUS', status: 'Importing identity...' });
        try {
            const normalized = String(fileContent || '').replace(/^\uFEFF/, '').trim();
            const aliasMatch = normalized.match(/#\s*SilentChat identity:\s*([a-zA-Z0-9._:-]+)/i);
            if (!aliasMatch) throw new Error('Invalid identity file — missing alias header.');
            const alias = aliasMatch[1].trim().toLowerCase();

            const seedMatch = normalized.match(/(sc2:[A-Za-z0-9+/=_-]+)/);
            const seed = seedMatch?.[1]?.trim();
            if (!seed) {
                throw new Error('Unsupported identity file — only post-quantum sc2: identities are supported.');
            }
            const pair = await identity(seed);
            // Keep imported v2 seed in memory only until passphrase encryption completes.
            await login(alias, { keyPair: pair, publicKeyPem: pair.public });
        } catch (e) {
            dispatch({ type: 'LOGIN_ERROR', error: e.message });
        }
    };

    const value = {
        state,
        dispatch,
        login,
        logout,
        recoverPins,
        unlockWithPassphrase,
        setupPassphrase,
        exportIdentity,
        importIdentity,
        loadOlderMessages,
        hideMessage,
        togglePushNotifications,
    };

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
