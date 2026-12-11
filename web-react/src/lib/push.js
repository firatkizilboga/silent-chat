/**
 * SilentChat - Web Push Subscription Manager (VAPID)
 *
 * Works across desktop browsers, Android, and iOS 16.4+ Home Screen PWAs.
 */

import { apiRequest, refreshToken } from './api.js';
import { getServiceWorkerRegistration } from './mediaSw.js';

const AUTO_PUSH_KEY = 'silentchat_auto_push';
let webPushSubscribed = false;

export function isWebPushActive() {
    return webPushSubscribed;
}

export function shouldAutoResubscribePush() {
    try {
        return localStorage.getItem(AUTO_PUSH_KEY) === '1';
    } catch {
        return false;
    }
}

export function setAutoResubscribePush(enabled) {
    try {
        if (enabled) {
            localStorage.setItem(AUTO_PUSH_KEY, '1');
        } else {
            localStorage.removeItem(AUTO_PUSH_KEY);
        }
    } catch {
        // Ignore storage errors
    }
}

function urlBase64ToUint8Array(base64String) {
    const cleaned = base64String.trim().replace(/-/g, '+').replace(/_/g, '/');
    const padding = '='.repeat((4 - (cleaned.length % 4)) % 4);
    const rawData = atob(cleaned + padding);
    const output = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; i++) {
        output[i] = rawData.charCodeAt(i);
    }
    return output;
}

function uint8ArraysEqual(a, b) {
    if (!a || !b || a.byteLength !== b.byteLength) return false;
    const va = new Uint8Array(a);
    const vb = new Uint8Array(b);
    for (let i = 0; i < va.length; i++) {
        if (va[i] !== vb[i]) return false;
    }
    return true;
}

export function isIosNonStandalone() {
    if (typeof window === 'undefined' || typeof navigator === 'undefined') return false;
    const ua = navigator.userAgent || '';
    const isIos =
        /iPad|iPhone|iPod/.test(ua) ||
        (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
    if (!isIos) return false;

    const isStandalone =
        Boolean(window.navigator.standalone) ||
        Boolean(window.matchMedia?.('(display-mode: standalone)')?.matches);
    return !isStandalone;
}

function buildRefreshContext(state, dispatch) {
    if (!state?.alias || !state?.keyPair || !dispatch) return null;
    return { alias: state.alias, keyPair: state.keyPair, dispatch, refreshToken };
}

async function authedPushRequest(endpoint, body, state, dispatch) {
    return apiRequest(
        endpoint,
        {
            method: 'POST',
            body: JSON.stringify(body),
        },
        state?.token || null,
        null,
        buildRefreshContext(state, dispatch)
    );
}

async function fetchVapidPublicKey() {
    const res = await apiRequest('/push/vapid-public-key', { method: 'GET', noAuth: true });
    if (!res.ok) {
        throw new Error(`Failed to fetch server push key (HTTP ${res.status})`);
    }
    const data = await res.json();
    if (!data?.publicKey) {
        throw new Error('Server did not return a VAPID public key');
    }
    return data.publicKey;
}

function serializeSubscription(sub) {
    const json = sub.toJSON();
    if (!json?.endpoint || !json?.keys?.p256dh || !json?.keys?.auth) {
        throw new Error('Browser returned an incomplete push subscription');
    }
    return {
        endpoint: json.endpoint,
        keys: {
            p256dh: json.keys.p256dh,
            auth: json.keys.auth,
        },
    };
}

export async function getPushStatus() {
    if (typeof window === 'undefined') return 'unsupported';
    if (!window.isSecureContext) return 'unsupported';
    if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) {
        return isIosNonStandalone() ? 'ios-install-required' : 'unsupported';
    }
    if (Notification.permission === 'denied') {
        webPushSubscribed = false;
        return 'denied';
    }
    if (Notification.permission !== 'granted') {
        webPushSubscribed = false;
        return 'unsubscribed';
    }

    const reg = await getServiceWorkerRegistration();
    if (!reg?.pushManager) {
        webPushSubscribed = false;
        return isIosNonStandalone() ? 'ios-install-required' : 'unsupported';
    }

    const sub = await reg.pushManager.getSubscription();
    webPushSubscribed = Boolean(sub);
    return sub ? 'subscribed' : 'unsubscribed';
}

export async function syncExistingPushSubscription(state, dispatch) {
    const status = await getPushStatus();
    if (!state?.token) return status;

    if (status !== 'subscribed') {
        if (
            status === 'unsubscribed' &&
            typeof Notification !== 'undefined' &&
            Notification.permission === 'granted' &&
            shouldAutoResubscribePush()
        ) {
            try {
                return await enablePushNotifications(state, dispatch);
            } catch (err) {
                console.warn('[Push] Auto-resubscribe after identity switch requires user tap:', err);
            }
        }
        return status;
    }

    try {
        const reg = await getServiceWorkerRegistration();
        const sub = await reg?.pushManager?.getSubscription();
        if (!sub) {
            webPushSubscribed = false;
            return 'unsubscribed';
        }

        const vapidKeyB64 = await fetchVapidPublicKey();
        const expectedKey = urlBase64ToUint8Array(vapidKeyB64);
        const currentKey = sub.options?.applicationServerKey;

        let activeSub = sub;
        if (currentKey && !uint8ArraysEqual(currentKey, expectedKey)) {
            await sub.unsubscribe().catch(() => {});
            activeSub = await reg.pushManager.subscribe({
                userVisibleOnly: true,
                applicationServerKey: expectedKey,
            });
        }

        // Re-binds this device endpoint to the currently active identity on the server
        const res = await authedPushRequest('/push/subscribe', serializeSubscription(activeSub), state, dispatch);
        if (res.ok) {
            webPushSubscribed = true;
            setAutoResubscribePush(true);
            return 'subscribed';
        }
    } catch (err) {
        console.warn('[Push] Failed to sync existing push subscription:', err);
    }

    return status;
}

export async function enablePushNotifications(state, dispatch) {
    if (typeof window === 'undefined' || !window.isSecureContext) {
        throw new Error('Push notifications require HTTPS (or localhost).');
    }

    if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) {
        if (isIosNonStandalone()) {
            throw new Error(
                'On iPhone/iPad, tap Share → Add to Home Screen first, then open SilentChat from your Home Screen to enable notifications.'
            );
        }
        throw new Error('Push notifications are not supported in this browser.');
    }

    // Request permission directly inside the user click/tap gesture (required by iOS/Safari)
    let permission = Notification.permission;
    if (permission === 'default') {
        permission = await Notification.requestPermission();
    }
    if (permission !== 'granted') {
        webPushSubscribed = false;
        return permission === 'denied' ? 'denied' : 'unsubscribed';
    }

    const reg = await getServiceWorkerRegistration();
    if (!reg?.pushManager) {
        throw new Error('Service Worker failed to initialize.');
    }

    const vapidKeyB64 = await fetchVapidPublicKey();
    const applicationServerKey = urlBase64ToUint8Array(vapidKeyB64);

    let sub = await reg.pushManager.getSubscription();
    if (sub && sub.options?.applicationServerKey && !uint8ArraysEqual(sub.options.applicationServerKey, applicationServerKey)) {
        await sub.unsubscribe().catch(() => {});
        sub = null;
    }

    if (!sub) {
        sub = await reg.pushManager.subscribe({
            userVisibleOnly: true,
            applicationServerKey,
        });
    }

    const res = await authedPushRequest('/push/subscribe', serializeSubscription(sub), state, dispatch);
    if (!res.ok) {
        throw new Error(`Failed to register push subscription (HTTP ${res.status})`);
    }

    webPushSubscribed = true;
    setAutoResubscribePush(true);
    return 'subscribed';
}

export async function disablePushNotifications(state = null, dispatch = null, { signingOut = false } = {}) {
    webPushSubscribed = false;
    setAutoResubscribePush(false);
    if (typeof window === 'undefined' || !('serviceWorker' in navigator) || !window.isSecureContext) {
        return 'unsubscribed';
    }

    try {
        const reg = await navigator.serviceWorker.getRegistration(import.meta.env.BASE_URL);
        if (signingOut && reg?.getNotifications) {
            const notifications = await reg.getNotifications().catch(() => []);
            notifications.forEach(notification => notification.close());
        }
        const sub = await reg?.pushManager?.getSubscription();
        if (sub) {
            if (signingOut && state?.token) {
                // Best-effort remote cleanup. Never wait on the network or
                // refresh credentials while erasing local account state.
                apiRequest('/push/unsubscribe', {
                    method: 'POST', keepalive: true, body: JSON.stringify({ endpoint: sub.endpoint })
                }, state.token).catch(() => {});
            } else if (state?.token) {
                await authedPushRequest('/push/unsubscribe', { endpoint: sub.endpoint }, state, dispatch).catch(() => {});
            }
            await sub.unsubscribe().catch(() => {});
        }
    } catch (err) {
        console.warn('[Push] Error while unsubscribing push notifications:', err);
    }

    return window.Notification?.permission === 'denied' ? 'denied' : 'unsubscribed';
}
