/**
 * SilentChat - Local Media Service Worker Bridge
 *
 * Streams decrypted video/audio Blobs through /__local_media__/<id>/<filename>
 * with HTTP 206 Partial Content support (required by Apple/WebKit AVPlayer),
 * falling back cleanly to Blob URLs if Service Workers are unavailable.
 */

const localMediaRegistry = new Map();
let swRegistrationPromise = null;
let swInitPromise = null;
let messageListenerAttached = false;
let visibilityUpdaterAttached = false;
let lastSwCheck = 0;
let nextId = 1;

function attachVisibilitySwUpdater() {
    if (visibilityUpdaterAttached || typeof document === 'undefined') return;
    visibilityUpdaterAttached = true;
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState !== 'visible') return;
        const now = Date.now();
        if (now - lastSwCheck < 60_000) return;
        lastSwCheck = now;
        swRegistrationPromise?.then((reg) => reg?.update().catch(() => {}));
    });
}

function attachSwMessageListener() {
    if (messageListenerAttached || typeof navigator === 'undefined' || !navigator.serviceWorker) {
        return;
    }
    messageListenerAttached = true;
    navigator.serviceWorker.addEventListener('message', (event) => {
        const msg = event.data;
        if (msg?.type === 'REQUEST_MEDIA' && msg.id) {
            const entry = localMediaRegistry.get(msg.id);
            event.ports?.[0]?.postMessage(entry || null);
        }
    });
}

function waitForController(timeoutMs = 1500) {
    if (navigator.serviceWorker.controller) {
        return Promise.resolve(navigator.serviceWorker.controller);
    }
    return new Promise((resolve) => {
        const timer = setTimeout(() => {
            navigator.serviceWorker.removeEventListener('controllerchange', onChange);
            resolve(navigator.serviceWorker.controller || null);
        }, timeoutMs);

        const onChange = () => {
            if (navigator.serviceWorker.controller) {
                clearTimeout(timer);
                navigator.serviceWorker.removeEventListener('controllerchange', onChange);
                resolve(navigator.serviceWorker.controller);
            }
        };

        navigator.serviceWorker.addEventListener('controllerchange', onChange);
    });
}

export function getServiceWorkerRegistration() {
    if (typeof window === 'undefined' || !('serviceWorker' in navigator) || !window.isSecureContext) {
        return Promise.resolve(null);
    }

    attachSwMessageListener();
    attachVisibilitySwUpdater();

    if (!swRegistrationPromise) {
        const swUrl = new URL(`${import.meta.env.BASE_URL}sw.js`, window.location.origin);
        swRegistrationPromise = navigator.serviceWorker
            .register(swUrl.href, { scope: import.meta.env.BASE_URL })
            .then(() => navigator.serviceWorker.ready)
            .catch((err) => {
                console.warn('[SW] Service worker registration failed:', err);
                swRegistrationPromise = null;
                return null;
            });
    }

    return swRegistrationPromise;
}

export function initMediaServiceWorker() {
    if (!swInitPromise) {
        swInitPromise = getServiceWorkerRegistration()
            .then((reg) => (reg ? waitForController(1500) : null))
            .catch((err) => {
                console.warn('[MediaSW] Service worker unavailable, using blob URLs:', err);
                return null;
            });
    }

    return swInitPromise;
}

function postToWorker(worker, message, timeoutMs = 1500) {
    return new Promise((resolve) => {
        const channel = new MessageChannel();
        const timer = setTimeout(() => resolve(false), timeoutMs);
        channel.port1.onmessage = (event) => {
            clearTimeout(timer);
            resolve(Boolean(event.data?.ok));
        };
        try {
            worker.postMessage(message, [channel.port2]);
        } catch {
            clearTimeout(timer);
            resolve(false);
        }
    });
}

function sanitizeFileName(name, mimeType) {
    const base = (typeof name === 'string' && name.trim() ? name.trim() : 'media')
        .split(/[\\/]/)
        .pop()
        .replace(/[^a-zA-Z0-9._-]/g, '_');

    if (/\.[a-z0-9]{2,5}$/i.test(base)) {
        return base;
    }

    const extByMime = {
        'video/mp4': '.mp4',
        'video/quicktime': '.mov',
        'video/webm': '.webm',
        'video/ogg': '.ogv',
        'audio/mpeg': '.mp3',
        'audio/mp4': '.m4a',
        'audio/wav': '.wav',
        'audio/ogg': '.ogg',
        'audio/aac': '.aac',
    };
    return base + (extByMime[mimeType] || '.bin');
}

export async function clearLocalMedia() {
    localMediaRegistry.clear();
    const worker = navigator.serviceWorker?.controller;
    if (worker) await postToWorker(worker, { type: 'CLEAR_MEDIA' });
}

export async function registerStreamableMedia(blob, mimeType, fileName) {
    const controller = await initMediaServiceWorker();
    if (!controller) {
        return null;
    }

    const id = `${Date.now().toString(36)}-${nextId++}`;
    const resolvedMime = mimeType || blob.type || 'application/octet-stream';
    localMediaRegistry.set(id, { blob, mimeType: resolvedMime });

    const ok = await postToWorker(controller, {
        type: 'REGISTER_MEDIA',
        id,
        blob,
        mimeType: resolvedMime,
    });

    if (!ok) {
        localMediaRegistry.delete(id);
        return null;
    }

    const safeName = sanitizeFileName(fileName, resolvedMime);
    const url = `${import.meta.env.BASE_URL}__local_media__/${encodeURIComponent(id)}/${encodeURIComponent(safeName)}`;

    return {
        url,
        release() {
            localMediaRegistry.delete(id);
            const active = navigator.serviceWorker?.controller;
            if (active) {
                try {
                    active.postMessage({ type: 'UNREGISTER_MEDIA', id });
                } catch {
                    // Ignore teardown errors
                }
            }
        },
    };
}
