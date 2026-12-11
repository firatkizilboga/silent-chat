/**
 * SilentChat - Service Worker
 *
 * 1. Web Push notifications (`push` + `notificationclick`) for iOS 16.4+ Home Screen PWAs,
 *    Android, and desktop browsers — zero-knowledge wakeups even when the app is closed.
 * 2. Local in-memory HTTP 206 Partial Content media streaming (`/__local_media__/*`) so
 *    Safari/WebKit AVPlayer can seek and play decrypted video/audio attachments reliably.
 */

const MEDIA_PREFIX = '/__local_media__/';
const mediaStore = new Map();

self.addEventListener('install', () => {
    self.skipWaiting();
});

self.addEventListener('activate', (event) => {
    event.waitUntil(self.clients.claim());
});

// ========================================
// Web Push Notifications
// ========================================
self.addEventListener('push', (event) => {
    let payload = {
        title: 'silentchat',
        body: 'New encrypted message',
        tag: 'silentchat-message',
        url: '/',
    };

    if (event.data) {
        try {
            const parsed = event.data.json();
            if (parsed && typeof parsed === 'object') {
                payload = { ...payload, ...parsed };
            }
        } catch {
            try {
                const text = event.data.text();
                if (text) payload.body = text;
            } catch {
                // Keep default zero-knowledge notification text
            }
        }
    }

    event.waitUntil(
        self.registration.showNotification(payload.title || 'silentchat', {
            body: payload.body || 'New encrypted message',
            icon: '/icon-192.png',
            badge: '/icon-192.png',
            tag: payload.tag || 'silentchat-message',
            renotify: true,
            data: { url: payload.url || '/' },
        })
    );
});

self.addEventListener('notificationclick', (event) => {
    event.notification.close();
    const targetUrl = new URL(event.notification.data?.url || '/', self.location.origin).href;

    event.waitUntil(
        self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windowClients) => {
            for (const client of windowClients) {
                if (client.url.startsWith(self.location.origin) && 'focus' in client) {
                    return client.focus();
                }
            }
            if (self.clients.openWindow) {
                return self.clients.openWindow(targetUrl);
            }
            return undefined;
        })
    );
});

// ========================================
// Local In-Memory 206 Media Streaming
// ========================================
self.addEventListener('message', (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'CLEAR_MEDIA') {
        mediaStore.clear();
        event.ports?.[0]?.postMessage({ ok: true });
        return;
    }

    if (msg.type === 'REGISTER_MEDIA' && msg.id && msg.blob) {
        const type = msg.mimeType || msg.blob.type || 'application/octet-stream';
        mediaStore.set(msg.id, {
            blob: msg.blob,
            type,
            size: msg.blob.size,
        });
        event.ports?.[0]?.postMessage({ ok: true });
        return;
    }

    if (msg.type === 'UNREGISTER_MEDIA' && msg.id) {
        mediaStore.delete(msg.id);
        event.ports?.[0]?.postMessage({ ok: true });
    }
});

async function requestMediaFromClients(id) {
    const windowClients = await self.clients.matchAll({
        type: 'window',
        includeUncontrolled: false,
    });

    for (const client of windowClients) {
        const entry = await new Promise((resolve) => {
            const channel = new MessageChannel();
            const timer = setTimeout(() => resolve(null), 1500);
            channel.port1.onmessage = (event) => {
                clearTimeout(timer);
                resolve(event.data || null);
            };
            try {
                client.postMessage({ type: 'REQUEST_MEDIA', id }, [channel.port2]);
            } catch {
                clearTimeout(timer);
                resolve(null);
            }
        });

        if (entry?.blob) {
            const normalized = {
                blob: entry.blob,
                type: entry.mimeType || entry.blob.type || 'application/octet-stream',
                size: entry.blob.size,
            };
            mediaStore.set(id, normalized);
            return normalized;
        }
    }

    return null;
}

function parseByteRange(rangeHeader, totalSize) {
    if (!rangeHeader || totalSize <= 0) return null;
    const match = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader.trim());
    if (!match) return null;

    const [, startStr, endStr] = match;
    let start;
    let end;

    if (startStr === '' && endStr !== '') {
        const suffix = Number(endStr);
        if (!Number.isFinite(suffix) || suffix <= 0) return null;
        start = Math.max(0, totalSize - suffix);
        end = totalSize - 1;
    } else if (startStr !== '') {
        start = Number(startStr);
        end = endStr !== '' ? Math.min(Number(endStr), totalSize - 1) : totalSize - 1;
    } else {
        return null;
    }

    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start > end || start >= totalSize) {
        return null;
    }

    return { start, end };
}

async function handleMediaRequest(request, id) {
    let entry = mediaStore.get(id);
    if (!entry) {
        entry = await requestMediaFromClients(id);
    }
    if (!entry) {
        return new Response('Media not found', { status: 404 });
    }

    const total = entry.size;
    const baseHeaders = {
        'Content-Type': entry.type,
        'Accept-Ranges': 'bytes',
        'Cache-Control': 'no-store',
    };

    if (request.method === 'HEAD') {
        return new Response(null, {
            status: 200,
            headers: {
                ...baseHeaders,
                'Content-Length': String(total),
            },
        });
    }

    const rangeHeader = request.headers.get('range');
    if (rangeHeader) {
        const parsed = parseByteRange(rangeHeader, total);
        if (!parsed) {
            return new Response('Range Not Satisfiable', {
                status: 416,
                headers: {
                    ...baseHeaders,
                    'Content-Range': `bytes */${total}`,
                },
            });
        }

        const { start, end } = parsed;
        const chunk = entry.blob.slice(start, end + 1, entry.type);
        return new Response(chunk, {
            status: 206,
            statusText: 'Partial Content',
            headers: {
                ...baseHeaders,
                'Content-Range': `bytes ${start}-${end}/${total}`,
                'Content-Length': String(end - start + 1),
            },
        });
    }

    return new Response(entry.blob, {
        status: 200,
        headers: {
            ...baseHeaders,
            'Content-Length': String(total),
        },
    });
}

self.addEventListener('fetch', (event) => {
    const url = new URL(event.request.url);
    if (url.origin !== self.location.origin || !url.pathname.startsWith(MEDIA_PREFIX)) {
        return;
    }

    const rest = url.pathname.slice(MEDIA_PREFIX.length);
    const slashIndex = rest.indexOf('/');
    const id = slashIndex === -1 ? rest : rest.slice(0, slashIndex);
    if (!id) return;

    event.respondWith(handleMediaRequest(event.request, decodeURIComponent(id)));
});
