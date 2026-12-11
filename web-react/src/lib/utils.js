/**
 * SilentChat - Utility Functions
 */

export function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
}

export function base64ToArrayBuffer(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
}

export function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

export function formatFileSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
}

export function getFileIcon(mimeType) {
    if (mimeType.includes('pdf')) return '📄';
    if (mimeType.includes('word') || mimeType.includes('document')) return '📝';
    if (mimeType.includes('text')) return '📃';
    return '📎';
}

const EXTENSION_MIME_MAP = {
    mp4: 'video/mp4',
    m4v: 'video/mp4',
    mov: 'video/quicktime',
    webm: 'video/webm',
    ogv: 'video/ogg',
    mkv: 'video/x-matroska',
    avi: 'video/x-msvideo',
    '3gp': 'video/3gpp',
    mp3: 'audio/mpeg',
    m4a: 'audio/mp4',
    wav: 'audio/wav',
    ogg: 'audio/ogg',
    oga: 'audio/ogg',
    opus: 'audio/opus',
    aac: 'audio/aac',
    flac: 'audio/flac',
    png: 'image/png',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    gif: 'image/gif',
    webp: 'image/webp',
    svg: 'image/svg+xml',
    avif: 'image/avif',
};

export function inferMimeType(fileName = '', fallback = 'application/octet-stream') {
    if (typeof fileName === 'string') {
        const dotIndex = fileName.lastIndexOf('.');
        if (dotIndex !== -1 && dotIndex < fileName.length - 1) {
            const ext = fileName.slice(dotIndex + 1).toLowerCase();
            if (EXTENSION_MIME_MAP[ext]) {
                return EXTENSION_MIME_MAP[ext];
            }
        }
    }
    return fallback;
}

export function resolveAttachmentMimeType(type, name, dataUrl) {
    const isSpecific = (mime) =>
        typeof mime === 'string' && mime.trim() && mime.trim() !== 'application/octet-stream';

    if (isSpecific(type)) return type.trim();

    if (typeof dataUrl === 'string' && dataUrl.startsWith('data:')) {
        const commaIndex = dataUrl.indexOf(',');
        if (commaIndex !== -1) {
            const headerMime = dataUrl.slice(5, commaIndex).split(';')[0].trim();
            if (isSpecific(headerMime)) return headerMime;
        }
    }

    return inferMimeType(name, 'application/octet-stream');
}

export function dataUrlToBlob(dataUrl, fallbackType = 'application/octet-stream') {
    if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:')) return null;
    const commaIndex = dataUrl.indexOf(',');
    if (commaIndex === -1) return null;

    const header = dataUrl.slice(5, commaIndex);
    const payload = dataUrl.slice(commaIndex + 1);
    const isBase64 = /;base64(?:;|$)/i.test(header);
    const headerMime = header.split(';')[0].trim();
    const mimeType =
        (fallbackType && fallbackType !== 'application/octet-stream' ? fallbackType : '') ||
        headerMime ||
        'application/octet-stream';

    try {
        if (isBase64) {
            const binary = atob(payload.replace(/\s+/g, ''));
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return new Blob([bytes], { type: mimeType });
        }
        return new Blob([decodeURIComponent(payload)], { type: mimeType });
    } catch {
        return null;
    }
}

export async function fileToBase64(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = reject;
        reader.readAsDataURL(file);
    });
}

export function requestNotificationPermission() {
    if (!("Notification" in window)) return;
    if (Notification.permission === "granted") return;

    Notification.requestPermission().then(permission => {
        if (permission === "granted") {
            console.log("Notification permission granted");
        }
    });
}

export function showNotification(title, body) {
    if (Notification.permission === "granted") {
        new Notification(title, { body });
    }
}
