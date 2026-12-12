/**
 * SilentChat - Message List Component
 */

import { useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import {
    dataUrlToBlob,
    formatFileSize,
    getFileIcon,
    resolveAttachmentMimeType,
} from '../lib/utils';
import { messageKey } from '../lib/messages';
import { registerStreamableMedia } from '../lib/mediaSw';

function createAttachmentMediaStore(data, mimeType, fileName, streamable) {
    let snapshot = { playbackUrl: null, downloadUrl: null };
    return {
        subscribe(onStoreChange) {
            if (typeof data !== 'string' || !data.startsWith('data:')) {
                return () => {};
            }
            const blob = dataUrlToBlob(data, mimeType);
            if (!blob) {
                snapshot = { playbackUrl: data, downloadUrl: data };
                onStoreChange();
                return () => {};
            }

            let disposed = false;
            let swHandle = null;
            const blobUrl = URL.createObjectURL(blob);

            if (!streamable) {
                snapshot = { playbackUrl: blobUrl, downloadUrl: blobUrl };
                onStoreChange();
            } else {
                snapshot = { playbackUrl: null, downloadUrl: blobUrl };
                onStoreChange();

                registerStreamableMedia(blob, mimeType, fileName)
                    .then((handle) => {
                        if (disposed) {
                            handle?.release();
                            return;
                        }
                        swHandle = handle;
                        snapshot = {
                            playbackUrl: handle?.url || blobUrl,
                            downloadUrl: blobUrl,
                        };
                        onStoreChange();
                    })
                    .catch(() => {
                        if (disposed) return;
                        snapshot = { playbackUrl: blobUrl, downloadUrl: blobUrl };
                        onStoreChange();
                    });
            }

            return () => {
                disposed = true;
                swHandle?.release();
                swHandle = null;
                snapshot = { playbackUrl: null, downloadUrl: null };
                URL.revokeObjectURL(blobUrl);
            };
        },
        getSnapshot() {
            return snapshot;
        },
    };
}

const EMPTY_MEDIA_SNAPSHOT = { playbackUrl: null, downloadUrl: null };

function useAttachmentMedia(data, mimeType, fileName, streamable) {
    const store = useMemo(
        () => createAttachmentMediaStore(data, mimeType, fileName, streamable),
        [data, mimeType, fileName, streamable]
    );
    const urls = useSyncExternalStore(store.subscribe, store.getSnapshot, () => EMPTY_MEDIA_SNAPSHOT);
    if (typeof data === 'string' && data.startsWith('data:')) {
        return urls;
    }
    return { playbackUrl: data, downloadUrl: data };
}

function ensurePlaybackAudioSession() {
    if (typeof navigator !== 'undefined' && navigator.audioSession) {
        try {
            navigator.audioSession.type = 'playback';
        } catch {
            // Ignore browsers that restrict audioSession transitions
        }
    }
}

function DownloadIcon() {
    return (
        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor"
            strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M12 3v12m-5-5 5 5 5-5M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4" />
        </svg>
    );
}

function Attachment({ attachment, onDownload }) {
    const { type, name, data, size } = attachment;
    const resolvedType = resolveAttachmentMimeType(type, name, data);
    const isVideo = resolvedType.startsWith('video/');
    const isAudio = resolvedType.startsWith('audio/');
    const { playbackUrl, downloadUrl } = useAttachmentMedia(data, resolvedType, name, isVideo || isAudio);
    const sizeStr = formatFileSize(size);
    const requestDownload = () => onDownload({ url: downloadUrl, name });
    const download = downloadUrl && (
        <button type="button" className="download-link" title={`Download ${name}`} onClick={requestDownload}>
            <DownloadIcon />
        </button>
    );

    if (resolvedType.startsWith('image/')) {
        return (
            <div className="message-attachment image-attachment">
                {playbackUrl && <img src={playbackUrl} alt={name} loading="lazy" />}
                {download}
            </div>
        );
    }

    if (isVideo) {
        return (
            <div className="message-attachment">
                {playbackUrl && (
                    <video
                        key={playbackUrl}
                        controls
                        controlsList="nodownload"
                        playsInline
                        preload="metadata"
                        onPointerDown={ensurePlaybackAudioSession}
                        onPlay={ensurePlaybackAudioSession}
                    >
                        <source src={playbackUrl} type={resolvedType} />
                        <source src={playbackUrl} />
                    </video>
                )}
                {download}
            </div>
        );
    }

    if (isAudio) {
        return (
            <div className="message-attachment">
                {playbackUrl && (
                    <audio
                        key={playbackUrl}
                        controls
                        controlsList="nodownload"
                        preload="metadata"
                        onPointerDown={ensurePlaybackAudioSession}
                        onPlay={ensurePlaybackAudioSession}
                    >
                        <source src={playbackUrl} type={resolvedType} />
                        <source src={playbackUrl} />
                    </audio>
                )}
                {download}
            </div>
        );
    }

    // Generic file
    const icon = getFileIcon(resolvedType);
    return (
        <div className="message-attachment">
            <button type="button" className="file-download" title={`Download ${name}`}
                disabled={!downloadUrl} onClick={requestDownload}>
                <span className="file-info">
                    <span className="file-icon">{icon}</span>
                    <span className="file-name">{name}</span>
                    <span className="file-size">{sizeStr}</span>
                    <DownloadIcon />
                </span>
            </button>
        </div>
    );
}

function getDayLabel(timestamp) {
    const date = new Date(timestamp);
    const today = new Date();
    const yesterday = new Date();
    yesterday.setDate(today.getDate() - 1);
    if (date.toDateString() === today.toDateString()) return 'Today';
    if (date.toDateString() === yesterday.toDateString()) return 'Yesterday';
    return date.toLocaleDateString([], { month: 'long', day: 'numeric', year: date.getFullYear() !== today.getFullYear() ? 'numeric' : undefined });
}

const HOLD_MS = 500;
const MOVE_TOLERANCE = 10;

export default function MessageList({ messages, currentPeer, isLoading, hasMore, onLoadOlder, onRetry, onHide }) {
    const warningRef = useRef(null);
    const [download, setDownload] = useState(null);
    const requestDownload = file => {
        setDownload(file);
        warningRef.current?.showModal();
    };

    const containerRef = useRef(null);
    const contentRef = useRef(null);
    const followBottom = useRef(true);
    const olderAnchor = useRef(null);
    const lastClientHeight = useRef(0);
    const lastNewestKey = useRef(null);

    const press = useRef(null);
    const held = useRef(false);

    const cancelPress = () => {
        clearTimeout(press.current?.timer);
        press.current = null;
    };
    useLayoutEffect(() => cancelPress, []);

    const startPress = (event, message) => {
        cancelPress();
        if (event.touches.length !== 1 || message.status === 'sending' ||
            event.target.closest('audio, video, .download-link, .delivery-status')) return;

        const bubble = event.currentTarget;
        const { clientX, clientY } = event.touches[0];
        const timer = setTimeout(() => {
            press.current = null;
            if (!bubble.isConnected) return;
            held.current = true;
            onHide(message);
        }, HOLD_MS);
        press.current = { clientX, clientY, timer };
    };

    const movePress = event => {
        if (!press.current) return;
        const { clientX, clientY } = press.current;
        const touch = event.touches[0];
        if (event.touches.length !== 1 ||
            Math.hypot(touch.clientX - clientX, touch.clientY - clientY) > MOVE_TOLERANCE) cancelPress();
    };

    const handleScroll = event => {
        cancelPress();
        const list = event.currentTarget;
        // A viewport shrink (e.g. mobile keyboard opening) can fire scroll
        // before ResizeObserver runs; preserve followBottom until align().
        if (lastClientHeight.current && list.clientHeight !== lastClientHeight.current) {
            lastClientHeight.current = list.clientHeight;
            return;
        }
        followBottom.current = list.scrollHeight - list.scrollTop - list.clientHeight < 32;
    };

    const handleLoadOlder = () => {
        const row = contentRef.current?.querySelector('.message-bubble');
        if (row) olderAnchor.current = { row, top: row.getBoundingClientRect().top };
        followBottom.current = false;
        onLoadOlder?.();
    };

    useLayoutEffect(() => {
        const list = containerRef.current;
        const content = contentRef.current;
        if (!list || !content) return;

        lastClientHeight.current = list.clientHeight;

        const newest = messages.at(-1);
        const newestKey = newest ? messageKey(newest) : null;
        if (newestKey && newestKey !== lastNewestKey.current) {
            if (lastNewestKey.current !== null && newest.sender === 'Me' && newest.status === 'sending') {
                followBottom.current = true;
            }
            lastNewestKey.current = newestKey;
        }

        if (olderAnchor.current && !isLoading) {
            const { row, top } = olderAnchor.current;
            if (row.isConnected) list.scrollTop += row.getBoundingClientRect().top - top;
            olderAnchor.current = null;
        }
        // Also follow media decoding and keyboard resizes, but only when
        // the reader was already at the bottom before the layout changed.
        const align = () => {
            lastClientHeight.current = list.clientHeight;
            if (followBottom.current) list.scrollTop = list.scrollHeight;
        };
        align();
        const observer = new ResizeObserver(align);
        observer.observe(list);
        observer.observe(content);
        return () => observer.disconnect();
    }, [messages, isLoading]);

    if (!currentPeer) {
        return (
            <div className="messages-container" id="messagesContainer" ref={containerRef}>
                <div className="empty-state" id="emptyState">
                    <div className="empty-icon">💬</div>
                    <p>Select a chat to start messaging</p>
                </div>
            </div>
        );
    }

    if (isLoading && messages.length === 0) {
        return (
            <div className="messages-container" id="messagesContainer" ref={containerRef}>
                <div className="empty-state" id="emptyState">
                    <div className="empty-icon">🔓</div>
                    <p>Decrypting messages...</p>
                </div>
            </div>
        );
    }

    if (messages.length === 0 && !hasMore) {
        return (
            <div className="messages-container" id="messagesContainer" ref={containerRef}>
                <div className="empty-state" id="emptyState">
                    <div className="empty-icon">🔐</div>
                    <p>No messages to show</p>
                </div>
            </div>
        );
    }

    return (
        <div className="messages-container" id="messagesContainer" ref={containerRef} onScroll={handleScroll}>
            <div className="message-stack" ref={contentRef}>
                {hasMore && (
                    <div className="empty-state">
                        <button className="import-identity-btn" onClick={handleLoadOlder} disabled={isLoading}>
                            load older messages
                        </button>
                    </div>
                )}
                {messages.map((msg, index) => {
                    const isSent = msg.sender === 'Me';
                    const prevMsg = messages[index - 1];
                    const showDayLabel = msg.timestamp && (!prevMsg || !prevMsg.timestamp ||
                        new Date(msg.timestamp).toDateString() !== new Date(prevMsg.timestamp).toDateString());
                    return (
                        <div key={messageKey(msg)} className={`message-row ${isSent ? 'sent' : 'received'}`}>
                            {showDayLabel && (
                                <div className="day-label">{getDayLabel(msg.timestamp)}</div>
                            )}
                            <div className={`message ${isSent ? 'sent' : 'received'}`}>
                                <div className="message-bubble"
                                    onPointerDown={() => { held.current = false; }}
                                    onTouchStart={event => startPress(event, msg)}
                                    onTouchMove={movePress}
                                    onTouchEnd={cancelPress}
                                    onTouchCancel={cancelPress}
                                    onContextMenu={event => {
                                        if (press.current || held.current) event.preventDefault();
                                    }}
                                    onClickCapture={event => {
                                        // Releasing a held file must not also open the download dialog.
                                        if (held.current && event.detail > 0) {
                                            event.preventDefault();
                                            event.stopPropagation();
                                            held.current = false;
                                        }
                                    }}
                                >
                                    {msg.attachment && (
                                        <Attachment attachment={msg.attachment} onDownload={requestDownload} />
                                    )}
                                    {msg.text && (
                                        <div>{msg.text}</div>
                                    )}
                                    {msg.file && !msg.attachment && <div>{msg.file.name}</div>}
                                    {msg.status === 'sending' && <span className="delivery-status" role="status">Sending…</span>}
                                    {msg.status === 'failed' && (
                                        <button className="delivery-status" title={msg.error} onClick={() => onRetry(msg)}>
                                            Failed — tap to retry
                                        </button>
                                    )}
                                    {msg.timestamp && (
                                        <span className="message-time">
                                            {new Date(msg.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                                        </span>
                                    )}
                                </div>
                                {msg.status !== 'sending' && (
                                    <button type="button" className="hide-message" title="Hide for me"
                                        aria-label="Hide for me" onClick={() => onHide(msg)}>
                                        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                                            strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                            <path d="M3 3l18 18M9 5.5A10 10 0 0 1 12 5c6 0 10 7 10 7s-1 2-3 4M6 7C3.5 9 2 12 2 12s4 7 10 7c1.9 0 3.6-.6 5-1.5M10 10a3 3 0 0 0 4 4" />
                                        </svg>
                                    </button>
                                )}
                            </div>
                        </div>
                    );
                })}
            </div>
            <dialog ref={warningRef} className="download-warning" role="alertdialog"
                aria-labelledby="download-title" aria-describedby="download-risk"
                onClose={() => setDownload(null)}>
                <h2 id="download-title">Download unencrypted file?</h2>
                <p id="download-risk">
                    This saves a copy outside SilentChat. If your downloads sync to the cloud,
                    anyone with access to that folder could read the file.
                </p>
                <div>
                    <button type="button" className="btn btn-primary" onClick={() => warningRef.current?.close()}>
                        Cancel
                    </button>
                    {download && (
                        <a className="btn btn-secondary" href={download.url} download={download.name}
                            onClick={() => warningRef.current?.close()}>
                            Download anyway
                        </a>
                    )}
                </div>
            </dialog>
        </div>
    );
}
