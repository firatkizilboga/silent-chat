/**
 * SilentChat - Chat Screen Component
 */

import { useLayoutEffect, useRef, useState } from 'react';
import { useApp } from '../context/AppContext.jsx';
import Sidebar from './Sidebar';
import MessageList from './MessageList';
import MessageInput from './MessageInput';
import { fetchPeerKey, sendOutgoing } from '../lib/api.js';

export default function ChatScreen() {
    const { state, dispatch, logout, recoverPins, exportIdentity, loadOlderMessages, hideMessage, togglePushNotifications } = useApp();
    const [sidebarOpen, setSidebarOpen] = useState(true);

    const screenRef = useRef(null);

    // Mobile browsers may pan the visual viewport as well as shrink it when
    // opening the keyboard. Keep both the header and composer inside it.
    useLayoutEffect(() => {
        const viewport = window.visualViewport;
        if (!viewport) return;
        const screen = screenRef.current;
        const resize = () => {
            if (viewport.scale !== 1) return;
            screen.style.height = `${viewport.height}px`;
            screen.style.top = `${viewport.offsetTop}px`;
        };
        resize();
        viewport.addEventListener('resize', resize);
        viewport.addEventListener('scroll', resize);
        return () => {
            viewport.removeEventListener('resize', resize);
            viewport.removeEventListener('scroll', resize);
        };
    }, []);

    const peerStatus = state.currentPeer ? state.onlineStatus[state.currentPeer] : null;

    const selectPeer = (peer) => {
        dispatch({ type: 'SELECT_PEER', peer });
        setSidebarOpen(false);
    };

    const createChat = async (peer) => {
        if (!peer || peer === state.alias) return;

        // If user already exists in our list, just select it
        if (state.messages[peer]) {
            dispatch({ type: 'SELECT_PEER', peer });
            setSidebarOpen(false);
            return;
        }

        try {
            // Verify if user exists by trying to get their public key
            const key = await fetchPeerKey(peer, state, dispatch);
            if (!key) {
                alert(`User @${peer} not found on the server.`);
                return;
            }

            dispatch({ type: 'SET_PEER_KEY', peer, key });
            dispatch({ type: 'INIT_PEER', peer });
            dispatch({ type: 'SELECT_PEER', peer });
            setSidebarOpen(false);
        } catch (e) {
            if (e?.code === 'PIN_STORE_LOCKED') return;
            console.error('[Chat] Failed to start chat:', e);
            if (e?.code === 'KEY_PIN_MISMATCH') {
                alert(e.message);
            } else {
                alert('Failed to start chat. Please check your connection.');
            }
        }
    };

    return (
        <div className="chat-screen" ref={screenRef}>

            {state.pinError && (
                <div className="pin-warning" role="alert">
                    <span>Sync paused. SilentChat can’t unlock saved contact fingerprints for @{state.alias}.</span>
                    <button type="button" className="btn btn-secondary" onClick={recoverPins}>
                        Reset contact fingerprints
                    </button>
                </div>
            )}

            <div className="chat-layout">
                <Sidebar
                    isOpen={sidebarOpen}
                    currentPeer={state.currentPeer}
                    messages={state.messages}
                    alias={state.alias}
                    onSelectPeer={selectPeer}
                    onCreateChat={createChat}
                    onLogout={logout}
                    onExportIdentity={exportIdentity}
                    pushStatus={state.pushStatus}
                    onTogglePush={togglePushNotifications}
                    unreadPeers={state.unreadPeers}
                    peerLastMessage={state.peerLastMessage}
                    isDecrypting={!!state.loadingMessagesPeer}
                />

                <main className="chat-main">
                    <header className="chat-header">
                        <button
                            className="menu-btn"
                            onClick={() => setSidebarOpen(true)}
                        >
                            ☰
                        </button>
                        <div className="chat-header-info">
                            <h2 id="chatPeerName" className={peerStatus?.toLowerCase() || 'unknown'}>
                                {state.currentPeer ? `@${state.currentPeer}` : 'Select a chat'}
                            </h2>
                        </div>
                    </header>

                    <MessageList
                        key={state.currentPeer}
                        onHide={hideMessage}
                        onRetry={message => sendOutgoing(message, state, dispatch)}
                        messages={state.currentPeer ? state.messages[state.currentPeer] || [] : []}
                        currentPeer={state.currentPeer}
                        isLoading={state.loadingMessagesPeer === state.currentPeer}
                        hasMore={!!state.currentPeer && !!state.peerHistoryMeta[state.currentPeer]?.hasMore}
                        onLoadOlder={() => state.currentPeer && loadOlderMessages(state.currentPeer)}
                    />

                    <div className="input-area">
                        <MessageInput
                            currentPeer={state.currentPeer}
                            disabled={!state.currentPeer || !!state.pinError}
                        />
                    </div>
                </main>
            </div>
        </div>
    );
}
