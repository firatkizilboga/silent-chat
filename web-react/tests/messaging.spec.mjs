import { test, expect } from '@playwright/test';

async function enroll(page, alias) {
    await page.goto('http://127.0.0.1:5187');
    await page.getByPlaceholder('enter your username').fill(alias);
    await page.getByRole('button', { name: 'login / register' }).click();
    await page.getByPlaceholder('passphrase', { exact: true }).fill('test passphrase');
    await page.getByPlaceholder('confirm passphrase').fill('test passphrase');
    await page.getByRole('button', { name: 'continue' }).click();
    await expect(page.getByPlaceholder('new chat...')).toBeVisible();
}

async function unlock(page) {
    await page.reload();
    await page.getByPlaceholder('passphrase', { exact: true }).fill('test passphrase');
    await page.getByRole('button', { name: 'continue' }).click();
    await expect(page.getByPlaceholder('new chat...')).toBeVisible();
}

async function startChat(page, peer) {
    await page.getByPlaceholder('new chat...').fill(peer);
    await page.getByPlaceholder('new chat...').press('Enter');
    await expect(page.locator('#chatPeerName')).toHaveText('@' + peer);
}

async function send(page, text) {
    await page.locator('#messageInput').fill(text);
    await page.locator('#messageInput').press('Enter');
}

test('two new identities exchange text and unlock stored history', async ({ browser }) => {
    const alice = await browser.newPage();
    const bob = await browser.newPage();
    await enroll(alice, 'alice');
    await enroll(bob, 'bob');
    await startChat(alice, 'bob');
    await alice.getByPlaceholder('message...').fill('Verified delivery');
    await alice.getByTitle('send', { exact: true }).click();
    await bob.locator('.chat-item').filter({ hasText: '@alice' }).click();
    await expect(bob.getByText('Verified delivery', { exact: true }).last()).toBeVisible();
    await unlock(bob);
    await bob.locator('.chat-item').filter({ hasText: '@alice' }).click();
    await expect(bob.getByText('Verified delivery', { exact: true }).last()).toBeVisible();
    await alice.close();
    await bob.close();
});

test('lost response retries the original send once and leaves both drafts alone', async ({ browser }) => {
    test.setTimeout(60000);
    const sender = await browser.newPage();
    const recipient = await browser.newPage();
    const other = await browser.newPage();
    await enroll(sender, 'sender');
    await enroll(recipient, 'recipient');
    await enroll(other, 'other');
    await startChat(sender, 'recipient');

    let release;
    const pending = new Promise(resolve => { release = resolve; });
    const ids = [];
    await sender.route('**/messages', async route => {
        const payload = route.request().postDataJSON();
        if (payload.type !== 'TEXT') return route.continue();
        ids.push(payload.clientMsgId);
        if (ids.length > 1) return route.continue();
        await route.fetch();
        await pending;
        await route.abort();
    });
    await send(sender, 'try once');
    await expect(sender.getByText('Sending…')).toBeVisible();
    await sender.locator('#messageInput').fill('my next draft');
    await recipient.locator('.chat-item').click();
    await expect(recipient.locator('.message-row')).toHaveCount(1);
    release();
    await expect(sender.getByText('Failed — tap to retry')).toBeVisible();
    await expect(sender.locator('#messageInput')).toHaveValue('my next draft');
    await startChat(sender, 'other');
    await expect(sender.locator('#messageInput')).toHaveValue('');
    await sender.locator('#messageInput').fill('private draft');
    await sender.locator('.chat-item').filter({ hasText: '@recipient' }).click();
    await expect(sender.locator('#messageInput')).toHaveValue('my next draft');
    const sync = sender.waitForResponse(r => r.url().endsWith('/messages') && r.request().postDataJSON()?.type === 'SELF_SYNC');
    await sender.getByText('Failed — tap to retry').click();
    await sync;
    expect(ids[0]).toBeTruthy();
    expect(ids[1]).toBe(ids[0]);
    await expect(sender.locator('.message-row')).toHaveCount(1);
    await expect(sender.locator('#messageInput')).toHaveValue('my next draft');
    await unlock(sender);
    await sender.locator('.chat-item').click();
    await expect(sender.locator('.message-row')).toHaveCount(1);
    await unlock(recipient);
    await recipient.locator('.chat-item').click();
    await expect(recipient.locator('.message-row')).toHaveCount(1);
    await Promise.all([sender.close(), recipient.close(), other.close()]);
});

test('live delivery before opening history, unread persistence, paging and scroll position', async ({ browser }) => {
    test.setTimeout(60000);
    const alice = await browser.newPage();
    const bob = await browser.newPage();
    await enroll(alice, 'writer');
    await enroll(bob, 'reader');
    await startChat(alice, 'reader');
    // Simulate older duplicate local + self-sync rows, including a page boundary
    // with identical timestamps, in the encrypted history.
    await bob.evaluate(async () => {
        const { db } = await import('/src/lib/storage.js');
        const { deriveAtRestKey, encryptAtRest } = await import('/src/lib/crypto.js');
        const key = await deriveAtRestKey('test passphrase', await db.getSalt('reader'));
        for (let i = 0; i < 24; i++) {
            const encrypted = await encryptAtRest(key, { sender: 'Me', clientMsgId: 'old-' + i, text: 'old ' + i });
            for (const msgId of [null, 100000 + i]) {
                await db.runTransaction('messages', 'readwrite', store => store.add({
                    peer: 'writer', timestamp: 1700000000000, msgId, encrypted
                }));
            }
        }
    });
    await unlock(bob);
    await send(alice, 'before opening');
    await expect(bob.locator('.chat-item-unread')).toBeVisible();
    await bob.locator('.chat-item').click();
    const older = bob.getByText('load older messages');
    await expect(older).toBeVisible();
    await expect(bob.locator('.message-row.received')).toHaveCount(1);
    await older.click();
    await expect(bob.locator('.message-row.sent')).toHaveCount(20);
    await older.click();
    await expect(older).toHaveCount(0);
    await expect(bob.locator('.message-row.sent')).toHaveCount(24);
    const list = bob.locator('#messagesContainer');
    await list.evaluate(el => { el.scrollTop = 90; });
    await send(alice, 'while reading');
    await expect(bob.locator('.message-row.received')).toHaveCount(2);
    expect(await list.evaluate(el => el.scrollTop)).toBeCloseTo(90, 0);
    await unlock(bob);
    await expect(bob.locator('.chat-item-unread')).toHaveCount(0);
    await send(alice, 'unread on reload');
    await expect(bob.locator('.chat-item-unread')).toBeVisible();
    await unlock(bob);
    await expect(bob.locator('.chat-item-unread')).toBeVisible();
    await Promise.all([alice.close(), bob.close()]);
});

test('mobile resume retries a missed file despite newer socket traffic', async ({ browser }) => {
    test.setTimeout(60000);
    const sender = await browser.newPage();
    const phone = await browser.newPage({ viewport: { width: 375, height: 760 }, isMobile: true, hasTouch: true });
    await phone.routeWebSocket('**/ws?*', socket => {
        const server = socket.connectToServer();
        server.onMessage(data => {
            if (JSON.parse(data).type !== 'FILE') socket.send(data);
        });
    });
    let downloads = 0;
    await phone.route('**/files/*', async route => {
        downloads++;
        if (downloads === 1) return route.fulfill({ status: 503 });
        await route.continue();
    });
    await enroll(sender, 'photos');
    await enroll(phone, 'mobile');
    await startChat(sender, 'mobile');
    await startChat(phone, 'photos');
    await expect(phone.locator('#messageInput')).not.toBeFocused();
    const uploaded = sender.waitForResponse(r => r.url().endsWith('/messages') && r.request().postDataJSON()?.type === 'FILE');
    await sender.locator('input[type=file]').first().setInputFiles('public/icon-192.png');
    await uploaded;
    await send(sender, 'newer live message');
    await expect(phone.locator('.message-row')).toHaveCount(1);
    await phone.evaluate(() => window.dispatchEvent(new Event('online')));
    const photo = phone.locator('.image-attachment img');
    await expect(photo).toBeVisible({ timeout: 12000 });
    expect(downloads).toBeGreaterThanOrEqual(2);
    await expect(phone.locator('.message-row')).toHaveCount(2);
    await expect(phone.locator('.message-row').last()).toContainText('newer live message');
    const edges = await photo.evaluate(img => {
        const box = img.closest('.message-bubble').getBoundingClientRect();
        const image = img.getBoundingClientRect();
        return [image.left - box.left, box.right - image.right, image.top - box.top];
    });
    expect(edges).toEqual([0, 0, 0]);
    await expect(photo).toHaveCSS('border-bottom-left-radius', '0px');
    const downloadButton = phone.getByTitle('Download icon-192.png');
    const warning = phone.getByRole('alertdialog');
    const saved = [];
    phone.on('download', file => saved.push(file.suggestedFilename()));
    await downloadButton.click();
    await expect(warning).toContainText('unencrypted');
    await expect(warning).toContainText('cloud');
    const cancel = warning.getByRole('button', { name: 'Cancel' });
    await expect(cancel).toBeFocused();
    await cancel.click();
    await expect(warning).toBeHidden();
    await downloadButton.click();
    await expect(warning).toBeVisible();
    expect(saved).toEqual([]);
    const downloaded = phone.waitForEvent('download');
    await warning.getByText('Download anyway').click();
    expect((await downloaded).suggestedFilename()).toBe('icon-192.png');
    await expect(warning).toBeHidden();
    expect(saved).toEqual(['icon-192.png']);
    const bottomGap = () => phone.evaluate(() => {
        const bottom = selector => document.querySelector(selector).getBoundingClientRect().bottom;
        return bottom('.messages-container') - bottom('.message-stack');
    });
    expect(await bottomGap()).toBeLessThan(30);

    await phone.locator('#messageInput').focus();
    await phone.evaluate(() => {
        Object.defineProperties(visualViewport, { height: { value: 390 }, offsetTop: { value: 110 } });
        visualViewport.dispatchEvent(new Event('resize'));
    });
    expect((await phone.locator('.chat-header').boundingBox()).y).toBe(110);
    const input = await phone.locator('.input-area').boundingBox();
    expect(input.y + input.height).toBe(500);
    await expect.poll(bottomGap).toBeLessThan(30);
    await Promise.all([sender.close(), phone.close()]);
});

test('upgrade rechecks the old cursor once, serializes duplicate writes and drains multiple pages', async ({ page }) => {
    await page.goto('/favicon.svg');
    const history = await page.evaluate(async () => {
        const { mergeMessages } = await import('/src/lib/messages.js');
        const original = { id: 1, sender: 'Me', clientMsgId: 'old', timestamp: 5000 };
        const corrected = { ...original, id: 2, orderId: 55, timestamp: 1000 };
        const reply = { id: 3, sender: 'alice', msgId: 56, orderId: 56, timestamp: 1000 };
        const order = mergeMessages([reply, corrected], [original]).map(row => row.orderId);
        await new Promise((resolve, reject) => {
            const req = indexedDB.open('SilentChatDB', 2);
            req.onupgradeneeded = () => {
                const config = req.result.createObjectStore('config', { keyPath: 'key' });
                config.put({ key: 'lastMessageId', value: 999 });
                const store = req.result.createObjectStore('messages', { keyPath: 'id', autoIncrement: true });
                store.createIndex('msgId', 'msgId');
                store.createIndex('peer_timestamp', ['peer', 'timestamp']);
                store.add({ peer: 'alice', sender: 'alice', timestamp: 1, msgId: 1 });
            };
            req.onsuccess = () => { req.result.close(); resolve(); };
            req.onerror = () => reject(req.error);
        });
        const { db } = await import('/src/lib/storage.js');
        const { deriveAtRestKey, generateSalt } = await import('/src/lib/crypto.js');
        const key = await deriveAtRestKey('test', generateSalt());
        const cursor = await db.getConfig('lastMessageId');
        const msg = { peer: 'alice', sender: 'alice', timestamp: 2, msgId: 2 };
        const local = { peer: 'alice', sender: 'Me', timestamp: 3, clientMsgId: 'original' };
        await Promise.all([msg, msg, local, { ...local, msgId: 3 }].map(m => db.addMessage(m, key)));
        return { cursor, count: (await db.getAllMessages()).length, order };
    });
    expect(history).toEqual({ cursor: null, count: 3, order: [55, 56] });

    const requests = [];
    await page.route('**/messages?*', route => {
        const since = Number(new URL(route.request().url()).searchParams.get('since'));
        requests.push(since);
        return route.fulfill({ json: Array.from({ length: Math.min(100, 103 - since) }, (_, i) => ({ id: since + i + 1 })) });
    });
    const checkpoints = await page.evaluate(async () => {
        const { pollMessages } = await import('/src/lib/api.js');
        const { db } = await import('/src/lib/storage.js');
        const signal = new AbortController().signal;
        const state = {};
        const dispatch = action => { state.lastMessageId = action.id; };
        try {
            await pollMessages(state, dispatch, signal, async msg => {
                if (msg.id === 3) throw new Error('Temporary outage');
            });
        } catch (error) {
            if (error.message !== 'Temporary outage') throw error;
        }
        const partial = await db.getConfig('lastMessageId');
        await pollMessages(state, dispatch, signal, async () => {});
        return [partial, await db.getConfig('lastMessageId')];
    });
    expect(requests).toEqual([0, 2, 102]);
    expect(checkpoints).toEqual([2, 103]);
});

test('alternating replies stay interleaved despite clock skew, old arrival times and self-sync', async ({ browser }) => {
    test.setTimeout(60000);
    const early = await browser.newPage();
    const late = await browser.newPage();
    await enroll(early, 'early');
    await enroll(late, 'late');
    await startChat(early, 'late');
    await startChat(late, 'early');
    for (const [page, hours] of [[early, -8], [late, 8]]) {
        await page.evaluate(offset => {
            const now = Date.now;
            Date.now = () => now() + offset * 3600000;
        }, hours);
    }

    const messages = ['question one', 'answer one', 'question two', 'answer two'];
    const bodies = page => page.locator('.message-bubble > div');
    for (const [index, text] of messages.entries()) {
        const writer = index % 2 ? late : early;
        const copy = writer.waitForResponse(r => r.url().endsWith('/messages') && r.request().postDataJSON()?.type === 'SELF_SYNC');
        await send(writer, text);
        await copy;
        await expect(bodies(early)).toHaveText(messages.slice(0, index + 1));
        await expect(bodies(late)).toHaveText(messages.slice(0, index + 1));
    }

    // One device has the old grouped timestamps. The other rebuilds entirely
    // from incoming messages and encrypted copies of its outgoing messages.
    await early.evaluate(async () => {
        const { db } = await import('/src/lib/storage.js');
        for (const row of await db.getAllMessages()) {
            delete row.orderId;
            row.timestamp = (row.clientMsgId ? 1700000000000 : 1800000000000) + row.id;
            await db.runTransaction('messages', 'readwrite', store => store.put(row));
        }
    });
    await late.evaluate(async () => {
        const { db } = await import('/src/lib/storage.js');
        await db.runTransaction('messages', 'readwrite', store => store.clear());
    });
    for (const page of [early, late]) {
        await unlock(page);
        await page.locator('.chat-item').click();
        await expect(bodies(page)).toHaveText(messages);
        await page.close();
    }
});

test('unreadable contact fingerprints pause sync until an explicit, scoped reset', async ({ browser }) => {
    test.setTimeout(60000);
    const sender = await browser.newPage();
    const reader = await browser.newPage();
    await enroll(sender, 'antigravity-cli');
    await enroll(reader, 'returning');
    await startChat(sender, 'returning');
    const before = await reader.evaluate(async () => {
        const { db } = await import('/src/lib/storage.js');
        const { deriveAtRestKey, encryptAtRest, generateSalt } = await import('/src/lib/crypto.js');
        const oldKey = await deriveAtRestKey('test passphrase', generateSalt());
        const stale = { encrypted: await encryptAtRest(oldKey, { old: { fingerprint: 'old' } }) };
        await db.setConfig('peerKeyPins_returning', stale);
        await db.setConfig('peerKeyPins_other', stale);
        return { stale, identity: await db.getConfig('keys_returning') };
    });
    let requests = 0;
    reader.on('request', request => {
        if (request.url().endsWith('/keys/antigravity-cli')) requests++;
    });
    await send(sender, 'waiting for recovery');
    const reset = reader.getByRole('button', { name: 'Reset contact fingerprints' });
    await expect(reset).toBeVisible();
    reader.once('dialog', dialog => dialog.dismiss());
    await reset.click();
    await expect(reset).toBeVisible();
    const blocked = requests;
    await reader.evaluate(() => window.dispatchEvent(new Event('online')));
    await send(sender, 'still waiting');
    await expect(sender.locator('.delivery-status')).toHaveCount(0);
    expect(requests).toBe(blocked);
    expect(await reader.evaluate(async () => {
        const { db } = await import('/src/lib/storage.js');
        return [await db.getConfig('peerKeyPins_returning'), await db.getConfig('lastMessageId')];
    })).toEqual([before.stale, null]);

    reader.once('dialog', dialog => dialog.accept());
    await reset.click();
    await expect(reset).toBeHidden();
    await reader.locator('.chat-item').click();
    await expect(reader.locator('.message-row.received')).toHaveCount(2);
    const after = await reader.evaluate(async () => {
        const { db, getPinnedPeerKeyFingerprint, pinPeerKeyFingerprint, resetUnreadablePins, loadKeys } = await import('/src/lib/storage.js');
        const { deriveAtRestKey } = await import('/src/lib/crypto.js');
        const key = await deriveAtRestKey('test passphrase', await db.getSalt('returning'));
        const { keyPair } = await loadKeys('returning', key);
        const peer = 'antigravity-cli';
        const fingerprint = await getPinnedPeerKeyFingerprint(peer, key, 'returning');
        // Recovery must never overwrite a readable set or bypass a real mismatch.
        await resetUnreadablePins('returning', key, keyPair);
        let mismatch;
        try {
            await pinPeerKeyFingerprint(peer, 'different', key, 'returning');
        } catch (error) {
            mismatch = error.code;
        }
        return {
            mismatch,
            intact: !!fingerprint && fingerprint === await getPinnedPeerKeyFingerprint(peer, key, 'returning'),
            identity: await db.getConfig('keys_returning'),
            other: await db.getConfig('peerKeyPins_other')
        };
    });
    expect(after).toEqual({ mismatch: 'KEY_PIN_MISMATCH', intact: true, identity: before.identity, other: before.stale });
    await Promise.all([reader.close(), sender.close()]);
});

test('confirmed sign-out clears all local accounts across tabs and allows a clean identity import', async ({ page }) => {
    test.setTimeout(60000);
    await enroll(page, 'switcher');
    const backup = await page.evaluate(async () => {
        const { db, loadKeys } = await import('/src/lib/storage.js');
        const { deriveAtRestKey } = await import('/src/lib/crypto.js');
        const key = await deriveAtRestKey('test passphrase', await db.getSalt('switcher'));
        const { keyPair } = await loadKeys('switcher', key);
        await db.addMessage({ peer: 'contact', sender: 'Me', text: 'private', timestamp: Date.now() }, key);
        for (const name of ['keys_prior', 'atRestSalt_prior', 'peerKeyPins_prior', 'peerKeyPins']) {
            await db.setConfig(name, { encrypted: 'stale' });
        }
        localStorage.setItem('silentchat_auto_push', '1');
        return '# SilentChat identity: switcher\n' + keyPair.secret;
    });
    const tab = await page.context().newPage();
    await tab.goto('http://127.0.0.1:5187');
    await expect(tab.getByPlaceholder('passphrase', { exact: true })).toBeVisible();
    page.once('dialog', dialog => dialog.dismiss());
    await page.getByTitle('sign out', { exact: true }).click();
    await expect(page.getByPlaceholder('new chat...')).toBeVisible();
    page.once('dialog', dialog => dialog.accept());
    await page.getByTitle('sign out', { exact: true }).click();
    for (const view of [page, tab]) {
        await expect(view.getByPlaceholder('enter your username')).toBeVisible({ timeout: 10000 });
        expect(await view.evaluate(async () => {
            const { db } = await import('/src/lib/storage.js');
            return [await db.runTransaction('config', 'readonly', store => store.getAllKeys()),
                await db.getAllMessages(), localStorage.getItem('silentchat_auto_push')];
        })).toEqual([[], [], null]);
    }
    await tab.close();
    await enroll(page, 'other-account');
    await page.reload();
    page.once('dialog', dialog => dialog.accept());
    await page.getByRole('button', { name: 'sign out' }).click();
    await expect(page.getByPlaceholder('enter your username')).toBeVisible();
    await page.locator('input[type=file]').setInputFiles({
        name: 'identity.txt', mimeType: 'text/plain', buffer: Buffer.from(backup)
    });
    await page.getByPlaceholder('passphrase', { exact: true }).fill('new passphrase');
    await page.getByPlaceholder('confirm passphrase').fill('new passphrase');
    await page.getByRole('button', { name: 'continue' }).click();
    await startChat(page, 'other-account');
    await expect(page.locator('.pin-warning')).toHaveCount(0);
    await page.close();
});

test('Hide for me persists locally across tabs, reload and relay replay', async ({ page, browser }) => {
    test.setTimeout(60000);
    const peer = await browser.newPage();
    await enroll(page, 'local-hide');
    await enroll(peer, 'keep-copy');
    await startChat(page, 'keep-copy');
    await startChat(peer, 'local-hide');
    await send(page, 'same text');
    await expect(peer.locator('.message-row')).toHaveCount(1);
    await send(page, 'same text');
    await expect(peer.locator('.message-row')).toHaveCount(2);
    await send(peer, 'incoming');
    await expect(page.locator('.message-row')).toHaveCount(3);
    await peer.locator('input[type=file]').first().setInputFiles('public/icon-192.png');
    await expect(page.locator('.image-attachment img')).toBeVisible();

    const tab = await page.context().newPage();
    await tab.goto('/');
    await unlock(tab);
    await tab.locator('.chat-item').click();
    await expect(tab.locator('.message-row')).toHaveCount(4);

    const latest = page.locator('.message-row').last().getByRole('button', { name: 'Hide for me' });
    page.once('dialog', dialog => dialog.dismiss());
    await latest.click();
    await expect(page.locator('.image-attachment img')).toBeVisible();
    for (const [count, preview] of [[3, 'incoming'], [2, 'same text'], [1, 'same text']]) {
        page.once('dialog', dialog => dialog.accept());
        await latest.click();
        for (const view of [page, tab]) {
            await expect(view.locator('.message-row')).toHaveCount(count);
            await expect(view.locator('.chat-item-preview')).toHaveText(preview);
        }
    }
    await tab.close();
    await expect(peer.locator('.message-row')).toHaveCount(4);
    await unlock(page);
    await page.locator('.chat-item').click();
    await expect(page.locator('.message-row')).toHaveCount(1);
    await expect(page.locator('.message-row')).toContainText('same text');

    // Keep only the encrypted suppression list and force both directions
    // through the normal relay catch-up path again.
    const storedCount = () => page.evaluate(async () => {
        const { db } = await import('/src/lib/storage.js');
        return (await db.getAllMessages()).length;
    });
    expect(await storedCount()).toBe(4);
    await page.evaluate(async () => {
        const { db } = await import('/src/lib/storage.js');
        await db.runTransaction('messages', 'readwrite', store => store.clear());
    });
    await unlock(page);
    await expect.poll(storedCount).toBe(4);
    await expect(page.locator('.chat-item-unread')).toHaveCount(0);
    await page.locator('.chat-item').click();
    await expect(page.locator('.message-row')).toHaveCount(1);
    await expect(page.locator('.message-row')).toContainText('same text');
    await peer.close();
});

test('hidden duplicate legacy rows cannot cut off visible history', async ({ page }) => {
    await enroll(page, 'hide-history');
    await page.evaluate(async () => {
        const { db } = await import('/src/lib/storage.js');
        const { deriveAtRestKey, encryptAtRest } = await import('/src/lib/crypto.js');
        const key = await deriveAtRestKey('test passphrase', await db.getSalt('hide-history'));
        const base = { peer: 'contact', timestamp: 1700000000000, sender: 'Me' };
        await db.addMessage({ ...base, text: 'still here', clientMsgId: 'earlier' }, key);
        const encrypted = await encryptAtRest(key, { sender: 'Me', text: 'duplicate', clientMsgId: 'repeat' });
        for (let i = 0; i < 22; i++) {
            await db.runTransaction('messages', 'readwrite', store => store.add({
                peer: base.peer, timestamp: base.timestamp, encrypted
            }));
        }
    });
    await unlock(page);
    await page.locator('.chat-item').click();
    await expect(page.locator('.message-row')).toHaveCount(1);
    page.once('dialog', dialog => dialog.accept());
    await page.getByTitle('Hide for me').click();
    await page.getByText('load older messages').click();
    await expect(page.locator('.message-row')).toHaveCount(1);
    await expect(page.locator('.message-row')).toContainText('still here');
    await unlock(page);
    await page.locator('.chat-item').click();
    await expect(page.locator('.message-row')).toHaveCount(1);
    await expect(page.locator('.message-row')).toContainText('still here');
    await expect(page.getByText('load older messages')).toHaveCount(0);

    page.once('dialog', dialog => dialog.accept());
    await page.getByTitle('Hide for me').click();
    await expect(page.locator('.chat-item-preview')).toHaveText('No messages');
    await unlock(page);
    await expect(page.locator('.chat-item-preview')).toHaveText('No messages');
    await page.locator('.chat-item').click();
    await expect(page.getByText('No messages to show')).toBeVisible();
    await expect(page.getByTitle('Hide for me')).toHaveCount(0);
});

test('mobile long press asks to hide, while taps and swipes leave messages alone', async ({ browser }) => {
    const phone = await browser.newPage({ viewport: { width: 375, height: 760 }, isMobile: true, hasTouch: true });
    await enroll(phone, 'long-press');
    await phone.evaluate(async () => {
        const { db } = await import('/src/lib/storage.js');
        const { deriveAtRestKey } = await import('/src/lib/crypto.js');
        const key = await deriveAtRestKey('test passphrase', await db.getSalt('long-press'));
        const base = { peer: 'contact', sender: 'contact', timestamp: Date.now() };
        for (let i = 1; i <= 18; i++) {
            await db.addMessage({ ...base, msgId: i, text: 'message ' + i }, key);
        }
        await db.addMessage({ ...base, msgId: 19, attachment: {
            type: 'text/plain', name: 'test.txt', size: 2, data: 'data:text/plain;base64,aGk='
        } }, key);
    });
    await unlock(phone);
    await phone.locator('.chat-item').click();
    const file = phone.locator('.file-download');
    const text = phone.locator('.message-bubble').filter({ hasText: 'message 18' });
    await expect(file).toBeVisible();
    await expect(phone.getByTitle('Hide for me').last()).toHaveCSS('opacity', '0');
    const session = await phone.context().newCDPSession(phone);
    const touch = (type, ...touchPoints) => session.send('Input.dispatchTouchEvent', { type, touchPoints });
    const center = async locator => {
        const { x, y, width, height } = await locator.boundingBox();
        return { x: x + width / 2, y: y + height / 2 };
    };
    const prompts = [];
    phone.on('dialog', async dialog => {
        prompts.push(dialog.message());
        if (prompts.length === 1) await dialog.dismiss();
        else await dialog.accept();
    });

    await text.tap();
    const start = await center(text);
    await touch('touchStart', start);
    await touch('touchMove', { ...start, y: start.y + 55 });
    await phone.waitForTimeout(650);
    await touch('touchEnd');
    expect(prompts).toHaveLength(0);
    await file.scrollIntoViewIfNeeded();
    await touch('touchStart', await center(file));
    await expect.poll(() => prompts.length).toBe(1);
    await touch('touchEnd');
    expect(prompts[0]).toContain('Hide this message');
    await expect(phone.getByRole('alertdialog')).toBeHidden();
    await file.tap();
    await expect(phone.getByRole('alertdialog')).toBeVisible();
    await phone.getByRole('button', { name: 'Cancel' }).tap();

    await touch('touchStart', await center(text));
    await expect.poll(() => prompts.length).toBe(2);
    await touch('touchEnd');
    await expect(text).toHaveCount(0);
    await expect(file).toBeVisible();
    await phone.close();
});
