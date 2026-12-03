import { test, expect } from '@playwright/test';

test('two new identities exchange text and unlock stored history', async ({ browser }) => {
    const alice = await browser.newPage();
    const bob = await browser.newPage();
    async function enroll(page, alias) {
        await page.goto('http://127.0.0.1:5187');
        await page.getByPlaceholder('enter your username').fill(alias);
        await page.getByRole('button', { name: 'login / register' }).click();
        await page.getByPlaceholder('passphrase', { exact: true }).fill('test passphrase');
        await page.getByPlaceholder('confirm passphrase').fill('test passphrase');
        await page.getByRole('button', { name: 'continue' }).click();
        await expect(page.getByPlaceholder('new chat...')).toBeVisible();
    }
    await enroll(alice, 'alice');
    await enroll(bob, 'bob');
    await alice.getByPlaceholder('new chat...').fill('bob');
    await alice.getByPlaceholder('new chat...').press('Enter');
    await alice.getByPlaceholder('message...').fill('Verified delivery');
    await alice.getByTitle('send', { exact: true }).click();
    await bob.locator('.chat-item').filter({ hasText: '@alice' }).click();
    await expect(bob.getByText('Verified delivery', { exact: true }).last()).toBeVisible();
    await bob.reload();
    await bob.getByPlaceholder('passphrase', { exact: true }).fill('test passphrase');
    await bob.getByRole('button', { name: 'continue' }).click();
    await bob.locator('.chat-item').filter({ hasText: '@alice' }).click();
    await expect(bob.getByText('Verified delivery', { exact: true }).last()).toBeVisible();
    await alice.close();
    await bob.close();
});
