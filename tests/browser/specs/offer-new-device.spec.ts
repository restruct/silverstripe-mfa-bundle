import type { Page } from '@playwright/test';
import { test, expect, freshVisitor } from './support';

// Offer variant C (mic's item 19, 2026-12-17): "Add a passkey on this device", after a password login by
// a member who already has a passkey that signs in on its own. A passkey login never shows it;
// PasskeyLogin.offer_on_new_device switches it off (the =nonewdevice fixture variant).
//
// The MFA step after the password login is finished with a recovery code: on these plain-HTTP localhost
// hosts upstream's WebAuthn method is unavailable (passkey.spec.ts). The MFA step done with a passkey
// (from this device or a phone's QR code) is covered by PasskeyOfferNewDeviceTest.
//
// The copy as approved by mic on 2026-12-17 (266): these specs pin the English text.

const PASSWORD = 'Browser-Test-Pass-123!';
const BUTTON_C = 'Add a passkey on this device';

function onLocalhost(baseURL: string | undefined): string {
    return (baseURL ?? '').replace('//127.0.0.1', '//localhost');
}

/** A virtual platform authenticator with passkey support (Chrome DevTools WebAuthn domain). */
async function addVirtualAuthenticator(page: Page): Promise<void> {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: {
            protocol: 'ctap2',
            transport: 'internal',
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: true,
            automaticPresenceSimulation: true,
        },
    });
}

/** No passkey autofill: the virtual authenticator would answer it at once and sign in (passkey.spec.ts) */
async function withoutAutofill(page: Page): Promise<void> {
    await page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (window as any).PublicKeyCredential.isConditionalMediationAvailable = async () => false;
    });
}

async function variant(page: Page, url: string, value: string): Promise<void> {
    await page.context().addCookies([{ name: 'mfab-browser-variant', value, url }]);
}

async function passwordLogin(page: Page, email: string, backURL = '/'): Promise<void> {
    await page.goto(`/Security/login?BackURL=${encodeURIComponent(backURL)}`);
    await page.locator('input[name="Email"]').fill(email);
    await page.locator('input[name="Password"]').fill(PASSWORD);
    await page.locator('[name="action_doLogin"]').click();
}

/** The first passkey, from offer A (MFA for CMS users only, as passkey.spec.ts); returns its recovery codes */
async function setUpFirstPasskey(page: Page, email: string, url: string): Promise<string[]> {
    await variant(page, url, 'cmsonly');
    await passwordLogin(page, email);
    await expect(page).toHaveURL(/\/Security\/passkeyoffer/);
    await page.getByRole('button', { name: 'Set up a passkey' }).click();
    const panel = page.locator('.passkey-codes');
    await expect(panel.getByText('Save your recovery codes')).toBeVisible();
    const codes = (await panel.locator('li').allTextContents()).map((c) => c.trim());
    await page.getByRole('button', { name: 'I have saved them' }).click();
    await expect(page).not.toHaveURL(/passkeyoffer/);
    await page.context().clearCookies();
    return codes;
}

/** The password, then the MFA step with a recovery code */
async function passwordAndRecoveryCode(page: Page, email: string, code: string): Promise<void> {
    await passwordLogin(page, email);
    await expect(page).toHaveURL(/\/Security\/login\/default\/mfa/);
    const app = page.locator('#mfa-app');
    await app.getByRole('link', { name: 'More options' }).click();
    await app.getByText(/recovery code/i).first().click();
    await app.getByLabel('Enter recovery code').fill(code);
    await app.getByRole('button', { name: 'Next' }).click();
    await expect(page).not.toHaveURL(/\/Security\/login\/default\/mfa/);
}

test('a password login on another device offers a passkey on this one; "Not now" is for this login only', async ({ browser, baseURL }) => {
    const base = onLocalhost(baseURL);
    const first = await freshVisitor(browser, base);
    await addVirtualAuthenticator(first.page);
    const codes = await setUpFirstPasskey(first.page, 'mfab-passkey-13@example.com', base);
    await first.done();

    // Another device: its own authenticator, without this member's passkey
    const other = await freshVisitor(browser, base);
    await addVirtualAuthenticator(other.page);
    await withoutAutofill(other.page);
    await passwordAndRecoveryCode(other.page, 'mfab-passkey-13@example.com', codes[0]);
    await expect(other.page).toHaveURL(/\/Security\/passkeyoffer/);
    const form = other.page.locator('form.passkey-offer');
    await expect(form.getByRole('button', { name: BUTTON_C })).toBeVisible();
    await expect(form.getByText('You signed in with your password, so this device may not have your passkey yet.', { exact: false })).toBeVisible();
    await expect(form.getByText('Your other passkeys keep working.', { exact: false })).toBeVisible();
    await expect(form.getByRole('button', { name: 'Set up a passkey' })).toHaveCount(0);
    await expect(other.page.getByRole('link', { name: 'Manage your settings' })).toBeVisible();

    // "Not now": on to where the login was going, and the next password login goes straight through
    await other.page.getByRole('button', { name: 'Not now' }).click();
    await expect(other.page).not.toHaveURL(/passkeyoffer/);
    await other.page.context().clearCookies();
    await passwordAndRecoveryCode(other.page, 'mfab-passkey-13@example.com', codes[1]);
    // await other.page.goto('/');
    // await expect(other.page).not.toHaveURL(/passkeyoffer/);
    // Changed on purpose (mic 266, 2026-12-17): "Not now" on C is for this login only, so the next
    // password login offers it again
    await expect(other.page).toHaveURL(/\/Security\/passkeyoffer/);
    await expect(other.page.getByRole('button', { name: BUTTON_C })).toBeVisible();
    await other.done();
});

test('the passkey added on the other device signs in there, without new recovery codes', async ({ browser, baseURL }) => {
    const base = onLocalhost(baseURL);
    const first = await freshVisitor(browser, base);
    await addVirtualAuthenticator(first.page);
    const codes = await setUpFirstPasskey(first.page, 'mfab-passkey-14@example.com', base);
    await first.done();

    const other = await freshVisitor(browser, base);
    await addVirtualAuthenticator(other.page);
    await withoutAutofill(other.page);
    await passwordAndRecoveryCode(other.page, 'mfab-passkey-14@example.com', codes[0]);
    await expect(other.page).toHaveURL(/\/Security\/passkeyoffer/);
    await other.page.getByRole('button', { name: BUTTON_C }).click();
    // The member has recovery codes already: none shown, straight on
    await expect(other.page).not.toHaveURL(/passkeyoffer/);

    await other.page.context().clearCookies();
    await other.page.goto('/Security/login?BackURL=/Security/login');
    await other.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await expect(other.page.getByText("You're logged in as Passkey.")).toBeVisible();
    await other.done();
});

test('on the device that already has the passkey, adding one says so', async ({ browser, baseURL }) => {
    // The password login (and its MFA step) on the device that holds the passkey: the server cannot tell,
    // so the offer comes; the browser refuses a second passkey for the member (excludeCredentials)
    const base = onLocalhost(baseURL);
    const v = await freshVisitor(browser, base);
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);
    const codes = await setUpFirstPasskey(v.page, 'mfab-passkey-15@example.com', base);
    await passwordAndRecoveryCode(v.page, 'mfab-passkey-15@example.com', codes[0]);
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: BUTTON_C }).click();
    await expect(v.page.locator('[data-passkey-message]')).toHaveText(
        'This device already has a passkey for this site. Choose "Not now" to continue.'
    );
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.done();
});

test('a passkey login never shows the offer', async ({ browser, baseURL }) => {
    const base = onLocalhost(baseURL);
    const v = await freshVisitor(browser, base);
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);
    await setUpFirstPasskey(v.page, 'mfab-passkey-16@example.com', base);

    await v.page.goto('/Security/login?BackURL=/');
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await v.page.waitForURL((url) => !url.pathname.startsWith('/Security/login'));
    await expect(v.page).not.toHaveURL(/passkeyoffer/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Passkey.")).toBeVisible();
    await expect(v.page).not.toHaveURL(/passkeyoffer/);
    await v.done();
});

test('switched off (offer_on_new_device: false): no offer', async ({ browser, baseURL }) => {
    const base = onLocalhost(baseURL);
    const first = await freshVisitor(browser, base);
    await addVirtualAuthenticator(first.page);
    const codes = await setUpFirstPasskey(first.page, 'mfab-passkey-17@example.com', base);
    await first.done();

    const other = await freshVisitor(browser, base);
    await addVirtualAuthenticator(other.page);
    await withoutAutofill(other.page);
    await variant(other.page, base, 'nonewdevice');
    await passwordAndRecoveryCode(other.page, 'mfab-passkey-17@example.com', codes[0]);
    await other.page.goto('/');
    await expect(other.page).not.toHaveURL(/passkeyoffer/);
    await other.page.goto('/Security/login');
    await expect(other.page.getByText("You're logged in as Passkey.")).toBeVisible();
    await other.done();
});
