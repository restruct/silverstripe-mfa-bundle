import type { Page } from '@playwright/test';
import { test, expect, freshVisitor, ensureSudoMode } from './support';

// Passkey login in a real browser: passkey.js, the endpoints and webauthn-lib together, with Chrome's
// virtual authenticator (DevTools WebAuthn domain) standing in for Touch ID: it holds discoverable
// credentials and verifies the user automatically.
//
// WebAuthn needs a secure context and a host name as relying party, so these run on "localhost":
// the runner serves the host on 127.0.0.1, which a browser never accepts for passkeys (and where
// the bundle hides the button). The same php -S answers both names.

const PASSWORD = 'Browser-Test-Pass-123!';

// The login form greets a signed-in member by first name only (Member.LOGGEDINAS)

function onLocalhost(baseURL: string | undefined): string {
    return (baseURL ?? '').replace('//127.0.0.1', '//localhost');
}

/** A virtual platform authenticator with passkey support on this page's browser context. */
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

/**
 * Switch off the email field's passkey autofill (conditional mediation) for this page: the virtual
 * authenticator answers an autofill request at once, without a person choosing a passkey, so with it on
 * a page signs in before a spec can use the button or the password.
 */
async function withoutAutofill(page: Page): Promise<void> {
    await page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (window as any).PublicKeyCredential.isConditionalMediationAvailable = async () => false;
    });
}

async function passwordLogin(page: Page, email: string, backURL = '/'): Promise<void> {
    await page.goto(`/Security/login?BackURL=${encodeURIComponent(backURL)}`);
    await page.locator('input[name="Email"]').fill(email);
    await page.locator('input[name="Password"]').fill(PASSWORD);
    await page.locator('[name="action_doLogin"]').click();
}

test('offer after login, set up a passkey, then sign in with it alone', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);

    // No passkey yet: the first page after the password login is the offer
    await passwordLogin(v.page, 'mfab-passkey-1@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await expect(v.page.getByRole('heading', { name: 'Sign in faster with a passkey' })).toBeVisible();

    await v.page.getByRole('button', { name: 'Set up a passkey' }).click();
    // Registered: on to where the login was going
    await expect(v.page).not.toHaveURL(/passkeyoffer/);

    // Signed out (the session cookie gone), the passkey is the whole login
    await withoutAutofill(v.page);
    await v.page.context().clearCookies();
    await v.page.goto('/Security/login?BackURL=/Security/login');
    await expect(v.page.getByText('Or use email and password')).toBeVisible();
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await expect(v.page.getByText("You're logged in as Passkey.")).toBeVisible();

    // Signing in with the password again: no second offer, the member has a passkey now
    await v.page.context().clearCookies();
    await passwordLogin(v.page, 'mfab-passkey-1@example.com');
    await expect(v.page).not.toHaveURL(/passkeyoffer/);
    await v.done();
});

test('a saved passkey signs in from the email field\'s autofill', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await passwordLogin(v.page, 'mfab-passkey-3@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Set up a passkey' }).click();
    await expect(v.page).not.toHaveURL(/passkeyoffer/);

    // Opening the login page offers the passkey in the autofill; the virtual authenticator picks it
    await v.page.context().clearCookies();
    await v.page.goto('/Security/login?BackURL=/Security/login');
    await expect(v.page.getByText("You're logged in as Passkey.")).toBeVisible();
    await v.done();
});

test('"Not now" skips the offer and it is not shown again', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);

    // The offer comes on the first ordinary page after the login (never on a Security/ URL)
    await passwordLogin(v.page, 'mfab-passkey-2@example.com', '/');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Not now' }).click();
    await expect(v.page).not.toHaveURL(/passkeyoffer/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Passkey.")).toBeVisible();

    // Snoozed: the next password login goes straight through
    await v.page.context().clearCookies();
    await passwordLogin(v.page, 'mfab-passkey-2@example.com', '/');
    await expect(v.page).not.toHaveURL(/passkeyoffer/);
    await v.done();
});

test('without a passkey, the passkey button reports it and the password still works', async ({ browser, baseURL }) => {
    // The browser has an authenticator, but no passkey for this site on it
    const v = await freshVisitor(browser, onLocalhost(baseURL), [/the server responded with a status of 400/]);
    await addVirtualAuthenticator(v.page);
    await v.page.goto('/Security/login');
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await expect(v.page.locator('[data-passkey-message]')).toBeVisible();
    await expect(v.page.locator('input[name="Password"]')).toBeEditable();
    await v.done();
});

test('add, rename and remove a passkey in the CMS profile', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    v.page.on('dialog', (dialog) => dialog.type() === 'prompt' ? dialog.accept('Work laptop') : dialog.accept());

    // The admin, through the grace period's "Setup later", as login.setup.ts does
    await v.page.goto('/Security/login?BackURL=/admin');
    await v.page.locator('input[name="Email"]').fill('admin');
    await v.page.locator('input[name="Password"]').fill('admin');
    await v.page.locator('[name="action_doLogin"]').click();
    await v.page.getByRole('button', { name: 'Setup later' }).click();
    await expect(v.page.locator('.cms-menu')).toBeVisible();
    await ensureSudoMode(v.page);

    await v.page.goto('/admin/myprofile');
    const list = v.page.locator('.passkey-list');
    await expect(list).toBeVisible();
    await list.getByRole('button', { name: 'Add a passkey' }).click();
    await expect(list.locator('tbody tr')).toHaveCount(1);

    await list.getByRole('button', { name: 'Rename' }).click();
    await expect(list.locator('tbody tr').first()).toContainText('Work laptop');

    // Removing it also leaves the admin without the WebAuthn method again, so later runs of the
    // login setup still get "Setup later"
    await list.getByRole('button', { name: 'Remove' }).click();
    await expect(list.locator('tbody tr')).toHaveCount(0);
    await v.done();
});
