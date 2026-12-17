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

/**
 * MFA for CMS users only (the =cmsonly fixture variant: requires_admin_access: true, the README's revert
 * from the 1.14 default). The offer after login goes to a member without CMS access and without a method
 * only there; with the bundle's default they meet the MFA setup prompt instead (mic, 2026-12-15), which
 * profile.spec.ts covers. Set again after clearCookies(), which drops it.
 */
async function cmsUsersOnly(page: Page, url: string): Promise<void> {
    await page.context().addCookies([{ name: 'mfab-browser-variant', value: 'cmsonly', url }]);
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
    await cmsUsersOnly(v.page, onLocalhost(baseURL));

    // No passkey yet: the first page after the password login is the offer
    await passwordLogin(v.page, 'mfab-passkey-1@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    // No heading above the button (the approved layout v4, mic 2026-12-15); the button opens the offer
    await expect(v.page.getByRole('heading', { name: 'Sign in faster with a passkey' })).toHaveCount(0);

    await v.page.getByRole('button', { name: 'Set up a passkey' }).click();
    // The first passkey comes with recovery codes (mic, 2026-12-14); saved, on to where the login was going
    await v.page.getByRole('button', { name: 'I have saved them' }).click();
    await expect(v.page).not.toHaveURL(/passkeyoffer/);

    // Signed out (the session cookie gone), the passkey is the whole login
    await withoutAutofill(v.page);
    await v.page.context().clearCookies();
    await v.page.goto('/Security/login?BackURL=/Security/login');
    await expect(v.page.getByText('Or use email and password')).toBeVisible();
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await expect(v.page.getByText("You're logged in as Passkey.")).toBeVisible();

    // Signing in with the password again: no second offer, the member has a passkey now; and since
    // they have a method, the MFA step asks for it (mic, 2026-12-14)
    await v.page.context().clearCookies();
    await passwordLogin(v.page, 'mfab-passkey-1@example.com');
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    await v.done();
});

test('a saved passkey signs in from the email field\'s autofill', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await cmsUsersOnly(v.page, onLocalhost(baseURL));
    await passwordLogin(v.page, 'mfab-passkey-3@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Set up a passkey' }).click();
    // The first passkey comes with recovery codes (mic, 2026-12-14)
    await v.page.getByRole('button', { name: 'I have saved them' }).click();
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
    await cmsUsersOnly(v.page, onLocalhost(baseURL));

    // The offer comes on the first ordinary page after the login (never on a Security/ URL)
    await passwordLogin(v.page, 'mfab-passkey-2@example.com', '/');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Not now' }).click();
    await expect(v.page).not.toHaveURL(/passkeyoffer/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Passkey.")).toBeVisible();

    // Snoozed: the next password login goes straight through
    await v.page.context().clearCookies();
    await cmsUsersOnly(v.page, onLocalhost(baseURL));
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

test('no passkey yet: the help line, and cancelling the dialog says how to get one', async ({ browser, baseURL }) => {
    // The browser's "use a saved passkey" dialog never tells the site there is none; closing it (here: the
    // virtual authenticator holds no credential, so Chrome refuses as a closed dialog does) is the only signal
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText('No passkey yet? Sign in with your password first; you can add one after that.')).toBeVisible();
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await expect(v.page.locator('[data-passkey-message]')).toHaveText(
        'Signing in with a passkey was cancelled. No passkey yet? Sign in with your email and password; you can set one up after that.'
    );
    await v.done();
});

test('a passkey app that does not verify the person is told so, and does not sign in', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL), [/the server responded with a status of 400/]);
    const cdp = await v.page.context().newCDPSession(v.page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: {
            protocol: 'ctap2',
            transport: 'internal',
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: true,
            automaticPresenceSimulation: true,
        },
    });
    await cmsUsersOnly(v.page, onLocalhost(baseURL));
    await passwordLogin(v.page, 'mfab-passkey-4@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Set up a passkey' }).click();
    // The first passkey comes with recovery codes (mic, 2026-12-14)
    await v.page.getByRole('button', { name: 'I have saved them' }).click();
    await expect(v.page).not.toHaveURL(/passkeyoffer/);

    // Now as a password manager set to unlock without any check: it answers the sign-in itself and
    // reports "user present" only. Chrome would refuse a required verification outright, so the page's
    // request is relaxed the way such an extension (which takes over navigator.credentials) treats it.
    await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
    await v.page.addInitScript(() => {
        const get = navigator.credentials.get.bind(navigator.credentials);
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        navigator.credentials.get = (options?: any) => {
            if (options && options.publicKey) {
                options.publicKey.userVerification = 'discouraged';
            }
            return get(options);
        };
    });
    await withoutAutofill(v.page);
    await v.page.context().clearCookies();
    await v.page.goto('/Security/login?BackURL=/Security/login');
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await expect(v.page.locator('[data-passkey-message]')).toHaveText(
        'Your passkey app did not confirm it is you (fingerprint, face or PIN). Turn that on in the app, or sign in with email and password.'
    );
    await expect(v.page.getByText("You're logged in as Passkey.")).toHaveCount(0);
    await v.done();
});

test('without a passkey store, the unasked autofill request stays silent', async ({ browser, baseURL }) => {
    // No virtual authenticator: the autofill (conditional mediation) request that runs on page load
    // cannot be answered. Nobody asked for it, so nothing may show
    for (const path of ['/Security/login', '/Security/login?BackURL=%2F']) {
        const v = await freshVisitor(browser, onLocalhost(baseURL));
        await v.page.goto(path);
        await expect(v.page.getByRole('button', { name: 'Sign in with a passkey' })).toBeVisible();
        // Long enough for a request that is refused at once to have reached the page
        await v.page.waitForTimeout(1500);
        await expect(v.page.locator('.passkey-login__message')).toBeHidden();
        await v.done();
    }
});

test('the browser\'s own error text never reaches the page', async ({ browser, baseURL }) => {
    const raw = "Resident credentials or empty 'allowCredentials' lists are not supported at this time.";
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    // A browser that refuses the request with its own technical, English text
    await v.page.addInitScript((message) => {
        navigator.credentials.get = () => Promise.reject(new DOMException(message, 'NotSupportedError'));
    }, raw);
    await v.page.goto('/Security/login');
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await expect(v.page.locator('[data-passkey-message]')).toHaveText(
        'That passkey could not be used to sign in. Try again, or use your email and password.'
    );
    await expect(v.page.getByText(raw)).toHaveCount(0);
    await v.done();
});

test('the login card and the offer keep the width of the login fields', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);
    await v.page.goto('/Security/login');
    await expect(v.page.locator('.passkey-login__help')).toBeVisible();
    const card = (await v.page.locator('main.login-form').boundingBox())!;
    const field = (await v.page.locator('input[name="Email"]').boundingBox())!;
    // The passkey block (help line included) does not widen the card beyond its fields
    expect((await v.page.locator('.passkey-login__help').boundingBox())!.width).toBeLessThanOrEqual(field.width + 1);

    await cmsUsersOnly(v.page, onLocalhost(baseURL));
    await passwordLogin(v.page, 'mfab-passkey-5@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await expect(v.page.getByRole('button', { name: 'Set up a passkey' })).toBeVisible();
    const offer = (await v.page.locator('main.login-form').boundingBox())!;
    expect(offer.width).toBeLessThanOrEqual(card.width + 1);
    await v.done();
});

test('add, rename and remove a passkey in the CMS profile', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    v.page.on('dialog', (dialog) => dialog.type() === 'prompt' ? dialog.accept('Work laptop') : dialog.accept());

    // The admin, through the grace period's "Not now" on the passkey offer: on "localhost" the offer stands
    // in for upstream's setup prompt and its "Setup later" since 1.15 (mic, 2026-12-15); login.setup.ts, on
    // 127.0.0.1, still meets upstream's prompt
    await v.page.goto('/Security/login?BackURL=/admin');
    await v.page.locator('input[name="Email"]').fill('admin');
    await v.page.locator('input[name="Password"]').fill('admin');
    await v.page.locator('[name="action_doLogin"]').click();
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Not now' }).click();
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

// --- MFA for members without CMS access, and recovery codes with the first passkey (mic, 2026-12-14) ---

/** Set up a passkey on the offer after a password login; returns the recovery codes it shows. */
async function setUpPasskeyFromOffer(page: Page, email: string, url: string): Promise<string[]> {
    // The offer, with MFA for CMS users only; the MFA step after it happens with either setting
    await cmsUsersOnly(page, url);
    await passwordLogin(page, email);
    await expect(page).toHaveURL(/\/Security\/passkeyoffer/);
    await page.getByRole('button', { name: 'Set up a passkey' }).click();
    const panel = page.locator('.passkey-codes');
    await expect(panel.getByText('Save your recovery codes')).toBeVisible();
    const codes = (await panel.locator('li').allTextContents()).map((c) => c.trim());
    await page.getByRole('button', { name: 'I have saved them' }).click();
    await expect(page).not.toHaveURL(/passkeyoffer/);
    return codes;
}

test('the first passkey from the offer comes with recovery codes, shown once', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await cmsUsersOnly(v.page, onLocalhost(baseURL));
    await passwordLogin(v.page, 'mfab-passkey-6@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Set up a passkey' }).click();

    // The codes, before the page moves on; "Not now" is gone (the offer is done)
    const panel = v.page.locator('.passkey-codes');
    await expect(panel.getByText('Save your recovery codes')).toBeVisible();
    await expect(panel.locator('li')).toHaveCount(15);
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await expect(v.page.getByRole('button', { name: 'Not now' })).toBeHidden();
    await expect(panel.getByRole('button', { name: 'Download' })).toBeVisible();
    const first = (await panel.locator('li').first().textContent())!.trim();
    await v.page.getByRole('button', { name: 'I have saved them' }).click();
    await expect(v.page).not.toHaveURL(/passkeyoffer/);

    // Shown once: the offer page again (still signed in) carries no codes
    await v.page.goto('/Security/passkeyoffer');
    await expect(v.page.locator('.passkey-codes li')).toHaveCount(0);
    expect(await v.page.content()).not.toContain(first);
    await v.done();
});

// Confirming the MFA step with the passkey itself is covered by PasskeyEndpointTest (PHP, a software
// authenticator against the MFA app's endpoints on an https base URL): upstream's WebAuthn method is
// available only over HTTPS (Method::isAvailable()), and these hosts are plain-HTTP localhost, where the
// MFA screen shows it as "This method can only be used over HTTPS". For the same reason a member with a
// passkey and no recovery codes (added on 1.11) cannot be walked through the MFA step here.

test('without CMS access, a password login lands on the MFA step and a recovery code finishes it', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    const codes = await setUpPasskeyFromOffer(v.page, 'mfab-passkey-7@example.com', onLocalhost(baseURL));
    expect(codes).toHaveLength(15);

    await withoutAutofill(v.page);
    await v.page.context().clearCookies();
    await passwordLogin(v.page, 'mfab-passkey-7@example.com');
    // The MFA step, not signed in with the password alone
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    const app = v.page.locator('#mfa-app');
    await expect(app).toBeVisible();
    await app.getByRole('link', { name: 'More options' }).click();
    await app.getByText(/recovery code/i).first().click();
    await app.getByLabel('Enter recovery code').fill(codes[0]);
    await app.getByRole('button', { name: 'Next' }).click();
    await expect(v.page).not.toHaveURL(/\/Security\/login\/default\/mfa/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Passkey.")).toBeVisible();
    await v.done();
});

test('without CMS access, a wrong recovery code does not sign in', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL), [/the server responded with a status of 401/]);
    await addVirtualAuthenticator(v.page);
    await setUpPasskeyFromOffer(v.page, 'mfab-passkey-8@example.com', onLocalhost(baseURL));

    await withoutAutofill(v.page);
    await v.page.context().clearCookies();
    await passwordLogin(v.page, 'mfab-passkey-8@example.com');
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    const app = v.page.locator('#mfa-app');
    await app.getByRole('link', { name: 'More options' }).click();
    await app.getByText(/recovery code/i).first().click();
    await app.getByLabel('Enter recovery code').fill('0000000000');
    await app.getByRole('button', { name: 'Next' }).click();
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Passkey.")).toHaveCount(0);
    await v.done();
});

test('the first passkey in the CMS profile comes with recovery codes', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    v.page.on('dialog', (dialog) => dialog.accept());

    await v.page.goto('/Security/login?BackURL=/admin');
    await v.page.locator('input[name="Email"]').fill('admin');
    await v.page.locator('input[name="Password"]').fill('admin');
    await v.page.locator('[name="action_doLogin"]').click();
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Not now' }).click();
    await expect(v.page.locator('.cms-menu')).toBeVisible();
    await ensureSudoMode(v.page);

    await v.page.goto('/admin/myprofile');
    const list = v.page.locator('.passkey-list');
    await list.getByRole('button', { name: 'Add a passkey' }).click();
    await expect(list.locator('tbody tr')).toHaveCount(1);
    const panel = list.locator('.passkey-codes');
    await expect(panel.getByText('Save your recovery codes')).toBeVisible();
    await expect(panel.locator('li')).toHaveCount(15);
    await panel.getByRole('button', { name: 'I have saved them' }).click();
    await expect(panel).toBeHidden();
    await expect(panel.locator('li')).toHaveCount(0);

    // Removing the passkey takes the codes with it (upstream removes the backup method with the last
    // method), so later runs of the login setup still get "Setup later"
    await list.getByRole('button', { name: 'Remove' }).click();
    await expect(list.locator('tbody tr')).toHaveCount(0);
    await v.done();
});

// --- WebAuthn Signal API (README "Passkeys the site no longer knows") ---
// Chrome 132+ has the three static methods; these specs replace them with recorders (kept in
// localStorage, so a record survives the page change of a login), or remove them, to check what
// passkey.js and passkey-admin.js call and that nothing depends on them.

type SignalCall = { name: string; options: Record<string, unknown> };

async function recordSignals(page: Page): Promise<void> {
    await page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const api = (window as any).PublicKeyCredential;
        for (const name of ['signalUnknownCredential', 'signalAllAcceptedCredentials', 'signalCurrentUserDetails']) {
            api[name] = (options: unknown) => {
                const calls = JSON.parse(localStorage.getItem('mfab-signals') || '[]');
                calls.push({ name, options });
                localStorage.setItem('mfab-signals', JSON.stringify(calls));
                return Promise.resolve();
            };
        }
    });
}

async function signalCalls(page: Page, name: string): Promise<SignalCall[]> {
    const calls: SignalCall[] = await page.evaluate(() => JSON.parse(localStorage.getItem('mfab-signals') || '[]'));
    return calls.filter((call) => call.name === name);
}

/** standard base64 (as CDP reports credential IDs and user handles) to base64url, as the Signal API takes them */
function b64url(value: string): string {
    return value.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function adminInProfile(page: Page): Promise<void> {
    // The admin, through the grace period's "Not now" on the passkey offer: on "localhost" the offer stands
    // in for upstream's setup prompt and its "Setup later" since 1.15 (mic, 2026-12-15); login.setup.ts, on
    // 127.0.0.1, still meets upstream's prompt
    await page.goto('/Security/login?BackURL=/admin');
    await page.locator('input[name="Email"]').fill('admin');
    await page.locator('input[name="Password"]').fill('admin');
    await page.locator('[name="action_doLogin"]').click();
    await expect(page).toHaveURL(/\/Security\/passkeyoffer/);
    await page.getByRole('button', { name: 'Not now' }).click();
    await expect(page.locator('.cms-menu')).toBeVisible();
    await ensureSudoMode(page);
    await page.goto('/admin/myprofile');
    await expect(page.locator('.passkey-list')).toBeVisible();
}

test('Signal API: the site tells the browser which passkeys it knows, and which one it does not', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL), [/the server responded with a status of 400/]);
    const cdp = await v.page.context().newCDPSession(v.page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
    });
    await recordSignals(v.page);
    v.page.on('dialog', (dialog) => dialog.accept());
    await adminInProfile(v.page);

    // Added in the profile: the browser is told the full list, with the member's user handle and name
    const list = v.page.locator('.passkey-list');
    await list.getByRole('button', { name: 'Add a passkey' }).click();
    await expect(list.locator('tbody tr')).toHaveCount(1);
    const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
    expect(credentials).toHaveLength(1);
    const credentialId = b64url(credentials[0].credentialId);
    const userId = b64url(credentials[0].userHandle!);
    await expect.poll(async () => (await signalCalls(v.page, 'signalAllAcceptedCredentials')).at(-1)?.options).toEqual({
        rpId: 'localhost',
        userId,
        allAcceptedCredentialIds: [credentialId],
    });
    const details = (await signalCalls(v.page, 'signalCurrentUserDetails')).at(-1)!.options;
    expect(details).toMatchObject({ rpId: 'localhost', userId });
    expect(typeof details.name).toBe('string');
    const panel = list.locator('.passkey-codes');
    if (await panel.isVisible()) {
        await panel.getByRole('button', { name: 'I have saved them' }).click();
    }

    // Removed: the list without it (an empty list: the site knows no passkey of this member any more)
    await list.getByRole('button', { name: 'Remove' }).click();
    await expect(list.locator('tbody tr')).toHaveCount(0);
    await expect.poll(async () => (await signalCalls(v.page, 'signalAllAcceptedCredentials')).at(-1)?.options).toEqual({
        rpId: 'localhost',
        userId,
        allAcceptedCredentialIds: [],
    });

    // The passkey is still in the authenticator: signing in with it gets the uniform message, and the
    // browser is told this one credential is unknown (no user handle, no list)
    await withoutAutofill(v.page);
    await v.page.context().clearCookies();
    await v.page.goto('/Security/login');
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await expect(v.page.locator('[data-passkey-message]')).toHaveText(
        'That passkey could not be used to sign in. Try again, or use your email and password.'
    );
    await expect.poll(async () => (await signalCalls(v.page, 'signalUnknownCredential')).map((call) => call.options)).toEqual([
        { rpId: 'localhost', credentialId },
    ]);
    await v.done();
});

test('Signal API absent (Firefox, older browsers): adding, removing and a failed passkey login work as before', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL), [/the server responded with a status of 400/]);
    await addVirtualAuthenticator(v.page);
    await v.page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const api = (window as any).PublicKeyCredential;
        for (const name of ['signalUnknownCredential', 'signalAllAcceptedCredentials', 'signalCurrentUserDetails']) {
            Object.defineProperty(api, name, { value: undefined, configurable: true, writable: true });
        }
    });
    v.page.on('dialog', (dialog) => dialog.accept());
    await adminInProfile(v.page);
    expect(await v.page.evaluate(() => typeof PublicKeyCredential.signalAllAcceptedCredentials)).toBe('undefined');

    const list = v.page.locator('.passkey-list');
    await list.getByRole('button', { name: 'Add a passkey' }).click();
    await expect(list.locator('tbody tr')).toHaveCount(1);
    const panel = list.locator('.passkey-codes');
    if (await panel.isVisible()) {
        await panel.getByRole('button', { name: 'I have saved them' }).click();
    }
    await list.getByRole('button', { name: 'Remove' }).click();
    await expect(list.locator('tbody tr')).toHaveCount(0);

    await withoutAutofill(v.page);
    await v.page.context().clearCookies();
    await v.page.goto('/Security/login');
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await expect(v.page.locator('[data-passkey-message]')).toHaveText(
        'That passkey could not be used to sign in. Try again, or use your email and password.'
    );
    await v.done();
});

/** Move the server's clock ahead (fixtures/MfaBVariantMiddleware.php: mfab-browser-clock) */
async function serverClockAhead(page: Page, url: string, seconds: number): Promise<void> {
    await page.context().addCookies([{ name: 'mfab-browser-clock', value: String(seconds), url }]);
}

test('the offer in the approved layout (v4): button first, no heading, "Not now", "How it works", "Manage your settings"', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await cmsUsersOnly(v.page, onLocalhost(baseURL));
    await passwordLogin(v.page, 'mfab-passkey-9@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);

    const form = v.page.locator('main.login-form');
    // Top to bottom, as the approved copy file lists them (variant A: no second factor yet)
    const parts = [
        form.getByRole('button', { name: 'Set up a passkey' }),
        form.getByText("Next time, sign in with your fingerprint, face or device PIN. It's faster and safer than a password and a code."),
        // form.getByText("You can still use your password, but you'll also need your passkey. You'll get recovery codes in case you lose your device."),
        // Variant A changed on purpose in 1.16.0 (mic's decision 17 of 2026-12-17)
        form.getByText("If you sign in with your password, you'll also need your passkey. You'll get recovery codes in case you lose your device."),
        form.getByRole('button', { name: 'Not now' }),
        form.getByRole('heading', { name: 'How it works' }),
        form.getByText('Your device checks your fingerprint, face or PIN. This site never receives or stores any of them.'),
        form.getByText("Your device saves the passkey for this site. A fake sign-in page can't use it."),
        form.getByRole('link', { name: 'Manage your settings' }),
    ];
    let top = -1;
    for (const part of parts) {
        await expect(part).toBeVisible();
        const box = (await part.boundingBox())!;
        expect(box.y, 'below the previous part').toBeGreaterThan(top);
        top = box.y;
    }
    // Nothing above the button: no heading on the page (the page header is hidden on the offer)
    await expect(v.page.getByRole('heading', { name: 'Sign in faster with a passkey' })).toHaveCount(0);
    await expect(v.page.locator('[data-passkey-message]')).toBeHidden();
    // "Not now" is full width, as the setup button
    const setup = (await parts[0].boundingBox())!;
    const later = (await parts[3].boundingBox())!;
    expect(Math.abs(later.width - setup.width)).toBeLessThanOrEqual(1);
    // ... and still does its job
    await parts[3].click();
    await expect(v.page).not.toHaveURL(/passkeyoffer/);
    await v.done();
});

test('the offer after its fresh-login window: "Set up a passkey" says the page expired, also after a reload', async ({ browser, baseURL }) => {
    // The refused requests log their own 403
    const v = await freshVisitor(browser, onLocalhost(baseURL), [/the server responded with a status of 403/]);
    await addVirtualAuthenticator(v.page);
    await cmsUsersOnly(v.page, onLocalhost(baseURL));
    await passwordLogin(v.page, 'mfab-passkey-10@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);

    // 15 minutes later on the server (fresh_login_minutes: 10), the page still open: the click asks the
    // server, which answers "expired"
    await serverClockAhead(v.page, onLocalhost(baseURL), 15 * 60);
    const options = v.page.waitForResponse((r) => /passkeyregisteroptions/.test(r.url()));
    await v.page.getByRole('button', { name: 'Set up a passkey' }).click();
    const answer = await options;
    expect(answer.status()).toBe(403);
    expect(await answer.json()).toMatchObject({ code: 'expired' });
    const notice = v.page.locator('.passkey-offer__expired');
    await expect(notice).toBeVisible();
    await expect(notice).toHaveAttribute('role', 'alert');
    await expect(notice).toContainText('This page has expired.');
    await expect(notice.getByRole('link', { name: 'Go to your profile' })).toHaveAttribute('href', /admin\/myprofile/);
    await expect(v.page.getByRole('button', { name: 'Set up a passkey' })).toBeDisabled();
    // Not the generic "try again", which a retry cannot fix
    await expect(v.page.locator('[data-passkey-message]')).toBeHidden();

    // A reload does not start a new window (it belongs to the password login): the reloaded page knows
    // it ended and says so before any click
    await v.page.reload();
    await expect(v.page.locator('.passkey-offer__expired')).toBeVisible();
    await expect(v.page.getByRole('button', { name: 'Set up a passkey' })).toBeDisabled();
    // ... and the server agrees
    const again = await v.page.request.post('/Security/passkeyregisteroptions', {
        form: { SecurityID: await v.page.locator('input[name="SecurityID"]').inputValue() },
    });
    expect(again.status()).toBe(403);
    await v.done();
});

test('the offer left open past its window shows the notice when the tab is visible again, before a click', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    // The page's own clock: the deadline is the server's seconds-left from page load (no polling)
    await v.page.clock.install();
    await cmsUsersOnly(v.page, onLocalhost(baseURL));
    await passwordLogin(v.page, 'mfab-passkey-11@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await expect(v.page.getByRole('button', { name: 'Set up a passkey' })).toBeEnabled();
    await expect(v.page.locator('.passkey-offer__expired')).toHaveCount(0);

    // Still within the window: coming back changes nothing
    await v.page.clock.fastForward('05:00');
    await v.page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    await expect(v.page.locator('.passkey-offer__expired')).toHaveCount(0);

    // Past it: the tab becoming visible again shows the notice, without a request or a click
    let asked = 0;
    v.page.on('request', (r) => /passkeyregisteroptions/.test(r.url()) && asked++);
    await v.page.clock.fastForward('06:00');
    await v.page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    await expect(v.page.locator('.passkey-offer__expired')).toBeVisible();
    await expect(v.page.getByRole('button', { name: 'Set up a passkey' })).toBeDisabled();
    expect(asked, 'no server request for it').toBe(0);
    await v.done();
});

test('a login without BackURL lands on the signed-in login screen and the offer comes there (offer_after_login)', async ({ browser, baseURL }) => {
    // 1.15.1, mic's device check 2026-12-17: the framework lands a login without BackURL on
    // Security/login/default; 1.15.0 showed the offer only on the next ordinary page
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);
    await cmsUsersOnly(v.page, onLocalhost(baseURL));

    await v.page.goto('/Security/login');
    await v.page.locator('input[name="Email"]').fill('mfab-passkey-12@example.com');
    await v.page.locator('input[name="Password"]').fill(PASSWORD);
    await v.page.locator('[name="action_doLogin"]').click();
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Not now' }).click();
    await expect(v.page).toHaveURL(/\/Security\/login\/default$/);
    await expect(v.page.getByText("You're logged in as Passkey.")).toBeVisible();
    await v.done();
});
