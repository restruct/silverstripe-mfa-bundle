import type { Page } from '@playwright/test';
import { test, expect, freshVisitor, freshTotp } from './support';

// Since 1.15 (mic, 2026-12-15): with the bundle's defaults (MFA for every member, in the grace period that
// dev/build sets) a member without a second factor gets the passkey offer after the password, instead of
// upstream's MFA setup prompt ("Add extra security to your account"). Where setting up is mandatory, or the
// browser cannot use passkeys, upstream's prompt stays.
//
// On "localhost" (WebAuthn needs a host name; the runner serves 127.0.0.1, where the site hides passkeys and
// upstream's prompt stays, as profile.spec.ts' setup-prompt spec shows). Upstream's own WebAuthn step needs
// HTTPS, which these hosts are not: the unit tests cover it (EnforcementManagerTest).

const PASSWORD = 'Browser-Test-Pass-123!';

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

/** No passkey autofill on the email field: the virtual authenticator would answer it at once */
async function withoutAutofill(page: Page): Promise<void> {
    await page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (window as any).PublicKeyCredential.isConditionalMediationAvailable = async () => false;
    });
}

async function passwordLogin(page: Page, email: string, backURL = '/Security/login'): Promise<void> {
    await page.goto(`/Security/login?BackURL=${encodeURIComponent(backURL)}`);
    await page.locator('input[name="Email"]').fill(email);
    await page.locator('input[name="Password"]').fill(PASSWORD);
    await page.locator('[name="action_doLogin"]').click();
}

/** The offer, in place of upstream's prompt */
async function expectOffer(page: Page): Promise<void> {
    await expect(page).toHaveURL(/\/Security\/passkeyoffer/);
    await expect(page.getByRole('button', { name: 'Set up a passkey' })).toBeVisible();
    await expect(page.locator('#mfa-app')).toHaveCount(0);
}

test('grace period: the offer instead of the setup prompt; "Not now" signs in and the next login asks again', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);

    await passwordLogin(v.page, 'mfab-prompt-1@example.com');
    await expectOffer(v.page);
    // Variant A of the approved copy (no second factor yet), and the way to another method
    await expect(v.page.getByText("you'll also need your passkey")).toBeVisible();
    await expect(v.page.getByRole('button', { name: 'Use an authenticator app instead' })).toBeVisible();

    await v.page.getByRole('button', { name: 'Not now' }).click();
    await expect(v.page).not.toHaveURL(/passkeyoffer|\/mfa/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Prompt.")).toBeVisible();

    // Signed out: the next password login asks again
    await v.page.context().clearCookies();
    await passwordLogin(v.page, 'mfab-prompt-1@example.com');
    await expectOffer(v.page);
    await v.done();
});

test('"Set up a passkey": passkey and recovery codes, signed in; the next password login asks for it', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);

    await passwordLogin(v.page, 'mfab-prompt-2@example.com');
    await expectOffer(v.page);
    await v.page.getByRole('button', { name: 'Set up a passkey' }).click();
    const panel = v.page.locator('.passkey-codes');
    await expect(panel.getByText('Save your recovery codes')).toBeVisible();
    expect((await panel.locator('li').allTextContents()).length, 'recovery codes shown').toBeGreaterThan(0);
    await v.page.getByRole('button', { name: 'I have saved them' }).click();
    await expect(v.page).not.toHaveURL(/passkeyoffer/);
    await expect(v.page.getByText("You're logged in as Prompt.")).toBeVisible();

    // MFA is complete: the password login gets the MFA step, not the offer
    await v.page.context().clearCookies();
    await passwordLogin(v.page, 'mfab-prompt-2@example.com');
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    await v.done();
});

test('"Use an authenticator app instead" reaches upstream\'s registration and completes with TOTP', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);

    await passwordLogin(v.page, 'mfab-prompt-3@example.com');
    await expectOffer(v.page);
    await v.page.getByRole('button', { name: 'Use an authenticator app instead' }).click();

    // Upstream's MFA screen, as its setup prompt shows it
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    const app = v.page.locator('#mfa-app');
    // await app.getByRole('button', { name: 'Get started' }).click();
    // await v.page.locator('.mfa-method-tile').filter({ hasText: /authenticator app/i }).click();
    // await app.getByRole('button', { name: 'Next' }).click();
    // Changed on purpose in 1.16.0 (mic's decision 16 of 2026-12-17): the link opens the authenticator app's
    // registration straight away, without upstream's introduction and list of methods (ui-review.spec.ts)
    await expect(app.locator('.mfa-totp__scan-code svg')).toBeVisible();
    const secret = (await app.getByText(/^[A-Z2-7]{4}( [A-Z2-7]{4})+$/).innerText()).trim();
    await app.getByRole('button', { name: 'Next' }).click();
    await v.page.locator('#totp-code').fill(await freshTotp(secret));
    const registered = v.page.waitForResponse((r) => r.request().method() === 'POST' && /\/mfa\/register\/totp/.test(r.url()));
    await app.getByRole('button', { name: 'Next' }).click();
    expect((await registered).status(), 'TOTP registration accepted').toBe(201);

    await expect(app.getByRole('heading', { name: 'Register with recovery codes' })).toBeVisible();
    await app.getByRole('button', { name: 'Finish' }).click();
    await expect(v.page.getByRole('heading', { name: 'Multi-factor authentication is now set up' })).toBeVisible();
    await v.page.getByRole('button', { name: 'Continue' }).click();
    await expect(v.page).not.toHaveURL(/\/Security\/login\/default\/mfa/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Prompt.")).toBeVisible();

    // The next password login asks for the authenticator app
    await v.page.context().clearCookies();
    await passwordLogin(v.page, 'mfab-prompt-3@example.com');
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    await v.done();
});

test('grace period over: upstream\'s setup prompt, without "Setup later"', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);
    // The grace period over for this visitor's requests (MfaBVariantMiddleware)
    await v.page.context().addCookies([{ name: 'mfab-browser-variant', value: 'graceover', url: onLocalhost(baseURL) }]);

    await passwordLogin(v.page, 'mfab-prompt-4@example.com');
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    const app = v.page.locator('#mfa-app');
    await expect(app.getByRole('button', { name: 'Get started' })).toBeVisible();
    await expect(app.getByRole('button', { name: 'Setup later' })).toHaveCount(0);
    // Not signed in before a second factor exists
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as")).toHaveCount(0);
    await v.done();
});

test('a browser without passkeys gets upstream\'s setup prompt, with "Setup later"', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await v.page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        delete (window as any).PublicKeyCredential;
    });

    await passwordLogin(v.page, 'mfab-prompt-5@example.com');
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    await expect(v.page.locator('#mfa-app').getByRole('button', { name: 'Setup later' })).toBeVisible();
    await v.done();
});

// --- A login WITHOUT BackURL (1.15.1, mic's device check 2026-12-17). The framework then lands on its own
// login handler's URL, Security/login/default: the signed-in login screen. The specs above log in with a
// BackURL, which is why 1.15.0 passed them and showed no offer there.

/** Log in from the plain login page, with no BackURL anywhere */
async function passwordLoginWithoutBackURL(page: Page, email: string): Promise<void> {
    await page.goto('/Security/login');
    await page.locator('input[name="Email"]').fill(email);
    await page.locator('input[name="Password"]').fill(PASSWORD);
    await page.locator('[name="action_doLogin"]').click();
}

test('a login without BackURL: the offer right away, then the signed-in login screen', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);

    await passwordLoginWithoutBackURL(v.page, 'mfab-prompt-6@example.com');
    await expectOffer(v.page);
    await v.page.getByRole('button', { name: 'Not now' }).click();
    await expect(v.page).toHaveURL(/\/Security\/login\/default$/);
    await expect(v.page.getByText("You're logged in as Prompt.")).toBeVisible();
    await v.done();
});

test('"Manage your settings" on the signed-in login screen opens the profile, never the offer', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);

    await passwordLoginWithoutBackURL(v.page, 'mfab-prompt-7@example.com');
    await v.page.waitForLoadState();
    // Whether the offer came at the landing is the spec above; this one only needs past it, so it also
    // shows what 1.15.0 did when the offer did not come: it waited, and took the click to the profile
    if (/\/Security\/passkeyoffer/.test(v.page.url())) {
        await v.page.getByRole('button', { name: 'Not now' }).click();
    }
    await expect(v.page.getByText("You're logged in as Prompt.")).toBeVisible();

    await v.page.getByRole('link', { name: 'Manage your settings' }).click();
    await expect(v.page).toHaveURL(/\/admin\/myprofile/);
    await expect(v.page).not.toHaveURL(/passkeyoffer/);
    await v.done();
});

test('the signed-in login screen: "Manage your settings" on a row of its own, clear of the button', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await withoutAutofill(v.page);

    await passwordLoginWithoutBackURL(v.page, 'mfab-prompt-8@example.com');
    await v.page.waitForLoadState();
    if (/\/Security\/passkeyoffer/.test(v.page.url())) {
        await v.page.getByRole('button', { name: 'Not now' }).click();
    }
    await expect(v.page.getByText("You're logged in as Prompt.")).toBeVisible();

    const link = v.page.getByRole('link', { name: 'Manage your settings' });
    const button = v.page.getByRole('button', { name: 'Log in as someone else' });
    await expect(link).toBeVisible();
    await expect(button).toBeVisible();
    const l = await link.boundingBox();
    const b = await button.boundingBox();
    expect(l && b, 'both laid out').toBeTruthy();
    // Its own row: entirely above or below the button, with at least 12px between them
    const gap = Math.max(b!.y - (l!.y + l!.height), l!.y - (b!.y + b!.height));
    expect(gap, 'vertical space between the link and the button').toBeGreaterThanOrEqual(12);
    // The offer's small-link style: smaller than the button's text
    const size = async (loc: typeof link) => parseFloat(await loc.evaluate((el) => getComputedStyle(el).fontSize));
    // expect(await size(link), 'small link').toBeLessThan(await size(button));
    // Changed on purpose in 1.16.0 (mic's passkey UI review decisions of 2026-12-17): on the signed-in screen
    // "Manage your settings" is at body size, no longer the offer's small link; no larger than the button
    expect(await size(link), 'body size, not larger than the button').toBeLessThanOrEqual(await size(button));
    await v.done();
});
