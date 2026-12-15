import type { Page } from '@playwright/test';
import { test, expect, freshTotp, freshVisitor } from './support';

// Members without CMS access (mic, 2026-12-15): their own CMS profile (admin/myprofile) is open to them,
// with the passkey list in it, and nothing else in the admin is; and MFA for every member (upstream's
// EnforcementManager.requires_admin_access: false), opt-in in 1.13 and the bundle's default since 1.14
// (mic, 2026-12-15). The seeded mfab-frontend-* members are in no group and have no MFA method
// (fixtures/MfaBSeed.php), so by default they meet the MFA setup prompt after the password.

const PASSWORD = 'Browser-Test-Pass-123!';

// Admin controllers upstream itself opens to every signed-in member, with or without the bundle (each
// sets required_permission_codes: false in its own module). Same list as ProfileAccessTest.
const OPEN_UPSTREAM = [
    // sudo mode: re-entering the password, which saving the profile needs
    'SilverStripe\\Admin\\SudoModeController',
    // silverstripe/mfa: registering one's own MFA methods from the profile's MFA field
    'SilverStripe\\MFA\\Controller\\AdminRegistrationController',
    // asset-admin 3 (CMS 6): the read-only file picker, every file checked with canView()
    'SilverStripe\\AssetAdmin\\Controller\\AssetAdminOpen',
];

/** WebAuthn needs a host name as relying party: the same php -S answers "localhost" (see passkey.spec.ts) */
function onLocalhost(baseURL: string | undefined): string {
    return (baseURL ?? '').replace('//127.0.0.1', '//localhost');
}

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

/** The bundle's default since 1.14: the setup prompt after the password; "Setup later" during the grace period */
async function setupLater(page: Page): Promise<void> {
    await expect(page).toHaveURL(/\/Security\/login\/default\/mfa/);
    await page.locator('#mfa-app').getByRole('button', { name: 'Setup later' }).click();
    await expect(page).not.toHaveURL(/\/Security\/login\/default\/mfa/);
}

async function passwordLogin(page: Page, email: string, backURL = '/'): Promise<void> {
    await page.goto(`/Security/login?BackURL=${encodeURIComponent(backURL)}`);
    await page.locator('input[name="Email"]').fill(email);
    await page.locator('input[name="Password"]').fill(PASSWORD);
    await page.locator('[name="action_doLogin"]').click();
}

test('without CMS access: from the offer to the own profile, and a passkey added there', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    // The offer goes to a member without a method only with MFA for CMS users only (the README's revert);
    // by default they get the setup prompt (below)
    await v.page.context().addCookies([{ name: 'mfab-browser-variant', value: 'cmsonly', url: onLocalhost(baseURL) }]);
    await passwordLogin(v.page, 'mfab-frontend-1@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);

    // "Manage your settings" since the approved offer copy v4 (mic, 2026-12-15; was "Manage your passkeys")
    await v.page.getByRole('link', { name: 'Manage your settings' }).click();
    await expect(v.page).toHaveURL(/\/admin\/myprofile/);
    // Their own record, and no menu of other sections
    // (read-only until sudo mode: the email is shown as text, not as an input)
    await expect(v.page.locator('#Form_EditForm_Email')).toContainText('mfab-frontend-1@example.com');
    await expect(v.page.locator('.cms-menu li[id^="Menu-"]')).toHaveCount(0);

    // The profile is read-only until sudo mode, the passkey list included: the member verifies their password
    await expect(v.page.locator('.passkey-list')).toContainText('Verify your password to add or change passkeys.');
    await v.page.locator('.sudo-mode-password-field__notice-button').click();
    await v.page.locator('input#SudoModePassword').fill(PASSWORD);
    await v.page.locator('.sudo-mode-password-field__verify-button').click();
    await expect(v.page.locator('.sudo-mode-password-field')).toHaveCount(0);

    // Saving their own details works
    await v.page.locator('input[name="Surname"]').fill('Renamed');
    // The CMS saves over AJAX: wait for its answer before reloading
    const saved = v.page.waitForResponse((r) => /\/admin\/myprofile\/EditForm/.test(r.url()) && r.request().method() === 'POST');
    await v.page.getByRole('button', { name: 'Save' }).click();
    expect((await saved).status()).toBe(200);
    await v.page.reload();
    // Still in sudo mode after the reload, so an input
    await expect(v.page.locator('input[name="Surname"]')).toHaveValue('Renamed');

    const list = v.page.locator('.passkey-list');
    await expect(list).toBeVisible();
    await list.getByRole('button', { name: 'Add a passkey' }).click();
    await expect(list.locator('tbody tr')).toHaveCount(1);
    // The first passkey comes with recovery codes (1.12)
    const panel = list.locator('.passkey-codes');
    await expect(panel.locator('li')).toHaveCount(15);
    await panel.getByRole('button', { name: 'I have saved them' }).click();
    await expect(panel).toBeHidden();
    await v.done();
});

test('without CMS access: every other admin URL of this host answers 403', async ({ browser, baseURL }) => {
    // 403 pages log a console error for their own status
    const v = await freshVisitor(browser, baseURL, [/the server responded with a status of 403/]);
    const urls: Record<string, string> = await (await v.page.request.get('/mfab-admin-urls')).json();
    // Controls: the list is the host's, not empty
    for (const url of ['admin', 'admin/pages', 'admin/security', 'admin/settings', 'admin/assets', 'admin/myprofile']) {
        expect(Object.keys(urls), `enumerated: ${url}`).toContain(url);
    }

    await passwordLogin(v.page, 'mfab-frontend-2@example.com');
    await setupLater(v.page);
    await expect(v.page).not.toHaveURL(/\/Security\/login/);

    let closed = 0;
    for (const [url, target] of Object.entries(urls)) {
        if (/GraphQL/i.test(target)) {
            // CMS 5's admin/graphql answers 200 with an error: a query must be refused
            const response = await v.page.request.post(`/${url}`, { data: { query: '{ __typename }' } });
            const body = await response.text();
            expect(response.status() === 403 || (/Not authorised/.test(body) && !/"data"/.test(body)), `${url} refuses a query`).toBe(true);
            closed++;
            continue;
        }
        const status = (await v.page.request.get(`/${url}`)).status();
        if (url === 'admin/myprofile') {
            expect(status, 'the own profile opens').toBe(200);
        } else if (!OPEN_UPSTREAM.includes(target)) {
            expect(status, `${url} (${target})`).toBe(403);
            closed++;
        }
    }
    expect(closed, 'control: the closed URLs were checked').toBeGreaterThan(8);
    await v.done();
});

test('a site that closes the profile again: 403 for a member without CMS access', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, baseURL, [/the server responded with a status of 403/]);
    await v.page.context().addCookies([{ name: 'mfab-browser-variant', value: 'profileclosed', url: baseURL! }]);
    await passwordLogin(v.page, 'mfab-frontend-5@example.com');
    await setupLater(v.page);
    await expect(v.page).not.toHaveURL(/\/Security\/login/);
    expect((await v.page.request.get('/admin/myprofile')).status()).toBe(403);
    await v.done();
});

test('MFA for every member (the default since 1.14): a member without CMS access or a method gets the setup prompt', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, baseURL);
    await passwordLogin(v.page, 'mfab-frontend-3@example.com');
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    const app = v.page.locator('#mfa-app');
    await expect(app.getByRole('heading', { name: 'Multi-factor authentication' })).toBeVisible();
    // The bundle's default grace period: "Setup later" is allowed, and signs in
    await app.getByRole('button', { name: 'Setup later' }).click();
    await expect(v.page).not.toHaveURL(/\/Security\/login\/default\/mfa/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Frontend.")).toBeVisible();
    await v.done();
});

test('MFA for CMS users only (requires_admin_access: true, the revert): the same member signs in with the password', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, baseURL);
    await v.page.context().addCookies([{ name: 'mfab-browser-variant', value: 'cmsonly', url: baseURL! }]);
    await passwordLogin(v.page, 'mfab-frontend-4@example.com');
    await expect(v.page).not.toHaveURL(/\/Security\/login\/default\/mfa/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Frontend.")).toBeVisible();
    await v.done();
});

test('by default a member without CMS access sets up the authenticator app on the MFA screen and is signed in', async ({ browser, baseURL }) => {
    test.setTimeout(60_000);
    const v = await freshVisitor(browser, baseURL);
    await passwordLogin(v.page, 'mfab-frontend-6@example.com');
    // Upstream's MFA screen, on the same Security page as the login form
    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa/);
    const app = v.page.locator('#mfa-app');
    await app.getByRole('button', { name: 'Get started' }).click();
    // Both methods are listed; the passkey (WebAuthn) needs HTTPS, which this plain-HTTP host is not
    await expect(v.page.locator('.mfa-method-tile').filter({ hasText: /security key/i })).toHaveCount(1);
    await v.page.locator('.mfa-method-tile').filter({ hasText: /authenticator app/i }).click();
    await app.getByRole('button', { name: 'Next' }).click();
    const secret = (await app.getByText(/^[A-Z2-7]{4}( [A-Z2-7]{4})+$/).innerText()).trim();
    await app.getByRole('button', { name: 'Next' }).click();
    await v.page.locator('#totp-code').fill(await freshTotp(secret));
    const registered = v.page.waitForResponse((r) => r.request().method() === 'POST' && /\/mfa\/register\/totp/.test(r.url()));
    await app.getByRole('button', { name: 'Next' }).click();
    expect((await registered).status(), 'TOTP registration accepted').toBe(201);

    // The recovery codes, then signed in
    await expect(app.getByRole('heading', { name: 'Register with recovery codes' })).toBeVisible();
    await app.getByRole('button', { name: 'Finish' }).click();
    await expect(v.page.getByRole('heading', { name: 'Multi-factor authentication is now set up' })).toBeVisible();
    await v.page.getByRole('button', { name: 'Continue' }).click();
    await expect(v.page).not.toHaveURL(/\/Security\/login\/default\/mfa/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Frontend.")).toBeVisible();
    await v.done();
});

test('own profile: no MFA settings field before sudo mode, shown after it; the failed-login counter redacted', async ({ browser, baseURL }) => {
    // mic, 2026-12-15: read-only before sudo mode, upstream's MFA field showed only its raw value (the member ID).
    // On "localhost", where the passkey list is shown (WebAuthn needs a host name)
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await passwordLogin(v.page, 'mfab-frontend-7@example.com');
    // On "localhost" the passkey offer stands in for upstream's setup prompt since 1.15 (mic, 2026-12-15):
    // its "Not now" is upstream's "Setup later"
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Not now' }).click();
    await expect(v.page).not.toHaveURL(/passkeyoffer|\/mfa/);
    await v.page.goto('/admin/myprofile');
    await expect(v.page.locator('#Form_EditForm_Email')).toContainText('mfab-frontend-7@example.com');
    await expect(v.page.locator('.sudo-mode-password-field')).toBeVisible();
    await expect(v.page.locator('#Form_EditForm_MFASettings_Holder')).toHaveCount(0);
    // The passkey list is there, read-only, with its note
    await expect(v.page.locator('.passkey-list')).toContainText('Verify your password to add or change passkeys.');
    // ProfileFormExtension.redact_profile_fields' default
    await expect(v.page.locator('#Form_EditForm_FailedLoginCount_Holder')).toHaveCount(0);

    await v.page.locator('.sudo-mode-password-field__notice-button').click();
    await v.page.locator('input#SudoModePassword').fill(PASSWORD);
    await v.page.locator('.sudo-mode-password-field__verify-button').click();
    await expect(v.page.locator('.sudo-mode-password-field')).toHaveCount(0);
    // After the password check the form is editable and the MFA field is the real one
    await expect(v.page.locator('#Form_EditForm_MFASettings_Holder')).toBeVisible();
    await expect(v.page.locator('#Form_EditForm_MFASettings_Holder .registered-mfa-method-list-field, #Form_EditForm_MFASettings_Holder [class*="registered-method"]').first()).toBeVisible();
    await expect(v.page.locator('#Form_EditForm_FailedLoginCount_Holder')).toHaveCount(0);
    await v.done();
});

// A member without CMS access who opens an admin section lands on the signed-in login screen, not on
// upstream's 403 (mic, 2026-12-15): the CMS log-out link is Security/logout?BackURL=admin, a signed-out
// /admin forwards to /admin/pages, so signing in again from there went to admin/pages and got
// "I'm sorry, but you can't access that part of the CMS".

test('without CMS access: log out from the profile, sign in again, land on the signed-in screen with "Manage your settings"', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, baseURL);
    await passwordLogin(v.page, 'mfab-frontend-8@example.com');
    await setupLater(v.page);
    await v.page.goto('/admin/myprofile');
    await expect(v.page.locator('#Form_EditForm_Email')).toContainText('mfab-frontend-8@example.com');

    // The profile's own log-out link (BackURL=admin)
    const logout = v.page.locator('.cms-login-status__logout-link');
    await expect(logout).toHaveAttribute('href', /BackURL=admin/);
    await logout.click();
    // Signed out, admin forwards to admin/pages and the login form carries it as BackURL
    await expect(v.page).toHaveURL(/\/Security\/login\?BackURL=%2Fadmin%2Fpages/);
    await v.page.locator('input[name="Email"]').fill('mfab-frontend-8@example.com');
    await v.page.locator('input[name="Password"]').fill(PASSWORD);
    await v.page.locator('[name="action_doLogin"]').click();
    await setupLater(v.page);

    // Not the 403: the signed-in login screen, with the way to the profile
    await expect(v.page).toHaveURL(/\/Security\/login\/?$/);
    await expect(v.page.getByText("You're logged in as Frontend.")).toBeVisible();
    await expect(v.page.getByText("I'm sorry, but you can't access that part of the CMS")).toHaveCount(0);
    await v.page.getByRole('link', { name: 'Manage your settings' }).click();
    await expect(v.page).toHaveURL(/\/admin\/myprofile/);
    await v.done();
});

test('without CMS access: an admin bookmark goes to the signed-in screen; XHR and JSON keep the 403', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, baseURL);
    await passwordLogin(v.page, 'mfab-frontend-9@example.com');
    await setupLater(v.page);

    for (const url of ['/admin/pages', '/admin/security', '/admin']) {
        await v.page.goto(url);
        await expect(v.page, url).toHaveURL(/\/Security\/login\/?$/);
        await expect(v.page.getByText("You're logged in as Frontend.")).toBeVisible();
    }

    // The CMS client's own requests (PJAX) and fetch() asking for JSON: still a 403 they understand, never
    // a redirect to an HTML page
    const pjax = await v.page.request.get('/admin/pages', {
        headers: { 'X-Requested-With': 'XMLHttpRequest', 'X-Pjax': 'CurrentForm,Breadcrumbs', Accept: 'text/html, */*; q=0.01' },
        maxRedirects: 0,
    });
    expect(pjax.status()).toBe(403);
    const json = await v.page.request.get('/admin/pages', { headers: { Accept: 'application/json' }, maxRedirects: 0 });
    expect(json.status()).toBe(403);
    await v.done();
});

test('a CMS user is unchanged: their sections open, a refused one goes to a section, not to the login screen', async ({ page }) => {
    // The saved admin session (login.setup.ts) for the section, and the seeded editor for the refusal
    await page.goto('/admin/pages');
    await expect(page.locator('.cms-menu')).toBeVisible();
    await expect(page).toHaveURL(/\/admin\/pages/);

    await page.context().clearCookies();
    await passwordLogin(page, 'mfab-editor@example.com', '/admin/pages');
    // A CMS user without a method meets the MFA prompt; "Setup later" during the grace period
    await setupLater(page);
    await expect(page.locator('.cms-menu')).toBeVisible();
    // The editor may open Pages only: Security is refused, upstream sends them to Pages
    await page.goto('/admin/security');
    await expect(page).toHaveURL(/\/admin\/pages/);
    await expect(page.locator('.cms-menu')).toBeVisible();
});
