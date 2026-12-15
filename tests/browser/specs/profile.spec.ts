import type { Page } from '@playwright/test';
import { test, expect, freshVisitor } from './support';

// Members without CMS access (mic, 2026-12-15): their own CMS profile (admin/myprofile) is open to them,
// with the passkey list in it, and nothing else in the admin is; and the opt-in that brings every member
// into MFA (upstream's EnforcementManager.requires_admin_access: false). The seeded mfab-frontend-*
// members are in no group and have no MFA method (fixtures/MfaBSeed.php).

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

async function passwordLogin(page: Page, email: string, backURL = '/'): Promise<void> {
    await page.goto(`/Security/login?BackURL=${encodeURIComponent(backURL)}`);
    await page.locator('input[name="Email"]').fill(email);
    await page.locator('input[name="Password"]').fill(PASSWORD);
    await page.locator('[name="action_doLogin"]').click();
}

test('without CMS access: from the offer to the own profile, and a passkey added there', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await addVirtualAuthenticator(v.page);
    await passwordLogin(v.page, 'mfab-frontend-1@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);

    await v.page.getByRole('link', { name: 'Manage your passkeys' }).click();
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
    await expect(v.page).not.toHaveURL(/\/Security\/login/);
    expect((await v.page.request.get('/admin/myprofile')).status()).toBe(403);
    await v.done();
});

test('MFA for every member switched on: a member without CMS access or a method gets the setup prompt', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, baseURL);
    await v.page.context().addCookies([{ name: 'mfab-browser-variant', value: 'allmembers', url: baseURL! }]);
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

test('MFA for every member not switched on (the default): the same member signs in with the password', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, baseURL);
    await passwordLogin(v.page, 'mfab-frontend-4@example.com');
    await expect(v.page).not.toHaveURL(/\/Security\/login\/default\/mfa/);
    await v.page.goto('/Security/login');
    await expect(v.page.getByText("You're logged in as Frontend.")).toBeVisible();
    await v.done();
});
