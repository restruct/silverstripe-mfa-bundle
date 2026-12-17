import type { Locator, Page } from '@playwright/test';
import { test, expect, freshVisitor, freshTotp } from './support';

// mic's decisions on the passkey UI review of 2026-12-17 (1.16.0), on the three screens:
// - the offer: "Use an authenticator app instead" goes straight to the authenticator app's registration
//   (decision 16), the reviewed order, both paragraphs alike, and the Dutch copy at the narrowest width;
// - the sign-in helper: "No passkey yet?" medium weight, the rest regular, 8px below the button, 16px
//   before the divider;
// - the signed-in login screen: the login card's width, the name line semibold 18px/24px and wrapping,
//   "Manage your settings" at body size, "Log in as someone else" an outline button.
//
// On "localhost", as prompt-offer.spec.ts: WebAuthn needs a host name.

const PASSWORD = 'Browser-Test-Pass-123!';

/** The narrowest width the login pages support: 320 CSS px (WCAG reflow) */
const NARROW = { width: 320, height: 760 };

function onLocalhost(baseURL: string | undefined): string {
    return (baseURL ?? '').replace('//127.0.0.1', '//localhost');
}

/** A virtual platform authenticator with passkey support, and no passkey autofill on the email field */
async function withPasskeys(page: Page): Promise<void> {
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
    await page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (window as any).PublicKeyCredential.isConditionalMediationAvailable = async () => false;
    });
}

/** The Security pages in Dutch (fixtures/MfaBVariantMiddleware.php) */
async function inDutch(page: Page, base: string): Promise<void> {
    await page.context().addCookies([{ name: 'mfab-browser-locale', value: 'nl_NL', url: base }]);
}

async function passwordLogin(page: Page, email: string): Promise<void> {
    await page.goto('/Security/login');
    await page.locator('input[name="Email"]').fill(email);
    await page.locator('input[name="Password"]').fill(PASSWORD);
    await page.locator('[name="action_doLogin"]').click();
}

async function box(loc: Locator) {
    const b = await loc.boundingBox();
    expect(b, 'laid out').toBeTruthy();
    return b!;
}

async function style(loc: Locator, prop: string): Promise<string> {
    return loc.evaluate((el, p) => getComputedStyle(el).getPropertyValue(p), prop);
}

/** Vertical space between two boxes, a above b */
function gapBetween(a: { y: number; height: number }, b: { y: number }): number {
    return Math.round(b.y - (a.y + a.height));
}

// --- the offer

test('"Use an authenticator app instead" opens the authenticator app\'s registration, not upstream\'s introduction', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await withPasskeys(v.page);

    await passwordLogin(v.page, 'mfab-prompt-9@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Use an authenticator app instead' }).click();

    await expect(v.page).toHaveURL(/\/Security\/login\/default\/mfa\?register=totp/);
    const app = v.page.locator('#mfa-app');
    // The authenticator app's own first screen: the QR code and the secret to type in
    await expect(app.locator('.mfa-totp__scan-code svg')).toBeVisible();
    await expect(app.getByText('Add extra security to your account')).toHaveCount(0);
    await expect(app.getByRole('button', { name: 'Get started' })).toHaveCount(0);

    // And it completes as upstream's registration does: the code, then the recovery codes
    const secret = (await app.getByText(/^[A-Z2-7]{4}( [A-Z2-7]{4})+$/).innerText()).trim();
    await app.getByRole('button', { name: 'Next' }).click();
    await v.page.locator('#totp-code').fill(await freshTotp(secret));
    const registered = v.page.waitForResponse((r) => r.request().method() === 'POST' && /\/mfa\/register\/totp/.test(r.url()));
    await app.getByRole('button', { name: 'Next' }).click();
    expect((await registered).status(), 'TOTP registration accepted').toBe(201);
    await expect(app.getByRole('heading', { name: 'Register with recovery codes' })).toBeVisible();
    await app.getByRole('button', { name: 'Finish' }).click();
    await expect(v.page.getByRole('heading', { name: 'Multi-factor authentication is now set up' })).toBeVisible();
    await v.done();
});

test('the offer: the reviewed order, both paragraphs alike, the link with a generous tap area', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await withPasskeys(v.page);

    await passwordLogin(v.page, 'mfab-prompt-10@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    const setup = v.page.getByRole('button', { name: 'Set up a passkey' });
    const benefit = v.page.locator('.passkey-offer__help');
    const consequence = v.page.locator('.passkey-offer__text');
    const link = v.page.getByRole('button', { name: 'Use an authenticator app instead' });
    const notNow = v.page.getByRole('button', { name: 'Not now' });
    const how = v.page.locator('[data-passkey-offer-how]');
    const manage = v.page.getByRole('link', { name: 'Manage your settings' });
    await expect(setup).toBeVisible();
    await expect(how).toBeVisible();

    // Top to bottom
    const boxes = [await box(setup), await box(benefit), await box(consequence), await box(link), await box(notNow), await box(how), await box(manage)];
    for (let i = 1; i < boxes.length; i++) {
        expect(boxes[i].y, `item ${i + 1} below item ${i}`).toBeGreaterThanOrEqual(boxes[i - 1].y + boxes[i - 1].height);
    }

    // Both paragraphs one size and colour: 14px on 20px, 8px between them
    for (const p of [benefit, consequence]) {
        expect(await style(p, 'font-size')).toBe('14px');
        expect(await style(p, 'line-height')).toBe('20px');
    }
    expect(await style(benefit, 'color')).toBe(await style(consequence, 'color'));
    expect(gapBetween(await box(benefit), await box(consequence)), '8px between the paragraphs').toBe(8);

    // 16px around the choice group (the link and "Not now")
    expect(gapBetween(await box(consequence), await box(link)), '16px above the choices').toBe(16);
    expect(gapBetween(await box(notNow), await box(how)), '16px below the choices, to the divider').toBe(16);

    // The link: centred, a tap area of at least 44px high; "Not now" full width, a neutral outline
    const l = await box(link);
    const n = await box(notNow);
    expect(l.height, 'tap area').toBeGreaterThanOrEqual(44);
    expect(await style(link, 'text-align')).toBe('center');
    expect(Math.round(n.width), '"Not now" as wide as "Set up a passkey"').toBe(Math.round((await box(setup)).width));
    expect(await style(notNow, 'background-color')).toBe('rgba(0, 0, 0, 0)');
    await v.done();
});

test('the offer in Dutch at the narrowest width: nothing wider than the screen', async ({ browser, baseURL }) => {
    const base = onLocalhost(baseURL);
    const v = await freshVisitor(browser, base);
    await v.page.setViewportSize(NARROW);
    await withPasskeys(v.page);
    await inDutch(v.page, base);

    await passwordLogin(v.page, 'mfab-prompt-11@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await expect(v.page.getByText('Als je inlogt met je wachtwoord, heb je ook je passkey nodig.', { exact: false })).toBeVisible();
    const link = v.page.getByRole('button', { name: 'Liever een authenticator-app gebruiken' });
    await expect(link).toBeVisible();
    expect(await v.page.evaluate(() => document.documentElement.scrollWidth), 'no horizontal scroll').toBeLessThanOrEqual(NARROW.width);
    for (const loc of [link, v.page.getByRole('button', { name: 'Nu niet' }), v.page.getByRole('button', { name: 'Passkey instellen' })]) {
        const b = await box(loc);
        expect(b.x, 'inside the screen').toBeGreaterThanOrEqual(0);
        expect(b.x + b.width, 'inside the screen').toBeLessThanOrEqual(NARROW.width);
    }
    await v.done();
});

// --- the sign-in helper

test('sign-in helper: "No passkey yet?" medium, the rest regular, 8px below the button, 16px before the divider', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await withPasskeys(v.page);
    await v.page.goto('/Security/login');

    const button = v.page.getByRole('button', { name: 'Sign in with a passkey' });
    const help = v.page.locator('.passkey-login__help');
    const lead = help.locator('.passkey-login__help-lead');
    const divider = v.page.locator('.passkey-login__divider');
    await expect(button).toBeVisible();
    await expect(help).toHaveText('No passkey yet? Sign in with your password first; you can add one after that.');
    await expect(lead).toHaveText('No passkey yet?');

    expect(await style(lead, 'font-weight')).toBe('500');
    expect(await style(help, 'font-weight')).toBe('400');
    expect(await style(help, 'text-align')).toMatch(/^(left|start)$/);
    expect(gapBetween(await box(button), await box(help)), '8px below the button').toBe(8);
    expect(gapBetween(await box(help), await box(divider)), '16px before the divider').toBe(16);
    await v.done();
});

// --- the signed-in login screen

test('signed-in screen: the login card\'s width, the name line semibold 18/24, an outline button', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await withPasskeys(v.page);

    // The login card's width, signed out
    await v.page.goto('/Security/login');
    await expect(v.page.locator('input[name="Email"]')).toBeVisible();
    const card = v.page.locator('.login-form').first();
    const loginWidth = Math.round((await box(card)).width);

    await passwordLogin(v.page, 'mfab-prompt-12@example.com');
    await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
    await v.page.getByRole('button', { name: 'Not now' }).click();
    await v.page.goto('/Security/login');
    const line = v.page.getByText("You're logged in as Prompt.");
    await expect(line).toBeVisible();

    expect(Math.round((await box(card)).width), 'as wide as the login card').toBe(loginWidth);
    expect(await style(line, 'font-weight')).toBe('600');
    expect(await style(line, 'font-size')).toBe('18px');
    expect(await style(line, 'line-height')).toBe('24px');
    expect(await style(line, 'overflow-wrap')).toBe('anywhere');

    const manage = v.page.getByRole('link', { name: 'Manage your settings' });
    const button = v.page.getByRole('button', { name: 'Log in as someone else' });
    const bodySize = await v.page.locator('.login-form').first().evaluate((el) => getComputedStyle(el).fontSize);
    expect(await style(manage, 'font-size'), 'body size').toBe(bodySize);
    expect(await style(button, 'background-color'), 'an outline button').toBe('rgba(0, 0, 0, 0)');
    expect(parseFloat(await style(button, 'border-top-width')), 'with a border').toBeGreaterThan(0);
    await v.done();
});
