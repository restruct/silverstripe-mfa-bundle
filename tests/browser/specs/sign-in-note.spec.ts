import type { Locator, Page } from '@playwright/test';
import { test, expect, freshVisitor } from './support';

// mic 2026-12-23 (1.17.1): the line under "Sign in with a passkey" ("No passkey yet? ...") is a subtle
// note, not body text squeezed between the button and the "Or use email and password" divider:
// - a light, neutral grey box (a login-forms colour token, so it follows dark mode), clearly apart from
//   login-branding's yellow "This page has expired" notice above the form;
// - a small radius, 8-12px padding, muted text at the helper size (14px on 20px) with WCAG AA contrast
//   (4.5:1) on that grey, "No passkey yet?" medium weight;
// - 8px below the button, 16px before the divider;
// - every message in that slot looks the same: the "cancelled" message (which repeats the hint) as the
//   note itself, a failed attempt in the same box in the error colour;
// - in Dutch at 320px, in dark mode, and without the login-forms theme (no login-branding look).
//
// On "localhost", as the other passkey specs: WebAuthn needs a host name.

/** The narrowest width the login pages support: 320 CSS px (WCAG reflow) */
const NARROW = { width: 320, height: 760 };

function onLocalhost(baseURL: string | undefined): string {
    return (baseURL ?? '').replace('//127.0.0.1', '//localhost');
}

/**
 * A virtual platform authenticator that holds no passkey, and no passkey autofill on the email field:
 * the button's request is then refused as a closed dialog is (NotAllowedError, the "cancelled" message)
 */
async function withEmptyAuthenticator(page: Page): Promise<void> {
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

async function setCookie(page: Page, base: string, name: string, value: string): Promise<void> {
    await page.context().addCookies([{ name, value, url: base }]);
}

type Note = {
    background: [number, number, number];
    behind: [number, number, number];
    text: [number, number, number];
    contrast: number;
    backgroundAlpha: number;
    radius: number;
    padding: number[];
    fontSize: string;
    lineHeight: string;
    color: string;
};

/**
 * How an element looks as a note: its own background (composited over what is behind it), the
 * background behind it, its text colour and the WCAG contrast ratio between the two. Colours are
 * resolved through a canvas, so any CSS colour syntax (rgb(), color(srgb ...) from color-mix()) counts.
 */
async function note(loc: Locator): Promise<Note> {
    return loc.evaluate((el) => {
        const canvas = document.createElement('canvas');
        canvas.width = canvas.height = 1;
        const ctx = canvas.getContext('2d', { willReadFrequently: true })!;
        const rgba = (css: string): [number, number, number, number] => {
            ctx.clearRect(0, 0, 1, 1);
            ctx.fillStyle = '#000';
            ctx.fillStyle = css;
            ctx.fillRect(0, 0, 1, 1);
            const d = ctx.getImageData(0, 0, 1, 1).data;
            return [d[0], d[1], d[2], d[3] / 255];
        };
        const over = (top: [number, number, number, number], under: [number, number, number]): [number, number, number] =>
            [0, 1, 2].map((i) => top[i] * top[3] + under[i] * (1 - top[3])) as [number, number, number];
        // The opaque background behind an element: its ancestors' backgrounds stacked, white at the bottom
        const behindOf = (start: Element | null): [number, number, number] => {
            const layers: [number, number, number, number][] = [];
            for (let n = start; n; n = n.parentElement) {
                const c = rgba(getComputedStyle(n).backgroundColor);
                if (c[3] > 0) {
                    layers.push(c);
                }
                if (c[3] >= 1) {
                    break;
                }
            }
            return layers.reverse().reduce((acc, layer) => over(layer, acc), [255, 255, 255] as [number, number, number]);
        };
        const lum = (c: number[]) => {
            const ch = c.map((v) => {
                const s = v / 255;
                return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
            });
            return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
        };
        const cs = getComputedStyle(el);
        const own = rgba(cs.backgroundColor);
        const behind = behindOf(el.parentElement);
        const background = over(own, behind);
        const text = over(rgba(cs.color), background);
        const [hi, lo] = [lum(text), lum(background)].sort((a, b) => b - a);
        return {
            background,
            behind,
            text,
            contrast: Math.round(((hi + 0.05) / (lo + 0.05)) * 100) / 100,
            backgroundAlpha: own[3],
            radius: parseFloat(cs.borderTopLeftRadius),
            padding: [cs.paddingTop, cs.paddingRight, cs.paddingBottom, cs.paddingLeft].map(parseFloat),
            fontSize: cs.fontSize,
            lineHeight: cs.lineHeight,
            color: cs.color,
        };
    });
}

/** A light grey box with muted AA text: the note's look, wherever it is */
function expectNoteLook(n: Note, label: string): void {
    expect(n.backgroundAlpha, `${label}: a background of its own, not transparent`).toBeGreaterThan(0);
    expect(n.background, `${label}: set apart from the card behind it`).not.toEqual(n.behind);
    // Wrong check, replaced before it ever passed: a spread of 16 lets the expired notice's light yellow
    // tint (243, 240, 230: spread 13) through and fails login-forms' own dark page grey (79, 88, 97:
    // spread 18), which is the neutral the note is meant to use
    // expect(Math.max(...n.background) - Math.min(...n.background), `${label}: a neutral grey, not a tint (yellow)`).toBeLessThanOrEqual(16);
    // Grey or cool grey, never warm: a yellow tint has less blue than red (the expired notice's light
    // tint 243/240/230, its dark one 81/80/70)
    expect(n.background[2], `${label}: a neutral grey, not a warm tint (yellow)`).toBeGreaterThanOrEqual(n.background[0]);
    expect(Math.max(...n.background) - Math.min(...n.background), `${label}: a grey, not a colour`).toBeLessThanOrEqual(24);
    expect(n.radius, `${label}: a small radius`).toBeGreaterThanOrEqual(2);
    expect(n.radius, `${label}: a small radius`).toBeLessThanOrEqual(8);
    for (const p of n.padding) {
        expect(p, `${label}: 8-12px padding`).toBeGreaterThanOrEqual(8);
        expect(p, `${label}: 8-12px padding`).toBeLessThanOrEqual(12);
    }
    expect(n.fontSize, `${label}: helper size`).toBe('14px');
    expect(n.lineHeight, `${label}: helper line height`).toBe('20px');
    expect(n.contrast, `${label}: WCAG AA contrast on the grey`).toBeGreaterThanOrEqual(4.5);
}

async function box(loc: Locator) {
    const b = await loc.boundingBox();
    expect(b, 'laid out').toBeTruthy();
    return b!;
}

/** Vertical space between two boxes, a above b */
function gapBetween(a: { y: number; height: number }, b: { y: number }): number {
    return Math.round(b.y - (a.y + a.height));
}

test('sign-in note: a light grey box, muted 14/20 text at AA contrast, 8px below the button, 16px before the divider', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await withEmptyAuthenticator(v.page);
    await v.page.goto('/Security/login');

    const button = v.page.getByRole('button', { name: 'Sign in with a passkey' });
    const help = v.page.locator('.passkey-login__help');
    const divider = v.page.locator('.passkey-login__divider');
    await expect(help).toBeVisible();

    const n = await note(help);
    console.log(`note (light): ${JSON.stringify(n)}`);
    expectNoteLook(n, 'the note');
    // Muted: lighter than the form's own text, not the same colour
    const formText = await v.page.locator('.login-form').first().evaluate((el) => getComputedStyle(el).color);
    expect(n.color, 'muted, not the form text colour').not.toBe(formText);
    expect(await help.locator('.passkey-login__help-lead').evaluate((el) => getComputedStyle(el).fontWeight)).toBe('500');
    expect(gapBetween(await box(button), await box(help)), '8px below the button').toBe(8);
    expect(gapBetween(await box(help), await box(divider)), '16px before the divider').toBe(16);
    // No wider than the login fields, padding included
    const field = await box(v.page.locator('input[name="Email"]'));
    expect((await box(help)).width).toBeLessThanOrEqual(field.width + 1);
    await v.done();
});

test('sign-in note in dark mode: still a grey box with AA contrast', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await v.page.emulateMedia({ colorScheme: 'dark' });
    await withEmptyAuthenticator(v.page);
    await v.page.goto('/Security/login');
    await expect(v.page.locator('.passkey-login__help')).toBeVisible();

    const n = await note(v.page.locator('.passkey-login__help'));
    console.log(`note (dark): ${JSON.stringify(n)}`);
    expectNoteLook(n, 'the note in dark mode');
    await v.done();
});

test('sign-in note in Dutch at 320px: inside the screen, AA contrast', async ({ browser, baseURL }) => {
    const base = onLocalhost(baseURL);
    const v = await freshVisitor(browser, base);
    await v.page.setViewportSize(NARROW);
    await withEmptyAuthenticator(v.page);
    await setCookie(v.page, base, 'mfab-browser-locale', 'nl_NL');
    await v.page.goto('/Security/login');

    const help = v.page.locator('.passkey-login__help');
    await expect(help).toHaveText('Nog geen passkey? Log eerst in met je wachtwoord; daarna kun je er een toevoegen.');
    expectNoteLook(await note(help), 'the Dutch note at 320px');
    expect(await v.page.evaluate(() => document.documentElement.scrollWidth), 'no horizontal scroll').toBeLessThanOrEqual(NARROW.width);
    const b = await box(help);
    expect(b.x, 'inside the screen').toBeGreaterThanOrEqual(0);
    expect(b.x + b.width, 'inside the screen').toBeLessThanOrEqual(NARROW.width);
    expect(gapBetween(await box(v.page.getByRole('button', { name: 'Inloggen met een passkey' })), b), '8px below the button').toBe(8);
    expect(gapBetween(b, await box(v.page.locator('.passkey-login__divider'))), '16px before the divider').toBe(16);
    await v.done();
});

test('the "cancelled" message in that slot is the same note, 8px under the hint, 16px before the divider', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await withEmptyAuthenticator(v.page);
    await v.page.goto('/Security/login');
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();

    const help = v.page.locator('.passkey-login__help');
    const message = v.page.locator('[data-passkey-message]');
    await expect(message).toHaveText(
        'Signing in with a passkey was cancelled. No passkey yet? Sign in with your email and password; you can set one up after that.'
    );
    const h = await note(help);
    const m = await note(message);
    console.log(`cancelled message: ${JSON.stringify(m)}`);
    expectNoteLook(m, 'the cancelled message');
    expect(m.background, 'the note\'s grey').toEqual(h.background);
    expect(m.color, 'the note\'s muted text').toBe(h.color);
    expect(m.radius).toBe(h.radius);
    expect(m.padding).toEqual(h.padding);
    expect(gapBetween(await box(help), await box(message)), '8px under the hint').toBe(8);
    expect(gapBetween(await box(message), await box(v.page.locator('.passkey-login__divider'))), '16px before the divider').toBe(16);
    await v.done();
});

test('a failed attempt in that slot: the same box, in the error colour at AA contrast', async ({ browser, baseURL }) => {
    const v = await freshVisitor(browser, onLocalhost(baseURL));
    await withEmptyAuthenticator(v.page);
    // A browser that refuses the request with an error of its own (not the person closing the dialog)
    await v.page.addInitScript(() => {
        navigator.credentials.get = () => Promise.reject(new DOMException('refused', 'NotSupportedError'));
    });
    await v.page.goto('/Security/login');
    await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();

    const help = v.page.locator('.passkey-login__help');
    const message = v.page.locator('[data-passkey-message]');
    await expect(message).toHaveText('That passkey could not be used to sign in. Try again, or use your email and password.');
    const h = await note(help);
    const m = await note(message);
    console.log(`failed message: ${JSON.stringify(m)}`);
    expectNoteLook(m, 'the failed message');
    expect(m.background, 'the note\'s grey').toEqual(h.background);
    expect(m.color, 'the error colour, not the note\'s grey text').not.toBe(h.color);
    expect(m.text[0], 'a red').toBeGreaterThan(m.text[1] + 60);
    await v.done();
});

test('login-branding\'s expired notice and the note are told apart', async ({ browser, baseURL }) => {
    const base = onLocalhost(baseURL);
    const v = await freshVisitor(browser, base);
    await withEmptyAuthenticator(v.page);
    await v.page.goto('/Security/login');
    await expect(v.page.locator('.passkey-login__help')).toBeVisible();
    // The session ends while the page is open; the notice comes when the tab regains focus (its script
    // asks at most every 2 seconds)
    await v.page.context().clearCookies();
    await v.page.waitForTimeout(2200);
    await v.page.evaluate(() => window.dispatchEvent(new Event('focus')));
    const notice = v.page.locator('.login-branding-expired-notice');
    await expect(notice).toBeVisible();

    const n = await note(v.page.locator('.passkey-login__help'));
    const expired = await note(notice);
    expectNoteLook(n, 'the note under the expired notice');
    expect(n.background, 'not the notice\'s yellow').not.toEqual(expired.background);
    await v.done();
});

test('without the login-forms theme (no login-branding look): still a grey note with AA contrast', async ({ browser, baseURL }) => {
    const base = onLocalhost(baseURL);
    const v = await freshVisitor(browser, base);
    await withEmptyAuthenticator(v.page);
    await setCookie(v.page, base, 'mfab-browser-variant', 'nologinforms');
    await v.page.goto('/Security/login');
    // The site's own (here: no) theme: none of login-forms' stylesheets on the page
    await expect(v.page.locator('link[href*="login-forms"]')).toHaveCount(0);
    const help = v.page.locator('.passkey-login__help');
    await expect(help).toBeVisible();

    const n = await note(help);
    console.log(`note (no login-forms): ${JSON.stringify(n)}`);
    expectNoteLook(n, 'the note without login-forms');
    await v.done();
});

// mic 2026-12-23 (1.17.2): the error colour is readable in dark mode too. It was one fixed dark red for
// both modes: 1.1:1 on the dark note, 1.5:1 on the dark card (the offer has no box around its message).

for (const colorScheme of ['light', 'dark'] as const) {
    test(`a failed attempt in ${colorScheme} mode is a red at AA contrast, on the sign-in screen and the offer`, async ({ browser, baseURL }) => {
        const v = await freshVisitor(browser, onLocalhost(baseURL));
        await v.page.emulateMedia({ colorScheme });
        await withEmptyAuthenticator(v.page);
        // A browser that refuses with an error of its own (not the person closing the dialog)
        await v.page.addInitScript(() => {
            const refuse = () => Promise.reject(new DOMException('refused', 'NotSupportedError'));
            navigator.credentials.get = refuse;
            navigator.credentials.create = refuse;
        });
        const message = v.page.locator('[data-passkey-message]');

        await v.page.goto('/Security/login');
        await v.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
        await expect(message).toHaveText('That passkey could not be used to sign in. Try again, or use your email and password.');
        const signIn = await note(message);

        await v.page.locator('input[name="Email"]').fill('mfab-prompt-13@example.com');
        await v.page.locator('input[name="Password"]').fill('Browser-Test-Pass-123!');
        await v.page.locator('[name="action_doLogin"]').click();
        await expect(v.page).toHaveURL(/\/Security\/passkeyoffer/);
        await v.page.getByRole('button', { name: 'Set up a passkey' }).click();
        await expect(message).toHaveText('We couldn\'t set up your passkey. Try again or choose "Not now".');
        const offer = await note(message);

        for (const [label, n] of [['sign-in', signIn], ['offer', offer]] as const) {
            console.log(`failed message (${colorScheme}, ${label}): ${JSON.stringify(n)}`);
            expect.soft(n.contrast, `${label}: WCAG AA contrast`).toBeGreaterThanOrEqual(4.5);
            expect.soft(n.text[0], `${label}: a red, more red than green`).toBeGreaterThan(n.text[1] + 50);
            expect.soft(n.text[0], `${label}: a red, more red than blue`).toBeGreaterThan(n.text[2] + 50);
        }
        await v.done();
    });
}
