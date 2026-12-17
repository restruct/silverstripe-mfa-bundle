<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Passkey;

use Composer\InstalledVersions;
use Composer\Semver\VersionParser;
use SilverStripe\Control\Cookie;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\MFA\Service\MethodRegistry;
use SilverStripe\Security\Member;
use SilverStripe\WebAuthn\Method as WebAuthnMethod;
use Throwable;

/**
 * Passkey-first login: a "Sign in with a passkey" button on the login form that signs a member in with
 * a WebAuthn discoverable credential alone (the passkey, with the device's fingerprint, face or PIN,
 * counts as both factors). Email and password, followed by MFA, stay available below it.
 *
 * On by default (opt-out: `PasskeyLogin.enabled: false`), but only switched on where it is safe:
 * see isAvailable().
 */
class PasskeyLogin
{
    use Configurable;

    /**
     * Master switch for the passkey button, the passkey list on the member's profile and the offer
     * after a password login.
     *
     * @config
     */
    private static bool $enabled = true;

    /**
     * Offer a member without a passkey to set one up, once after a password login (and, with
     * offer_on_new_device, a member with one to add one on this device).
     *
     * @config
     */
    private static bool $offer_after_login = true;

    /**
     * Show the offer instead of upstream's MFA setup prompt ("Add extra security to your account") to a
     * member without a second factor who may still skip setting one up (the grace period, or MFA not
     * required), when their browser can use passkeys (1.15, mic 2026-12-15). Where setting up is
     * mandatory, or without passkeys, upstream's prompt stays. Needs offer_after_login.
     *
     * @config
     */
    private static bool $offer_replaces_setup_prompt = true;

    /**
     * Offer variant C, "Add a passkey on this device" (mic's item 19, 2026-12-17): offer a member who
     * already has a passkey that signs in on its own, after a password login, to add one on the device
     * they just used. The server cannot know which device holds a passkey, but a password login by such
     * a member hints that this one has none (a passkey that does not sync, a new computer). Also when the
     * MFA step of that login was done with a passkey (the browser's cross-device QR code looks the same
     * to the server); never after a passkey login. Same offer page as for a member without a passkey.
     * Its "Not now" snoozes this device, not the member (mic 267, 2026-12-17): a cookie for
     * offer_snooze_days (DEVICE_SNOOZE_COOKIE), so another device of the member still gets it. Needs
     * offer_after_login.
     *
     * @config
     */
    private static bool $offer_on_new_device = true;

    /**
     * The cookie that snoozes offer variant C on one device (mic 267, 2026-12-17): the IDs of the members
     * who chose "Not now" there, or whose "Add a passkey on this device" found one already. It only holds
     * back a suggestion, so it carries no security weight; HttpOnly, Secure over HTTPS, SameSite from
     * the framework's default (Lax), path /.
     */
    public const DEVICE_SNOOZE_COOKIE = 'mfab_passkey_offer_snoozed';

    /**
     * At most this many member IDs in the device cookie (a shared computer); the oldest go first.
     */
    public const DEVICE_SNOOZE_MAX_MEMBERS = 20;

    /**
     * The login form's field that passkey.js fills in with "1" where the browser can use passkeys.
     */
    public const SUPPORTED_FIELD = 'PasskeySupported';

    /**
     * Days before a member who chose "Not now" is offered again.
     *
     * @config
     */
    private static int $offer_snooze_days = 30;

    /**
     * Minutes after a password login in which the member may add a passkey without sudo mode, so the
     * offer after login can register one straight away.
     *
     * @config
     */
    private static int $fresh_login_minutes = 10;

    /**
     * Tell the browser which passkeys this site knows (WebAuthn Signal API), so a password manager can
     * hide or drop one the site deleted: signalUnknownCredential() after a passkey login with a passkey the
     * site does not know, signalAllAcceptedCredentials() and signalCurrentUserDetails() for a signed-in
     * member (after a passkey login, on their profile). Feature-detected in the browser and never waited
     * for. Switch it off where another application on the same host name (the relying party ID) has
     * passkeys of its own: those are "unknown" here. README "Passkeys the site no longer knows".
     *
     * @config
     */
    private static bool $signal_credentials = true;

    /**
     * The webauthn-lib release that fixes the advisories against 4.x and early 5.x. The passkey login
     * puts the library's parser in front of anonymous visitors (the second-factor method only runs it
     * after a correct password), so the feature stays off on anything older.
     */
    public const MIN_WEBAUTHN_LIB = '5.3.13';

    /**
     * Whether the passkey answers carry the details for the WebAuthn Signal API (signal_credentials).
     */
    public static function signalsEnabled(): bool
    {
        return static::isAvailable() && (bool) static::config()->get('signal_credentials');
    }

    public static function isEnabled(): bool
    {
        return (bool) static::config()->get('enabled');
    }

    /**
     * Enabled, the WebAuthn method is registered with MFA, a safe webauthn-lib is installed, and the
     * page is a secure context with a host WebAuthn accepts as relying party (HTTPS, or localhost).
     */
    public static function isAvailable(): bool
    {
        return static::isEnabled()
            && static::hasWebAuthnMethod()
            && static::hasSafeWebAuthnLib()
            && static::isSecureContext();
    }

    public static function hasWebAuthnMethod(): bool
    {
        foreach (MethodRegistry::singleton()->getMethods() as $method) {
            if ($method instanceof WebAuthnMethod) {
                return true;
            }
        }
        return false;
    }

    public static function hasSafeWebAuthnLib(): bool
    {
        try {
            return InstalledVersions::satisfies(
                new VersionParser(),
                'web-auth/webauthn-lib',
                '>=' . static::MIN_WEBAUTHN_LIB
            );
        } catch (Throwable) {
            # Not installed through Composer (or an unparseable version): treat as unsafe
            return false;
        }
    }

    /**
     * Browsers treat localhost as a secure context, so a local dev site can test passkeys over plain
     * HTTP; an IP address is never a valid WebAuthn relying party ID.
     */
    public static function isSecureContext(): bool
    {
        if (Director::is_https()) {
            return true;
        }
        $host = static::relyingPartyId();
        return $host === 'localhost' || str_ends_with($host, '.localhost');
    }

    /**
     * The relying party ID: the site's host name without port, as webauthn-authenticator's
     * RegisterHandler::getRelyingPartyEntity() derives it, so a passkey registered through either
     * path verifies through the other.
     */
    public static function relyingPartyId(): string
    {
        return (string) parse_url(Director::absoluteBaseURL(), PHP_URL_HOST);
    }

    /**
     * Whether a passkey alone may sign this member in (see the bundle's EnforcementManager). A project
     * that replaces the EnforcementManager with its own class (not the bundle's) gets upstream's rule.
     */
    public static function passkeySignInAllowed(Member $member): bool
    {
        $enforcement = EnforcementManager::singleton();
        if (method_exists($enforcement, 'passkeySignInAllowed')) {
            return $enforcement->passkeySignInAllowed($member);
        }
        return $enforcement->canSkipMFA($member) || $enforcement->hasCompletedRegistration($member);
    }

    /**
     * Whether this password login shows the offer in place of upstream's MFA setup prompt (see the
     * bundle's EnforcementManager). A project that replaces the EnforcementManager with its own class
     * (not the bundle's) keeps upstream's prompt.
     */
    public static function offersInsteadOfSetupPrompt(Member $member, ?HTTPRequest $request): bool
    {
        $enforcement = EnforcementManager::singleton();
        if (method_exists($enforcement, 'offersPasskeyInsteadOfSetupPrompt')) {
            return $enforcement->offersPasskeyInsteadOfSetupPrompt($member, $request);
        }
        return false;
    }

    public static function snoozeSeconds(): int
    {
        return max(0, (int) static::config()->get('offer_snooze_days')) * 86400;
    }

    /**
     * Whether this device (its cookie) has variant C snoozed for the member.
     */
    public static function isDeviceSnoozed(Member $member): bool
    {
        return in_array((int) $member->ID, static::deviceSnoozedMemberIDs(), true);
    }

    /**
     * Snooze variant C for the member on this device, for offer_snooze_days (none when that is 0).
     */
    public static function snoozeDevice(Member $member): void
    {
        $days = max(0, (int) static::config()->get('offer_snooze_days'));
        if (!$days || !$member->ID) {
            return;
        }
        $ids = array_values(array_diff(static::deviceSnoozedMemberIDs(), [(int) $member->ID]));
        $ids[] = (int) $member->ID;
        $ids = array_slice($ids, -static::DEVICE_SNOOZE_MAX_MEMBERS);
        Cookie::set(static::DEVICE_SNOOZE_COOKIE, implode(',', $ids), $days, '/', null, Director::is_https(), true);
    }

    /**
     * @return int[]
     */
    protected static function deviceSnoozedMemberIDs(): array
    {
        $ids = array_map('intval', explode(',', (string) Cookie::get(static::DEVICE_SNOOZE_COOKIE)));
        return array_values(array_filter($ids, fn (int $id) => $id > 0));
    }

    public static function freshLoginSeconds(): int
    {
        return max(0, (int) static::config()->get('fresh_login_minutes')) * 60;
    }
}
