<?php

namespace Restruct\MFABundle\Tests;

use Restruct\MFABundle\Extensions\PasskeySecurityExtension;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use SilverStripe\Control\Director;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Environment;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\i18n\i18n;
use SilverStripe\MFA\Authenticator\MemberAuthenticator;
use SilverStripe\MFA\BackupCode\Method as BackupCodeMethod;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\MFA\Service\MethodRegistry;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\SiteConfig\SiteConfig;
use SilverStripe\WebAuthn\Method as WebAuthnMethod;

/**
 * mic's decisions on the passkey UI review of 2026-12-17 (1.16.0):
 *
 * - 16: "Use an authenticator app instead" goes straight to the authenticator app's (TOTP) registration,
 *   not to upstream's MFA introduction ("Add extra security to your account"). The server sends the member
 *   to upstream's MFA screen with ?register=totp, and on that screen only adds the small script that tells
 *   upstream's React app to open that method (client/dist/js/mfa-register-method.js). Without the
 *   authenticator app on the site the link is not shown.
 * - 17: variant A of the offer's password line, en and nl; variant B unchanged.
 * - The offer's order: the button, the two paragraphs, the authenticator-app link, "Not now", "How it
 *   works", "Manage your settings".
 * - The sign-in helper: its opening question marked for medium weight, the text unchanged.
 * - The signed-in login screen: marked for the login card's width, the framework's own strings kept.
 *
 * The layout values themselves are the browser specs' (ui-review.spec.ts).
 *
 * Compatibility note: runs under PHPUnit 9 (Silverstripe 5) and PHPUnit 11 (Silverstripe 6).
 */
class PasskeyUiDecisionsTest extends FunctionalTest
{
    # Members without a method (visitor) and with one (visitorWithMethod)
    protected static $fixture_file = 'PasskeyOfferReplacesPromptTest.yml';

    private const PASSWORD = 'Original-Passw0rd-Visitor';

    private const MFA_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    private const SCRIPT = 'client/dist/js/mfa-register-method.js';

    private ?string $previousKey = null;

    protected function setUp(): void
    {
        parent::setUp();
        if (!PasskeyLogin::hasSafeWebAuthnLib()) {
            $this->markTestSkipped('Passkey login needs webauthn-lib ' . PasskeyLogin::MIN_WEBAUTHN_LIB . ' or newer');
        }
        # TOTP is only available with the key it encrypts its secrets with
        $this->previousKey = Environment::getEnv('SS_MFA_SECRET_KEY') ?: null;
        Environment::setEnv('SS_MFA_SECRET_KEY', self::MFA_KEY);
        # A localhost site over plain HTTP is a secure context for WebAuthn, like a local dev site
        Director::config()->set('alternate_base_url', 'http://localhost/');
        Config::modify()->set(EnforcementManager::class, 'enabled', true);
        # The grace period, as the bundle's dev/build sets it on a new site
        $config = SiteConfig::current_site_config();
        $config->MFARequired = true;
        $config->MFAGracePeriodExpires = date('Y-m-d', strtotime('+30 days'));
        $config->write();
    }

    protected function tearDown(): void
    {
        Environment::setEnv('SS_MFA_SECRET_KEY', (string) $this->previousKey);
        parent::tearDown();
    }

    // --- 16: the authenticator-app link opens the authenticator app's registration

    public function testTheAuthenticatorAppLinkOpensUpstreamsScreenOnTheAuthenticatorApp(): void
    {
        $this->logIn('visitor@example.com');
        $this->offerPage();
        $this->autoFollowRedirection = false;
        $response = $this->post('Security/passkeyofferothermethod', ['BackURL' => '/admin/pages']);
        $this->assertSame(302, $response->getStatusCode());
        $location = (string) $response->getHeader('Location');
        $this->assertStringContainsString('Security/login/default/mfa', $location, 'upstream\'s MFA screen');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        $this->assertSame('totp', $query['register'] ?? null, 'with the authenticator app to open');

        $screen = $this->get($location);
        $this->assertSame(200, $screen->getStatusCode());
        $body = (string) $screen->getBody();
        $this->assertStringContainsString('id="mfa-app"', $body, 'control: upstream\'s React app');
        $this->assertStringContainsString(self::SCRIPT, $body, 'the script that opens that method');
        # After upstream's own scripts: it hooks into their Injector before the app starts
        $this->assertGreaterThan(strpos($body, 'silverstripe/mfa/client/dist/js/bundle.js'), strpos($body, self::SCRIPT));
    }

    public function testOnlyAnAvailableMethodToRegisterGetsTheScript(): void
    {
        $this->logIn('visitor@example.com');
        $this->offerPage();
        $this->autoFollowRedirection = false;
        $this->post('Security/passkeyofferothermethod', ['BackURL' => '/admin/pages']);

        $plain = (string) $this->get('Security/login/default/mfa')->getBody();
        $this->assertStringContainsString('id="mfa-app"', $plain, 'control: upstream\'s screen');
        $this->assertStringNotContainsString(self::SCRIPT, $plain, 'upstream\'s screen as it is');
        foreach (['nonsense', 'backup-codes', '"><script>'] as $segment) {
            $body = (string) $this->get('Security/login/default/mfa?register=' . urlencode($segment))->getBody();
            $this->assertStringNotContainsString(self::SCRIPT, $body, $segment);
        }
    }

    public function testWithoutTheAuthenticatorAppTheLinkIsNotShown(): void
    {
        $this->logIn('visitor@example.com');
        $this->assertStringContainsString('data-passkey-offer-other', $this->offerPage(), 'control: shown with it');

        # Not configured: TOTP needs SS_MFA_SECRET_KEY
        Environment::setEnv('SS_MFA_SECRET_KEY', '');
        $offer = $this->offerPage();
        $this->assertStringContainsString('data-passkey-register-button', $offer, 'control: the offer');
        $this->assertStringNotContainsString('data-passkey-offer-other', $offer, 'TOTP not available');
        $this->autoFollowRedirection = false;
        $response = $this->post('Security/passkeyofferothermethod', ['BackURL' => '/admin/pages']);
        $this->assertStringNotContainsString('register=', (string) $response->getHeader('Location'), 'a stale form: upstream\'s screen as it is');
        Environment::setEnv('SS_MFA_SECRET_KEY', self::MFA_KEY);

        # Not registered with MFA: the site's methods without TOTP
        Config::modify()->set(MethodRegistry::class, 'methods', [BackupCodeMethod::class, WebAuthnMethod::class]);
        $this->logIn('visitor@example.com');
        $this->assertStringNotContainsString('data-passkey-offer-other', $this->offerPage(), 'TOTP not registered');
    }

    // --- 17: variant A of the copy; variant B unchanged

    public function testVariantAIsTheApprovedCopyInEnglishAndDutch(): void
    {
        $this->logIn('visitor@example.com');
        $this->assertStringContainsString(
            $this->apostrophes("If you sign in with your password, you'll also need your passkey. You'll get recovery codes in case you lose your device."),
            $this->apostrophes($this->offerPage())
        );

        i18n::set_locale('nl_NL');
        try {
            $this->assertStringContainsString(
                'Als je inlogt met je wachtwoord, heb je ook je passkey nodig. Je krijgt herstelcodes voor als je je apparaat kwijtraakt.',
                $this->offerPage()
            );
        } finally {
            i18n::set_locale('en_US');
        }
    }

    public function testVariantBIsUnchanged(): void
    {
        $this->logInAs($this->idFromFixture(Member::class, 'visitorWithMethod'));
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());
        $offer = (string) $this->get('Security/passkeyoffer?BackURL=/')->getBody();
        $this->assertStringContainsString('You can still sign in with your password and your usual second step.', $offer);
    }

    // --- the order on the offer

    public function testTheOfferInTheReviewedOrder(): void
    {
        $this->logIn('visitor@example.com');
        $offer = $this->offerPage();
        $order = [
            'data-passkey-register-button' => '"Set up a passkey"',
            'class="passkey-offer__help"' => 'the benefit paragraph',
            'class="passkey-offer__text"' => 'the password-consequence paragraph',
            'data-passkey-offer-other' => 'the authenticator-app link',
            'name="action_passkeyoffersnooze"' => '"Not now"',
            'data-passkey-offer-how' => '"How it works"',
            'passkey-offer__manage' => '"Manage your settings"',
        ];
        $last = -1;
        $previous = 'the start';
        foreach ($order as $needle => $label) {
            $at = strpos($offer, $needle);
            $this->assertNotFalse($at, "$label is on the offer");
            $this->assertGreaterThan($last, $at, "$label after $previous");
            $last = $at;
            $previous = $label;
        }
    }

    // --- the sign-in helper

    public function testTheSignInHelperMarksItsOpeningQuestionAndKeepsItsText(): void
    {
        $body = (string) $this->get('Security/login')->getBody();
        $this->assertMatchesRegularExpression(
            '#<p class="passkey-login__help"><span class="passkey-login__help-lead">No passkey yet\?</span> Sign in with your password first; you can add one after that\.</p>#',
            $body
        );

        # The Dutch text the same way, from its own lang string
        i18n::set_locale('nl_NL');
        try {
            $nl = (string) $this->get('Security/login')->getBody();
            $this->assertStringContainsString(
                '<span class="passkey-login__help-lead">Nog geen passkey?</span> Log eerst in met je wachtwoord; daarna kun je er een toevoegen.',
                $nl
            );
        } finally {
            i18n::set_locale('en_US');
        }
    }

    // --- the signed-in login screen

    public function testTheSignedInLoginScreenIsMarkedAndKeepsTheFrameworksStrings(): void
    {
        $this->logInAs($this->idFromFixture(Member::class, 'visitor'));
        $body = (string) $this->get('Security/login/default')->getBody();
        $this->assertMatchesRegularExpression('#<form[^>]+class="[^"]*\bpasskey-signed-in\b#', $body, 'the card\'s width comes from passkey.css');
        $this->assertStringContainsString('logged in as Visitor', $this->apostrophes($body), 'the framework\'s line');
        $this->assertStringContainsString('Log in as someone else', $body, 'the framework\'s button');
        $this->assertStringContainsString('client/dist/css/passkey.css', $body);

        $this->logOut();
        $form = (string) $this->get('Security/login')->getBody();
        $this->assertDoesNotMatchRegularExpression('#\bpasskey-signed-in\b#', $form, 'not on the login form itself');
    }

    // --- helpers

    /** Posts the login form in a fresh session, as a browser with passkeys */
    private function logIn(string $email): void
    {
        $this->session()->clearAll();
        $this->logOut();
        $this->post('Security/login/default/LoginForm', [
            'Email' => $email,
            'Password' => self::PASSWORD,
            'AuthenticationMethod' => MemberAuthenticator::class,
            'BackURL' => '/admin/pages',
            'action_doLogin' => 1,
            'PasskeySupported' => '1',
        ]);
        $this->assertNotEmpty($this->session()->get('loggedInAs'), 'control: signed in, the offer next');
    }

    /** The offer (PasskeySecurityExtension::passkeyoffer()); its HTML */
    private function offerPage(): string
    {
        $follow = $this->autoFollowRedirection;
        $this->autoFollowRedirection = true;
        $response = $this->get('Security/passkeyoffer?BackURL=' . urlencode('/admin/pages'), null, ['Accept' => 'text/html']);
        $this->autoFollowRedirection = $follow;
        $this->assertSame(200, $response->getStatusCode());
        return (string) $response->getBody();
    }

    /**
     * The page with every escaped apostrophe in one form: the template engine writes &#039; on SS5 and
     * &#39; on SS6, the lang files a plain one
     */
    private function apostrophes(string $body): string
    {
        return str_replace(['&#39;', '&apos;', "'"], '&#039;', $body);
    }
}
