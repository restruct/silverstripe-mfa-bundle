<?php

namespace Restruct\MFABundle\Tests;

use Restruct\MFABundle\Extensions\PasskeySecurityExtension;
use Restruct\MFABundle\Middleware\PasskeyOfferMiddleware;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use Restruct\MFABundle\Tests\Stub\SoftAuthenticator;
use OTPHP\TOTP;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\Session;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\MFA\Authenticator\LoginHandler as MFALoginHandler;
use SilverStripe\MFA\Authenticator\MemberAuthenticator;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\MFA\Store\SessionStore;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\Security\SecurityToken;
use SilverStripe\Security\SudoMode\SudoModeServiceInterface;
use SilverStripe\SiteConfig\SiteConfig;

/**
 * Since 1.15 (mic, 2026-12-15): a member without a second factor who may still skip setting one up (the
 * grace period, or MFA not required) gets the passkey offer after the password, instead of upstream's
 * MFA setup prompt ("Add extra security to your account").
 *
 * - The offer runs signed in, as upstream's "Setup later" would have signed them in. "Set up a passkey"
 *   adds the passkey and the recovery codes (MFA complete); "Not now" is upstream's "Setup later" itself.
 * - Where setting up is mandatory (no grace period, or it is over), upstream's screen stays: the member is
 *   not signed in before a second factor exists.
 * - Without passkeys (the browser cannot, or the site cannot: PasskeyLogin::isAvailable()) upstream's
 *   screen stays as well; the login form tells the server whether the browser can (PasskeySupported).
 * - A member with a method always gets the MFA step (the 1.12 rule).
 * - "Use an authenticator app instead" on the offer opens upstream's registration for the member.
 *
 * Compatibility note: runs under PHPUnit 9 (Silverstripe 5) and PHPUnit 11 (Silverstripe 6).
 */
class PasskeyOfferReplacesPromptTest extends FunctionalTest
{
    protected static $fixture_file = 'PasskeyOfferReplacesPromptTest.yml';

    private const PASSWORD = 'Original-Passw0rd-Visitor';

    private const MFA_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    private ?string $previousKey = null;

    protected function setUp(): void
    {
        parent::setUp();
        if (!PasskeyLogin::hasSafeWebAuthnLib()) {
            $this->markTestSkipped('Passkey login needs webauthn-lib ' . PasskeyLogin::MIN_WEBAUTHN_LIB . ' or newer');
        }
        # TOTP keeps its secret encrypted with this key (the "other method" test registers one)
        $this->previousKey = Environment::getEnv('SS_MFA_SECRET_KEY') ?: null;
        Environment::setEnv('SS_MFA_SECRET_KEY', self::MFA_KEY);
        # A localhost site over plain HTTP is a secure context for WebAuthn, like a local dev site
        Director::config()->set('alternate_base_url', 'http://localhost/');
        Config::modify()->set(EnforcementManager::class, 'enabled', true);
        $this->assertFalse(
            Config::inst()->get(EnforcementManager::class, 'requires_admin_access'),
            'control: the bundle default since 1.14, MFA for every member'
        );
        # The grace period, as the bundle's dev/build sets it on a new site
        $this->setMfaRequired(true, '+30 days');
    }

    protected function tearDown(): void
    {
        Environment::setEnv('SS_MFA_SECRET_KEY', (string) $this->previousKey);
        parent::tearDown();
    }

    // --- the routing decision

    public function testWhileTheMemberMaySkipTheOfferReplacesTheSetupPrompt(): void
    {
        foreach (['visitor', 'editor'] as $name) {
            $member = $this->member($name);
            $this->assertTrue($this->enforcement()->canSkipMFA($member), "control: $name may skip");
            $this->assertTrue($this->offersInstead($member, $this->loginRequest(true)), $name);
            $this->assertTrue($this->enforcement()->shouldRedirectToMFA($member), "$name: without a login request upstream's answer");
        }

        # MFA not required at all (enabled, nothing enforced): upstream prompts until "Setup later"
        $this->setMfaRequired(false);
        $this->assertTrue($this->offersInstead($this->member('visitor'), $this->loginRequest(true)), 'MFA optional');
    }

    public function testThePasswordLoginSignsInAndShowsTheOffer(): void
    {
        $visitor = $this->member('visitor');
        $this->assertTrue($this->logIn('visitor@example.com', true), 'signed in, as "Setup later" would');
        $this->assertStringNotContainsString('/mfa', (string) $this->mainSession->lastUrl(), 'no setup prompt');
        $this->assertTrue((bool) $this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'the offer is next');
        $this->assertEquals($visitor->ID, $this->session()->get(PasskeySecurityExtension::SESSION_REPLACED_PROMPT));
        $this->assertFalse($this->sudoMode(), 'no sudo mode from this login');

        $offer = $this->offerPage();
        $this->assertStringContainsString('data-passkey-register-button', $offer);
        # Variant A of the approved copy: no second factor yet
        $this->assertStringContainsString('also need your passkey', $this->apostrophes($offer));
        $this->assertStringContainsString('data-passkey-offer-other', $offer);
        $this->assertStringContainsString('Use an authenticator app instead', $offer);
        $this->assertStringContainsString('passkeyofferothermethod', $offer);
    }

    public function testWhereSettingUpIsMandatoryUpstreamsScreenStays(): void
    {
        $visitor = $this->member('visitor');
        foreach ([null => 'no grace period', '-1 day' => 'grace period over'] as $grace => $label) {
            $this->setMfaRequired(true, $grace ?: null);
            $this->assertFalse($this->enforcement()->canSkipMFA($visitor), "control: $label");
            $this->assertFalse($this->offersInstead($visitor, $this->loginRequest(true)), $label);
            $this->assertFalse($this->logIn('visitor@example.com', true), "$label: not signed in before a second factor");
            $this->assertStringContainsString('Security/login/default/mfa', (string) $this->mainSession->lastUrl(), $label);
            $this->assertNull($this->session()->get(PasskeySecurityExtension::SESSION_REPLACED_PROMPT), $label);
        }
    }

    public function testWithoutPasskeysUpstreamsScreenStays(): void
    {
        $visitor = $this->member('visitor');

        # The browser cannot: the login form's field is not filled in
        $this->assertFalse($this->offersInstead($visitor, $this->loginRequest(false)), 'browser without passkeys');
        $this->assertFalse($this->logIn('visitor@example.com', false));
        $this->assertStringContainsString('Security/login/default/mfa', (string) $this->mainSession->lastUrl());
        $this->assertFalse($this->offersInstead($visitor, null), 'no request');
        $get = new HTTPRequest('GET', 'Security/login', ['PasskeySupported' => '1']);
        $this->assertFalse($this->offersInstead($visitor, $get), 'not a login POST');

        # The site cannot: passkey login unavailable (no secure context), switched off, or the offer off
        Director::config()->set('alternate_base_url', 'http://example.test/');
        $this->assertFalse($this->offersInstead($visitor, $this->loginRequest(true)), 'plain HTTP host');
        $this->assertFalse($this->logIn('visitor@example.com', true));
        $this->assertStringContainsString('Security/login/default/mfa', (string) $this->mainSession->lastUrl());
        Director::config()->set('alternate_base_url', 'http://localhost/');
        $this->assertTrue($this->offersInstead($visitor, $this->loginRequest(true)), 'control: back on localhost');

        foreach (['enabled', 'offer_after_login', 'offer_replaces_setup_prompt'] as $switch) {
            Config::withConfig(function ($config) use ($switch, $visitor) {
                $config->set(PasskeyLogin::class, $switch, false);
                $this->assertFalse($this->offersInstead($visitor, $this->loginRequest(true)), "PasskeyLogin.$switch off");
            });
        }
    }

    public function testAMemberWithAMethodAlwaysGetsTheMfaStep(): void
    {
        $keyholder = $this->member('visitorWithMethod');
        $this->assertFalse($this->offersInstead($keyholder, $this->loginRequest(true)));
        $this->setMfaRequired(false);
        $this->assertFalse($this->offersInstead($keyholder, $this->loginRequest(true)), 'MFA optional');
        $this->assertFalse($this->logIn('visitor-with@example.com', true), 'the password alone does not sign in');
        $this->assertStringContainsString('Security/login/default/mfa', (string) $this->mainSession->lastUrl());
    }

    public function testWhereUpstreamAsksNothingTheOfferDoesNotReplaceAnything(): void
    {
        # MFA optional and "Setup later" chosen before: upstream signs in without asking, and so does the bundle
        $this->setMfaRequired(false);
        $visitor = $this->member('visitor');
        $visitor->HasSkippedMFARegistration = true;
        $visitor->write();
        $this->assertFalse($this->offersInstead($visitor, $this->loginRequest(true)));
        $this->assertTrue($this->logIn('visitor@example.com', true));
        $this->assertNull($this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'no prompt, no offer');

        # MFA for CMS users only (upstream's requires_admin_access): the member without CMS access is left out,
        # and gets the snoozable offer of before 1.15
        Config::modify()->set(EnforcementManager::class, 'requires_admin_access', true);
        $this->setMfaRequired(true, '+30 days');
        $this->assertFalse($this->offersInstead($visitor, $this->loginRequest(true)));
        $this->assertTrue($this->logIn('visitor@example.com', true));
        $this->assertNull($this->session()->get(PasskeySecurityExtension::SESSION_REPLACED_PROMPT));
    }

    /**
     * A login that lands on the login page itself (no BackURL: the framework goes back to the referring
     * page, Security/login) must still show the offer in place of the prompt, or the member is signed in
     * without being asked at all. The MFA steps, the offer and logging out stay untouched.
     *
     * Correction (1.15.1): without a BackURL the framework lands on the login handler's own URL,
     * Security/login/default (LoginHandler::getReturnReferer()); PasskeyOfferLoginLandingTest covers that URL.
     */
    public function testTheOfferAlsoFollowsALoginThatLandsOnTheLoginPage(): void
    {
        $visitor = $this->member('visitor');
        $middleware = new PasskeyOfferMiddleware();
        $next = fn () => \SilverStripe\Control\HTTPResponse::create('page');
        $session = new Session([]);
        $request = function (string $url) use ($session): HTTPRequest {
            $request = new HTTPRequest('GET', $url);
            $request->addHeader('Accept', 'text/html');
            $request->setSession($session);
            return $request;
        };

        foreach (['Security/login/default/mfa', 'Security/logout', 'Security/passkeyoffer'] as $url) {
            $session->set(PasskeyOfferMiddleware::SESSION_OFFER, true);
            $session->set(PasskeySecurityExtension::SESSION_REPLACED_PROMPT, $visitor->ID);
            $this->assertSame('page', $middleware->process($request($url), $next)->getBody(), $url);
        }

        $response = $middleware->process($request('Security/login'), $next);
        $this->assertSame(302, $response->getStatusCode(), 'the login page, in place of the prompt');
        $this->assertStringContainsString('passkeyoffer', (string) $response->getHeader('Location'));

        # The offer of before 1.15 (no prompt replaced) keeps leaving the Security pages alone
        // $session->set(PasskeyOfferMiddleware::SESSION_OFFER, true);
        // $session->clear(PasskeySecurityExtension::SESSION_REPLACED_PROMPT);
        // $this->assertSame('page', $middleware->process($request('Security/login'), $next)->getBody());
        # Changed on purpose in 1.15.1 (mic's device check, 2026-12-17): the offer after the login (no prompt
        # replaced) also comes on the login page, where a login may land; the other Security pages stay alone
        $session->set(PasskeyOfferMiddleware::SESSION_OFFER, true);
        $session->clear(PasskeySecurityExtension::SESSION_REPLACED_PROMPT);
        $response = $middleware->process($request('Security/login'), $next);
        $this->assertSame(302, $response->getStatusCode(), 'the login page, the offer after the login');
        $this->assertStringContainsString('passkeyoffer', (string) $response->getHeader('Location'));
    }

    // --- "Not now" is upstream's "Setup later"

    public function testNotNowLeavesWhatUpstreamsSetupLaterLeaves(): void
    {
        # Upstream: the setup prompt, then "Setup later"
        $this->assertFalse($this->logIn('other-visitor@example.com', false));
        $this->autoFollowRedirection = false;
        $upstream = $this->get('Security/login/default/mfa/skip');
        $upstreamState = $this->state($this->member('otherVisitor'), $upstream->getHeader('Location'));
        $this->assertTrue($upstreamState['signedIn'], 'control: upstream signs in');

        # The bundle: the offer, then "Not now"
        $this->autoFollowRedirection = true;
        $this->assertTrue($this->logIn('visitor@example.com', true));
        $this->offerPage();
        $this->autoFollowRedirection = false;
        $ours = $this->post('Security/passkeyoffersnooze', ['BackURL' => '/admin/pages', 'action_passkeyoffersnooze' => 1]);
        $ourState = $this->state($this->member('visitor'), $ours->getHeader('Location'));

        $this->assertSame($upstreamState, $ourState);
        $this->assertTrue($ourState['hasSkipped'], 'HasSkippedMFARegistration, as upstream sets it');
        $this->assertNull($this->member('visitor')->PasskeyOfferSnoozedUntil, 'not the offer\'s own snooze');
        $this->assertNull($this->session()->get(PasskeySecurityExtension::SESSION_REPLACED_PROMPT));

        # The next login asks again, for both: upstream's prompt without passkeys, the offer with them
        $this->autoFollowRedirection = true;
        $this->assertFalse($this->logIn('other-visitor@example.com', false), 'upstream asks again');
        $this->assertTrue($this->logIn('visitor@example.com', true));
        $this->assertTrue((bool) $this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'the offer asks again');
        $this->assertFalse($this->logIn('visitor@example.com', false), 'and upstream\'s prompt without passkeys');
    }

    public function testNotNowOnTheOfferOfAMemberWithASecondFactorStillSnoozes(): void
    {
        $keyholder = $this->member('visitorWithMethod');
        $this->logInAs($keyholder);
        $this->autoFollowRedirection = false;
        $this->post('Security/passkeyoffersnooze', ['BackURL' => '/admin/pages']);
        $keyholder = $this->member('visitorWithMethod');
        $this->assertNotEmpty($keyholder->PasskeyOfferSnoozedUntil, 'the offer\'s own "Not now"');
        $this->assertFalse((bool) $keyholder->HasSkippedMFARegistration);
    }

    // --- "Set up a passkey": MFA complete in one step

    public function testSettingUpAPasskeyCompletesMfaAndTheNextLoginAsksForIt(): void
    {
        $this->assertTrue($this->logIn('visitor@example.com', true));
        $options = $this->postJson('Security/passkeyregisteroptions');
        $result = $this->postJson('Security/passkeyregister', [
            'Credential' => json_encode((new SoftAuthenticator())->create($options)),
        ]);
        $this->assertNotEmpty($result['backupCodes'] ?? null, 'the recovery codes come with it');
        $visitor = $this->member('visitor');
        $this->assertTrue($this->enforcement()->hasCompletedRegistration($visitor), 'MFA registration complete');
        $this->assertEquals($visitor->ID, $this->session()->get('loggedInAs'), 'still signed in');

        $this->assertFalse($this->logIn('visitor@example.com', true), 'the next password login asks for the passkey');
        $this->assertStringContainsString('Security/login/default/mfa', (string) $this->mainSession->lastUrl());
    }

    // --- "Use an authenticator app instead": upstream's registration

    public function testAnotherMethodOpensUpstreamsRegistrationAndTheAuthenticatorAppCompletesIt(): void
    {
        $this->assertTrue($this->logIn('visitor@example.com', true));
        $this->offerPage();
        $this->autoFollowRedirection = false;
        $response = $this->post('Security/passkeyofferothermethod', ['BackURL' => '/admin/pages']);
        $this->assertSame(302, $response->getStatusCode());
        $this->assertStringContainsString('Security/login/default/mfa', (string) $response->getHeader('Location'));
        $this->assertSame(200, $this->get('Security/login/default/mfa')->getStatusCode(), 'upstream\'s MFA screen');

        $start = $this->get('Security/login/default/mfa/register/totp');
        $this->assertSame(200, $start->getStatusCode(), (string) $start->getBody());
        $secret = json_decode((string) $start->getBody(), true)['code'];
        $finish = $this->postJsonBody('Security/login/default/mfa/register/totp', ['code' => $this->totpCode($secret)]);
        $this->assertSame(201, $finish->getStatusCode(), (string) $finish->getBody());
        $this->assertSame(200, $this->get('Security/login/default/mfa/register/backup-codes')->getStatusCode());
        $done = $this->postJsonBody('Security/login/default/mfa/register/backup-codes', []);
        $this->assertSame(201, $done->getStatusCode(), (string) $done->getBody());

        $visitor = $this->member('visitor');
        $this->assertTrue($this->enforcement()->hasCompletedRegistration($visitor), 'authenticator app and recovery codes');
        $this->assertFalse($this->sudoMode(), 'upstream ends the sudo mode it needed');
        $complete = $this->get('Security/login/default/mfa/complete');
        $this->assertStringContainsString('/admin/pages', (string) $complete->getHeader('Location'));
        $this->assertNull(SessionStore::load($this->requestWithThisSession()), 'upstream cleared its store');
        $this->assertEquals($visitor->ID, $this->session()->get('loggedInAs'));
    }

    public function testAnotherMethodOnlyForTheMemberWhosePromptWasReplaced(): void
    {
        $this->autoFollowRedirection = false;

        # Anonymous
        $this->assertSame(403, $this->post('Security/passkeyofferothermethod', ['BackURL' => '/admin'])->getStatusCode());

        # Signed in, just after a password login, but upstream asked nothing to replace
        $keyholder = $this->member('visitorWithMethod');
        $this->logInAs($keyholder);
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());
        $response = $this->post('Security/passkeyofferothermethod', ['BackURL' => '/admin/pages']);
        $this->assertStringNotContainsString('/mfa', (string) $response->getHeader('Location'));
        $this->assertFalse($this->sudoMode(), 'no sudo mode');
        $this->assertNull(SessionStore::load($this->requestWithThisSession()));
        $this->logOut();

        # Another member's replaced prompt in this session
        $this->session()->set(PasskeySecurityExtension::SESSION_REPLACED_PROMPT, $this->member('otherVisitor')->ID);
        $this->logInAs($this->member('visitor'));
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());
        $this->post('Security/passkeyofferothermethod', ['BackURL' => '/admin/pages']);
        $this->assertFalse($this->sudoMode(), 'another member\'s marker');
        $this->logOut();

        # The member's own, but the fresh window ended: back to the offer, which says the page expired
        $this->autoFollowRedirection = true;
        $this->assertTrue($this->logIn('visitor@example.com', true));
        $this->autoFollowRedirection = false;
        DBDatetime::set_mock_now(DBDatetime::now()->getTimestamp() + PasskeyLogin::freshLoginSeconds() + 60);
        try {
            $response = $this->post('Security/passkeyofferothermethod', ['BackURL' => '/admin/pages']);
            $this->assertStringContainsString('passkeyoffer', (string) $response->getHeader('Location'));
            $this->assertFalse($this->sudoMode(), 'not after the fresh window');
        } finally {
            DBDatetime::clear_mock_now();
        }
    }

    public function testAnotherMethodNeedsTheFormsSecurityToken(): void
    {
        $this->assertTrue($this->logIn('visitor@example.com', true));
        SecurityToken::enable();
        $this->autoFollowRedirection = false;
        $this->assertSame(400, $this->post('Security/passkeyofferothermethod', ['BackURL' => '/admin'])->getStatusCode());
        $this->assertFalse($this->sudoMode());
    }

    // --- the login form

    public function testTheLoginFormTellsWhetherTheBrowserCanUsePasskeys(): void
    {
        $body = (string) $this->get('Security/login')->getBody();
        $this->assertMatchesRegularExpression('/<input[^>]+name="PasskeySupported"[^>]*data-passkey-supported/', $body);
        $this->assertDoesNotMatchRegularExpression('/name="PasskeySupported"[^>]*value="1"/', $body, 'filled in by passkey.js only');
    }

    // --- helpers

    private function enforcement(): EnforcementManager
    {
        return Injector::inst()->get(EnforcementManager::class);
    }

    private function offersInstead(Member $member, ?HTTPRequest $request): bool
    {
        return $this->enforcement()->offersPasskeyInsteadOfSetupPrompt($member, $request);
    }

    /** The login form's POST, with or without the field passkey.js fills in where the browser has passkeys */
    private function loginRequest(bool $supported): HTTPRequest
    {
        return new HTTPRequest('POST', 'Security/login/default/LoginForm', [], $supported ? ['PasskeySupported' => '1'] : []);
    }

    private function member(string $name): Member
    {
        return Member::get()->byID($this->idFromFixture(Member::class, $name));
    }

    private function setMfaRequired(bool $required, ?string $grace = null): void
    {
        $config = SiteConfig::current_site_config();
        $config->MFARequired = $required;
        $config->MFAGracePeriodExpires = $grace ? date('Y-m-d', strtotime($grace)) : null;
        $config->write();
    }

    /**
     * Posts the login form in a fresh session, as a browser with ($supported) or without passkeys.
     * True when signed in straight away.
     */
    private function logIn(string $email, bool $supported): bool
    {
        $this->session()->clearAll();
        $this->logOut();
        $data = [
            'Email' => $email,
            'Password' => self::PASSWORD,
            'AuthenticationMethod' => MemberAuthenticator::class,
            'BackURL' => '/admin/pages',
            'action_doLogin' => 1,
        ];
        if ($supported) {
            $data['PasskeySupported'] = '1';
        }
        $this->post('Security/login/default/LoginForm', $data);
        return (bool) $this->session()->get('loggedInAs');
    }

    /** The first page after the login: the offer (PasskeyOfferMiddleware); its HTML */
    private function offerPage(): string
    {
        $follow = $this->autoFollowRedirection;
        $this->autoFollowRedirection = true;
        $response = $this->get('admin/pages', null, ['Accept' => 'text/html']);
        $this->autoFollowRedirection = $follow;
        $this->assertStringContainsString('Security/passkeyoffer', (string) $this->mainSession->lastUrl());
        return (string) $response->getBody();
    }

    /**
     * What a skip leaves behind: in the database, in the session, and where it goes.
     */
    private function state(Member $member, ?string $location): array
    {
        $session = $this->session();
        return [
            'signedIn' => (int) $session->get('loggedInAs') === (int) $member->ID,
            'hasSkipped' => (bool) $member->HasSkippedMFARegistration,
            'sudoMode' => $this->sudoMode(),
            'store' => $session->get(SessionStore::SESSION_KEY) !== null,
            'additionalData' => $session->get(MFALoginHandler::SESSION_KEY . '.additionalData') !== null,
            'mustLogin' => $session->get(MFALoginHandler::SESSION_KEY . '.mustLogin') !== null,
            'location' => parse_url((string) $location, PHP_URL_PATH),
        ];
    }

    private function sudoMode(): bool
    {
        return Injector::inst()->get(SudoModeServiceInterface::class)->check($this->session());
    }

    private function requestWithThisSession(): HTTPRequest
    {
        $request = new HTTPRequest('GET', '/');
        $request->setSession($this->session());
        return $request;
    }

    private function postJson(string $url, array $data = []): array
    {
        $response = $this->post($url, $data);
        $this->assertSame(200, $response->getStatusCode(), $url . ': ' . $response->getBody());
        return json_decode((string) $response->getBody(), true);
    }

    private function postJsonBody(string $url, array $data)
    {
        return $this->post($url, [], ['Content-Type' => 'application/json'], null, json_encode($data));
    }

    /** waits out the last second of a time step, so the code cannot expire between making and checking it */
    private function totpCode(string $secret): string
    {
        if (time() % 30 >= 29) {
            sleep(2);
        }
        return TOTP::create($secret)->now();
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
