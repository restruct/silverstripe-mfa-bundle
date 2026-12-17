<?php

namespace Restruct\MFABundle\Tests;

use Restruct\MFABundle\Extensions\PasskeySecurityExtension;
use Restruct\MFABundle\Middleware\PasskeyOfferMiddleware;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\Session;
use SilverStripe\Core\Config\Config;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\MFA\Authenticator\MemberAuthenticator;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;
use SilverStripe\SiteConfig\SiteConfig;

/**
 * Where a password login WITHOUT a BackURL lands, and the offer there (mic's device check, 2026-12-17).
 *
 * The framework's LoginHandler::redirectAfterSuccessfulLogin() falls back to redirectBack(), and
 * LoginHandler::getReturnReferer() answers its own Link(): Security/login/default, the signed-in login
 * screen ("You're logged in as ..."), whatever page the form was on. 1.15.0 let that URL through, so the
 * offer came only on the next ordinary page: on "Manage your settings", in place of the profile.
 *
 * - The offer follows that landing, in place of upstream's setup prompt (1.15) and after the login
 *   (offer_after_login) alike.
 * - The MFA steps, the offer itself, logging out and the other Security actions stay untouched.
 * - The signed-in login screen never leaves an offer pending: "Manage your settings" opens the profile.
 *
 * Compatibility note: runs under PHPUnit 9 (Silverstripe 5) and PHPUnit 11 (Silverstripe 6).
 */
class PasskeyOfferLoginLandingTest extends FunctionalTest
{
    # The same members as the offer-in-place-of-the-prompt test: no method, with and without CMS access
    protected static $fixture_file = 'PasskeyOfferReplacesPromptTest.yml';

    private const PASSWORD = 'Original-Passw0rd-Visitor';

    protected function setUp(): void
    {
        parent::setUp();
        if (!PasskeyLogin::hasSafeWebAuthnLib()) {
            $this->markTestSkipped('Passkey login needs webauthn-lib ' . PasskeyLogin::MIN_WEBAUTHN_LIB . ' or newer');
        }
        # A localhost site over plain HTTP is a secure context for WebAuthn, like a local dev site
        Director::config()->set('alternate_base_url', 'http://localhost/');
        Config::modify()->set(EnforcementManager::class, 'enabled', true);
        # No default destination: the framework's own fallback decides where the login lands
        Config::modify()->set(Security::class, 'default_login_dest', null);
        # The grace period, as the bundle's dev/build sets it on a new site
        $config = SiteConfig::current_site_config();
        $config->MFARequired = true;
        $config->MFAGracePeriodExpires = date('Y-m-d', strtotime('+30 days'));
        $config->write();
    }

    public function testALoginWithoutBackURLLandsOnTheSignedInLoginScreen(): void
    {
        # Control for the tests below: the framework's landing, not something the bundle chooses
        $location = $this->logInWithoutBackURL('visitor@example.com');
        $this->assertSame('/Security/login/default', parse_url($location, PHP_URL_PATH));
    }

    public function testTheOfferInPlaceOfThePromptFollowsALoginWithoutBackURL(): void
    {
        $visitor = Member::get()->byID($this->idFromFixture(Member::class, 'visitor'));
        $location = $this->logInWithoutBackURL('visitor@example.com');
        $this->assertEquals($visitor->ID, $this->session()->get(PasskeySecurityExtension::SESSION_REPLACED_PROMPT), 'control: the prompt was replaced');

        $landing = $this->getPage($location);
        $this->assertSame(302, $landing->getStatusCode(), 'the signed-in login screen is the landing: the offer');
        $this->assertStringContainsString('Security/passkeyoffer', (string) $landing->getHeader('Location'));
        $this->assertStringContainsString(urlencode('/Security/login/default'), (string) $landing->getHeader('Location'), 'and back there after it');
        $this->assertNull($this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'used up');
    }

    public function testTheOfferAfterLoginFollowsALoginWithoutBackURL(): void
    {
        # MFA for CMS users only: the member without CMS access gets the (snoozable) offer after the login,
        # no prompt is replaced
        Config::modify()->set(EnforcementManager::class, 'requires_admin_access', true);
        $location = $this->logInWithoutBackURL('visitor@example.com');
        $this->assertNull($this->session()->get(PasskeySecurityExtension::SESSION_REPLACED_PROMPT), 'control: no prompt replaced');
        $this->assertTrue((bool) $this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'control: offered');

        $landing = $this->getPage($location);
        $this->assertSame(302, $landing->getStatusCode(), 'the signed-in login screen is the landing: the offer');
        $this->assertStringContainsString('Security/passkeyoffer', (string) $landing->getHeader('Location'));
    }

    public function testTheLoginScreenInEveryFormCountsAndNoOtherSecurityAction(): void
    {
        $middleware = new PasskeyOfferMiddleware();
        $next = fn () => HTTPResponse::create('page');
        $session = new Session([]);
        $request = function (string $url) use ($session): HTTPRequest {
            $request = new HTTPRequest('GET', $url);
            $request->addHeader('Accept', 'text/html');
            $request->setSession($session);
            return $request;
        };
        $visitorID = $this->idFromFixture(Member::class, 'visitor');

        # In place of the prompt, and the offer after the login (no prompt replaced)
        foreach ([$visitorID, null] as $replaced) {
            $label = $replaced ? 'in place of the prompt' : 'after the login';
            foreach (['Security', 'Security/login', 'Security/login/default', 'Security/login/default/'] as $url) {
                $session->set(PasskeyOfferMiddleware::SESSION_OFFER, true);
                $session->set(PasskeySecurityExtension::SESSION_REPLACED_PROMPT, $replaced);
                $response = $middleware->process($request($url), $next);
                $this->assertSame(302, $response->getStatusCode(), "$label: $url");
                $this->assertStringContainsString('passkeyoffer', (string) $response->getHeader('Location'), "$label: $url");
            }
            foreach ([
                'Security/login/default/mfa',
                'Security/login/default/mfa/complete',
                'Security/logout',
                'Security/passkeyoffer',
                'Security/changepassword',
                'Security/lostpassword',
            ] as $url) {
                $session->set(PasskeyOfferMiddleware::SESSION_OFFER, true);
                $session->set(PasskeySecurityExtension::SESSION_REPLACED_PROMPT, $replaced);
                $this->assertSame('page', $middleware->process($request($url), $next)->getBody(), "$label: $url");
                $this->assertTrue((bool) $session->get(PasskeyOfferMiddleware::SESSION_OFFER), "$label: $url keeps the offer for the landing");
            }
        }
    }

    public function testTheSignedInLoginScreenLeavesNoOfferPendingAndManageYourSettingsOpensTheProfile(): void
    {
        $this->logInWithoutBackURL('visitor@example.com');
        $this->assertTrue((bool) $this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'control: offered');

        # The signed-in screen shown WITHOUT the offer, as 1.15.0 showed it: here loaded by script (XHR), which
        # the middleware never redirects. The offer was not shown at this login, so it must not stay pending
        $screen = $this->get('Security/login/default', null, ['Accept' => 'text/html', 'X-Requested-With' => 'XMLHttpRequest']);
        $this->assertSame(200, $screen->getStatusCode());
        $body = (string) $screen->getBody();
        $this->assertStringContainsString('Manage your settings', $body, 'control: the link is there');
        $this->assertNull($this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'not left pending');

        # "Manage your settings": the profile, not the offer
        $profile = $this->getPage('admin/myprofile');
        $this->assertStringNotContainsString('passkeyoffer', (string) $profile->getHeader('Location'), 'not hijacked by the offer');
        $this->assertSame(200, $profile->getStatusCode());
    }

    public function testOnTheSignedInLoginScreenManageYourSettingsHasARowOfItsOwn(): void
    {
        # The layout itself is the browser spec's (prompt-offer.spec.ts); here: the screen marks the link for
        # its own row, and the offer keeps the plain small link
        $this->logInWithoutBackURL('visitor@example.com');
        $body = (string) $this->get('Security/login/default')->getBody();
        $this->assertMatchesRegularExpression(
            '#<p class="passkey-offer__manage passkey-offer__manage--signed-in"><a href="[^"]*admin/myprofile"#',
            $body
        );

        $offer = (string) $this->get('Security/passkeyoffer?BackURL=/')->getBody();
        $this->assertStringContainsString('class="passkey-offer__manage"', $offer, 'control: the offer\'s link');
        $this->assertStringNotContainsString('passkey-offer__manage--signed-in', $offer);
    }

    /**
     * A browser's page request (Accept: text/html), its redirect not followed
     */
    private function getPage(string $url): HTTPResponse
    {
        $follow = $this->autoFollowRedirection;
        $this->autoFollowRedirection = false;
        $response = $this->get($url, null, ['Accept' => 'text/html']);
        $this->autoFollowRedirection = $follow;
        return $response;
    }

    /**
     * Posts the login form in a fresh session without a BackURL, as a browser with passkeys, and returns
     * where it redirects to (not followed).
     */
    private function logInWithoutBackURL(string $email): string
    {
        $this->session()->clearAll();
        $this->logOut();
        $follow = $this->autoFollowRedirection;
        $this->autoFollowRedirection = false;
        $response = $this->post('Security/login/default/LoginForm', [
            'Email' => $email,
            'Password' => self::PASSWORD,
            'AuthenticationMethod' => MemberAuthenticator::class,
            'PasskeySupported' => '1',
            'action_doLogin' => 1,
        ]);
        $this->autoFollowRedirection = $follow;
        $this->assertSame(302, $response->getStatusCode(), 'control: the login redirects');
        $this->assertTrue((bool) $this->session()->get('loggedInAs'), 'control: signed in');
        return (string) $response->getHeader('Location');
    }
}
