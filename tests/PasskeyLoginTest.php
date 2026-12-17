<?php

namespace Restruct\MFABundle\Tests;

use Restruct\MFABundle\Extensions\PasskeySecurityExtension;
use Restruct\MFABundle\Middleware\PasskeyOfferMiddleware;
use Restruct\MFABundle\Passkey\PasskeyCredentials;
use Restruct\MFABundle\Passkey\PasskeyException;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use Restruct\MFABundle\Passkey\PasskeyRegisterHandler;
use Restruct\MFABundle\Passkey\PasskeyService;
use Restruct\MFABundle\Service\BackupCodeIssuer;
use Restruct\MFABundle\Tests\Stub\SoftAuthenticator;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\Session;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\MFA\Model\RegisteredMethod;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\MFA\Service\RegisteredMethodManager;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Group;
use SilverStripe\Security\Member;
use SilverStripe\Security\MemberAuthenticator\LoginHandler;
use SilverStripe\Security\MemberAuthenticator\MemberAuthenticator;
use SilverStripe\Security\Permission;
use SilverStripe\Security\Security;
use SilverStripe\SiteConfig\SiteConfig;
use SilverStripe\TOTP\Method as TOTPMethod;
use SilverStripe\WebAuthn\Method as WebAuthnMethod;
use SilverStripe\WebAuthn\RegisterHandler;

/**
 * Passkey login end to end on the server side: registration and login ceremonies run through
 * webauthn-lib's full checks with a software authenticator (real keys and signatures), plus the
 * availability gate, the stored metadata, and the offer after a password login.
 *
 * Skipped where passkey login cannot switch on: webauthn-lib older than 5.3.13 (upstream
 * webauthn-authenticator without the restruct fork).
 */
class PasskeyLoginTest extends SapphireTest
{
    protected $usesDatabase = true;

    private Session $session;

    protected function setUp(): void
    {
        parent::setUp();
        if (!PasskeyLogin::hasSafeWebAuthnLib()) {
            $this->markTestSkipped('Passkey login needs webauthn-lib ' . PasskeyLogin::MIN_WEBAUTHN_LIB . ' or newer');
        }
        # A localhost site over plain HTTP is a secure context for WebAuthn, like a local dev site
        Director::config()->set('alternate_base_url', 'http://localhost/');
        $this->session = new Session([]);
    }

    public function testAvailability()
    {
        $this->assertTrue(PasskeyLogin::isAvailable(), 'on by default on localhost');

        PasskeyLogin::config()->set('enabled', false);
        $this->assertFalse(PasskeyLogin::isAvailable(), 'opt-out switch');
        PasskeyLogin::config()->set('enabled', true);

        Director::config()->set('alternate_base_url', 'http://127.0.0.1/');
        $this->assertFalse(PasskeyLogin::isAvailable(), 'an IP address is never a WebAuthn relying party');

        Director::config()->set('alternate_base_url', 'http://example.test/');
        $this->assertFalse(PasskeyLogin::isAvailable(), 'plain HTTP on a real host name is not a secure context');

        Director::config()->set('alternate_base_url', 'https://example.test/');
        $this->assertTrue(PasskeyLogin::isAvailable(), 'HTTPS');
        $this->assertSame('example.test', PasskeyLogin::relyingPartyId());
    }

    public function testRegisterThenSignIn()
    {
        $member = $this->createMember('passkey@example.test');
        $authenticator = new SoftAuthenticator(aaguid: 'bada5566-a7aa-401f-bd96-45619a55120d');

        $meta = $this->register($member, $authenticator);
        $this->assertSame('1Password', $meta['name'], 'default name from the AAGUID list');
        $this->assertTrue($meta['discoverable'], 'credProps reported by the browser is recorded');
        $this->assertNotEmpty($meta['created']);

        # Stored as upstream's WebAuthn method, so the second-factor step can use the same passkey
        $this->assertNotNull(RegisteredMethodManager::singleton()->getFromMember($member, new WebAuthnMethod()));
        $this->assertTrue(PasskeyCredentials::forMember($member)->hasLoginCapable());

        $signedIn = $this->signIn($authenticator, (string) $member->ID);
        $this->assertSame((int) $member->ID, (int) $signedIn->ID);

        $passkeys = PasskeyCredentials::forMember($member)->describe();
        $this->assertCount(1, $passkeys);
        $this->assertNotEmpty($passkeys[0]['lastUsed'], 'last used is recorded');
    }

    public function testChallengeIsOneUse()
    {
        $member = $this->createMember('replay@example.test');
        $authenticator = new SoftAuthenticator();
        $this->register($member, $authenticator);

        $service = PasskeyService::singleton();
        $assertion = $authenticator->get($service->loginOptions($this->session), (string) $member->ID);
        $service->verifyLogin($assertion, $this->session);

        $this->expectException(PasskeyException::class);
        $service->verifyLogin($assertion, $this->session);
    }

    public function testExpiredChallengeFails()
    {
        $member = $this->createMember('slow@example.test');
        $authenticator = new SoftAuthenticator();
        $this->register($member, $authenticator);

        DBDatetime::set_mock_now('2026-12-14 10:00:00');
        $service = PasskeyService::singleton();
        $assertion = $authenticator->get($service->loginOptions($this->session), (string) $member->ID);
        DBDatetime::set_mock_now('2026-12-14 10:05:01');

        $this->expectException(PasskeyException::class);
        $service->verifyLogin($assertion, $this->session);
    }

    public function testUserVerificationIsRequired()
    {
        $member = $this->createMember('touch@example.test');
        $authenticator = new SoftAuthenticator();
        $this->register($member, $authenticator);

        $service = PasskeyService::singleton();
        # User present, but not verified (no fingerprint, face or PIN): not enough to sign in alone
        $assertion = $authenticator->get(
            $service->loginOptions($this->session),
            (string) $member->ID,
            SoftAuthenticator::FLAG_UP
        );
        $this->expectException(PasskeyException::class);
        $service->verifyLogin($assertion, $this->session);
    }

    public function testUnverifiedPasskeyIsToldSoAndChangesNothing()
    {
        # A passkey app set to unlock without any check answers with "user present" only. The assertion
        # is genuine (signature, challenge, origin all fine), so its holder is told what their own device
        # did, instead of the uniform message that would leave them guessing
        $member = $this->createMember('nocheck@example.test');
        $authenticator = new SoftAuthenticator();
        $this->register($member, $authenticator);
        $before = PasskeyCredentials::forMember($member)->getRegisteredMethod()->Data;

        $service = PasskeyService::singleton();
        $assertion = $authenticator->get(
            $service->loginOptions($this->session),
            (string) $member->ID,
            SoftAuthenticator::FLAG_UP
        );
        try {
            $service->verifyLogin($assertion, $this->session);
            $this->fail('a passkey without user verification must not sign in');
        } catch (PasskeyException $e) {
            $this->assertStringContainsString('did not confirm it is you', $e->getMessage());
            $this->assertNotSame(PasskeyException::loginFailed()->getMessage(), $e->getMessage());
        }
        # Refused before anything is stored: no "last used", no counter update
        $this->assertSame($before, PasskeyCredentials::forMember($member)->getRegisteredMethod()->Data);
    }

    public function testBadSignatureWithoutUserVerificationGetsTheUniformMessage()
    {
        # Order check: the user verification hint comes only after the assertion is otherwise valid, so a
        # forged or broken assertion without UV says nothing more than any other failure
        $member = $this->createMember('forged@example.test');
        $authenticator = new SoftAuthenticator();
        $this->register($member, $authenticator);

        $service = PasskeyService::singleton();
        $assertion = $authenticator->get(
            $service->loginOptions($this->session),
            (string) $member->ID,
            SoftAuthenticator::FLAG_UP
        );
        $signature = base64_decode(strtr($assertion['response']['signature'], '-_', '+/'));
        $signature[10] = chr(ord($signature[10]) ^ 0xff);
        $assertion['response']['signature'] = SoftAuthenticator::b64url($signature);
        try {
            $service->verifyLogin($assertion, $this->session);
            $this->fail('a bad signature must not sign in');
        } catch (PasskeyException $e) {
            $this->assertSame(PasskeyException::loginFailed()->getMessage(), $e->getMessage());
        }
    }

    public function testAnotherMembersHandleFails()
    {
        $owner = $this->createMember('owner@example.test');
        $other = $this->createMember('other@example.test');
        $authenticator = new SoftAuthenticator();
        $this->register($owner, $authenticator);

        $this->expectException(PasskeyException::class);
        # The credential is not the other member's: unknown credential for that member
        $this->signIn($authenticator, (string) $other->ID);
    }

    public function testFailureMessageIsTheSameForEveryCause()
    {
        $service = PasskeyService::singleton();
        $authenticator = new SoftAuthenticator();
        $messages = [];
        foreach (['999999', 'not-a-number'] as $handle) {
            try {
                $service->verifyLogin($authenticator->get($service->loginOptions($this->session), $handle), $this->session);
            } catch (PasskeyException $e) {
                $messages[] = $e->getMessage();
            }
        }
        try {
            $service->verifyLogin([], $this->session);
        } catch (PasskeyException $e) {
            $messages[] = $e->getMessage();
        }
        $this->assertCount(3, $messages);
        $this->assertCount(1, array_unique($messages), 'no hint which part was wrong');
    }

    public function testSeveralPasskeysPerMember()
    {
        $member = $this->createMember('many@example.test');
        $laptop = new SoftAuthenticator();
        $phone = new SoftAuthenticator();
        $this->register($member, $laptop);
        $this->register($member, $phone);

        $credentials = PasskeyCredentials::forMember($member);
        $this->assertCount(2, $credentials->describe(), 'adding a passkey keeps the earlier one');
        $this->signIn($laptop, (string) $member->ID);
        $this->signIn($phone, (string) $member->ID);

        $refs = array_column($credentials->describe(), 'ref');
        $this->assertTrue($credentials->updateMeta($refs[0], ['name' => 'Work laptop']));
        $this->assertSame('Work laptop', PasskeyCredentials::forMember($member)->describe()[0]['name']);

        $this->assertTrue(PasskeyCredentials::forMember($member)->remove($refs[0]));
        $this->assertCount(1, PasskeyCredentials::forMember($member)->describe());
        $this->assertTrue(PasskeyCredentials::forMember($member)->remove($refs[1]));
        $this->assertNull(
            RegisteredMethodManager::singleton()->getFromMember($member, new WebAuthnMethod()),
            'removing the last passkey removes the MFA method'
        );
    }

    public function testEveryAddedOrRemovedPasskeyIsNotified()
    {
        # A passkey is a complete login, so the member hears of each one added or removed, as upstream
        # notifies every registration of a method (not only the first passkey)
        $member = $this->createMember('notify@example.test');
        $this->register($member, new SoftAuthenticator());
        $this->assertEmailSent('notify@example.test', null, '/added to your account/');

        $this->clearEmails();
        $this->register($member, new SoftAuthenticator());
        $this->assertEmailSent('notify@example.test', null, '/added to your account/');

        $this->clearEmails();
        $refs = array_column(PasskeyCredentials::forMember($member)->describe(), 'ref');
        PasskeyCredentials::forMember($member)->remove($refs[0]);
        $this->assertEmailSent('notify@example.test', null, '/removed from your account/');

        # A login only updates the stored counter and "last used": no email
        $this->clearEmails();
        $phone = new SoftAuthenticator();
        $this->register($member, $phone);
        $this->clearEmails();
        $this->signIn($phone, (string) $member->ID);
        $this->assertNull($this->findEmail('notify@example.test'));
    }

    public function testSameAuthenticatorCannotRegisterTwice()
    {
        $member = $this->createMember('twice@example.test');
        $authenticator = new SoftAuthenticator();
        $this->register($member, $authenticator);

        $options = PasskeyService::singleton()->registrationOptions($member, $this->session);
        $this->assertCount(1, $options['excludeCredentials'] ?? [], 'the browser is told which one exists');
        $this->expectException(PasskeyException::class);
        PasskeyService::singleton()->register($member, $authenticator->create($options), $this->session);
    }

    public function testSecurityKeyWithoutPasskeyIsSecondStepOnly()
    {
        $member = $this->createMember('oldkey@example.test');
        # The browser reports it did not make a discoverable credential
        $meta = $this->register($member, new SoftAuthenticator(), false);
        $this->assertFalse($meta['discoverable']);
        $this->assertFalse(PasskeyCredentials::forMember($member)->hasLoginCapable());
        $this->assertFalse(PasskeyCredentials::forMember($member)->describe()[0]['loginCapable']);
    }

    public function testPasskeyRegisteredWithoutUserVerificationIsSecondStepOnly()
    {
        # Registration only prefers user verification, so a passkey app set to unlock without a check
        # registers fine; it cannot sign in alone (the login requires UV), so the list says so
        $member = $this->createMember('nouv@example.test');
        $authenticator = new SoftAuthenticator();
        $service = PasskeyService::singleton();
        $options = $service->registrationOptions($member, $this->session);
        $service->register($member, $authenticator->create($options, true, 0, false), $this->session);

        $this->assertFalse(PasskeyCredentials::forMember($member)->describe()[0]['loginCapable']);
        # Still a passkey of theirs: no offer after a password login to set up one they already have
        $this->assertTrue(PasskeyCredentials::forMember($member)->hasLoginCapable());

        # Once the app does verify the person (setting changed), the sign-in proves it and the note goes
        $this->signIn($authenticator, (string) $member->ID);
        $this->assertTrue(PasskeyCredentials::forMember($member)->describe()[0]['loginCapable']);
    }

    public function testUnknownDiscoverabilityFallsBackToBackupEligible()
    {
        $synced = $this->createMember('synced@example.test');
        $this->register($synced, new SoftAuthenticator(), null, SoftAuthenticator::FLAG_BE | SoftAuthenticator::FLAG_BS);
        $this->assertTrue(PasskeyCredentials::forMember($synced)->hasLoginCapable(), 'a synced passkey is discoverable');

        $unknown = $this->createMember('unknown@example.test');
        $this->register($unknown, new SoftAuthenticator(), null);
        $this->assertFalse(PasskeyCredentials::forMember($unknown)->hasLoginCapable(), 'unknown and not synced');
    }

    public function testMfaScreenRegistrationUsesThePasskeyHandler()
    {
        $this->assertInstanceOf(PasskeyRegisterHandler::class, Injector::inst()->create(RegisterHandler::class));
    }

    public function testOfferAfterPasswordLogin()
    {
        # Upstream's requires_admin_access: true (the bundle's default up to 1.13, a site's revert since
        # 1.14): MFA does not apply to this member without CMS access, so a passkey may be their whole login
        Config::modify()->set(EnforcementManager::class, 'requires_admin_access', true);
        $member = $this->createMember('offer@example.test');
        $request = $this->requestWithSession();
        $handler = $this->loginHandler($request);

        $handler->extend('afterLogin', $member);
        $this->assertTrue((bool) $this->session->get(PasskeyOfferMiddleware::SESSION_OFFER), 'no passkey: offered');
        $this->assertNotEmpty($this->session->get(PasskeySecurityExtension::SESSION_FRESH_LOGIN));

        # Snoozed with "Not now": not offered
        $this->session->clear(PasskeyOfferMiddleware::SESSION_OFFER);
        $member->PasskeyOfferSnoozedUntil = DBDatetime::create()->setValue(DBDatetime::now()->getTimestamp() + 86400)->getValue();
        $member->write();
        $handler->extend('afterLogin', $member);
        $this->assertNull($this->session->get(PasskeyOfferMiddleware::SESSION_OFFER), 'snoozed');

        # Has a passkey that signs in: not offered
        $member->PasskeyOfferSnoozedUntil = null;
        $member->write();
        $this->register($member, new SoftAuthenticator());
        $handler->extend('afterLogin', $member);
        // $this->assertNull($this->session->get(PasskeyOfferMiddleware::SESSION_OFFER), 'has a passkey');
        # Changed on purpose with offer variant C (mic's item 19, 2026-12-17): a password login by a member
        # who has a passkey that signs in is offered one on this device (PasskeyOfferNewDeviceTest), unless
        # PasskeyLogin.offer_on_new_device is off
        $this->assertTrue((bool) $this->session->get(PasskeyOfferMiddleware::SESSION_OFFER), 'has a passkey: variant C');
        $this->session->clear(PasskeyOfferMiddleware::SESSION_OFFER);
        Config::modify()->set(PasskeyLogin::class, 'offer_on_new_device', false);
        $handler->extend('afterLogin', $member);
        $this->assertNull($this->session->get(PasskeyOfferMiddleware::SESSION_OFFER), 'has a passkey, variant C off');
    }

    /**
     * Since 1.14 MFA applies to every member (mic, 2026-12-15): a member without CMS access and without a
     * method gets upstream's setup prompt at login (where they can register a passkey), not the offer; a
     * member with a complete setup (a method and recovery codes) but no passkey gets the offer.
     */
    public function testOfferByDefaultOnlyAfterACompleteSetup()
    {
        $member = $this->createMember('offer-default@example.test');
        $handler = $this->loginHandler($this->requestWithSession());
        $handler->extend('afterLogin', $member);
        $this->assertNull($this->session->get(PasskeyOfferMiddleware::SESSION_OFFER), 'no method yet: the setup prompt, no offer');

        RegisteredMethod::create(['MemberID' => $member->ID, 'MethodClassName' => TOTPMethod::class, 'Data' => '{}'])->write();
        $this->assertNotEmpty(BackupCodeIssuer::singleton()->issueIfMissing($member), 'control: recovery codes');
        $handler->extend('afterLogin', $member);
        $this->assertTrue((bool) $this->session->get(PasskeyOfferMiddleware::SESSION_OFFER), 'complete setup: offered');
    }

    public function testNoOfferWhileTheMfaSetupIsUnfinished()
    {
        # A CMS user in the grace period without any MFA method: a passkey would become their only
        # method, without backup codes, and could not sign them in yet. Not offered.
        $config = SiteConfig::current_site_config();
        $config->MFARequired = true;
        $config->write();
        $member = $this->createMember('graceperiod@example.test');
        $group = Group::create(['Title' => 'Editors', 'Code' => 'passkey-offer-editors']);
        $group->write();
        Permission::grant($group->ID, 'CMS_ACCESS_LeftAndMain');
        $group->Members()->add($member);

        $this->loginHandler($this->requestWithSession())->extend('afterLogin', $member);
        $this->assertNull($this->session->get(PasskeyOfferMiddleware::SESSION_OFFER));
        $this->assertFalse(PasskeyLogin::passkeySignInAllowed($member));
    }

    public function testNoOfferAfterAPasskeyLogin()
    {
        $member = $this->createMember('justused@example.test');
        $request = $this->requestWithSession();
        $this->session->set(PasskeySecurityExtension::SESSION_PASSKEY_LOGIN, true);
        $this->loginHandler($request)->extend('afterLogin', $member);
        $this->assertNull($this->session->get(PasskeyOfferMiddleware::SESSION_OFFER));
        $this->assertNull($this->session->get(PasskeySecurityExtension::SESSION_FRESH_LOGIN));
    }

    public function testOfferMiddlewareRedirectsOnePageRequest()
    {
        $middleware = new PasskeyOfferMiddleware();
        $next = fn () => HTTPResponse::create('page');

        # A data request is never redirected, and keeps the flag
        $this->session->set(PasskeyOfferMiddleware::SESSION_OFFER, true);
        $xhr = $this->requestWithSession('admin/pages', ['Accept' => 'application/json', 'X-Requested-With' => 'XMLHttpRequest']);
        $this->assertSame('page', $middleware->process($xhr, $next)->getBody());
        $this->assertTrue((bool) $this->session->get(PasskeyOfferMiddleware::SESSION_OFFER));

        # Nor is the Security controller (login, MFA steps, the offer itself)
        $security = $this->requestWithSession('Security/login/default/mfa', ['Accept' => 'text/html']);
        $this->assertSame('page', $middleware->process($security, $next)->getBody());

        # The first page: redirected to the offer, with the page as BackURL; the flag is used up
        $page = $this->requestWithSession('admin/pages', ['Accept' => 'text/html,application/xhtml+xml']);
        $response = $middleware->process($page, $next);
        $this->assertSame(302, $response->getStatusCode());
        $this->assertStringContainsString('passkeyoffer', $response->getHeader('Location'));
        $this->assertStringContainsString(urlencode('/admin/pages'), $response->getHeader('Location'));
        $this->assertNull($this->session->get(PasskeyOfferMiddleware::SESSION_OFFER));

        $again = $this->requestWithSession('admin/pages', ['Accept' => 'text/html']);
        $this->assertSame('page', $middleware->process($again, $next)->getBody(), 'only once');
    }

    private function createMember(string $email): Member
    {
        $member = Member::create(['Email' => $email, 'FirstName' => 'Test']);
        $member->write();
        return $member;
    }

    private function register(Member $member, SoftAuthenticator $authenticator, ?bool $discoverable = true, int $extraFlags = 0): array
    {
        $service = PasskeyService::singleton();
        $options = $service->registrationOptions($member, $this->session);
        return $service->register($member, $authenticator->create($options, $discoverable, $extraFlags), $this->session);
    }

    private function signIn(SoftAuthenticator $authenticator, string $userHandle): Member
    {
        $service = PasskeyService::singleton();
        return $service->verifyLogin($authenticator->get($service->loginOptions($this->session), $userHandle), $this->session);
    }

    private function requestWithSession(string $url = 'Security/login', array $headers = []): HTTPRequest
    {
        $request = new HTTPRequest('GET', $url);
        foreach ($headers as $name => $value) {
            $request->addHeader($name, $value);
        }
        $request->setSession($this->session);
        return $request;
    }

    private function loginHandler(HTTPRequest $request): LoginHandler
    {
        $handler = Injector::inst()->get(MemberAuthenticator::class)->getLoginHandler(Security::singleton()->Link('login/default'));
        $handler->setRequest($request);
        return $handler;
    }
}
