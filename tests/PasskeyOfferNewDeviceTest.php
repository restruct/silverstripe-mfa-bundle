<?php

namespace Restruct\MFABundle\Tests;

use Restruct\MFABundle\Extensions\PasskeySecurityExtension;
use Restruct\MFABundle\Middleware\PasskeyOfferMiddleware;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use Restruct\MFABundle\Passkey\PasskeyService;
use Restruct\MFABundle\Service\BackupCodeIssuer;
use Restruct\MFABundle\Tests\Stub\SoftAuthenticator;
use SilverStripe\Control\Director;
use SilverStripe\Control\Session;
use SilverStripe\Core\Config\Config;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

/**
 * Offer variant C (mic's item 19, 2026-12-17): "Add a passkey on this device", after a password login by
 * a member who already has a passkey that signs in on its own. The server cannot know which device holds
 * a passkey, but a password login by such a member hints that this one has none (a passkey that does not
 * sync, a new computer).
 *
 * The MFA step of that password login may itself be done with a passkey, for instance through the
 * browser's cross-device QR code: still a password login on this device, so still offered. Only the
 * passkey login (the passkey alone) never offers. Same offer page, middleware and "Not now" snooze as
 * variants A and B; PasskeyLogin.offer_on_new_device switches it off.
 *
 * The MFA step runs on an https base URL: upstream offers its WebAuthn method only over HTTPS.
 */
class PasskeyOfferNewDeviceTest extends FunctionalTest
{
    protected $usesDatabase = true;

    private const PASSWORD = 'Passkey-Member-Passw0rd';

    protected function setUp(): void
    {
        parent::setUp();
        if (!PasskeyLogin::hasSafeWebAuthnLib()) {
            $this->markTestSkipped('Passkey login needs webauthn-lib ' . PasskeyLogin::MIN_WEBAUTHN_LIB . ' or newer');
        }
        Director::config()->set('alternate_base_url', 'https://localhost/');
    }

    /**
     * The QR case: the MFA step of a password login, confirmed with the member's passkey (from this
     * device or from a phone through the QR code; the server sees the same assertion).
     */
    public function testAPasswordLoginWhoseMfaStepUsedAPasskeyIsOffered()
    {
        [$member, $authenticator] = $this->memberWithPasskey('newdevice-qr@example.test');
        $this->assertFalse($this->passwordLogin('newdevice-qr@example.test'), 'control: the MFA step first');
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'), 'control: signed in');
        $this->assertTrue((bool) $this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'offered: add one on this device');
    }

    public function testAPasskeyLoginIsNeverOffered()
    {
        [$member, $authenticator] = $this->memberWithPasskey('newdevice-passkeylogin@example.test');
        $options = $this->postJson('Security/passkeyloginoptions');
        $this->postJson('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
            'BackURL' => '/',
        ]);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'), 'control: signed in');
        $this->assertNull($this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER));
    }

    public function testSwitchedOffNotOffered()
    {
        Config::modify()->set(PasskeyLogin::class, 'offer_on_new_device', false);
        [$member, $authenticator] = $this->memberWithPasskey('newdevice-off@example.test');
        $this->passwordLogin('newdevice-off@example.test');
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'), 'control: signed in');
        $this->assertNull($this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER));
    }

    public function testOnByDefault()
    {
        $this->assertTrue(Config::inst()->get(PasskeyLogin::class, 'offer_on_new_device'));
    }

    public function testNeedsTheOfferAfterLogin()
    {
        Config::modify()->set(PasskeyLogin::class, 'offer_after_login', false);
        [$member, $authenticator] = $this->memberWithPasskey('newdevice-nooffer@example.test');
        $this->passwordLogin('newdevice-nooffer@example.test');
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertNull($this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER));
    }

    /**
     * "Not now" on variant C is the same snooze as on A and B: PasskeyOfferSnoozedUntil, per member, for
     * PasskeyLogin.offer_snooze_days.
     * Since mic 266 (2026-12-17): no longer; for this login only (PasskeyLogin.offer_new_device_snooze_days 0).
     */
    public function testNotNowSnoozesIt()
    {
        [$member, $authenticator] = $this->memberWithPasskey('newdevice-snooze@example.test');
        $this->passwordLogin('newdevice-snooze@example.test');
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertTrue((bool) $this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'control: offered');

        $this->post('Security/passkeyoffersnooze', ['BackURL' => '/']);
        $snoozed = Member::get()->byID($member->ID)->dbObject('PasskeyOfferSnoozedUntil');
        // $this->assertGreaterThan(DBDatetime::now()->getTimestamp(), $snoozed->getTimestamp(), 'snoozed');
        # Changed on purpose (mic 266, 2026-12-17): "Not now" on C is for this login only, nothing is stored
        $this->assertNull($snoozed->getValue(), 'not snoozed: this login only');

        # The next password login: not offered while snoozed
        $this->logOut();
        $this->session()->clear(PasskeyOfferMiddleware::SESSION_OFFER);
        $this->passwordLogin('newdevice-snooze@example.test');
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'), 'control: signed in');
        // $this->assertNull($this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER));
        # Changed on purpose (mic 266, 2026-12-17): the next password login offers C again
        $this->assertTrue((bool) $this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'offered again');
    }

    /**
     * mic 266 (2026-12-17): "Not now" on variant C is for this login only. Nothing is stored, and the
     * next password login (on any device) may offer C again.
     */
    public function testNotNowOnVariantCIsForThisLoginOnly()
    {
        $this->assertSame(0, Config::inst()->get(PasskeyLogin::class, 'offer_new_device_snooze_days'), 'default: this login only');
        [$member, $authenticator] = $this->memberWithPasskey('newdevice-session@example.test');
        $this->passwordLogin('newdevice-session@example.test');
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertTrue((bool) $this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'control: offered');

        $this->post('Security/passkeyoffersnooze', ['BackURL' => '/']);
        $this->assertNull(Member::get()->byID($member->ID)->PasskeyOfferSnoozedUntil, 'nothing stored');

        $this->logOut();
        $this->session()->clear(PasskeyOfferMiddleware::SESSION_OFFER);
        $this->passwordLogin('newdevice-session@example.test');
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'), 'control: signed in');
        $this->assertTrue((bool) $this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'offered again at the next login');
    }

    /**
     * A 30-day snooze from "Not now" on variant A or B, before the member had a passkey, does not hold
     * back C: C has its own (by default no) snooze.
     */
    public function testASnoozeFromVariantAOrBDoesNotHoldBackC()
    {
        [$member, $authenticator] = $this->memberWithPasskey('newdevice-oldsnooze@example.test');
        $member->PasskeyOfferSnoozedUntil = DBDatetime::create()->setValue(DBDatetime::now()->getTimestamp() + 86400)->getValue();
        $member->write();
        $this->passwordLogin('newdevice-oldsnooze@example.test');
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertTrue((bool) $this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER));
    }

    /**
     * offer_new_device_snooze_days above 0: "Not now" on C snoozes it for that many days, as on A and B.
     */
    public function testAPositiveSnoozeForVariantCIsKept()
    {
        Config::modify()->set(PasskeyLogin::class, 'offer_new_device_snooze_days', 7);
        [$member, $authenticator] = $this->memberWithPasskey('newdevice-days@example.test');
        $this->passwordLogin('newdevice-days@example.test');
        $this->verifyWithPasskey($member, $authenticator);
        $this->post('Security/passkeyoffersnooze', ['BackURL' => '/']);
        $snoozed = Member::get()->byID($member->ID)->dbObject('PasskeyOfferSnoozedUntil');
        $this->assertEqualsWithDelta(DBDatetime::now()->getTimestamp() + 7 * 86400, $snoozed->getTimestamp(), 60);

        $this->logOut();
        $this->session()->clear(PasskeyOfferMiddleware::SESSION_OFFER);
        $this->passwordLogin('newdevice-days@example.test');
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertNull($this->session()->get(PasskeyOfferMiddleware::SESSION_OFFER), 'snoozed');
    }

    /**
     * Variants A and B keep their 30-day snooze (offer_snooze_days).
     */
    public function testNotNowOnVariantAOrBStillSnoozesForThirtyDays()
    {
        $member = Member::create(['Email' => 'newdevice-a@example.test', 'FirstName' => 'Test']);
        $member->write();
        $this->logInAs($member);
        $this->post('Security/passkeyoffersnooze', ['BackURL' => '/']);
        $snoozed = Member::get()->byID($member->ID)->dbObject('PasskeyOfferSnoozedUntil');
        $this->assertEqualsWithDelta(DBDatetime::now()->getTimestamp() + 30 * 86400, $snoozed->getTimestamp(), 60);
    }

    /**
     * The offer page for a member who has a passkey: variant C's button, help line and text, with the
     * offer's other parts ("Not now", "How it works", "Manage your settings") as for A and B. The copy
     * was approved by mic on 2026-12-17 (266).
     */
    public function testTheOfferPageShowsVariantC()
    {
        [$member] = $this->memberWithPasskey('newdevice-page@example.test');
        $this->logInAs($member);
        $body = $this->apostrophes((string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody());
        $form = substr($body, (int) strpos($body, '<form'));
        $order = [
            'data-passkey-register-button',
            'Add a passkey on this device',
            'data-passkey-message',
            'You signed in with your password, so this device may not have your passkey yet.',
            'Your other passkeys keep working.',
            'passkey-offer__later',
            'How it works',
            'Manage your settings',
        ];
        $last = -1;
        foreach ($order as $needle) {
            $position = strpos($form, $needle);
            $this->assertNotFalse($position, 'present: ' . $needle);
            $this->assertGreaterThan($last, $position, 'in order: ' . $needle);
            $last = $position;
        }
        # Not A's or B's lines, nor A's button
        $this->assertStringNotContainsString('Set up a passkey', $form);
        $this->assertStringNotContainsString('also need your passkey', $form);
        $this->assertStringNotContainsString('your usual second step', $form);
        $this->assertStringNotContainsString('faster and safer than a password and a code', $form);
        # The browser refuses a second passkey on an authenticator that holds one (excludeCredentials):
        # passkey.js then says so instead of the general failure
        $this->assertStringContainsString('data-msg-exists="This device already has a passkey for this site.', $form);
    }

    /**
     * A member whose passkey cannot sign in on its own (a security key for the second step only) still
     * gets A or B: what they lack is a passkey that signs in, not one on this device.
     */
    public function testASecondStepOnlyPasskeyKeepsVariantB()
    {
        $member = Member::create(['Email' => 'newdevice-key@example.test', 'FirstName' => 'Test']);
        $member->write();
        $authenticator = new SoftAuthenticator('localhost', rtrim(Director::absoluteBaseURL(), '/'));
        $session = new Session([]);
        $service = PasskeyService::singleton();
        $service->register($member, $authenticator->create($service->registrationOptions($member, $session), false), $session);
        $this->logInAs($member);
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody();
        $this->assertStringContainsString('Set up a passkey', $body);
        $this->assertStringContainsString('your usual second step', $body);
        $this->assertStringNotContainsString('Add a passkey on this device', $body);
    }

    /**
     * A member without CMS access, with a password, one passkey that signs in on its own and recovery
     * codes: the complete setup the offer leaves behind (registered on the current base URL).
     *
     * @return array{0: Member, 1: SoftAuthenticator}
     */
    private function memberWithPasskey(string $email): array
    {
        $member = Member::create(['Email' => $email, 'FirstName' => 'Test', 'Password' => self::PASSWORD]);
        $member->write();
        $authenticator = new SoftAuthenticator('localhost', rtrim(Director::absoluteBaseURL(), '/'));
        $session = new Session([]);
        $service = PasskeyService::singleton();
        $service->register($member, $authenticator->create($service->registrationOptions($member, $session)), $session);
        $this->assertNotEmpty(BackupCodeIssuer::singleton()->issueIfMissing($member), 'control: recovery codes');
        return [$member, $authenticator];
    }

    /** The login form, as the browser posts it; true when signed in straight away */
    private function passwordLogin(string $email): bool
    {
        $this->post('Security/login/default/LoginForm', [
            'Email' => $email,
            'Password' => self::PASSWORD,
            'AuthenticationMethod' => \SilverStripe\MFA\Authenticator\MemberAuthenticator::class,
            'action_doLogin' => 1,
        ]);
        return (bool) $this->session()->get('loggedInAs');
    }

    /** The MFA app's calls for the WebAuthn ("Passkey") method: start, then the signed assertion */
    private function verifyWithPasskey(Member $member, SoftAuthenticator $authenticator): void
    {
        $start = $this->get('Security/login/default/mfa/verify/web-authn');
        $this->assertSame(200, $start->getStatusCode(), (string) $start->getBody());
        $options = json_decode((string) $start->getBody(), true)['publicKey'];
        $verify = $this->post(
            'Security/login/default/mfa/verify/web-authn',
            [],
            ['Content-Type' => 'application/json'],
            null,
            json_encode(['credentials' => base64_encode(json_encode($authenticator->get($options, (string) $member->ID)))])
        );
        $this->assertSame(200, $verify->getStatusCode(), (string) $verify->getBody());
    }

    /**
     * The page with every escaped apostrophe in one form (&#039; on SS5, &#39; on SS6)
     */
    private function apostrophes(string $body): string
    {
        return str_replace(['&#39;', '&apos;', "'"], '&#039;', $body);
    }

    private function postJson(string $url, array $data = []): array
    {
        $response = $this->post($url, $data);
        $this->assertSame(200, $response->getStatusCode(), $url . ': ' . $response->getBody());
        return json_decode((string) $response->getBody(), true);
    }
}
