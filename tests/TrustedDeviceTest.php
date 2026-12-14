<?php

namespace Restruct\MFABundle\Tests;

use OTPHP\TOTP;
use Restruct\MFABundle\Model\TrustedDevice;
use ReflectionProperty;
use SilverStripe\Control\Cookie_Backend;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\MFA\Authenticator\MemberAuthenticator;
use SilverStripe\MFA\Service\EncryptionAdapterInterface;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

/**
 * Trusted devices: after the MFA check, a member who ticked "Remember this device" skips the second
 * factor from that browser for TrustedDevice.lifetime_days. Every login posts to the real login form
 * and the real TOTP check goes through the MFA app's endpoints.
 *
 * "Another login from the same browser" is a fresh session with the cookie kept: the test session's own
 * cookie jar (TestSession keeps a private Cookie_Backend that every request uses, and clearing the
 * session does not touch it).
 *
 * Compatibility note: runs under PHPUnit 9 (Silverstripe 5) and PHPUnit 11 (Silverstripe 6).
 */
class TrustedDeviceTest extends FunctionalTest
{
    protected static $fixture_file = 'TrustedDeviceTest.yml';

    private const PASSWORD = 'Original-Passw0rd-Alice';

    private const TOTP_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

    private const MFA_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    private ?string $previousKey = null;

    protected function setUp(): void
    {
        parent::setUp();
        $this->previousKey = Environment::getEnv('SS_MFA_SECRET_KEY') ?: null;
        Environment::setEnv('SS_MFA_SECRET_KEY', self::MFA_KEY);
        # MFA itself on, whatever the environment says (upstream switches it off when BYPASS_MFA is set)
        Config::modify()->set(EnforcementManager::class, 'enabled', true);
        Config::modify()->set(TrustedDevice::class, 'enabled', true);
        $this->giveTotpSecret($this->objFromFixture(Member::class, 'alice'));
        $this->giveTotpSecret($this->objFromFixture(Member::class, 'bob'));
    }

    protected function tearDown(): void
    {
        Environment::setEnv('SS_MFA_SECRET_KEY', (string) $this->previousKey);
        DBDatetime::clear_mock_now();
        parent::tearDown();
    }

    public function testTheEnforcementManagerIsReplacedThroughTheInjector(): void
    {
        $this->assertInstanceOf(
            \Restruct\MFABundle\Service\EnforcementManager::class,
            Injector::inst()->get(EnforcementManager::class)
        );
    }

    public function testATrustedBrowserSkipsTheSecondFactor(): void
    {
        $alice = $this->objFromFixture(Member::class, 'alice');
        $this->assertFalse($this->logIn('alice@example.com', true), 'control: the first login asks for the second factor');
        $this->passTotp();
        $this->assertEquals($alice->ID, $this->session()->get('loggedInAs'), 'logged in after the check');

        $device = $alice->MFATrustedDevices()->first();
        $this->assertNotNull($device, 'the browser is trusted');
        [$id, $token] = explode(':', (string) $this->browserCookies()->get(TrustedDevice::config()->get('cookie_name')));
        $this->assertSame((int) $device->ID, (int) $id);
        $this->assertSame(hash('sha256', $token), $device->TokenHash, 'only the hash is stored');
        $this->assertStringNotContainsString($token, (string) $device->TokenHash);

        $this->assertTrue($this->logIn('alice@example.com'), 'the next login from this browser skips it');
        $this->assertEquals($alice->ID, $this->session()->get('loggedInAs'));
        $this->assertNotEmpty(TrustedDevice::get()->byID($device->ID)->LastUsed, 'the use is recorded');
    }

    public function testWithoutTheCheckboxNothingIsTrusted(): void
    {
        $alice = $this->objFromFixture(Member::class, 'alice');
        $this->logIn('alice@example.com', false);
        $this->passTotp();
        $this->assertEquals($alice->ID, $this->session()->get('loggedInAs'), 'control: the login itself worked');

        $this->assertSame(0, $alice->MFATrustedDevices()->count());
        $this->assertFalse($this->logIn('alice@example.com'), 'the next login asks again');
    }

    public function testAfterTheLifetimeTheSecondFactorIsAskedAgain(): void
    {
        $this->trustAliceBrowser();
        DBDatetime::set_mock_now(date('Y-m-d H:i:s', time() + 29 * 86400));
        $this->assertTrue($this->logIn('alice@example.com'), 'control: day 29 still skips');
        DBDatetime::set_mock_now(date('Y-m-d H:i:s', time() + 31 * 86400));
        $this->assertFalse($this->logIn('alice@example.com'), 'day 31 asks again: 30 days absolute, use does not extend it');
    }

    public function testARevokedDeviceAsksAgain(): void
    {
        $alice = $this->trustAliceBrowser();
        $this->assertTrue($this->logIn('alice@example.com'), 'control: trusted');
        $device = $alice->MFATrustedDevices()->first();
        $this->assertTrue($device->canDelete($alice), 'the member may revoke their own device');
        $this->assertFalse($device->canDelete($this->objFromFixture(Member::class, 'bob')), 'another member may not');
        $device->delete();

        $this->assertFalse($this->logIn('alice@example.com'));
    }

    public function testAPasswordChangeRevokesEveryDevice(): void
    {
        $alice = $this->trustAliceBrowser();
        $this->assertSame(1, $alice->MFATrustedDevices()->count(), 'control: one trusted device');
        $alice->changePassword('Changed-Passw0rd-1234');

        $this->assertSame(0, Member::get()->byID($alice->ID)->MFATrustedDevices()->count());
    }

    /**
     * A refused password change (Member::changePassword() still fires onAfterChangePassword, with an
     * invalid result) leaves the devices alone. The result is SilverStripe\ORM\ValidationResult on
     * Silverstripe 5 and SilverStripe\Core\Validation\ValidationResult on 6.
     */
    public function testARefusedPasswordChangeKeepsTheDevices(): void
    {
        $alice = $this->trustAliceBrowser();
        $this->assertSame(1, $alice->MFATrustedDevices()->count(), 'control: one trusted device');
        $class = class_exists('SilverStripe\\Core\\Validation\\ValidationResult')
            ? 'SilverStripe\\Core\\Validation\\ValidationResult'
            : 'SilverStripe\\ORM\\ValidationResult';
        $refused = $class::create();
        $refused->addError('Too weak');
        # extend() takes its arguments by reference
        $password = 'too-weak';
        $alice->extend('onAfterChangePassword', $password, $refused);

        $this->assertSame(1, Member::get()->byID($alice->ID)->MFATrustedDevices()->count());
    }

    /** an administrator setting the password in the member's CMS form (a plain write, no changePassword()) */
    public function testAPasswordSetOnTheRecordRevokesEveryDevice(): void
    {
        $alice = $this->trustAliceBrowser();
        $alice->FirstName = 'Alice';
        $alice->write();
        $this->assertSame(1, Member::get()->byID($alice->ID)->MFATrustedDevices()->count(), 'control: another field keeps them');

        $alice->Password = 'Set-By-Admin-1234';
        $alice->write();

        $this->assertSame(0, Member::get()->byID($alice->ID)->MFATrustedDevices()->count());
        $this->assertFalse($this->logIn('alice@example.com', false, 'Set-By-Admin-1234'), 'the next login asks again');
    }

    public function testATamperedOrForeignCookieAsksAgain(): void
    {
        $this->trustAliceBrowser();
        $name = TrustedDevice::config()->get('cookie_name');
        $good = (string) $this->browserCookies()->get($name);
        [$id, $token] = explode(':', $good);

        $this->browserCookies()->set($name, $id . ':' . str_repeat('0', 64));
        $this->assertFalse($this->logIn('alice@example.com'), 'wrong token');
        $this->browserCookies()->set($name, ($id + 1) . ':' . $token);
        $this->assertFalse($this->logIn('alice@example.com'), 'token of another row');
        $this->browserCookies()->set($name, 'garbage');
        $this->assertFalse($this->logIn('alice@example.com'), 'malformed');

        $this->browserCookies()->set($name, $good);
        $this->assertFalse($this->logIn('bob@example.com', false, 'Original-Passw0rd-Bob'), "alice's cookie does not skip bob's check");
        $this->assertTrue($this->logIn('alice@example.com'), 'control: the intact cookie still works for alice');
    }

    public function testSwitchedOffNoCheckboxAndNoSkip(): void
    {
        $this->assertStringContainsString(
            'name="MFATrustDevice"',
            $this->get('Security/login')->getBody(),
            'control: the checkbox is on the form while enabled'
        );
        $this->trustAliceBrowser();

        Config::modify()->set(TrustedDevice::class, 'enabled', false);
        $this->assertStringNotContainsString('name="MFATrustDevice"', $this->get('Security/login')->getBody());
        $this->assertFalse($this->logIn('alice@example.com'), 'an existing trusted cookie is ignored');
    }

    // --- helpers

    /** the browser's cookie jar: TestSession's private Cookie_Backend, which it hands to every request */
    private function browserCookies(): Cookie_Backend
    {
        $property = new ReflectionProperty($this->mainSession, 'cookies');
        $property->setAccessible(true);

        return $property->getValue($this->mainSession);
    }

    /** logs alice in through MFA with the checkbox ticked, then ends that session */
    private function trustAliceBrowser(): Member
    {
        $alice = $this->objFromFixture(Member::class, 'alice');
        $this->logIn('alice@example.com', true);
        $this->passTotp();
        $this->assertSame(1, $alice->MFATrustedDevices()->count(), 'helper: the browser is trusted');

        return $alice;
    }

    /**
     * Posts the login form in a fresh session (same browser: the cookie stays).
     * Returns true when the member is logged in straight away, false when the MFA step is asked.
     */
    private function logIn(string $email, bool $trust = false, string $password = self::PASSWORD): bool
    {
        $this->session()->clearAll();
        $this->logOut();
        $data = [
            'Email' => $email,
            'Password' => $password,
            'AuthenticationMethod' => MemberAuthenticator::class,
            'action_doLogin' => 1,
        ];
        if ($trust) {
            $data[TrustedDevice::formFieldName()] = 1;
        }
        $this->post('Security/login/default/LoginForm', $data);

        return (bool) $this->session()->get('loggedInAs');
    }

    /** the MFA app's own calls: start the TOTP check, send a code from the authenticator */
    private function passTotp(): void
    {
        $this->assertSame(200, $this->get('Security/login/default/mfa/verify/totp')->getStatusCode());
        $verify = $this->post(
            'Security/login/default/mfa/verify/totp',
            [],
            ['Content-Type' => 'application/json'],
            null,
            json_encode(['code' => $this->totpCode()])
        );
        $this->assertSame(200, $verify->getStatusCode(), $verify->getBody());
    }

    private function giveTotpSecret(Member $member): void
    {
        $method = $member->RegisteredMFAMethods()->find('MethodClassName', \SilverStripe\TOTP\Method::class);
        $secret = Injector::inst()->get(EncryptionAdapterInterface::class)->encrypt(self::TOTP_SECRET, self::MFA_KEY);
        $method->Data = json_encode(['secret' => $secret]);
        $method->write();
    }

    /** waits out the last second of a time step, so the code cannot expire between making and checking it */
    private function totpCode(): string
    {
        if (time() % 30 >= 29) {
            sleep(2);
        }

        return TOTP::create(self::TOTP_SECRET)->now();
    }
}
