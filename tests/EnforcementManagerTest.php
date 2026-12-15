<?php

namespace Restruct\MFABundle\Tests;

use OTPHP\TOTP;
use Restruct\MFABundle\Model\TrustedDevice;
use Restruct\MFABundle\Tests\Stub\SoftAuthenticator;
use SilverStripe\Control\Director;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\MFA\Authenticator\MemberAuthenticator;
use SilverStripe\MFA\BackupCode\Method as BackupCodeMethod;
use SilverStripe\MFA\Service\BackupCodeGeneratorInterface;
use SilverStripe\MFA\Service\EncryptionAdapterInterface;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\MFA\State\BackupCode;
use SilverStripe\Security\Member;
use SilverStripe\SiteConfig\SiteConfig;
use SilverStripe\TOTP\Method as TOTPMethod;

/**
 * Who gets the MFA step after a password login (mic, 2026-12-14): every member who has a registered
 * MFA method, with or without CMS access, and can confirm with any of their methods. Upstream's
 * EnforcementManager.requires_admin_access (true by default) answered "skip MFA" for any member without
 * CMS access before it looked at their methods, so a front-end member who had set up a passkey still
 * signed in with the password alone. Members without a method are left as upstream leaves them.
 *
 * The decisions are checked on the EnforcementManager itself, and the logins through the real login
 * form and the MFA app's own endpoints.
 *
 * Compatibility note: runs under PHPUnit 9 (Silverstripe 5) and PHPUnit 11 (Silverstripe 6).
 */
class EnforcementManagerTest extends FunctionalTest
{
    protected static $fixture_file = 'EnforcementManagerTest.yml';

    private const VISITOR_PASSWORD = 'Original-Passw0rd-Visitor';

    private const TOTP_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

    private const MFA_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    private ?string $previousKey = null;

    /** EnforcementManager.requires_admin_access as the bundle's YAML sets it */
    private mixed $bundleDefault = null;

    /**
     * Plain recovery codes of visitorWithMethod (only their hashes are stored)
     *
     * @var string[]
     */
    private array $visitorBackupCodes = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->previousKey = Environment::getEnv('SS_MFA_SECRET_KEY') ?: null;
        Environment::setEnv('SS_MFA_SECRET_KEY', self::MFA_KEY);
        # MFA itself on, whatever the environment says (upstream switches it off when BYPASS_MFA is set)
        Config::modify()->set(EnforcementManager::class, 'enabled', true);
        # The bundle's own value, before this test changes it (useBundleDefault())
        $this->bundleDefault = Config::inst()->get(EnforcementManager::class, 'requires_admin_access');
        # Upstream's default, stated: the rule under test is about members it leaves out
        Config::modify()->set(EnforcementManager::class, 'requires_admin_access', true);
        # Not required, no grace period: a CMS member without a method may still be prompted (upstream),
        # and nothing here depends on the bundle's dev/build default
        $this->setMfaRequired(false);

        $this->giveTotpSecret($this->member('editorWithMethod'));
        $this->giveTotpSecret($this->member('visitorWithMethod'));
        $this->visitorBackupCodes = $this->giveBackupCodes($this->member('visitorWithMethod'));
    }

    protected function tearDown(): void
    {
        Environment::setEnv('SS_MFA_SECRET_KEY', (string) $this->previousKey);
        parent::tearDown();
    }

    // --- the decisions

    public function testAMemberWithoutCmsAccessWithAMethodGetsTheMfaStep(): void
    {
        $visitor = $this->member('visitorWithMethod');
        $this->assertFalse($this->enforcement()->canSkipMFA($visitor));
        $this->assertTrue($this->enforcement()->shouldRedirectToMFA($visitor));
    }

    public function testAMemberWithoutCmsAccessOrAMethodIsLeftAlone(): void
    {
        $visitor = $this->member('visitorWithoutMethod');
        $this->assertTrue($this->enforcement()->canSkipMFA($visitor));
        $this->assertFalse($this->enforcement()->shouldRedirectToMFA($visitor));

        # Also while MFA is required: no setup prompt for a member who never opted in
        $this->setMfaRequired(true);
        $this->assertTrue($this->enforcement()->canSkipMFA($visitor));
        $this->assertFalse($this->enforcement()->shouldRedirectToMFA($visitor));
    }

    /**
     * Members with CMS access get exactly upstream's answers, MFA required or not.
     */
    public function testCmsMembersAreUnchanged(): void
    {
        $upstream = new EnforcementManager();
        foreach ([false, true] as $required) {
            $this->setMfaRequired($required);
            foreach (['editorWithMethod', 'editorWithoutMethod'] as $name) {
                $editor = $this->member($name);
                $label = $name . ($required ? ', MFA required' : ', MFA optional');
                $this->assertSame($upstream->canSkipMFA($editor), $this->enforcement()->canSkipMFA($editor), $label);
                $this->assertSame($upstream->shouldRedirectToMFA($editor), $this->enforcement()->shouldRedirectToMFA($editor), $label);
            }
        }
        # Controls: the editors are what the fixture says
        $this->assertTrue($upstream->shouldRedirectToMFA($this->member('editorWithMethod')));
        $this->assertFalse($upstream->canSkipMFA($this->member('editorWithMethod')));
    }

    public function testWithMfaSwitchedOffNobodyIsAsked(): void
    {
        Config::modify()->set(EnforcementManager::class, 'enabled', false);
        $visitor = $this->member('visitorWithMethod');
        $this->assertTrue($this->enforcement()->canSkipMFA($visitor));
        $this->assertFalse($this->enforcement()->shouldRedirectToMFA($visitor));
    }

    public function testWithoutRequiresAdminAccessUpstreamAlreadyAsks(): void
    {
        # The project setting that brings every member into MFA: unchanged by the bundle
        Config::modify()->set(EnforcementManager::class, 'requires_admin_access', false);
        $upstream = new EnforcementManager();
        foreach (['visitorWithMethod', 'visitorWithoutMethod'] as $name) {
            $visitor = $this->member($name);
            $this->assertSame($upstream->canSkipMFA($visitor), $this->enforcement()->canSkipMFA($visitor), $name);
            $this->assertSame($upstream->shouldRedirectToMFA($visitor), $this->enforcement()->shouldRedirectToMFA($visitor), $name);
        }
    }

    // --- the login itself

    public function testThePasswordLoginStopsAtTheMfaStepAndTheAuthenticatorAppFinishesIt(): void
    {
        $visitor = $this->member('visitorWithMethod');
        $this->assertFalse($this->logIn('visitor-with@example.com'), 'the password alone does not sign in');
        $this->assertStringContainsString('Security/login/default/mfa', (string) $this->mainSession->lastUrl());

        $this->verify('totp', $this->totpCode());
        $this->assertEquals($visitor->ID, $this->session()->get('loggedInAs'), 'signed in after the second factor');
    }

    public function testARecoveryCodeFinishesTheMfaStep(): void
    {
        $visitor = $this->member('visitorWithMethod');
        $this->assertFalse($this->logIn('visitor-with@example.com'));

        $this->verify('backup-codes', $this->visitorBackupCodes[0]);
        $this->assertEquals($visitor->ID, $this->session()->get('loggedInAs'), 'signed in with a recovery code');
    }

    public function testAWrongCodeDoesNotSignIn(): void
    {
        $this->assertFalse($this->logIn('visitor-with@example.com'));
        $this->assertSame(200, $this->get('Security/login/default/mfa/verify/backup-codes')->getStatusCode());
        $response = $this->post(
            'Security/login/default/mfa/verify/backup-codes',
            [],
            ['Content-Type' => 'application/json'],
            null,
            json_encode(['code' => 'not-a-code'])
        );
        $this->assertNotSame(200, $response->getStatusCode());
        $this->assertEmpty($this->session()->get('loggedInAs'));
    }

    public function testAMemberWithoutCmsAccessOrAMethodSignsInWithThePassword(): void
    {
        $this->assertTrue($this->logIn('visitor-without@example.com'));
    }

    public function testATrustedBrowserStillSkipsTheMfaStep(): void
    {
        Config::modify()->set(TrustedDevice::class, 'enabled', true);
        $visitor = $this->member('visitorWithMethod');
        $this->assertFalse($this->logIn('visitor-with@example.com', true), 'the first login asks');
        $this->verify('totp', $this->totpCode());
        $this->assertSame(1, $visitor->MFATrustedDevices()->count(), 'control: the browser is trusted');

        $this->assertTrue($this->logIn('visitor-with@example.com'), 'the next login from this browser skips it');
        $this->assertEquals($visitor->ID, $this->session()->get('loggedInAs'));
    }

    // --- MFA for every member: the opt-in (README "MFA for every member", mic 2026-12-15)
    // A site switches it on with upstream's own setting, requires_admin_access: false. The bundle adds no
    // flag of its own; these pin down what the opt-in does with the bundle installed.

    public function testOptedInAMemberWithoutCmsAccessOrAMethodGetsTheSetupPrompt(): void
    {
        $this->optInEveryMember();
        $visitor = $this->member('visitorWithoutMethod');
        $this->assertTrue($this->enforcement()->shouldRedirectToMFA($visitor), 'the setup prompt');
        $this->assertTrue($this->enforcement()->canSkipMFA($visitor), 'with "Setup later" while MFA is optional');

        $this->assertFalse($this->logIn('visitor-without@example.com'), 'the password alone does not sign in');
        $this->assertStringContainsString('Security/login/default/mfa', (string) $this->mainSession->lastUrl());
    }

    public function testOptedInSetupLaterSignsInAndIsNotAskedAgainWhileMfaIsOptional(): void
    {
        $this->optInEveryMember();
        $this->assertFalse($this->logIn('visitor-without@example.com'));
        $this->get('Security/login/default/mfa/skip');
        $visitor = $this->member('visitorWithoutMethod');
        $this->assertEquals($visitor->ID, $this->session()->get('loggedInAs'), '"Setup later" signs in');
        $this->assertTrue((bool) $visitor->HasSkippedMFARegistration);

        $this->assertTrue($this->logIn('visitor-without@example.com'), 'not asked again: MFA is not required');
    }

    public function testOptedInTheGracePeriodAsksAtEveryLoginAndAllowsSetupLater(): void
    {
        $this->optInEveryMember();
        $this->setMfaRequired(true, '+30 days');
        $visitor = $this->member('visitorWithoutMethod');
        $visitor->HasSkippedMFARegistration = true;
        $visitor->write();
        $this->assertTrue($this->enforcement()->shouldRedirectToMFA($visitor), 'asked again, skipped before or not');
        $this->assertTrue($this->enforcement()->canSkipMFA($visitor));
    }

    public function testOptedInWithMfaRequiredSetupCannotBeSkipped(): void
    {
        $this->optInEveryMember();
        $visitor = $this->member('visitorWithoutMethod');
        foreach ([null, '-1 day'] as $grace) {
            $this->setMfaRequired(true, $grace);
            $label = $grace ? 'grace period over' : 'no grace period';
            $this->assertTrue($this->enforcement()->shouldRedirectToMFA($visitor), $label);
            $this->assertFalse($this->enforcement()->canSkipMFA($visitor), $label);
        }
        $this->assertFalse($this->logIn('visitor-without@example.com'));
        $this->get('Security/login/default/mfa/skip');
        $this->assertEmpty($this->session()->get('loggedInAs'), '"Setup later" refused');
    }

    public function testOptedInAMemberWithAMethodStillGetsTheMfaStep(): void
    {
        # The 1.12 rule, unchanged by the opt-in
        $this->optInEveryMember();
        $visitor = $this->member('visitorWithMethod');
        $this->assertFalse($this->enforcement()->canSkipMFA($visitor));
        $this->assertFalse($this->logIn('visitor-with@example.com'));
        $this->verify('totp', $this->totpCode());
        $this->assertEquals($visitor->ID, $this->session()->get('loggedInAs'));
    }

    public function testOptedInAPasskeyAloneSignsInOnlyAfterACompleteSetup(): void
    {
        /** @var \Restruct\MFABundle\Service\EnforcementManager $enforcement */
        $enforcement = $this->enforcement();
        # Not opted in: MFA does not apply to a member without CMS access, a passkey may be the whole login
        $this->assertTrue($enforcement->passkeySignInAllowed($this->member('visitorWithoutMethod')));

        $this->optInEveryMember();
        $this->assertFalse($enforcement->passkeySignInAllowed($this->member('visitorWithoutMethod')), 'setup not complete');
        $this->assertTrue($enforcement->passkeySignInAllowed($this->member('visitorWithMethod')), 'a method and recovery codes');
    }

    // --- the bundle's default since 1.14 (mic, 2026-12-15): MFA for every member

    /**
     * Not opted in by the test (no requires_admin_access set): the bundle's own default. A member without
     * CMS access and without a method gets the setup prompt, registers a passkey on upstream's MFA screen
     * (over HTTPS: upstream's WebAuthn Method::isAvailable() is Director::is_https()), saves the recovery
     * codes and is signed in.
     */
    public function testByDefaultAFrontEndMemberSetsUpAPasskeyOnTheMfaScreen(): void
    {
        $this->useBundleDefault();
        Director::config()->set('alternate_base_url', 'https://localhost/');
        $visitor = $this->member('visitorWithoutMethod');
        $this->assertTrue($this->enforcement()->shouldRedirectToMFA($visitor), 'the setup prompt');
        # The fixture member has no name, as a front-end sign-up with only an email: upstream's WebAuthn
        # registration names the user entity with getName(), null here (a TypeError before 1.14)
        $this->assertNull($visitor->getName(), 'control: no name');

        $this->assertFalse($this->logIn('visitor-without@example.com'), 'the password alone does not sign in');
        $this->assertStringContainsString('Security/login/default/mfa', (string) $this->mainSession->lastUrl());

        $start = $this->get('Security/login/default/mfa/register/web-authn');
        $this->assertSame(200, $start->getStatusCode(), $start->getBody());
        $options = json_decode(json_encode(json_decode((string) $start->getBody(), true)['keyData']), true);
        $authenticator = new SoftAuthenticator('localhost', 'https://localhost');
        $finish = $this->post(
            'Security/login/default/mfa/register/web-authn',
            [],
            ['Content-Type' => 'application/json'],
            null,
            json_encode(['credentials' => base64_encode(json_encode($authenticator->create($options)))])
        );
        $this->assertSame(201, $finish->getStatusCode(), $finish->getBody());
        $this->assertEmpty($this->session()->get('loggedInAs'), 'not yet: the recovery codes come first');

        $codes = $this->get('Security/login/default/mfa/register/backup-codes');
        $this->assertSame(200, $codes->getStatusCode(), $codes->getBody());
        $this->assertNotEmpty(json_decode((string) $codes->getBody(), true)['codes'] ?? null, 'recovery codes shown');
        $done = $this->post(
            'Security/login/default/mfa/register/backup-codes',
            [],
            ['Content-Type' => 'application/json'],
            null,
            json_encode([])
        );
        $this->assertSame(201, $done->getStatusCode(), $done->getBody());
        $this->assertEquals($visitor->ID, $this->session()->get('loggedInAs'), 'signed in after a complete setup');
        $this->assertSame(2, $this->member('visitorWithoutMethod')->RegisteredMFAMethods()->count(), 'passkey and recovery codes');
    }

    public function testByDefaultSetupLaterSignsInDuringTheGracePeriod(): void
    {
        $this->useBundleDefault();
        $this->setMfaRequired(true, '+30 days');
        $this->assertFalse($this->logIn('visitor-without@example.com'));
        $this->get('Security/login/default/mfa/skip');
        $this->assertEquals($this->member('visitorWithoutMethod')->ID, $this->session()->get('loggedInAs'), '"Setup later" signs in');
        # and asked again at the next login, as long as MFA is required
        $this->assertFalse($this->logIn('visitor-without@example.com'), 'asked again');
    }

    // --- helpers

    /** The bundle's YAML value, as a site without its own setting has it (false since 1.14) */
    private function useBundleDefault(): void
    {
        $this->assertFalse($this->bundleDefault, 'control: the bundle default');
        Config::modify()->set(EnforcementManager::class, 'requires_admin_access', $this->bundleDefault);
    }

    private function optInEveryMember(): void
    {
        Config::modify()->set(EnforcementManager::class, 'requires_admin_access', false);
    }

    private function enforcement(): EnforcementManager
    {
        # The Injector's, i.e. the bundle's replacement
        return Injector::inst()->get(EnforcementManager::class);
    }

    private function member(string $name): Member
    {
        return Member::get()->byID($this->idFromFixture(Member::class, $name));
    }

    /**
     * @param string|null $grace relative date of the grace period's end ('+30 days'), or null for none
     */
    private function setMfaRequired(bool $required, ?string $grace = null): void
    {
        $config = SiteConfig::current_site_config();
        $config->MFARequired = $required;
        $config->MFAGracePeriodExpires = $grace ? date('Y-m-d', strtotime($grace)) : null;
        $config->write();
    }

    /**
     * Posts the login form in a fresh session (same browser: the cookie stays).
     * Returns true when the member is logged in straight away, false when the MFA step is asked.
     */
    private function logIn(string $email, bool $trust = false): bool
    {
        $this->session()->clearAll();
        $this->logOut();
        $data = [
            'Email' => $email,
            'Password' => self::VISITOR_PASSWORD,
            'AuthenticationMethod' => MemberAuthenticator::class,
            'action_doLogin' => 1,
        ];
        if ($trust) {
            $data[TrustedDevice::formFieldName()] = 1;
        }
        $this->post('Security/login/default/LoginForm', $data);

        return (bool) $this->session()->get('loggedInAs');
    }

    /** the MFA app's own calls: start the check of a method, send the code */
    private function verify(string $urlSegment, string $code): void
    {
        $this->assertSame(200, $this->get('Security/login/default/mfa/verify/' . $urlSegment)->getStatusCode());
        $verify = $this->post(
            'Security/login/default/mfa/verify/' . $urlSegment,
            [],
            ['Content-Type' => 'application/json'],
            null,
            json_encode(['code' => $code])
        );
        $this->assertSame(200, $verify->getStatusCode(), $verify->getBody());
    }

    private function giveTotpSecret(Member $member): void
    {
        $method = $member->RegisteredMFAMethods()->find('MethodClassName', TOTPMethod::class);
        $secret = Injector::inst()->get(EncryptionAdapterInterface::class)->encrypt(self::TOTP_SECRET, self::MFA_KEY);
        $method->Data = json_encode(['secret' => $secret]);
        $method->write();
    }

    /**
     * Stores a set of recovery codes as upstream's BackupCode RegisterHandler does, and returns them plain.
     *
     * @return string[]
     */
    private function giveBackupCodes(Member $member): array
    {
        $codes = Injector::inst()->get(BackupCodeGeneratorInterface::class)->generate();
        $method = $member->RegisteredMFAMethods()->find('MethodClassName', BackupCodeMethod::class);
        $method->Data = json_encode(array_map(fn (BackupCode $code) => json_encode($code), $codes));
        $method->write();

        return array_map(fn (BackupCode $code) => $code->getCode(), $codes);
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
