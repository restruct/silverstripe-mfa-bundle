<?php

namespace Restruct\MFABundle\Tests;

use Restruct\MFABundle\Extensions\PasskeySecurityExtension;
use Restruct\MFABundle\Forms\PasskeyListField;
use Restruct\MFABundle\Model\TrustedDevice;
use Restruct\MFABundle\Passkey\PasskeyCredentials;
use Restruct\MFABundle\Passkey\PasskeyException;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use Restruct\MFABundle\Passkey\PasskeyService;
use Restruct\MFABundle\Service\BackupCodeIssuer;
use Restruct\MFABundle\Tests\Stub\SoftAuthenticator;
use SilverStripe\Admin\CMSProfileController;
use SilverStripe\Control\Director;
use SilverStripe\Control\Session;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\MFA\BackupCode\Method as BackupCodeMethod;
use SilverStripe\MFA\Model\RegisteredMethod;
use SilverStripe\MFA\Service\BackupCodeGenerator;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\MFA\State\BackupCode;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Group;
use SilverStripe\Security\LoginAttempt;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;
use SilverStripe\Security\SudoMode\SudoModeServiceInterface;
use SilverStripe\SiteConfig\SiteConfig;

/**
 * The passkey endpoints over HTTP: sign in, the login rules that still apply, managing passkeys
 * (only in sudo mode or just after a password login), and the 404 when passkey login is off.
 */
class PasskeyEndpointTest extends FunctionalTest
{
    protected $usesDatabase = true;

    protected function setUp(): void
    {
        parent::setUp();
        if (!PasskeyLogin::hasSafeWebAuthnLib()) {
            $this->markTestSkipped('Passkey login needs webauthn-lib ' . PasskeyLogin::MIN_WEBAUTHN_LIB . ' or newer');
        }
        Director::config()->set('alternate_base_url', 'http://localhost/');
    }

    public function testSignInWithAPasskey()
    {
        [$member, $authenticator] = $this->memberWithPasskey('endpoint@example.test', true);

        $options = $this->postJson('Security/passkeyloginoptions');
        $this->assertSame('required', $options['userVerification']);
        $this->assertSame([], $options['allowCredentials'] ?? [], 'no username: any passkey of this site');

        $result = $this->postJson('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
            'BackURL' => '/admin/pages',
        ]);
        $this->assertSame('/admin/pages', $result['redirect']);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'), 'signed in');
    }

    public function testPasskeyLoginIsRecordedAsALoginAttempt()
    {
        # As a password login records one (MemberAuthenticator::recordLoginAttempt()): the attempts log
        # shows passkey sign-ins too, and a success ends a run of failed password attempts for the
        # lockout count (Member::isLockedOut() reads the last attempts by email)
        Member::config()->set('lock_out_after_incorrect_logins', 3);
        [$member, $authenticator] = $this->memberWithPasskey('attempts@example.test', true);

        $options = $this->postJson('Security/passkeyloginoptions');
        $this->postJson('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
        ]);
        $attempts = LoginAttempt::get()->filter(['MemberID' => $member->ID, 'Status' => 'Success']);
        $this->assertSame(1, $attempts->count());
        # Stored hashed; found by email as Member::isLockedOut() finds it
        $this->assertSame(1, LoginAttempt::getByEmail('attempts@example.test')->filter('Status', 'Success')->count());
    }

    public function testUnverifiedPasskeyLoginIsRefusedWithAHint()
    {
        [$member, $authenticator] = $this->memberWithPasskey('unverified@example.test');
        $options = $this->postJson('Security/passkeyloginoptions');
        $response = $this->post('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID, SoftAuthenticator::FLAG_UP)),
        ]);
        $this->assertSame(400, $response->getStatusCode());
        $this->assertStringContainsString('did not confirm it is you', json_decode((string) $response->getBody(), true)['error']);
        $this->assertEmpty($this->session()->get('loggedInAs'), 'not signed in');
        # As every refused passkey login: no LoginAttempt (it never counts towards a lockout)
        $this->assertSame(0, LoginAttempt::get()->filter('MemberID', $member->ID)->count());
    }

    public function testOffSiteBackURLIsIgnored()
    {
        [$member, $authenticator] = $this->memberWithPasskey('backurl@example.test', true);
        $options = $this->postJson('Security/passkeyloginoptions');
        $result = $this->postJson('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
            'BackURL' => 'https://evil.example/',
        ]);
        $this->assertStringNotContainsString('evil.example', $result['redirect']);
    }

    public function testLockedOutMemberCannotSignIn()
    {
        [$member, $authenticator] = $this->memberWithPasskey('locked@example.test');
        $member->LockedOutUntil = DBDatetime::create()->setValue(DBDatetime::now()->getTimestamp() + 3600)->getValue();
        $member->write();

        $options = $this->postJson('Security/passkeyloginoptions');
        $response = $this->post('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
        ]);
        $this->assertSame(400, $response->getStatusCode());
        $this->assertEmpty($this->session()->get('loggedInAs'));
    }

    // --- WebAuthn Signal API (README "Passkeys the site no longer knows")

    /**
     * A passkey this site does not know (never registered, removed, or its member deleted) gets the same
     * status and message as every other failure, plus unknownCredential, so the page can tell the browser
     * (PublicKeyCredential.signalUnknownCredential()). It says nothing beyond the credential the caller sent:
     * an unknown member gets it as well, so it cannot be used to find members by user handle.
     */
    public function testAnUnknownPasskeyGetsTheUniformMessageAndAHint()
    {
        [$member, $authenticator] = $this->memberWithPasskey('signal-known@example.test', true);
        $uniform = PasskeyException::loginFailed()->getMessage();

        # Unknown credential for an existing member
        $stranger = new SoftAuthenticator();
        $body = $this->failedPasskeyLogin($stranger, (string) $member->ID);
        $this->assertSame($uniform, $body['error']);
        $this->assertTrue($body['unknownCredential'] ?? false, 'unknown credential');

        # Unknown member (no such ID): the same answer
        $body = $this->failedPasskeyLogin($stranger, '987654');
        $this->assertSame(['error' => $uniform, 'unknownCredential' => true], $body, 'unknown member: the same');

        # A known passkey whose signature fails: the uniform message, no hint
        $impostor = new SoftAuthenticator();
        $impostor->credentialId = $authenticator->credentialId;
        $body = $this->failedPasskeyLogin($impostor, (string) $member->ID);
        $this->assertSame(['error' => $uniform], $body, 'a known credential: no hint');

        # Switched off: no hint
        PasskeyLogin::config()->set('signal_credentials', false);
        $body = $this->failedPasskeyLogin($stranger, (string) $member->ID);
        $this->assertSame(['error' => $uniform], $body, 'signal_credentials: false');
        $this->assertEmpty($this->session()->get('loggedInAs'));
    }

    /**
     * After a passkey login the member is authenticated: the answer carries their accepted credential IDs
     * and user details for signalAllAcceptedCredentials() and signalCurrentUserDetails().
     */
    public function testASignedInMemberGetsTheirAcceptedPasskeys()
    {
        [$member, $authenticator] = $this->memberWithPasskey('signal-login@example.test', true);
        $second = new SoftAuthenticator();
        $session = new Session([]);
        $service = PasskeyService::singleton();
        $service->register($member, $second->create($service->registrationOptions($member, $session)), $session);

        $options = $this->postJson('Security/passkeyloginoptions');
        $result = $this->postJson('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
        ]);
        $signal = $result['signal'] ?? null;
        $this->assertIsArray($signal);
        $this->assertSame('localhost', $signal['rpId']);
        $this->assertSame(SoftAuthenticator::b64url((string) $member->ID), $signal['userId']);
        $expected = [SoftAuthenticator::b64url($authenticator->credentialId), SoftAuthenticator::b64url($second->credentialId)];
        sort($expected);
        $actual = $signal['allAcceptedCredentialIds'];
        sort($actual);
        $this->assertSame($expected, $actual);
        $this->assertSame('Test', $signal['name']);
        $this->assertSame('Test', $signal['displayName']);

        # Removed in the profile: the answer lists only what is left
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());
        $ref = base64_encode($second->credentialId);
        $removed = $this->postJson('Security/passkeyremove', ['Ref' => $ref]);
        $this->assertSame([SoftAuthenticator::b64url($authenticator->credentialId)], $removed['signal']['allAcceptedCredentialIds']);

        PasskeyLogin::config()->set('signal_credentials', false);
        $this->assertArrayNotHasKey('signal', $this->postJson('Security/passkeyupdate', ['Ref' => base64_encode($authenticator->credentialId), 'Name' => 'Mine']));
    }

    /**
     * The profile's passkey list carries the same details for the page to signal on load (an administrator
     * may have deleted the member's passkeys, or an MFA reset replaced them); a member without a name is
     * named by their email, as at registration.
     */
    public function testTheProfileListCarriesTheSignalDetails()
    {
        [$member, $authenticator] = $this->memberWithPasskey('signal-profile@example.test', true);
        $member->FirstName = null;
        $member->write();
        $this->logInAs($member);
        $field = PasskeyListField::create('Passkeys', 'Passkeys', $member);
        $signal = json_decode((string) $field->SignalDetails(), true);
        $this->assertSame([SoftAuthenticator::b64url($authenticator->credentialId)], $signal['allAcceptedCredentialIds']);
        $this->assertSame('signal-profile@example.test', $signal['name']);
        $this->assertStringContainsString('data-signal=', (string) $field->Field());

        PasskeyLogin::config()->set('signal_credentials', false);
        $this->assertNull($field->SignalDetails());
    }

    public function testIncompleteMfaRegistrationGoesThroughThePasswordLogin()
    {
        # MFA required, and the member has only the passkey (no backup codes yet): the passkey alone
        # must not let them skip finishing the MFA setup
        $config = SiteConfig::current_site_config();
        $config->MFARequired = true;
        $config->write();
        [$member, $authenticator] = $this->memberWithPasskey('incomplete@example.test');
        # A CMS user: with EnforcementManager.requires_admin_access (mfa's default) only they must use MFA
        $group = Group::create(['Title' => 'Editors', 'Code' => 'passkey-editors']);
        $group->write();
        Permission::grant($group->ID, 'CMS_ACCESS_LeftAndMain');
        $group->Members()->add($member);

        $options = $this->postJson('Security/passkeyloginoptions');
        $response = $this->post('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
        ]);
        $this->assertSame(400, $response->getStatusCode());
        $this->assertStringContainsString('email and password', (string) $response->getBody());
        $this->assertEmpty($this->session()->get('loggedInAs'));
    }

    /**
     * Since 1.14 (mic, 2026-12-15) MFA applies to every member: a member without CMS access whose only
     * method is a passkey without recovery codes (added on 1.11) finishes the setup through the password
     * login first, as a CMS member does. With upstream's requires_admin_access: true set back, the
     * passkey alone signs them in, as up to 1.13.
     */
    public function testWithoutCmsAccessAnIncompleteSetupGoesThroughThePasswordLogin()
    {
        [$member, $authenticator] = $this->memberWithPasskey('incomplete-frontend@example.test');
        $options = $this->postJson('Security/passkeyloginoptions');
        $response = $this->post('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
        ]);
        $this->assertSame(400, $response->getStatusCode());
        $this->assertStringContainsString('email and password', (string) $response->getBody());
        $this->assertEmpty($this->session()->get('loggedInAs'));

        Config::modify()->set(EnforcementManager::class, 'requires_admin_access', true);
        $options = $this->postJson('Security/passkeyloginoptions');
        $this->postJson('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
        ]);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'), 'reverted: signed in');
    }

    public function testManagingNeedsAFreshLoginOrSudoMode()
    {
        [$member] = $this->memberWithPasskey('manage@example.test');
        $this->logInAs($member);
        $ref = PasskeyCredentials::forMember($member)->describe()[0]['ref'];

        # Signed in long ago, no sudo mode: refused
        $response = $this->post('Security/passkeyupdate', ['Ref' => $ref, 'Name' => 'Laptop']);
        $this->assertSame(403, $response->getStatusCode());

        # Just after a password login: allowed
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());
        $result = $this->postJson('Security/passkeyupdate', ['Ref' => $ref, 'Name' => 'Laptop']);
        $this->assertSame('Laptop', $result['passkeys'][0]['name']);

        $result = $this->postJson('Security/passkeyremove', ['Ref' => $ref]);
        $this->assertSame([], $result['passkeys']);
    }

    /**
     * The offer page opened, "Set up a passkey" clicked after the fresh window ended (mic, 2026-12-15:
     * 14 minutes later): a JSON answer with its own code, so the page can say the page expired instead
     * of "Please try again", which a retry cannot fix.
     */
    public function testAnEndedFreshWindowAnswersJsonWithItsOwnCode()
    {
        $member = Member::create(['Email' => 'expired@example.test', 'FirstName' => 'Test']);
        $member->write();
        $this->logInAs($member);
        DBDatetime::set_mock_now('2026-12-15 12:00:00');
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());
        $this->assertSame(200, $this->post('Security/passkeyregisteroptions', [])->getStatusCode(), 'control: within the window');

        DBDatetime::set_mock_now('2026-12-15 12:14:00');
        $response = $this->post('Security/passkeyregisteroptions', []);
        $this->assertSame(403, $response->getStatusCode());
        $this->assertStringStartsWith('application/json', (string) $response->getHeader('Content-Type'));
        $body = json_decode((string) $response->getBody(), true);
        $this->assertSame(PasskeySecurityExtension::CODE_EXPIRED, $body['code'] ?? null);
        $this->assertNotEmpty($body['error'] ?? null);

        # The same answer for the other managing endpoints (the profile's list uses them in sudo mode)
        $response = $this->post('Security/passkeyregister', ['Credential' => '{}']);
        $this->assertSame(403, $response->getStatusCode());
        $this->assertSame(PasskeySecurityExtension::CODE_EXPIRED, json_decode((string) $response->getBody(), true)['code'] ?? null);
    }

    /**
     * The offer page knows when its window ends: seconds left (not a timestamp, so a wrong clock on the
     * member's device does not matter), for passkey.js to show the notice before a click.
     */
    public function testOfferPageCarriesTheSecondsLeftInTheFreshWindow()
    {
        $member = Member::create(['Email' => 'secondsleft@example.test', 'FirstName' => 'Test']);
        $member->write();
        $this->logInAs($member);
        DBDatetime::set_mock_now('2026-12-15 12:00:00');
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());

        DBDatetime::set_mock_now('2026-12-15 12:04:00');
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody();
        $this->assertStringContainsString('data-expires-in="' . (PasskeyLogin::freshLoginSeconds() - 240) . '"', $body);
        $this->assertStringContainsString('data-msg-expired="', $body);

        # Already ended: 0, the notice shows at once
        DBDatetime::set_mock_now('2026-12-15 12:30:00');
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody();
        $this->assertStringContainsString('data-expires-in="0"', $body);

        # In sudo mode the endpoints allow it beyond the window, and the page cannot know until when:
        # no client-side end, the server's answer still covers a click after sudo mode ended
        Injector::inst()->get(SudoModeServiceInterface::class)->activate($this->session());
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody();
        $this->assertStringContainsString('data-passkey-offer', $body, 'control: the offer');
        $this->assertStringNotContainsString('data-expires-in', $body);
    }

    public function testLastPasskeyIsNotReportedRemovedWhileMfaIsRequired()
    {
        # MFA required and the passkey is the member's only method: upstream refuses to remove it
        # (RegisteredMethodManager::canRemoveMethod()). The endpoint must say so, not answer an empty list
        # while the passkey stays stored and keeps signing in.
        $config = SiteConfig::current_site_config();
        $config->MFARequired = true;
        $config->write();
        [$member, $authenticator] = $this->memberWithPasskey('lastone@example.test');
        $this->logInAs($member);
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());
        $ref = PasskeyCredentials::forMember($member)->describe()[0]['ref'];

        $response = $this->post('Security/passkeyremove', ['Ref' => $ref]);
        $this->assertSame(400, $response->getStatusCode(), (string) $response->getBody());
        $this->assertNotEmpty(json_decode((string) $response->getBody(), true)['error'] ?? null);
        $this->assertCount(1, PasskeyCredentials::forMember($member)->describe(), 'still stored');
    }

    public function testAPasskeyLoginDoesNotInheritAnotherLoginsFreshWindow()
    {
        # Someone signed in with a password on this browser session (the fresh window that allows
        # changing passkeys without sudo mode), then someone signs in with a passkey without logging out
        # first. The window belonged to the password login, not to the passkey member.
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());
        [$member, $authenticator] = $this->memberWithPasskey('inherit@example.test', true);
        $options = $this->postJson('Security/passkeyloginoptions');
        $this->postJson('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
        ]);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'));

        $ref = PasskeyCredentials::forMember($member)->describe()[0]['ref'];
        $response = $this->post('Security/passkeyupdate', ['Ref' => $ref, 'Name' => 'Mine now']);
        $this->assertSame(403, $response->getStatusCode());
    }

    public function testUnsafeBackURLsAreIgnored()
    {
        [$member, $authenticator] = $this->memberWithPasskey('unsafe@example.test', true);
        foreach (['//evil.example/', '/\\evil.example/', 'javascript:alert(1)', 'https://evil.example/admin'] as $backURL) {
            $options = $this->postJson('Security/passkeyloginoptions');
            $result = $this->postJson('Security/passkeylogin', [
                'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
                'BackURL' => $backURL,
            ]);
            $this->assertStringNotContainsString('evil.example', $result['redirect'], $backURL);
            $this->assertStringNotContainsString('javascript', $result['redirect'], $backURL);
            $this->logOut();
        }
    }

    public function testAPasskeyLoginNeverTrustsTheDevice()
    {
        # mic, 2026-12-14: only a passed MFA check after a password can trust a browser
        TrustedDevice::config()->set('enabled', true);
        [$member, $authenticator] = $this->memberWithPasskey('trust@example.test', true);
        $options = $this->postJson('Security/passkeyloginoptions');
        $this->postJson('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, (string) $member->ID)),
            TrustedDevice::formFieldName() => '1',
        ]);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'));
        $this->assertSame(0, TrustedDevice::get()->filter('MemberID', $member->ID)->count());
    }

    public function testCmsReLoginFormStaysPasswordOnly()
    {
        # mic, 2026-12-14: the CMS "session expired" modal (CMSSecurity) gets no passkey button
        # The modal opens CMSSecurity with the expired member's temp ID (CMSSecurity::getTargetMember())
        $member = Member::create(['Email' => 'relogin@example.test', 'FirstName' => 'Re']);
        $member->regenerateTempID();
        $member->write();
        $body = (string) $this->get('CMSSecurity/login?tempid=' . urlencode((string) $member->TempIDHash))->getBody();
        $this->assertStringContainsString('Password', $body, 'control: the CMS login form rendered');
        $this->assertStringNotContainsString('data-passkey-login', $body);
    }

    public function testTheFirstPasskeyFromTheOfferComesWithRecoveryCodesShownOnce()
    {
        # mic, 2026-12-14: a member who gets their first method outside the MFA flow also gets recovery
        # codes, or losing that passkey would lock them out (the password reset asks for the MFA check)
        $member = Member::create(['Email' => 'firstpasskey@example.test', 'FirstName' => 'First']);
        $member->write();
        $this->logInAs($member);
        # The offer after a password login: allowed by the fresh login, not by sudo mode
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());

        $result = $this->registerPasskey(new SoftAuthenticator());
        $codes = $result['backupCodes'] ?? null;
        $this->assertIsArray($codes, 'the recovery codes come with the first passkey');
        $this->assertCount((int) Config::inst()->get(BackupCodeGenerator::class, 'backup_code_count'), $codes);
        $stored = $this->backupMethodOf($member);
        $this->assertNotNull($stored, 'registered as the backup method');
        foreach ($codes as $code) {
            $this->assertStringNotContainsString($code, (string) $stored->Data, 'stored hashed only');
        }
        $this->assertTrue($this->isBackupCodeOf($member, $codes[0]), 'a code shown is one of the member\'s');

        # Shown once: another passkey gets no new set, and the stored set stays as it was
        $data = $stored->Data;
        $result = $this->registerPasskey(new SoftAuthenticator());
        $this->assertCount(2, $result['passkeys'], 'control: the second passkey was added');
        $this->assertArrayNotHasKey('backupCodes', $result);
        $this->assertSame($data, $this->backupMethodOf($member)->Data);
    }

    public function testTheFirstPasskeyFromTheProfileComesWithRecoveryCodes()
    {
        $member = Member::create(['Email' => 'profilepasskey@example.test', 'FirstName' => 'Profile']);
        $member->write();
        $this->logInAs($member);
        # The CMS profile's list: allowed by sudo mode, long after the login
        Injector::inst()->get(SudoModeServiceInterface::class)->activate($this->session());

        $result = $this->registerPasskey(new SoftAuthenticator());
        $this->assertNotEmpty($result['backupCodes'] ?? null);
        $this->assertTrue($this->isBackupCodeOf($member, $result['backupCodes'][0]));
    }

    public function testAMemberWithRecoveryCodesGetsNoNewSet()
    {
        $member = Member::create(['Email' => 'hascodes@example.test', 'FirstName' => 'Has']);
        $member->write();
        foreach (['SilverStripe\\TOTP\\Method' => '{}', BackupCodeMethod::class => '["kept"]'] as $class => $data) {
            $method = RegisteredMethod::create(['MethodClassName' => $class, 'Data' => $data]);
            $method->write();
            $member->RegisteredMFAMethods()->add($method);
        }
        $this->logInAs($member);
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());

        $result = $this->registerPasskey(new SoftAuthenticator());
        $this->assertCount(1, $result['passkeys'], 'control: the passkey was added');
        $this->assertArrayNotHasKey('backupCodes', $result);
        $this->assertSame('["kept"]', $this->backupMethodOf($member)->Data);
    }

    public function testAPasskeyWithoutRecoveryCodesGetsThemWithTheNextOne()
    {
        # A member who added a passkey on 1.11, before passkeys came with recovery codes
        [$member] = $this->memberWithPasskey('legacy@example.test');
        $this->assertNull($this->backupMethodOf($member), 'control: no recovery codes yet');
        $this->logInAs($member);
        $this->session()->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());

        $result = $this->registerPasskey(new SoftAuthenticator());
        $this->assertNotEmpty($result['backupCodes'] ?? null);
        $this->assertTrue($this->isBackupCodeOf($member, $result['backupCodes'][0]));
    }

    public function testAPasskeyFinishesTheMfaStepOfAMemberWithoutCmsAccess()
    {
        # mic, 2026-12-14: the MFA step after a password login, confirmed with the passkey through
        # upstream's own WebAuthn verification. Upstream offers that method only over HTTPS
        # (WebAuthn Method::isAvailable()), so this runs on an https base URL; the browser specs run on
        # plain-HTTP localhost, where the MFA screen shows it as unavailable.
        Director::config()->set('alternate_base_url', 'https://localhost/');
        [$member, $authenticator] = $this->memberWithPasswordAndPasskey('mfastep@example.test');
        $this->assertNotEmpty(BackupCodeIssuer::singleton()->issueIfMissing($member), 'control: recovery codes, as from the offer');

        $this->assertFalse($this->passwordLogin('mfastep@example.test'), 'the password alone does not sign in');
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'), 'signed in with the passkey');
    }

    /**
     * A member with neither first name nor surname (a front-end sign-up that asks for an email only):
     * upstream's WebAuthn handlers name the user entity with Member::getName(), which is null for them,
     * and webauthn-lib's PublicKeyCredentialUserEntity::create() refuses a null name with a TypeError (a
     * 500 on the MFA screen). Since 1.14 every member meets that screen.
     */
    public function testAPasskeyFinishesTheMfaStepOfAMemberWithoutAName()
    {
        Director::config()->set('alternate_base_url', 'https://localhost/');
        [$member, $authenticator] = $this->memberWithPasswordAndPasskey('nameless@example.test', '');
        $this->assertNull($member->getName(), 'control: no name');
        $this->assertNotEmpty(BackupCodeIssuer::singleton()->issueIfMissing($member), 'control: recovery codes');

        $this->assertFalse($this->passwordLogin('nameless@example.test'));
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'), 'signed in with the passkey');
    }

    public function testAPasskeyWithoutRecoveryCodesGetsThemInTheMfaStep()
    {
        # A member who added a passkey on 1.11 (no recovery codes): the passkey passes the MFA step, and
        # the login completes only once the recovery codes are registered, as upstream's login app does
        # after a verification when the setup is incomplete
        Director::config()->set('alternate_base_url', 'https://localhost/');
        [$member, $authenticator] = $this->memberWithPasswordAndPasskey('mfalegacy@example.test');

        $this->assertFalse($this->passwordLogin('mfalegacy@example.test'));
        $this->verifyWithPasskey($member, $authenticator);
        $this->assertEmpty($this->session()->get('loggedInAs'), 'not yet: no recovery codes');

        $start = $this->get('Security/login/default/mfa/register/backup-codes');
        $this->assertSame(200, $start->getStatusCode(), (string) $start->getBody());
        $this->assertCount(15, json_decode((string) $start->getBody(), true)['codes'] ?? []);
        $finish = $this->post('Security/login/default/mfa/register/backup-codes', [], ['Content-Type' => 'application/json'], null, '{}');
        $this->assertSame(201, $finish->getStatusCode(), (string) $finish->getBody());
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'));
    }

    public function testAnonymousCannotManage()
    {
        $response = $this->post('Security/passkeyregisteroptions', []);
        $this->assertSame(403, $response->getStatusCode());
    }

    public function testOfferPageCarriesTheSetupButtonAndScript()
    {
        $member = Member::create(['Email' => 'offerpage@example.test', 'FirstName' => 'Test']);
        $member->write();
        $this->logInAs($member);
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/admin'))->getBody();
        $this->assertStringContainsString('data-passkey-offer', $body);
        $this->assertStringContainsString('data-passkey-register-button', $body);
        $this->assertStringContainsString('client/dist/js/passkey.js', $body);
    }

    /**
     * The offer's layout as approved by mic on 2026-12-15 (v4), top to bottom: "Set up a passkey", the
     * error line, the help line, the A/B line, "Not now", "How it works" with two lines, "Manage your
     * settings". No heading above the button: the page title stays for the browser tab, and the offer's
     * stylesheet hides login-forms' page header that would show it.
     */
    public function testOfferLayoutInTheApprovedOrder()
    {
        $member = Member::create(['Email' => 'offerorder@example.test', 'FirstName' => 'Test']);
        $member->write();
        $this->logInAs($member);
        $body = $this->apostrophes((string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody());
        $form = substr($body, (int) strpos($body, '<form'));
        $order = [
            'data-passkey-register-button',
            'data-passkey-message',
            'Next time, sign in with your fingerprint, face or device PIN. It&#039;s faster and safer than a password and a code.',
            // 'You can still use your password, but you&#039;ll also need your passkey.',
            # Variant A changed on purpose in 1.16.0 (mic's decision 17 of 2026-12-17)
            'If you sign in with your password, you&#039;ll also need your passkey.',
            'passkey-offer__later',
            'How it works',
            'Your device checks your fingerprint, face or PIN. This site never receives or stores any of them.',
            'Your device saves the passkey for this site. A fake sign-in page can&#039;t use it.',
            'Manage your settings',
        ];
        $last = -1;
        foreach ($order as $needle) {
            $position = strpos($form, $needle);
            $this->assertNotFalse($position, 'present: ' . $needle);
            $this->assertGreaterThan($last, $position, 'in order: ' . $needle);
            $last = $position;
        }
        # "Not now" submits the form to the snooze action; the error line's text is the approved one
        $this->assertMatchesRegularExpression('#<button type="submit" name="action_passkeyoffersnooze"[^>]*>\s*Not now\s*</button>#', $form);
        $this->assertStringContainsString('data-msg-failed="We couldn&#039;t set up your passkey. Try again or choose &quot;Not now&quot;."', $form);
        # No heading above the button: the page header is hidden on this page only
        $this->assertStringContainsString('client/dist/css/passkey-offer.css', $body);
        $this->logOut();
        $this->assertStringNotContainsString('passkey-offer.css', (string) $this->get('Security/login')->getBody());
    }

    /**
     * "Manage your settings" on the signed-in login screen too ("You're logged in as ..."), where the
     * profile is open to the member (mic, 2026-12-15); not for a visitor, nor where a site closed it.
     */
    public function testTheSignedInLoginScreenLinksToTheProfile()
    {
        $this->assertStringNotContainsString('Manage your settings', (string) $this->get('Security/login')->getBody(), 'not for a visitor');
        $member = Member::create(['Email' => 'loginlink@example.test', 'FirstName' => 'Linked']);
        $member->write();
        $this->logInAs($member);
        $body = (string) $this->get('Security/login')->getBody();
        $this->assertStringContainsString('logged in as Linked', $body, 'control: the signed-in screen');
        $this->assertMatchesRegularExpression('#<a [^>]*href="/?admin/myprofile"[^>]*>\s*Manage your settings\s*</a>#', $body);

        Config::modify()->set(CMSProfileController::class, 'required_permission_codes', 'CMS_ACCESS');
        $this->assertStringNotContainsString('Manage your settings', (string) $this->get('Security/login')->getBody());
    }

    public function testOfferPageLinksToThePasskeysInTheProfile()
    {
        # "Manage your settings": the member's own CMS profile, open to every member (mic, 2026-12-15;
        # "Manage your passkeys" until the approved offer copy v4 of the same day)
        $member = Member::create(['Email' => 'offerlink@example.test', 'FirstName' => 'Test']);
        $member->write();
        $this->logInAs($member);
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody();
        $this->assertMatchesRegularExpression('#<a [^>]*href="/?admin/myprofile"[^>]*>\s*Manage your settings\s*</a>#', $body);
    }

    /**
     * The offer's text (mic, 2026-12-15; approved copy v4 of the same day): the A/B line says what the
     * password login does once the passkey exists. Variant A for a member without a second factor yet (the password login will ask
     * for the passkey, recovery codes come with it), B for a member who already has one.
     */
    public function testOfferTextForAMemberWithoutASecondFactor()
    {
        $member = Member::create(['Email' => 'offer-a@example.test', 'FirstName' => 'Test']);
        $member->write();
        $this->logInAs($member);
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody();
        $this->assertStringContainsString('It&#039;s faster and safer than a password and a code.', $this->apostrophes($body));
        // $this->assertStringContainsString('You can still use your password, but you&#039;ll also need your passkey. You&#039;ll get recovery codes in case you lose your device.', $this->apostrophes($body));
        # Variant A changed on purpose in 1.16.0 (mic's decision 17 of 2026-12-17)
        $this->assertStringContainsString('If you sign in with your password, you&#039;ll also need your passkey. You&#039;ll get recovery codes in case you lose your device.', $this->apostrophes($body));
        $this->assertStringNotContainsString('your usual second step', $body);
    }

    public function testOfferTextForAMemberWithASecondFactor()
    {
        $member = Member::create(['Email' => 'offer-b@example.test', 'FirstName' => 'Test']);
        $member->write();
        RegisteredMethod::create([
            'MethodClassName' => 'SilverStripe\\TOTP\\Method',
            'Data' => '{}',
            'MemberID' => $member->ID,
        ])->write();
        $this->logInAs($member);
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody();
        $this->assertStringContainsString('It&#039;s faster and safer than a password and a code.', $this->apostrophes($body));
        $this->assertStringContainsString('You can still sign in with your password and your usual second step.', $body);
        $this->assertStringNotContainsString('also need your passkey', $body);
    }

    public function testOfferTextCountsRecoveryCodesAloneAsNoSecondFactor()
    {
        # Recovery codes are the fallback of a second factor, not one to sign in with day to day
        $member = Member::create(['Email' => 'offer-codes@example.test', 'FirstName' => 'Test']);
        $member->write();
        RegisteredMethod::create([
            'MethodClassName' => BackupCodeMethod::class,
            'Data' => '[]',
            'MemberID' => $member->ID,
        ])->write();
        $this->logInAs($member);
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody();
        $this->assertStringContainsString('also need your passkey', $body);
        $this->assertStringNotContainsString('your usual second step', $body);
    }

    public function testOfferPageHasNoProfileLinkWhereTheProfileIsClosed()
    {
        # A site that closed the profile again (README): no link to a page that answers 403
        Config::modify()->set(CMSProfileController::class, 'required_permission_codes', 'CMS_ACCESS');
        $member = Member::create(['Email' => 'offernolink@example.test', 'FirstName' => 'Test']);
        $member->write();
        $this->logInAs($member);
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody();
        $this->assertStringContainsString('data-passkey-offer', $body, 'control: the offer itself is there');
        $this->assertStringNotContainsString('admin/myprofile', $body);
    }

    public function testOfferPageCarriesAnEmptyRecoveryCodesPanel()
    {
        # The codes exist in plain text only in the passkeyregister answer; the page has the empty panel
        # passkey.js fills, never the codes themselves
        $member = Member::create(['Email' => 'offercodes@example.test', 'FirstName' => 'Test']);
        $member->write();
        $this->logInAs($member);
        $body = (string) $this->get('Security/passkeyoffer?BackURL=' . urlencode('/'))->getBody();
        $this->assertStringContainsString('data-passkey-codes ', $body);
        $this->assertStringContainsString('Save your recovery codes', $body);
        $this->assertMatchesRegularExpression('#<ul class="passkey-codes__list" data-passkey-codes-list>\s*</ul>#', $body);
    }

    public function testLoginPageForASignedInMember()
    {
        $member = Member::create(['Email' => 'signedin@example.test', 'FirstName' => 'Signed']);
        $member->write();
        $this->logInAs($member);
        $response = $this->get('Security/login');
        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString("logged in as Signed", (string) $response->getBody());
        $this->assertStringNotContainsString('data-passkey-login', (string) $response->getBody());
    }

    public function testEverythingIs404WhenSwitchedOff()
    {
        PasskeyLogin::config()->set('enabled', false);
        foreach (['passkeyloginoptions', 'passkeylogin', 'passkeyregisteroptions', 'passkeyoffer'] as $action) {
            $response = $action === 'passkeyoffer' ? $this->get('Security/' . $action) : $this->post('Security/' . $action, []);
            $this->assertSame(404, $response->getStatusCode(), $action);
        }
    }

    public function testLoginPageShowsTheButtonOnlyWhenAvailable()
    {
        $this->assertStringContainsString('data-passkey-login', (string) $this->get('Security/login')->getBody());
        $this->assertStringContainsString('autocomplete="username webauthn"', (string) $this->get('Security/login')->getBody());
        # With a BackURL (as /admin sends): it is carried into the passkey login
        $body = (string) $this->get('Security/login?BackURL=' . urlencode('/admin/pages'))->getBody();
        $this->assertStringContainsString('data-back-url="/admin/pages"', $body);

        PasskeyLogin::config()->set('enabled', false);
        $this->assertStringNotContainsString('data-passkey-login', (string) $this->get('Security/login')->getBody());
    }

    /**
     * @return array{0: Member, 1: SoftAuthenticator}
     */
    private function memberWithPasskey(string $email, bool $withRecoveryCodes = false): array
    {
        $member = Member::create(['Email' => $email, 'FirstName' => 'Test']);
        $member->write();
        $authenticator = new SoftAuthenticator();
        $session = new Session([]);
        $service = PasskeyService::singleton();
        $service->register($member, $authenticator->create($service->registrationOptions($member, $session)), $session);
        # A complete MFA setup, as the offer and the profile leave it since 1.12 (the first passkey comes
        # with recovery codes). Since 1.14 MFA applies to every member (requires_admin_access: false, mic
        # 2026-12-15), so a passkey alone signs in only after a complete setup
        if ($withRecoveryCodes) {
            $this->assertNotEmpty(BackupCodeIssuer::singleton()->issueIfMissing($member), 'control: recovery codes');
        }
        return [$member, $authenticator];
    }

    /**
     * A member without CMS access, with a password and one passkey (registered on the current base URL)
     *
     * @return array{0: Member, 1: SoftAuthenticator}
     */
    private function memberWithPasswordAndPasskey(string $email, string $firstName = 'Test'): array
    {
        $member = Member::create(['Email' => $email, 'FirstName' => $firstName ?: null, 'Password' => 'Passkey-Member-Passw0rd']);
        $member->write();
        $authenticator = new SoftAuthenticator('localhost', rtrim(Director::absoluteBaseURL(), '/'));
        $session = new Session([]);
        $service = PasskeyService::singleton();
        $service->register($member, $authenticator->create($service->registrationOptions($member, $session)), $session);
        return [$member, $authenticator];
    }

    /** The login form, as the browser posts it; true when signed in straight away */
    private function passwordLogin(string $email): bool
    {
        $this->post('Security/login/default/LoginForm', [
            'Email' => $email,
            'Password' => 'Passkey-Member-Passw0rd',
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
     * Add a passkey for the signed-in member through the endpoints, as the offer and the profile do.
     */
    private function registerPasskey(SoftAuthenticator $authenticator): array
    {
        $options = $this->postJson('Security/passkeyregisteroptions');
        return $this->postJson('Security/passkeyregister', [
            'Credential' => json_encode($authenticator->create($options)),
        ]);
    }

    private function backupMethodOf(Member $member): ?RegisteredMethod
    {
        return RegisteredMethod::get()->filter([
            'MemberID' => $member->ID,
            'MethodClassName' => BackupCodeMethod::class,
        ])->first();
    }

    /**
     * Whether a plain code matches one of the member's stored recovery codes, checked as upstream's
     * BackupCode VerifyHandler checks it (without using it up).
     */
    private function isBackupCodeOf(Member $member, string $code): bool
    {
        $stored = $this->backupMethodOf($member);
        foreach (json_decode((string) $stored?->Data, true) ?: [] as $candidate) {
            $data = json_decode((string) $candidate, true) ?: [];
            if (BackupCode::create($code, $data['hash'] ?? '', $data['algorithm'] ?? '', $data['salt'] ?? '')->isValid()) {
                return true;
            }
        }
        return false;
    }

    private function failedPasskeyLogin(SoftAuthenticator $authenticator, string $userHandle): array
    {
        $options = $this->postJson('Security/passkeyloginoptions');
        $response = $this->post('Security/passkeylogin', [
            'Credential' => json_encode($authenticator->get($options, $userHandle)),
        ]);
        $this->assertSame(400, $response->getStatusCode(), (string) $response->getBody());
        return json_decode((string) $response->getBody(), true);
    }

    /**
     * The page with every escaped apostrophe in one form: the template engine writes &#039; on SS5 and
     * &#39; on SS6 (htmlspecialchars() vs its own escaping), the lang files a plain one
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
