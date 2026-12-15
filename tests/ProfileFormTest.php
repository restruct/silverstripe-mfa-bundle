<?php

namespace Restruct\MFABundle\Tests;

use Restruct\MFABundle\Extensions\ProfileFormExtension;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\Security\Member;
use SilverStripe\Security\SudoMode\SudoModeServiceInterface;

/**
 * The member's own profile form (admin/myprofile), mic 2026-12-15:
 *
 * - ProfileFormExtension.redact_profile_fields (default ['FailedLoginCount']) removes Member fields from
 *   the member's OWN profile only; an administrator editing that member in Security still has them, and
 *   an empty list leaves the form as upstream builds it.
 * - Before sudo mode the form is read-only, and upstream's MFA settings field (MFASettings) then renders
 *   only its raw value (the member ID) as text: it is left out until sudo mode is active.
 *
 * Compatibility note: runs under PHPUnit 9 (Silverstripe 5) and PHPUnit 11 (Silverstripe 6).
 */
class ProfileFormTest extends FunctionalTest
{
    protected static $fixture_file = 'ProfileFormTest.yml';

    protected function setUp(): void
    {
        parent::setUp();
        # Upstream shows FailedLoginCount only while lockout is on
        Config::modify()->set(Member::class, 'lock_out_after_incorrect_logins', 5);
    }

    public function testTheBundleRedactsTheFailedLoginCountByDefault(): void
    {
        $this->assertSame(['FailedLoginCount'], Config::inst()->get(ProfileFormExtension::class, 'redact_profile_fields'));
    }

    public function testRedactedFieldsAreGoneFromTheOwnProfile(): void
    {
        $this->logInAs($this->member('visitor'));
        $this->activateSudoMode();
        $body = $this->profile();
        $this->assertStringContainsString('Form_EditForm_Email_Holder', $body, 'control: the form is there');
        $this->assertStringNotContainsString('Form_EditForm_FailedLoginCount', $body);

        # A site adds its own
        Config::modify()->set(ProfileFormExtension::class, 'redact_profile_fields', ['FailedLoginCount', 'Email']);
        $this->assertStringNotContainsString('Form_EditForm_Email_Holder', $this->profile());
    }

    public function testAnEmptyListLeavesTheFormAsUpstreamBuildsIt(): void
    {
        Config::modify()->set(ProfileFormExtension::class, 'redact_profile_fields', []);
        $this->logInAs($this->member('visitor'));
        $this->activateSudoMode();
        $this->assertStringContainsString('Form_EditForm_FailedLoginCount_Holder', $this->profile());
    }

    public function testAnAdministratorEditingTheMemberStillHasTheFields(): void
    {
        $visitor = $this->member('visitor');
        $this->logInAs($this->member('admin'));
        $this->activateSudoMode();
        $body = (string) $this->get('admin/security/users/EditForm/field/users/item/' . $visitor->ID . '/edit')->getBody();
        $this->assertStringContainsString('visitor-form@example.com', $body, 'control: the member\'s record');
        $this->assertStringContainsString('FailedLoginCount', $body);
    }

    public function testTheMfaSettingsWaitForSudoMode(): void
    {
        $this->logInAs($this->member('visitor'));
        $body = $this->profile();
        $this->assertStringContainsString('Form_EditForm_Email_Holder', $body, 'control: the read-only form');
        $this->assertStringNotContainsString('Form_EditForm_MFASettings', $body, 'before sudo mode: left out');

        $this->activateSudoMode();
        $this->assertStringContainsString('Form_EditForm_MFASettings_Holder', $this->profile(), 'in sudo mode: shown');
    }

    private function profile(): string
    {
        $response = $this->get('admin/myprofile');
        $this->assertSame(200, $response->getStatusCode());
        return (string) $response->getBody();
    }

    private function member(string $name): Member
    {
        return Member::get()->byID($this->idFromFixture(Member::class, $name));
    }

    private function activateSudoMode(): void
    {
        Injector::inst()->get(SudoModeServiceInterface::class)->activate($this->session());
    }
}
