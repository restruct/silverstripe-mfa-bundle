<?php

namespace Restruct\MFABundle\Tests;

use SilverStripe\Admin\AdminRootController;
use SilverStripe\Admin\CMSProfileController;
use SilverStripe\Admin\LeftAndMain;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Core\ClassInfo;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\Dev\TestOnly;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\Security\Group;
use SilverStripe\Security\Member;
use SilverStripe\Security\SudoMode\SudoModeServiceInterface;
use SilverStripe\SiteConfig\SiteConfig;

/**
 * The member's own CMS profile (admin/myprofile) is open to every signed-in member (mic, 2026-12-15):
 * the bundle sets CMSProfileController.required_permission_codes to false, so a member without CMS
 * access can manage their passkeys and MFA methods there. Upstream requires CMS_ACCESS, which a member
 * in no group does not have.
 *
 * What this must not open, checked as a security boundary: any other admin section or endpoint, a
 * field on the profile that changes more than the member's own details (groups, permissions, lockout
 * state), another member's record, a save without sudo mode, and upstream's "has CMS access" test in
 * the MFA EnforcementManager (which would otherwise bring every member into MFA with this change).
 *
 * Compatibility note: runs under PHPUnit 9 (Silverstripe 5) and PHPUnit 11 (Silverstripe 6).
 */
class ProfileAccessTest extends FunctionalTest
{
    protected static $fixture_file = 'ProfileAccessTest.yml';

    /**
     * Admin controllers that upstream itself opens to every signed-in member, with or without this
     * change (each sets required_permission_codes: false in its own module). Every other admin URL
     * must answer a member without CMS access with 403.
     */
    private const OPEN_UPSTREAM = [
        # framework/admin sudo mode: re-entering the password, which saving the profile needs
        'SilverStripe\\Admin\\SudoModeController',
        # silverstripe/mfa: registering one's own MFA methods, the profile's MFA field calls it
        'SilverStripe\\MFA\\Controller\\AdminRegistrationController',
        # asset-admin 3 (CMS 6): the read-only file picker, every file checked with canView()
        'SilverStripe\\AssetAdmin\\Controller\\AssetAdminOpen',
    ];

    /**
     * The profile form's fields for a member without CMS access, by name. Exact on purpose: a field
     * that appears here (from an upstream or bundle change) is one a front-end member can now edit
     * about themselves, and has to be looked at before this list grows.
     */
    private const PROFILE_FIELDS = [
        'FirstName',
        'Surname',
        'Email',
        # ConfirmedPasswordField; the current password is required to change it (own record)
        'Password[_CurrentPassword]',
        'Password[_Password]',
        'Password[_ConfirmPassword]',
        'Password[_PasswordFieldVisible]',
        'Locale',
        # Upstream's Member::getCMSFields() keeps it while lock_out_after_incorrect_logins is set; the
        # member can only change their own counter, which a successful login resets anyway
        # Since 1.14 left out of the own profile by default (ProfileFormExtension.redact_profile_fields,
        # mic 2026-12-15; ProfileFormTest covers it)
        // 'FailedLoginCount',
        'ClassName',
        'ID',
    ];

    protected function setUp(): void
    {
        parent::setUp();
        # Upstream's defaults, stated: the profile change must not bring anyone into MFA
        Config::modify()->set(EnforcementManager::class, 'enabled', true);
        Config::modify()->set(EnforcementManager::class, 'requires_admin_access', true);
    }

    public function testTheBundleOpensTheProfileToEveryMember(): void
    {
        $this->assertFalse(
            Config::inst()->get(CMSProfileController::class, 'required_permission_codes'),
            'the bundle sets CMSProfileController.required_permission_codes: false'
        );
    }

    public function testAMemberWithoutCmsAccessOpensTheirOwnProfile(): void
    {
        $this->logInAs($this->member('visitor'));
        $response = $this->get('admin/myprofile');
        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('id="Form_EditForm"', (string) $response->getBody());
        # Without sudo mode the form is read-only: the email is shown as text, not as an input value
        $this->assertStringContainsString('visitor@example.com', (string) $response->getBody(), 'their own record');
    }

    public function testAnonymousVisitorsStillCannotOpenTheProfile(): void
    {
        $this->autoFollowRedirection = false;
        $response = $this->get('admin/myprofile');
        $this->assertNotSame(200, $response->getStatusCode());
    }

    public function testASiteCanCloseTheProfileAgain(): void
    {
        # The revert the README documents: upstream's value back in the project's YAML
        Config::modify()->set(CMSProfileController::class, 'required_permission_codes', 'CMS_ACCESS');
        $this->logInAs($this->member('visitor'));
        $this->assertSame(403, $this->get('admin/myprofile')->getStatusCode());
    }

    /**
     * Every admin URL the host routes (AdminRootController's rules, built from all admin controllers,
     * and the Director's own admin/ rules) answers a member without CMS access as it did before the
     * profile was opened, and with 403 unless upstream opens it to every member (OPEN_UPSTREAM).
     */
    public function testEveryOtherAdminUrlStaysClosed(): void
    {
        $urls = $this->adminUrls();
        # Controls: the enumeration finds the sections that matter, and every admin controller class
        foreach (['admin', 'admin/pages', 'admin/security', 'admin/settings', 'admin/assets', 'admin/myprofile'] as $url) {
            $this->assertArrayHasKey($url, $urls, 'enumerated: ' . $url);
        }
        foreach ($this->adminControllerSegments() as $class => $segment) {
            $this->assertArrayHasKey('admin/' . $segment, $urls, $class . ' is routed and checked');
        }

        $this->logInAs($this->member('visitor'));

        Config::modify()->set(CMSProfileController::class, 'required_permission_codes', 'CMS_ACCESS');
        $closed = [];
        foreach ($urls as $url => $target) {
            $closed[$url] = $this->answer($url, $target);
        }
        Config::modify()->set(CMSProfileController::class, 'required_permission_codes', false);

        $checked = 0;
        foreach ($urls as $url => $target) {
            $open = $this->answer($url, $target);
            if ($url === 'admin/myprofile') {
                $this->assertSame(403, $closed[$url], 'control: upstream keeps the profile closed');
                $this->assertSame(200, $open, 'the profile opens');
                continue;
            }
            $this->assertSame($closed[$url], $open, $url . ' answers as it did with the profile closed');
            if (in_array($target, self::OPEN_UPSTREAM, true)) {
                continue;
            }
            $this->assertSame(403, $open, $url . ' (' . $target . ') stays closed');
            $checked++;
        }
        $this->assertGreaterThan(8, $checked, 'control: the closed URLs were actually checked');
    }

    public function testThePageShowsNoMenuOfOtherSections(): void
    {
        $this->logInAs($this->member('visitor'));
        $body = (string) $this->get('admin/myprofile')->getBody();
        $this->assertStringContainsString('cms-menu', $body, 'control: the CMS shell is rendered');
        $this->assertDoesNotMatchRegularExpression('#<li[^>]*id="Menu-#', $body, 'no menu items');
    }

    public function testTheProfileFormOffersOnlyTheMembersOwnDetails(): void
    {
        $this->logInAs($this->member('visitor'));
        $this->activateSudoMode();
        $names = $this->formFieldNames((string) $this->get('admin/myprofile')->getBody());
        sort($names);
        $expected = self::PROFILE_FIELDS;
        sort($expected);
        $this->assertSame($expected, $names);
    }

    public function testSavingTheProfileChangesTheMembersOwnDetails(): void
    {
        $visitor = $this->member('visitor');
        $this->logInAs($visitor);
        $this->activateSudoMode();
        $this->post('admin/myprofile/EditForm', $this->saveData($visitor, ['FirstName' => 'Renamed', 'Email' => 'renamed@example.com']));
        $visitor = $this->member('visitor');
        $this->assertSame('Renamed', $visitor->FirstName);
        $this->assertSame('renamed@example.com', $visitor->Email);
    }

    public function testSavingTheProfileCannotAddAGroup(): void
    {
        $visitor = $this->member('visitor');
        $administrators = $this->objFromFixture(Group::class, 'administrators');
        $this->logInAs($visitor);
        $this->activateSudoMode();
        $this->post('admin/myprofile/EditForm', $this->saveData($visitor, [
            'FirstName' => 'Saved',
            'DirectGroups' => [$administrators->ID],
            'Groups' => [$administrators->ID],
        ]));
        $visitor = $this->member('visitor');
        $this->assertSame('Saved', $visitor->FirstName, 'control: the save itself went through');
        $this->assertFalse($visitor->inGroup($administrators));
        $this->assertSame(0, $visitor->Groups()->count());
    }

    public function testSavingTheProfileCannotChangeAnotherMember(): void
    {
        $visitor = $this->member('visitor');
        $other = $this->member('other');
        $this->logInAs($visitor);
        $this->activateSudoMode();
        $this->post('admin/myprofile/EditForm', $this->saveData($visitor, ['ID' => $other->ID, 'FirstName' => 'Hijacked']));
        $this->assertSame('Other', $this->member('other')->FirstName);

        # Nor create one (ID 0 is "new record" in LeftAndMain::save())
        $count = Member::get()->count();
        $this->post('admin/myprofile/EditForm', $this->saveData($visitor, ['ID' => 0, 'Email' => 'created@example.com']));
        $this->assertSame($count, Member::get()->count());
        $this->assertSame('Visitor', $this->member('visitor')->FirstName, 'nothing saved into their own record either');
    }

    public function testTheEmailOfAnotherMemberIsRefused(): void
    {
        $visitor = $this->member('visitor');
        $this->logInAs($visitor);
        $this->activateSudoMode();
        $this->post('admin/myprofile/EditForm', $this->saveData($visitor, ['Email' => 'other@example.com', 'FirstName' => 'Clash']));
        $this->assertSame('visitor@example.com', $this->member('visitor')->Email);
        $this->assertSame('Visitor', $this->member('visitor')->FirstName);
    }

    public function testWithoutSudoModeNothingIsSaved(): void
    {
        $visitor = $this->member('visitor');
        $this->logInAs($visitor);
        $this->assertFalse(Injector::inst()->get(SudoModeServiceInterface::class)->check($this->session()), 'control: no sudo mode');
        $this->post('admin/myprofile/EditForm', $this->saveData($visitor, ['FirstName' => 'NoSudo', 'Email' => 'nosudo@example.com']));
        $visitor = $this->member('visitor');
        $this->assertSame('Visitor', $visitor->FirstName);
        $this->assertSame('visitor@example.com', $visitor->Email);
    }

    /**
     * Upstream's EnforcementManager::hasAdminAccess() counts a member as a CMS user when any section
     * in the CMS menu lets them in. The profile is not in the menu, so opening it brings nobody into
     * MFA: a member without CMS access or a method still signs in with the password alone, also while
     * MFA is required (requires_admin_access keeps its meaning).
     */
    public function testOpeningTheProfileDoesNotMakeAMemberACmsUserForMfa(): void
    {
        $visitor = $this->member('visitor');
        $config = SiteConfig::current_site_config();
        $config->MFARequired = true;
        $config->MFAGracePeriodExpires = null;
        $config->write();

        $this->logInAs($visitor);
        $this->assertTrue(CMSProfileController::singleton()->canView($visitor), 'control: the profile is open to them');
        $enforcement = Injector::inst()->get(EnforcementManager::class);
        $this->assertTrue($enforcement->canSkipMFA($visitor));
        $this->assertFalse($enforcement->shouldRedirectToMFA($visitor));
    }

    // --- helpers

    private function member(string $name): Member
    {
        return Member::get()->byID($this->idFromFixture(Member::class, $name));
    }

    private function activateSudoMode(): void
    {
        Injector::inst()->get(SudoModeServiceInterface::class)->activate($this->session());
    }

    /**
     * The profile form's save, with the member's current values unless overridden.
     */
    private function saveData(Member $member, array $override): array
    {
        return array_merge([
            'FirstName' => $member->FirstName,
            'Surname' => (string) $member->Surname,
            'Email' => $member->Email,
            'Locale' => $member->Locale ?: 'en_US',
            'ID' => $member->ID,
            'action_save' => 1,
        ], $override);
    }

    /**
     * Names of the editable fields (input, select, textarea, no buttons) of the CMS edit form.
     *
     * @return string[]
     */
    private function formFieldNames(string $body): array
    {
        $this->assertMatchesRegularExpression('#<form[^>]*id="Form_EditForm"#', $body, 'control: the form is there');
        preg_match_all('#<(input|select|textarea)\b[^>]*>#', $body, $tags);
        $names = [];
        foreach ($tags[0] as $tag) {
            if (preg_match('#\btype="(submit|button|reset)"#', $tag) || !preg_match('#\bname="([^"]+)"#', $tag, $name)) {
                continue;
            }
            # The security token is not a field of the member
            if ($name[1] === 'SecurityID') {
                continue;
            }
            $names[] = html_entity_decode($name[1]);
        }
        return array_values(array_unique($names));
    }

    /**
     * Every admin URL the host routes, with the controller (or route target) behind it.
     *
     * @return array<string, string>
     */
    private function adminUrls(): array
    {
        $urls = ['admin' => AdminRootController::class];
        foreach (AdminRootController::rules() as $rule => $class) {
            $urls['admin/' . $this->ruleSegment((string) $rule)] = (string) $class;
        }
        foreach (Director::config()->get('rules') as $rule => $target) {
            $path = $this->ruleSegment((string) $rule);
            if (strpos($path, 'admin/') === 0 && !isset($urls[$path])) {
                $urls[$path] = is_array($target) ? (string) ($target['Controller'] ?? 'route') : (string) $target;
            }
        }
        return $urls;
    }

    /**
     * url_segment of every concrete admin controller (LeftAndMain, and on CMS 6 AdminController).
     *
     * @return array<string, string>
     */
    private function adminControllerSegments(): array
    {
        $base = class_exists('SilverStripe\\Admin\\AdminController') ? 'SilverStripe\\Admin\\AdminController' : LeftAndMain::class;
        $segments = [];
        foreach (ClassInfo::subclassesFor($base, false) as $class) {
            $reflection = new \ReflectionClass($class);
            $segment = Config::inst()->get($class, 'url_segment', Config::UNINHERITED);
            if ($reflection->isAbstract() || is_subclass_of($class, TestOnly::class) || !$segment) {
                continue;
            }
            $segments[$class] = (string) $segment;
        }
        return $segments;
    }

    /** "pages/edit//$Action/$ID" -> "pages/edit" */
    private function ruleSegment(string $rule): string
    {
        return rtrim((string) preg_replace('#(//|/\$).*$#', '', $rule), '/');
    }

    /**
     * Status of a GET after redirects; for a GraphQL route (CMS 5's admin/graphql answers 200 with an
     * error), 403 when a query is refused as "Not authorised".
     */
    private function answer(string $url, string $target): int
    {
        if (stripos($target, 'GraphQL') !== false) {
            $response = $this->post($url, [], ['Content-Type' => 'application/json'], null, json_encode(['query' => '{ __typename }']));
            $body = (string) $response->getBody();
            return $response->getStatusCode() === 403 || (strpos($body, 'Not authorised') !== false && strpos($body, '"data"') === false)
                ? 403
                : $response->getStatusCode();
        }
        /** @var HTTPResponse $response */
        $response = $this->get($url);
        return $response->getStatusCode();
    }
}
