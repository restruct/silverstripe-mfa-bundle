<?php

namespace Restruct\MFABundle\Tests;

use SilverStripe\Admin\CMSProfileController;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Core\Config\Config;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\Security\Member;

/**
 * A signed-in member without CMS access goes to the signed-in login screen (Security/login) instead of a
 * 403 when they open an admin URL (mic, 2026-12-15): the CMS log-out link brings them back to admin/pages
 * after signing in again, and that answered "I'm sorry, but you can't access that part of the CMS".
 *
 * Not changed: a member with any CMS section, an anonymous visitor (the login form), XHR/PJAX and
 * JSON requests (403, which the CMS client understands), POSTs, and the profile itself.
 *
 * Compatibility note: runs under PHPUnit 9 (Silverstripe 5) and PHPUnit 11 (Silverstripe 6).
 */
class AdminFallbackTest extends FunctionalTest
{
    protected static $fixture_file = 'AdminFallbackTest.yml';

    /** What a browser sends for a page load */
    private const PAGE_LOAD = ['Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'];

    protected function setUp(): void
    {
        parent::setUp();
        $this->autoFollowRedirection = false;
        # No MFA step in the way of logInAs() (not part of what is tested here)
        Config::modify()->set(EnforcementManager::class, 'requires_admin_access', true);
    }

    public function testAMemberWithoutCmsAccessGoesToTheSignedInLoginScreenInsteadOfA403(): void
    {
        $this->logInAs($this->member('visitor'));
        foreach (['admin/pages', 'admin/security', 'admin/settings', 'admin/assets'] as $url) {
            $response = $this->get($url, null, self::PAGE_LOAD);
            $this->assertSame(302, $response->getStatusCode(), $url);
            $this->assertMatchesRegularExpression('#/Security/login/?$#', (string) $response->getHeader('Location'), $url);
        }
    }

    public function testTheLogOutLinksBackUrlLandsOnTheSignedInLoginScreen(): void
    {
        # The CMS log-out link carries BackURL=admin; signed in again, admin forwards to admin/pages
        $this->logInAs($this->member('visitor'));
        # Followed by hand: FunctionalTest's own redirect following drops the request headers, a browser
        # sends its Accept header on every page load
        $url = 'admin';
        $hops = [];
        do {
            $response = $this->get($url, null, self::PAGE_LOAD);
            if ($response->isRedirect()) {
                $url = (string) $response->getHeader('Location');
                $hops[] = $url;
            }
        } while ($response->isRedirect() && count($hops) < 5);
        $this->assertMatchesRegularExpression('#/admin/pages/?$#', $hops[0] ?? '', 'control: admin forwards to admin/pages');
        $this->assertSame(200, $response->getStatusCode(), implode(' -> ', $hops));
        $this->assertMatchesRegularExpression('#/Security/login/?$#', end($hops));
        $body = (string) $response->getBody();
        $this->assertStringContainsString('logged in as Visitor', $body, 'the signed-in screen');
        # Their way on from there (PasskeyLoginFormExtension)
        $this->assertMatchesRegularExpression('#<a [^>]*href="/?admin/myprofile"[^>]*>\s*Manage your settings\s*</a>#', $body);
    }

    public function testTheProfileItselfStillOpens(): void
    {
        $this->logInAs($this->member('visitor'));
        $this->assertSame(200, $this->get('admin/myprofile', null, self::PAGE_LOAD)->getStatusCode());
    }

    public function testAMemberWithACmsSectionIsUnchanged(): void
    {
        $this->logInAs($this->member('editor'));
        # Their section opens
        $this->assertSame(200, $this->get('admin/pages', null, self::PAGE_LOAD)->getStatusCode());
        # A section they may not see: upstream sends them to one they can (admin/pages), not the profile
        $response = $this->get('admin/security', null, self::PAGE_LOAD);
        $this->assertSame(302, $response->getStatusCode());
        $this->assertStringNotContainsString('Security/login', (string) $response->getHeader('Location'));
        $this->assertStringContainsString('admin/pages', (string) $response->getHeader('Location'));
    }

    public function testAnAnonymousVisitorStillGoesToTheLoginForm(): void
    {
        $response = $this->get('admin/pages', null, self::PAGE_LOAD);
        $this->assertSame(302, $response->getStatusCode());
        $this->assertStringContainsString('Security/login', (string) $response->getHeader('Location'));
    }

    public function testXhrAndJsonRequestsKeepThe403(): void
    {
        $this->logInAs($this->member('visitor'));
        # jQuery/PJAX: X-Requested-With, also with an Accept that includes text/html
        $xhr = $this->get('admin/pages', null, self::PAGE_LOAD + ['X-Requested-With' => 'XMLHttpRequest', 'X-Pjax' => 'CurrentForm,Breadcrumbs']);
        $this->assertSame(403, $xhr->getStatusCode());
        $this->assertEmpty($xhr->getHeader('X-ControllerURL'), 'no PJAX "redirect" either');
        # fetch() asking for JSON
        $this->assertSame(403, $this->get('admin/pages', null, ['Accept' => 'application/json'])->getStatusCode());
        # No Accept header at all (a script, not a browser)
        $this->assertSame(403, $this->get('admin/pages')->getStatusCode());
    }

    public function testAPostKeepsThe403(): void
    {
        $this->logInAs($this->member('visitor'));
        $response = $this->post('admin/pages/edit/EditForm', ['ID' => 1], self::PAGE_LOAD);
        $this->assertSame(403, $response->getStatusCode());
    }

    public function testWhereASiteClosedTheProfileTheSectionsStillGoToTheSignedInScreen(): void
    {
        Config::modify()->set(CMSProfileController::class, 'required_permission_codes', 'CMS_ACCESS');
        $this->logInAs($this->member('visitor'));
        /** @var HTTPResponse $response */
        $response = $this->get('admin/pages', null, self::PAGE_LOAD);
        $this->assertSame(302, $response->getStatusCode());
        $this->assertMatchesRegularExpression('#/Security/login/?$#', (string) $response->getHeader('Location'));
        # The profile itself keeps upstream's 403 there
        $this->assertSame(403, $this->get('admin/myprofile', null, self::PAGE_LOAD)->getStatusCode());
        # And the signed-in screen has no link to it
        $this->assertStringNotContainsString('Manage your settings', (string) $this->get('Security/login')->getBody());
    }

    private function member(string $name): Member
    {
        return Member::get()->byID($this->idFromFixture(Member::class, $name));
    }
}
