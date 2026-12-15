<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Extensions;

use SilverStripe\Admin\CMSProfileController;
use SilverStripe\Admin\LeftAndMain;
use SilverStripe\Core\Extension;
use SilverStripe\Security\Security;

/**
 * Sends a signed-in member without CMS access to the signed-in login screen (Security/login: "You're
 * logged in as ...", with "Manage your settings" where their profile is open, PasskeyLoginFormExtension)
 * instead of upstream's 403 "I'm sorry, but you can't access that part of the CMS", whenever they open
 * an admin section they may not see (mic, 2026-12-15).
 *
 * Why: the CMS log-out link is Security/logout?BackURL=admin, and a signed-out /admin forwards to
 * /admin/pages, so a member without CMS access who logs out from their profile (admin/myprofile, which
 * the bundle opens to every member) and signs in again was sent to admin/pages and got the 403.
 * Bookmarks and old links to a section do the same.
 *
 * "Without CMS access": no CMS section in the menu besides the profile. That is the same test as
 * restruct/silverstripe-login-branding's `tone_down: no_cms_access` (CMSProfileBrandingExtension:
 * LeftAndMain::MainMenu(), the profile not counted), mirrored here so neither module needs the other.
 * A member with any section is left to upstream, which sends them to a section they can open or
 * answers 403; an anonymous visitor still goes to the login form; the profile itself is never
 * redirected.
 *
 * Only for a page load: a GET that asks for HTML and is not an XHR/PJAX request. The CMS client and
 * fetch() calls keep their 403; a redirect to an HTML page would be an answer they cannot use.
 *
 * Hooks, per silverstripe/admin major:
 * - admin 3 (CMS 6): AdminController::init() calls onInitPermissionFailure() on the controller and its
 *   extensions when canView() fails, after upstream's own attempt to redirect to another section, and
 *   returns early on a redirect. That hook is used there.
 * - admin 2 (CMS 5): LeftAndMain::init() has no such hook; canView() fails into
 *   Security::permissionFailure() unless the response is already finished. onBeforeInit() (from
 *   Controller::doInit(), before init()) redirects first; init() then sees the finished response, skips
 *   the permission failure and returns at its "already redirected" check.
 *
 * @extends Extension<LeftAndMain>
 */
class AdminFallbackExtension extends Extension
{
    /**
     * admin 2 only: admin 3 has onInitPermissionFailure() (below) for this.
     */
    protected function onBeforeInit(): void
    {
        if (method_exists(LeftAndMain::class, 'onInitPermissionFailure')) {
            return;
        }
        $owner = $this->getOwner();
        # The same order as LeftAndMain::init(): a canView() that redirected itself (an
        # alternateAccessCheck() extension may) is left alone
        if ($owner->canView() || $owner->getResponse()->isFinished()) {
            return;
        }
        $this->redirectWithoutCmsAccess();
    }

    /**
     * admin 3: called by AdminController::init() when canView() failed, after the controller's own
     * onInitPermissionFailure() (which redirects a member to another section they can open, if any).
     */
    protected function onInitPermissionFailure(): void
    {
        if ($this->getOwner()->getResponse()->isFinished()) {
            return;
        }
        $this->redirectWithoutCmsAccess();
    }

    /**
     * Redirect to Security/login when a signed-in member without CMS access loads an admin page they may
     * not see; otherwise do nothing, and upstream answers as before.
     */
    protected function redirectWithoutCmsAccess(): void
    {
        $owner = $this->getOwner();
        # Anonymous: upstream's permissionFailure() sends them to the login form. The profile, when a
        # site closed it again, keeps its 403 (it is the member's own page, not a section to leave)
        if (!Security::getCurrentUser() || $owner instanceof CMSProfileController) {
            return;
        }
        $request = $owner->getRequest();
        if (!$request
            || !$request->isGET()
            || $request->isAjax()
            || !str_contains((string) $request->getHeader('Accept'), 'text/html')
        ) {
            return;
        }
        if ($this->memberHasCmsSection()) {
            return;
        }
        $owner->redirect(Security::login_url());
    }

    /**
     * Whether the signed-in member has any CMS section in the menu, the profile itself not counted:
     * LeftAndMain::MainMenu(), every menu item whose controller's canView() allows the member. As
     * login-branding's CMSProfileBrandingExtension::memberHasCmsMenu() decides `no_cms_access`.
     */
    protected function memberHasCmsSection(): bool
    {
        foreach ($this->getOwner()->MainMenu() as $item) {
            $controller = $item->MenuItem->controller ?? null;
            # The profile only appears in the menu on some versions; it is not a CMS section
            if ($controller && is_a($controller, CMSProfileController::class, true)) {
                continue;
            }
            return true;
        }
        return false;
    }
}
