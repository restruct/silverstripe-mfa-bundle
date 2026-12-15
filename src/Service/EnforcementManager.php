<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Service;

use Restruct\MFABundle\Model\TrustedDevice;
use SilverStripe\MFA\Service\EnforcementManager as BaseEnforcementManager;
use SilverStripe\Security\Member;

/**
 * Skips the MFA step for a login from a browser the member trusted (TrustedDevice). Upstream's
 * LoginHandler::doLogin() asks shouldRedirectToMFA() and, on false, runs the framework's normal login;
 * there is no extension hook before that question, so the class is replaced through the Injector.
 *
 * For trusted devices it only ever turns a "yes, ask for MFA" into a "no"; with TrustedDevice.enabled off
 * (the default) that part is upstream's answer unchanged. Up to 1.11 the whole class was upstream's then;
 * from 1.12 the rule below also applies.
 *
 * Asks every member who has a registered MFA method for it, with or without CMS access (mic,
 * 2026-12-14). Upstream's requires_admin_access (true by default) answers "skip MFA" for a member without
 * CMS access before it looks at their methods, so a front-end member who set up a passkey (offered to them
 * after login) or another method still signed in with the password alone. For a member with a method the
 * bundle ignores requires_admin_access; for a member without one everything stays as upstream decides (no
 * setup prompt for members without CMS access), so nothing changes for them until they opt in.
 * Since 1.14 the bundle's YAML sets requires_admin_access: false (mic, 2026-12-15), so upstream itself
 * gives every member the setup prompt; the rule above matters where a site sets it back to true.
 *
 * Also answers for passkey login whether a passkey alone may sign the member in
 * (passkeySignInAllowed()), which needs upstream's protected isEnabled() and hasAdminAccess().
 */
class EnforcementManager extends BaseEnforcementManager
{
    /**
     * Upstream's answer, except that a member with a registered method can never skip MFA while it is
     * enabled: without CMS access upstream would let them (requires_admin_access). With CMS access
     * upstream already answers false for them, so nothing changes there.
     */
    public function canSkipMFA(Member $member): bool
    {
        if ($this->asksForRegisteredMethods($member)) {
            return false;
        }
        return parent::canSkipMFA($member);
    }

    public function shouldRedirectToMFA(Member $member): bool
    {
        # A member with a registered method always gets the MFA step (upstream: only with CMS access);
        # otherwise upstream decides, which leaves members without CMS access or a method alone
        if (!$this->asksForRegisteredMethods($member) && !parent::shouldRedirectToMFA($member)) {
            return false;
        }
        # A member without a registered method has nothing to verify with yet: never skip their registration
        if (!$member->RegisteredMFAMethods()->exists()) {
            return true;
        }

        return !TrustedDevice::isTrustedBrowser($member);
    }

    /**
     * Whether a passkey may be this member's whole login (it counts as both factors): when MFA does
     * not apply to them at all, or when their MFA registration is complete. A member who still has to
     * finish it (e.g. the backup codes) signs in with email and password, which walks them through it.
     *
     * Unlike canSkipMFA() this does not depend on whether the member has a method yet, so the offer after
     * login can ask before the passkey exists: a member in the grace period without any method could
     * otherwise add a passkey that, as their only method without backup codes, could not sign them in.
     */
    public function passkeySignInAllowed(Member $member): bool
    {
        if (!$this->isEnabled()) {
            return true;
        }
        if ($this->config()->get('requires_admin_access') && !$this->hasAdminAccess($member)) {
            return true;
        }
        return $this->hasCompletedRegistration($member);
    }

    /**
     * Whether this member must confirm a login with one of their registered methods regardless of CMS
     * access: MFA is enabled (upstream's isEnabled(): the config switch and a non-backup method to use)
     * and they have registered at least one method.
     */
    protected function asksForRegisteredMethods(Member $member): bool
    {
        return $this->isEnabled() && $member->RegisteredMFAMethods()->exists();
    }
}
