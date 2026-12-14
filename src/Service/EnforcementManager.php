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
 * Only ever turns a "yes, ask for MFA" into a "no"; with TrustedDevice.enabled off (the default) it is
 * upstream's class unchanged.
 *
 * Also answers for passkey login whether a passkey alone may sign the member in
 * (passkeySignInAllowed()), which needs upstream's protected isEnabled() and hasAdminAccess().
 */
class EnforcementManager extends BaseEnforcementManager
{
    public function shouldRedirectToMFA(Member $member): bool
    {
        if (!parent::shouldRedirectToMFA($member)) {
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
}
