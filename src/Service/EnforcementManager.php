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
}
