<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Extensions;

use Restruct\MFABundle\Model\TrustedDevice;
use SilverStripe\Core\Extension;
use SilverStripe\MFA\Authenticator\LoginHandler;
use SilverStripe\Security\Member;

/**
 * Trusts the browser once the member has passed an MFA method in the login flow, if they ticked the
 * checkbox on the login form. The login data (with the checkbox) is kept in the session by upstream's
 * doLogin() for the length of the MFA step, under LoginHandler::SESSION_KEY . '.additionalData'.
 *
 * onMethodVerificationSuccess fires only after a real, successful verification, so a checkbox value
 * left in the session by an earlier, abandoned login can never trust a browser without the check.
 *
 * @extends Extension<LoginHandler>
 */
class TrustedDeviceLoginHandlerExtension extends Extension
{
    public function onMethodVerificationSuccess(Member $member, $method): void
    {
        if (!TrustedDevice::isEnabled()) {
            return;
        }
        $request = $this->getOwner()->getRequest();
        $data = $request->getSession()->get(LoginHandler::SESSION_KEY . '.additionalData') ?: [];
        if (empty($data[TrustedDevice::formFieldName()])) {
            return;
        }
        TrustedDevice::trust($member, $request);
    }
}
