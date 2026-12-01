<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Extensions;

use Restruct\MFABundle\Model\TrustedDevice;
use SilverStripe\Core\Extension;
use SilverStripe\Forms\CheckboxField;
use SilverStripe\Security\MemberAuthenticator\MemberLoginForm;

/**
 * Adds the opt-in "remember this device" checkbox to the login form (unticked by default).
 * MemberLoginForm has no field hook in its constructor, so it is added just before the form renders.
 * The submitted value reaches TrustedDeviceLoginHandlerExtension through the login data upstream
 * keeps in the session during the MFA step.
 *
 * @extends Extension<MemberLoginForm>
 */
class TrustedDeviceLoginFormExtension extends Extension
{
    public function onBeforeRender(): void
    {
        $form = $this->getOwner();
        if (!TrustedDevice::isEnabled() || $form->Fields()->dataFieldByName(TrustedDevice::formFieldName())) {
            return;
        }
        $field = CheckboxField::create(
            TrustedDevice::formFieldName(),
            _t(
                __CLASS__ . '.TRUST_DEVICE',
                'Remember this device for {days} days',
                ['days' => TrustedDevice::lifetimeDays()]
            )
        );
        # After the password (and the framework's own "Keep me signed in", when enabled)
        $fields = $form->Fields();
        if ($fields->dataFieldByName('Remember')) {
            $fields->insertAfter('Remember', $field);
        } else {
            $fields->insertAfter('Password', $field);
        }
    }
}
