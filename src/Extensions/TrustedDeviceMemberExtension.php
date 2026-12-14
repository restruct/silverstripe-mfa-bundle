<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Extensions;

use Restruct\MFABundle\Model\TrustedDevice;
use SilverStripe\Core\Extension;
use SilverStripe\Forms\FieldList;
use SilverStripe\Forms\GridField\GridField;
use SilverStripe\Forms\GridField\GridFieldConfig_Base;
use SilverStripe\Forms\GridField\GridFieldDeleteAction;
use SilverStripe\Security\Member;

/**
 * A member's trusted devices: listed with a revoke (delete) action in the member's CMS fields (the
 * profile, and the member in Security for an MFA administrator), and all revoked on a password change.
 *
 * @extends Extension<Member>
 */
class TrustedDeviceMemberExtension extends Extension
{
    private static array $has_many = [
        'MFATrustedDevices' => TrustedDevice::class,
    ];

    private static array $cascade_deletes = [
        'MFATrustedDevices',
    ];

    /**
     * A new password ends every trust: whoever changes it (the member, a reset link, an admin) may be
     * locking someone out, and a trusted browser would otherwise still skip the second factor.
     */
    public function onAfterChangePassword($password, $valid): void
    {
        # A refused change keeps the devices. The result is SilverStripe\ORM\ValidationResult on Silverstripe 5
        # and SilverStripe\Core\Validation\ValidationResult on 6 (the old class no longer exists there, so an
        # instanceof against it alone was always false on 6)
        if ((is_a($valid, 'SilverStripe\\Core\\Validation\\ValidationResult')
                || is_a($valid, 'SilverStripe\\ORM\\ValidationResult'))
            && !$valid->isValid()
        ) {
            return;
        }
//        foreach ($this->getOwner()->MFATrustedDevices() as $device) {
//            $device->delete();
//        }
        $this->revokeAll();
    }

    /**
     * The same for a password set without changePassword(): an administrator typing a new password in the
     * member's CMS form only writes the record, and onAfterChangePassword() never fires (VERIFY, pre-push).
     * isChanged() still holds here; DataObject::write() resets it after onAfterWrite(), as Member's own
     * password logging relies on.
     */
    public function onAfterWrite(): void
    {
        if ($this->getOwner()->isChanged('Password')) {
            $this->revokeAll();
        }
    }

    private function revokeAll(): void
    {
        foreach ($this->getOwner()->MFATrustedDevices() as $device) {
            $device->delete();
        }
    }

    public function updateCMSFields(FieldList $fields): void
    {
        $member = $this->getOwner();
        # The has_many is scaffolded as a tab by default; the list below replaces it
        $fields->removeByName('MFATrustedDevices');
        if (!TrustedDevice::isEnabled() || !$member->exists()) {
            return;
        }
        $devices = $member->MFATrustedDevices()->filter('Expires:GreaterThan', date('Y-m-d H:i:s'));
        if (!$devices->first() || !$devices->first()->canView()) {
            return;
        }
        $config = GridFieldConfig_Base::create();
        $config->addComponent(GridFieldDeleteAction::create(false));
        $grid = GridField::create(
            'MFATrustedDevices',
            _t(__CLASS__ . '.TRUSTED_DEVICES', 'Devices that skip the MFA check'),
            $devices,
            $config
        )->setDescription(_t(
            __CLASS__ . '.TRUSTED_DEVICES_DESC',
            'Delete a device to ask for the second factor again at its next login. A password change removes them all.'
        ));
        $fields->addFieldToTab('Root.Main', $grid);
    }
}
