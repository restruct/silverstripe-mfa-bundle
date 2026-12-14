<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Extensions;

use Restruct\MFABundle\Forms\PasskeyListField;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use SilverStripe\Core\Extension;
use SilverStripe\Forms\FieldList;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;

/**
 * The member's passkey list in their CMS profile, and when they last chose "Not now" on the offer.
 *
 * The list is shown only on the member's own record: a passkey is registered on the person's own
 * device, so nobody can add one for someone else. An administrator resets another member's MFA,
 * passkeys included, with MemberMFAAdminExtension.
 *
 * @extends Extension<Member>
 */
class PasskeyMemberExtension extends Extension
{
    private static array $db = [
        # "Not now" on the passkey offer: not offered again before this moment
        'PasskeyOfferSnoozedUntil' => 'Datetime',
    ];

    protected function updateCMSFields(FieldList $fields): void
    {
        $fields->removeByName('PasskeyOfferSnoozedUntil');
        $member = $this->getOwner();
        $current = Security::getCurrentUser();
        if (!PasskeyLogin::isAvailable() || !$member->exists() || !$current || (int) $current->ID !== (int) $member->ID) {
            return;
        }
        $field = PasskeyListField::create('Passkeys', _t(__CLASS__ . '.PASSKEYS', 'Passkeys'), $member);
        # Right after upstream's MFA settings (a RegisteredMFAMethodListField named 'MFASettings')
        if ($fields->dataFieldByName('MFASettings')) {
            $fields->insertAfter('MFASettings', $field);
        } else {
            $fields->addFieldToTab('Root.Main', $field);
        }
    }
}
