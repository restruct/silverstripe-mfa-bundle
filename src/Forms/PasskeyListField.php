<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Forms;

use Restruct\MFABundle\Passkey\PasskeyCredentials;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use SilverStripe\Forms\FormField;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;
use SilverStripe\View\Requirements;

/**
 * The member's passkeys: name (renamable), when added, last used, and whether it can sign in on its
 * own; with "Add a passkey" and "Remove". Saves nothing through the form: every change goes straight
 * to PasskeySecurityExtension's endpoints, which require sudo mode.
 *
 * The CMS member form requires sudo mode (Member.require_sudo_mode) and is read-only until the member
 * has verified their password; the read-only version of this field lists the passkeys without the
 * buttons.
 */
class PasskeyListField extends FormField
{
    protected Member $member;

    protected $readonly = false;

    public function __construct(string $name, ?string $title, Member $member)
    {
        $this->member = $member;
        parent::__construct($name, $title);
    }

    public function Field($properties = [])
    {
        Requirements::javascript('restruct/silverstripe-mfa-bundle: client/dist/js/passkey.js');
        Requirements::javascript('restruct/silverstripe-mfa-bundle: client/dist/js/passkey-admin.js');
        Requirements::css('restruct/silverstripe-mfa-bundle: client/dist/css/passkey.css');
        return parent::Field($properties);
    }

    /**
     * The passkeys for the template loop. ArrayList and ArrayData moved namespace in Silverstripe 6, so
     * the classes are picked at runtime (the bundle supports 5 and 6).
     */
    public function Passkeys(): object
    {
        $list = class_exists('SilverStripe\\Model\\List\\ArrayList') ? 'SilverStripe\\Model\\List\\ArrayList' : 'SilverStripe\\ORM\\ArrayList';
        $item = class_exists('SilverStripe\\Model\\ArrayData') ? 'SilverStripe\\Model\\ArrayData' : 'SilverStripe\\View\\ArrayData';
        return $list::create(array_map(function (array $passkey) use ($item) {
            return $item::create([
                'Ref' => $passkey['ref'],
                'Name' => $passkey['name'],
                'Created' => $passkey['created'] ? DBDatetime::create_field('Datetime', $passkey['created']) : null,
                'LastUsed' => $passkey['lastUsed'] ? DBDatetime::create_field('Datetime', $passkey['lastUsed']) : null,
                'LoginCapable' => $passkey['loginCapable'],
            ]);
        }, PasskeyCredentials::forMember($this->member)->describe()));
    }

    /**
     * The member's passkeys for the WebAuthn Signal API as JSON (PasskeyCredentials::signalDetails()), for
     * passkey-admin.js to tell the browser on load which passkeys this site still knows: an administrator
     * may have deleted them, or an MFA reset replaced them. Only on the signed-in member's own record (it
     * lists their credential IDs and user handle), and only while PasskeyLogin.signal_credentials is on.
     */
    public function SignalDetails(): ?string
    {
        $current = Security::getCurrentUser();
        if (!PasskeyLogin::signalsEnabled() || !$current || (int) $current->ID !== (int) $this->member->ID) {
            return null;
        }
        return (string) json_encode(PasskeyCredentials::forMember($this->member)->signalDetails());
    }

    public function SecurityLink(string $action): string
    {
        return Security::singleton()->Link($action);
    }

    public function performReadonlyTransformation()
    {
        $clone = clone $this;
        $clone->setReadonly(true);
        return $clone;
    }

    public function hasData()
    {
        # Nothing to save through the form
        return false;
    }
}
