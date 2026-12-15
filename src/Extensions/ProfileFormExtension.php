<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Extensions;

use SilverStripe\Admin\CMSProfileController;
use SilverStripe\Control\Controller;
use SilverStripe\Control\Director;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Extension;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Forms\FieldList;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;
use SilverStripe\Security\SudoMode\SudoModeServiceInterface;

/**
 * The member's OWN profile form (admin/myprofile, CMSProfileController), which the bundle opens to every
 * signed-in member (README section 11). Two changes there, and nowhere else: an administrator editing
 * the same member in Security gets upstream's form.
 *
 * - redact_profile_fields: Member fields left out of the own profile (mic, 2026-12-15). By default the
 *   failed-login counter, which upstream shows while lockout is on and which the member could reset for
 *   themselves. A field that is not in the form is not saved either.
 * - Before sudo mode the profile is read-only (Form::requireSudoMode()), and upstream's MFA settings
 *   field (MFASettings, a React field) then renders only its raw value, the member ID, as text. It is
 *   left out until sudo mode is active; after the password check the form is built again and shows it.
 *
 * CMSProfileController has no hook on its edit form, so this works on Member::getCMSFields() while that
 * controller builds the form for the signed-in member's own record. Registered after mfa's
 * MemberExtension (which adds MFASettings) in _config/mfa-bundle.yml.
 *
 * @extends Extension<Member>
 */
class ProfileFormExtension extends Extension
{
    use Configurable;

    /**
     * Member field names removed from the member's own profile form. Add e.g. 'Email' where the site
     * treats a member's email as verified (README section 11); an empty list leaves the form as upstream
     * builds it.
     *
     * @config
     */
    private static array $redact_profile_fields = [
        'FailedLoginCount',
    ];

    /**
     * The link to the member's own profile ("Manage your settings" on the passkey offer and the signed-in
     * login screen), or null where it is not open to them (a site closed it again, README section 11):
     * no link to a page that answers 403.
     */
    public static function profileLinkFor(?Member $member): ?string
    {
        $profile = CMSProfileController::singleton();
        if (!$member || !$profile->canView($member)) {
            return null;
        }
        return Controller::join_links(Director::baseURL(), $profile->Link());
    }

    protected function updateCMSFields(FieldList $fields): void
    {
        if (!$this->isOwnProfile()) {
            return;
        }
        foreach ((array) static::config()->get('redact_profile_fields') as $name) {
            $fields->removeByName((string) $name);
        }
        # Read-only until sudo mode: the MFA field would show the member ID and nothing else
        $member = $this->getOwner();
        $request = Controller::curr()->getRequest();
        $sudo = $request && $request->getSession()
            && Injector::inst()->get(SudoModeServiceInterface::class)->check($request->getSession());
        if ($member->getRequireSudoMode() && !$sudo) {
            $fields->removeByName('MFASettings');
        }
    }

    /**
     * The profile controller is building the form, for the signed-in member's own record.
     */
    protected function isOwnProfile(): bool
    {
        $current = Security::getCurrentUser();
        $member = $this->getOwner();
        # Controller::curr() !== null, not has_curr(): removed in Silverstripe 6 (SSKB upgrade-ss5-to-ss6)
        return Controller::curr() instanceof CMSProfileController
            && $current
            && $member->exists()
            && (int) $current->ID === (int) $member->ID;
    }
}
