<?php

namespace Restruct\MfaBrowser;

use SilverStripe\MFA\BackupCode\Method as BackupCodeMethod;
use SilverStripe\MFA\Model\RegisteredMethod;
use SilverStripe\ORM\DataObject;
use SilverStripe\Security\Group;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;

/**
 * BROWSER-TEST FIXTURE ONLY - seeds the members the specs need, on every dev/build:
 *  - an editor (CMS access, no MFA method yet) who logs in through the real form and meets the
 *    MFA prompt;
 *  - a few members with a registered MFA method, for the admin's "Registered MFA Methods" grid
 *    (one per spec repeat that deletes one).
 *
 * Never loaded by a real install: it lives under tests/browser/, which carries a _manifest_exclude
 * marker, and the browser-test runner copies it into a scratch host's app/ before dev/build.
 * A DataObject only because requireDefaultRecords() is the dev/build hook; its own table stays
 * empty.
 */
class MfaBSeed extends DataObject
{
    # Short table name: no namespaced default.
    private static $table_name = 'MfaBSeed';

    public const EDITOR_EMAIL = 'mfab-editor@example.com';

    public const PASSWORD = 'Browser-Test-Pass-123!';

    # Members with a registered method, by email; the specs take the first one that still has it.
    public const WITH_METHOD = [
        'mfab-keyholder-1@example.com',
        'mfab-keyholder-2@example.com',
        'mfab-keyholder-3@example.com',
        'mfab-keyholder-4@example.com',
        'mfab-keyholder-5@example.com',
    ];

    # Members for the passkey specs: no CMS access and no method. Since 1.14 MFA asks every member to set
    # up a method (the bundle's requires_admin_access: false), so the specs of the offer after login run
    # with MFA for CMS users only (the =cmsonly variant, the README's revert), where MFA does not ask them
    # to set anything up and a passkey may be their whole login; once they have one, a password login asks
    # for it (the bundle's EnforcementManager). One per spec.
    public const PASSKEY_MEMBERS = [
        'mfab-passkey-1@example.com',
        'mfab-passkey-2@example.com',
        'mfab-passkey-3@example.com',
        'mfab-passkey-4@example.com',
        'mfab-passkey-5@example.com',
        # Front-end MFA and recovery codes (passkey.spec.ts): with a passkey they get the MFA step after a password
        # login (mic, 2026-12-14)
        'mfab-passkey-6@example.com',
        'mfab-passkey-7@example.com',
        'mfab-passkey-8@example.com',
        # The offer's layout (v4) and its "page expired" notice (1.14.1)
        'mfab-passkey-9@example.com',
        'mfab-passkey-10@example.com',
        'mfab-passkey-11@example.com',
        # The offer after a login without BackURL, on the signed-in login screen (1.15.1)
        'mfab-passkey-12@example.com',
        # Offer variant C, "Add a passkey on this device" (offer-new-device.spec.ts, mic's item 19)
        'mfab-passkey-13@example.com',
        'mfab-passkey-14@example.com',
        'mfab-passkey-15@example.com',
        'mfab-passkey-16@example.com',
        'mfab-passkey-17@example.com',
        # Variant C's "Not now" per device (mic 267, 2026-12-17)
        'mfab-passkey-18@example.com',
        'mfab-passkey-19@example.com',
    ];

    # Members without CMS access and without a method, for profile.spec.ts: the profile and its passkey list,
    # the admin URLs that stay closed, and the MFA opt-in (mic, 2026-12-15). One per spec.
    public const FRONTEND_MEMBERS = [
        'mfab-frontend-1@example.com',
        'mfab-frontend-2@example.com',
        'mfab-frontend-3@example.com',
        'mfab-frontend-4@example.com',
        'mfab-frontend-5@example.com',
        # The setup prompt by default (1.14): the authenticator app registered on the MFA screen
        'mfab-frontend-6@example.com',
        # The own profile before and after sudo mode: MFA settings field and redacted fields (1.14)
        'mfab-frontend-7@example.com',
        # Admin URLs without CMS access go to the signed-in login screen (1.14.1)
        'mfab-frontend-8@example.com',
        'mfab-frontend-9@example.com',
    ];

    # Members without CMS access and without a method, for prompt-offer.spec.ts: with the bundle's defaults
    # (MFA for every member, in the grace period) their password login shows the passkey offer instead of
    # upstream's setup prompt (1.15, mic 2026-12-15). One per spec.
    public const PROMPT_MEMBERS = [
        'mfab-prompt-1@example.com',
        'mfab-prompt-2@example.com',
        'mfab-prompt-3@example.com',
        'mfab-prompt-4@example.com',
        'mfab-prompt-5@example.com',
        # A login without BackURL lands on the signed-in login screen (1.15.1, mic's device check 2026-12-17)
        'mfab-prompt-6@example.com',
        'mfab-prompt-7@example.com',
        'mfab-prompt-8@example.com',
        # mic's decisions on the passkey UI review (1.16.0, 2026-12-17): ui-review.spec.ts
        'mfab-prompt-9@example.com',
        'mfab-prompt-10@example.com',
        'mfab-prompt-11@example.com',
        'mfab-prompt-12@example.com',
        # A failed attempt on the offer, read for its colour only (1.17.2, 2026-12-23): sign-in-note.spec.ts
        'mfab-prompt-13@example.com',
    ];

    public function requireDefaultRecords()
    {
        parent::requireDefaultRecords();

        # Start every run from the same state: drop the seeded members (and their methods).
        foreach (Member::get()->filter('Email:StartsWith', 'mfab-') as $old) {
            foreach ($old->RegisteredMFAMethods() as $method) {
                $method->delete();
            }
            $old->delete();
        }

        # The editor gets CMS access (MFA is only enforced for members who can reach the CMS)
        # through a group of its own: the default groups may not exist yet when this runs.
        $group = Group::get()->filter('Code', 'mfab-editors')->first();
        if (!$group) {
            $group = Group::create(['Title' => 'MFA browser editors', 'Code' => 'mfab-editors']);
            $group->write();
            Permission::grant($group->ID, 'CMS_ACCESS_CMSMain');
        }
        $editor = Member::create([
            'FirstName' => 'MFA',
            'Surname' => 'Editor',
            'Email' => self::EDITOR_EMAIL,
        ]);
        $editor->write();
        $editor->changePassword(self::PASSWORD);
        $group->Members()->add($editor);

        foreach (self::WITH_METHOD as $i => $email) {
            $member = Member::create([
                'FirstName' => 'Keyholder',
                'Surname' => (string) ($i + 1),
                'Email' => $email,
            ]);
            $member->write();
            # A backup-code method: the one method that needs neither a secret key nor a browser
            # credential to exist. Data is irrelevant to the admin grid.
            $method = RegisteredMethod::create([
                'MethodClassName' => BackupCodeMethod::class,
                'Data' => '[]',
                'MemberID' => $member->ID,
            ]);
            $method->write();
        }

        foreach (self::FRONTEND_MEMBERS as $i => $email) {
            $member = Member::create([
                'FirstName' => 'Frontend',
                'Surname' => (string) ($i + 1),
                'Email' => $email,
            ]);
            $member->write();
            $member->changePassword(self::PASSWORD);
        }

        foreach (self::PROMPT_MEMBERS as $i => $email) {
            $member = Member::create([
                'FirstName' => 'Prompt',
                'Surname' => (string) ($i + 1),
                'Email' => $email,
            ]);
            $member->write();
            $member->changePassword(self::PASSWORD);
        }

        foreach (self::PASSKEY_MEMBERS as $i => $email) {
            $member = Member::create([
                'FirstName' => 'Passkey',
                'Surname' => (string) ($i + 1),
                'Email' => $email,
            ]);
            $member->write();
            $member->changePassword(self::PASSWORD);
        }
    }
}
