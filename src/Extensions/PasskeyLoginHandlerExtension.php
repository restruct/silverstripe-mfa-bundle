<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Extensions;

use Restruct\MFABundle\Middleware\PasskeyOfferMiddleware;
use Restruct\MFABundle\Passkey\PasskeyCredentials;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use SilverStripe\Core\Extension;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\Security\MemberAuthenticator\LoginHandler;

/**
 * After a password login (with or without the MFA step: both fire afterLogin, mfa's from
 * doPerformLogin()):
 *
 * - remembers when it happened, so the member may add a passkey for a few minutes without sudo mode
 *   (PasskeyLogin.fresh_login_minutes);
 * - when the member has no passkey that can sign in on its own, flags the session for
 *   PasskeyOfferMiddleware to show the offer once, unless they chose "Not now" recently;
 * - when they do have one (variant C, "Add a passkey on this device", PasskeyLogin.offer_on_new_device),
 *   the same: a password login by such a member hints that this device has none. The MFA step may have
 *   been done with a passkey (on this device, or a phone through the browser's QR code: the server sees
 *   the same assertion), which does not change that it was a password login. Its "Not now" snoozes this
 *   device (a cookie, PasskeyLogin::snoozeDevice(); mic 267, 2026-12-17), not the member;
 * - when this login showed no MFA setup prompt because the offer replaces it (1.15, the bundle's
 *   EnforcementManager::offersPasskeyInsteadOfSetupPrompt()), always shows the offer and marks the
 *   session with the member's ID, so the offer's "Not now" is upstream's "Setup later" and it can open
 *   upstream's registration for another method. The 30-day snooze does not apply there: the prompt it
 *   replaces asks at every login too.
 *
 * A passkey login also fires afterLogin (PasskeySecurityExtension::passkeylogin()); it is recognised
 * by its session marker and skipped.
 *
 * @extends Extension<LoginHandler>
 */
class PasskeyLoginHandlerExtension extends Extension
{
    public function afterLogin(Member $member): void
    {
        $request = $this->getOwner()->getRequest();
        if (!$request || !$request->getSession() || !PasskeyLogin::isAvailable()) {
            return;
        }
        $session = $request->getSession();
        if ($session->get(PasskeySecurityExtension::SESSION_PASSKEY_LOGIN)) {
            # Nor does a passkey login continue an earlier replaced setup prompt in this session
            $session->clear(PasskeySecurityExtension::SESSION_REPLACED_PROMPT);
            return;
        }
        $session->set(PasskeySecurityExtension::SESSION_FRESH_LOGIN, DBDatetime::now()->getTimestamp());

        # In place of upstream's setup prompt (the same decision that skipped it in this login's doLogin())
        if (PasskeyLogin::offersInsteadOfSetupPrompt($member, $request)) {
            $session->set(PasskeySecurityExtension::SESSION_REPLACED_PROMPT, $member->ID);
            $session->set(PasskeyOfferMiddleware::SESSION_OFFER, true);
            return;
        }
        # Any other login (after the MFA step, another member) ends an earlier replaced prompt in this session
        $session->clear(PasskeySecurityExtension::SESSION_REPLACED_PROMPT);

        # Not to a member who still has to finish their MFA setup: a passkey could not sign them in yet
        // if (!PasskeyLogin::config()->get('offer_after_login')
        //     || PasskeyCredentials::forMember($member)->hasLoginCapable()
        //     || !PasskeyLogin::passkeySignInAllowed($member)
        // ) {
        //     return;
        // }
        if (!PasskeyLogin::config()->get('offer_after_login')
            || !PasskeyLogin::passkeySignInAllowed($member)
        ) {
            return;
        }
        # A member who has a passkey that signs in: variant C, unless switched off (the offer page picks
        # the variant itself, from the same check)
        // if (PasskeyCredentials::forMember($member)->hasLoginCapable()
        //     && !PasskeyLogin::config()->get('offer_on_new_device')
        // ) {
        //     return;
        // }
        // $snoozed = $member->dbObject('PasskeyOfferSnoozedUntil');
        // if ($snoozed->getValue() && $snoozed->getTimestamp() > DBDatetime::now()->getTimestamp()) {
        //     return;
        // }
        if (PasskeyCredentials::forMember($member)->hasLoginCapable()) {
            # Variant C's "Not now" snoozes this device (its cookie), not the member, so an earlier snooze
            # of A or B does not hold it back and another device still gets it (mic 267, 2026-12-17)
            if (!PasskeyLogin::config()->get('offer_on_new_device') || PasskeyLogin::isDeviceSnoozed($member)) {
                return;
            }
        } else {
            # A and B: "Not now" snoozes the member for offer_snooze_days
            $snoozed = $member->dbObject('PasskeyOfferSnoozedUntil');
            if ($snoozed->getValue() && $snoozed->getTimestamp() > DBDatetime::now()->getTimestamp()) {
                return;
            }
        }
        $session->set(PasskeyOfferMiddleware::SESSION_OFFER, true);
    }
}
