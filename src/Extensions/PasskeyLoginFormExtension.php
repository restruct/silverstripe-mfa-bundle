<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Extensions;

use Restruct\MFABundle\Middleware\PasskeyOfferMiddleware;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use SilverStripe\Core\Extension;
use SilverStripe\Forms\LiteralField;
use SilverStripe\Security\Member;
use SilverStripe\Security\MemberAuthenticator\CMSMemberLoginForm;
use SilverStripe\Security\MemberAuthenticator\MemberLoginForm;
use SilverStripe\Security\Security;
use SilverStripe\View\Requirements;

/**
 * Puts "Sign in with a passkey" above the email and password fields, with "Or use email and password"
 * between them, and lets the browser offer saved passkeys in the email field's autofill.
 *
 * MemberLoginForm has no field hook in its constructor, so this runs just before the form renders (as
 * TrustedDeviceLoginFormExtension does). The block is hidden until the script has checked the browser
 * supports passkeys, so a browser without them shows the plain form.
 *
 * Only on the login form proper: the CMS's "session expired" re-login form (CMSMemberLoginForm) is a
 * subclass of MemberLoginForm, but it stays password-only (mic, 2026-12-14).
 *
 * The signed-in variant of the form ("You're logged in as ...", "Log in as someone else") gets "Manage
 * your settings" instead, a link to the member's own profile where it is open to them (mic, 2026-12-15):
 * a member without CMS access lands there after opening an admin URL (AdminFallbackExtension).
 *
 * That screen never leaves the passkey offer pending (1.15.1, mic's device check 2026-12-17): it is where a
 * login without a BackURL lands, and PasskeyOfferMiddleware shows the offer in its place; when the screen
 * renders all the same, the offer was not shown at this login, and a click on "Manage your settings" must
 * open the profile, not the offer that was still waiting for the next page.
 *
 * @extends Extension<MemberLoginForm>
 */
class PasskeyLoginFormExtension extends Extension
{
    public function onBeforeRender(): void
    {
        $form = $this->getOwner();
        if ($form instanceof CMSMemberLoginForm) {
            return;
        }
        $member = Security::getCurrentUser();
        if ($member) {
            $this->clearPendingOffer($form);
            $this->addManageSettingsLink($form, $member);
            return;
        }
        # Not on the "You're logged in as ..." variant of the form either (above)
        if (!PasskeyLogin::isAvailable()
            || $form->Fields()->fieldByName('PasskeyLogin')
        ) {
            return;
        }

        $security = Security::singleton();
        # customise() rather than ArrayData, which moved namespace in Silverstripe 6
        $block = $security->customise([
            'OptionsURL' => $security->Link('passkeyloginoptions'),
            'LoginURL' => $security->Link('passkeylogin'),
            'BackURL' => (string) ($form->Fields()->dataFieldByName('BackURL')?->dataValue()
                ?: $form->getController()?->getRequest()?->requestVar('BackURL')),
        ])->renderWith('Restruct\\MFABundle\\Passkey\\PasskeyLoginButton');
        $form->Fields()->unshift(LiteralField::create('PasskeyLogin', $block));

        # Saved passkeys appear in the email field's autofill (conditional mediation). Needs the field to
        # carry autocomplete "username webauthn"; Security.remember_username (default on) keeps it enabled.
        $email = $form->Fields()->dataFieldByName('Email');
        if ($email && $email->getAttribute('autocomplete') !== 'off') {
            $email->setAttribute('autocomplete', 'username webauthn');
        }

        Requirements::javascript('restruct/silverstripe-mfa-bundle: client/dist/js/passkey.js', ['defer' => true]);
        Requirements::css('restruct/silverstripe-mfa-bundle: client/dist/css/passkey.css');
    }

    /**
     * The signed-in login screen is shown to the member, so the offer was not shown in its place: it does not
     * wait for the next page (which would be "Manage your settings", taken over by the offer).
     *
     * A browser's page request for the login page gets the offer from PasskeyOfferMiddleware before this
     * renders; what is left is the screen shown some other way, such as loaded into a page by script (XHR),
     * which the middleware never redirects. A request that shows the visitor nothing (no text/html asked for,
     * not XHR: a link checker, a test client following redirects) leaves the offer for the next page.
     */
    protected function clearPendingOffer(MemberLoginForm $form): void
    {
        $request = $form->getController()?->getRequest();
        $session = $request?->getSession();
        if (!$session || !$session->get(PasskeyOfferMiddleware::SESSION_OFFER)) {
            return;
        }
        if (!$request->isAjax() && !str_contains((string) $request->getHeader('Accept'), 'text/html')) {
            return;
        }
        $session->clear(PasskeyOfferMiddleware::SESSION_OFFER);
    }

    /**
     * "Manage your settings" under "You're logged in as ...", where the member's profile is open to them.
     * On a row of its own, clear of the "Log in as someone else" button (1.15.1): OnSignedInScreen adds the
     * modifier class that gives it the space below (client/dist/css/passkey.css).
     */
    protected function addManageSettingsLink(MemberLoginForm $form, Member $member): void
    {
        $link = ProfileFormExtension::profileLinkFor($member);
        if (!$link || $form->Fields()->fieldByName('ManageSettings')) {
            return;
        }
        $form->Fields()->push(LiteralField::create(
            'ManageSettings',
            Security::singleton()->customise(['ProfileLink' => $link, 'OnSignedInScreen' => true])
                ->renderWith('Restruct\\MFABundle\\Passkey\\Includes\\ManageSettingsLink')
        ));
        Requirements::css('restruct/silverstripe-mfa-bundle: client/dist/css/passkey.css');
    }
}
