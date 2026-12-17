<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Middleware;

use Restruct\MFABundle\Extensions\PasskeySecurityExtension;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use SilverStripe\Control\Controller;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\Middleware\HTTPMiddleware;
use SilverStripe\Security\Security;

/**
 * Shows the passkey offer once after a password login. PasskeyLoginHandlerExtension flags the session;
 * the first ordinary page request after that (where the login redirected to) is sent to
 * Security/passkeyoffer, with that page as BackURL.
 *
 * A login ends in a redirect to a page, so this catches it whatever the login's destination (CMS or
 * site) without changing the login handlers' own redirects. Only a plain GET for an HTML page counts:
 * not an XHR or fetch, not a Security/ URL (the login, the MFA steps, the offer itself), so nothing
 * that expects data is ever redirected.
 *
 * One Security page does count where the offer replaces upstream's MFA setup prompt (1.15): the login
 * page itself, where a login without a BackURL lands (the framework goes back to the referring page).
 * Without it, that member would be signed in without being asked at all.
 *
 * Since 1.15.1 (mic's device check, 2026-12-17) that is the login page in every form, for the offer after
 * the login (offer_after_login) as well: a login without a BackURL does not go back to the referring page
 * but to the login handler's own URL, Security/login/default (the framework's LoginHandler::getReturnReferer()
 * answers its Link()), the signed-in login screen. 1.15.0 let that URL through, so the offer came only on
 * the next ordinary page, typically "Manage your settings" in place of the profile.
 */
class PasskeyOfferMiddleware implements HTTPMiddleware
{
    public const SESSION_OFFER = 'MFABundle.Passkey.Offer';

    public function process(HTTPRequest $request, callable $delegate)
    {
        $session = $request->getSession();
        if (!$session
            || !$session->get(static::SESSION_OFFER)
            || !$request->isGET()
            || $request->isAjax()
            || !str_contains((string) $request->getHeader('Accept'), 'text/html')
            # The login page is where a login may land; every other Security URL keeps the offer pending
            || ($this->isSecurityURL($request) && !$this->isLoginLandingPage($request))
        ) {
            return $delegate($request);
        }
        $session->clear(static::SESSION_OFFER);
        # Whether a member is signed in is checked by the offer itself (it sends a visitor straight on),
        # because the current user is not resolved yet in every middleware order
        if (!PasskeyLogin::isAvailable()) {
            return $delegate($request);
        }
        $backURL = '/' . ltrim($request->getURL(true), '/');
        return HTTPResponse::create()->redirect(
            Controller::join_links(Security::singleton()->Link('passkeyoffer'), '?BackURL=' . urlencode($backURL))
        );
    }

    /**
     * The login page in every form a login may land on: Security, Security/login, and an authenticator's
     * own login URL (Security/login/default, where a login without a BackURL goes: the signed-in login
     * screen). For the offer in place of upstream's setup prompt and for the offer after the login alike
     * (1.15.1). The MFA steps (Security/login/default/mfa...), the offer, logging out, changing the password
     * and every other Security action stay untouched.
     */
    protected function isLoginLandingPage(HTTPRequest $request): bool
    {
        $security = strtolower(trim(Director::makeRelative(Security::singleton()->Link()), '/'));
        $url = strtolower(trim($request->getURL(), '/'));
        # One segment after "login" at most: the authenticator's name ("default"), never its sub-actions
        return $url === $security
            || $url === $security . '/login'
            || (bool) preg_match('#^' . preg_quote($security . '/login/', '#') . '[^/]+$#', $url);
    }

    /**
     * The login page (Security, Security/login) while the offer stands in for upstream's setup prompt:
     * the MFA steps, the offer, logging out and every other Security action stay untouched.
     *
     * @deprecated 1.15.1 Not used by the bundle any more: process() asks isLoginLandingPage(), which also
     *             counts Security/login/default and the offer after the login. Kept for subclasses.
     */
    protected function isLoginPageInPlaceOfPrompt(HTTPRequest $request): bool
    {
        if (!$request->getSession()->get(PasskeySecurityExtension::SESSION_REPLACED_PROMPT)) {
            return false;
        }
        $security = strtolower(trim(Director::makeRelative(Security::singleton()->Link()), '/'));
        $url = strtolower(trim($request->getURL(), '/'));
        return $url === $security || $url === $security . '/login';
    }

    /**
     * Requests to the Security controller (login, MFA steps, the offer) never get the redirect.
     */
    protected function isSecurityURL(HTTPRequest $request): bool
    {
        $security = strtolower(trim(Director::makeRelative(Security::singleton()->Link()), '/'));
        $url = strtolower(trim($request->getURL(), '/'));
        return $url === $security || str_starts_with($url, $security . '/');
    }
}
