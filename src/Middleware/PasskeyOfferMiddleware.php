<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Middleware;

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
            || $this->isSecurityURL($request)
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
     * Requests to the Security controller (login, MFA steps, the offer) never get the redirect.
     */
    protected function isSecurityURL(HTTPRequest $request): bool
    {
        $security = strtolower(trim(Director::makeRelative(Security::singleton()->Link()), '/'));
        $url = strtolower(trim($request->getURL(), '/'));
        return $url === $security || str_starts_with($url, $security . '/');
    }
}
