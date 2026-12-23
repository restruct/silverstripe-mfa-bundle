<?php

namespace Restruct\MfaBrowser;

use Restruct\MFABundle\Extensions\TOTPConfigExtension;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use SilverStripe\Admin\CMSProfileController;
use SilverStripe\Control\Cookie;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\Middleware\HTTPMiddleware;
use SilverStripe\Core\Config\Config;
use SilverStripe\i18n\i18n;
use SilverStripe\MFA\Service\EnforcementManager;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\SiteConfig\SiteConfig;
use SilverStripe\View\SSViewer;

/**
 * BROWSER-TEST FIXTURE ONLY - lets one spec register TOTP with the bundle's TOTPConfigExtension
 * configured, without changing what every other spec sees: a request carrying the cookie
 * mfab-browser-variant=issuer gets TOTPConfigExtension.issuer = 'Acme Browser CMS', and =period60
 * gets TOTPConfigExtension.period = 60, =allmembers gets EnforcementManager.requires_admin_access = false
 * (MFA for every member: the README's opt-in in 1.13, the bundle's default since 1.14), =cmsonly gets
 * requires_admin_access = true back (the README's revert to MFA for CMS users only) and =profileclosed gets upstream's
 * CMSProfileController.required_permission_codes = 'CMS_ACCESS' back (the README's revert), =nonewdevice
 * gets PasskeyLogin.offer_on_new_device = false (offer variant C switched off), =nologinforms renders the
 * Security pages without the login-forms theme (EnablerExtension.login_themes set to the site's own themes,
 * as on a site without login-forms or login-branding: the sign-in note's fallback colours, 1.17.1), for that
 * request only, as if a project had set it in YAML. Registered as a Director middleware by fixtures/_config/variant.yml.
 *
 * A second cookie, mfab-browser-clock=<seconds>, moves the server's clock (DBDatetime::now()) that many
 * seconds ahead for that request, so a spec reaches the end of the passkey offer's fresh-login window
 * (PasskeyLogin.fresh_login_minutes) without waiting for it.
 * mfab-browser-variant=graceover ends the MFA grace period for that request (MFAGracePeriodExpires
 * yesterday, written and put back after the request; the specs run one at a time), so setting up MFA is
 * mandatory (prompt-offer.spec.ts).
 *
 * A third cookie, mfab-browser-locale=<locale> (e.g. nl_NL), sets i18n's locale for that request, so a spec
 * sees the Security pages in another language (the Dutch copy at the narrowest width, 1.16.0).
 *
 * See MfaBSeed for why this never loads in a real install.
 */
class MfaBVariantMiddleware implements HTTPMiddleware
{
    public function process(HTTPRequest $request, callable $delegate)
    {
        $variant = Cookie::get('mfab-browser-variant');
        if ($variant === 'issuer') {
            Config::modify()->set(TOTPConfigExtension::class, 'issuer', 'Acme Browser CMS');
        }
        if ($variant === 'period60') {
            Config::modify()->set(TOTPConfigExtension::class, 'period', 60);
        }
        if ($variant === 'allmembers') {
            Config::modify()->set(EnforcementManager::class, 'requires_admin_access', false);
        }
        if ($variant === 'cmsonly') {
            Config::modify()->set(EnforcementManager::class, 'requires_admin_access', true);
        }
        # Offer variant C switched off (PasskeyLogin.offer_on_new_device), offer-new-device.spec.ts
        if ($variant === 'nonewdevice') {
            Config::modify()->set(PasskeyLogin::class, 'offer_on_new_device', false);
        }
        # Without the login-forms theme (and so without login-branding's look): the site's own themes, as
        # a site without either module renders its Security pages (sign-in-note.spec.ts, 1.17.1). By class
        # name, so the fixture still loads where login-forms is not installed.
        if ($variant === 'nologinforms') {
            Config::modify()->set('SilverStripe\\LoginForms\\EnablerExtension', 'login_themes', SSViewer::config()->get('themes'));
        }
        if ($variant === 'profileclosed') {
            Config::modify()->set(CMSProfileController::class, 'required_permission_codes', 'CMS_ACCESS');
        }
        # The Security pages in another language, as a site with that default locale shows them
        $locale = (string) Cookie::get('mfab-browser-locale');
        if (preg_match('/^[a-z]{2}_[A-Z]{2}$/', $locale)) {
            i18n::set_locale($locale);
        }
        $offset = (int) Cookie::get('mfab-browser-clock');
        if ($offset > 0) {
            DBDatetime::set_mock_now(date('Y-m-d H:i:s', time() + $offset));
        }
        if ($variant === 'graceover') {
            $config = SiteConfig::current_site_config();
            $saved = $config->MFAGracePeriodExpires;
            $config->MFAGracePeriodExpires = date('Y-m-d', strtotime('-1 day'));
            $config->write();
            try {
                return $delegate($request);
            } finally {
                $config->MFAGracePeriodExpires = $saved;
                $config->write();
            }
        }
        return $delegate($request);
    }
}
