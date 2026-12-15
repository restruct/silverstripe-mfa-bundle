<?php

namespace Restruct\MfaBrowser;

use Restruct\MFABundle\Extensions\TOTPConfigExtension;
use SilverStripe\Admin\CMSProfileController;
use SilverStripe\Control\Cookie;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\Middleware\HTTPMiddleware;
use SilverStripe\Core\Config\Config;
use SilverStripe\MFA\Service\EnforcementManager;

/**
 * BROWSER-TEST FIXTURE ONLY - lets one spec register TOTP with the bundle's TOTPConfigExtension
 * configured, without changing what every other spec sees: a request carrying the cookie
 * mfab-browser-variant=issuer gets TOTPConfigExtension.issuer = 'Acme Browser CMS', and =period60
 * gets TOTPConfigExtension.period = 60, =allmembers gets EnforcementManager.requires_admin_access = false
 * (MFA for every member: the README's opt-in in 1.13, the bundle's default since 1.14), =cmsonly gets
 * requires_admin_access = true back (the README's revert to MFA for CMS users only) and =profileclosed gets upstream's
 * CMSProfileController.required_permission_codes = 'CMS_ACCESS' back (the README's revert), for that
 * request only, as if a project had set it in YAML. Registered as a Director middleware by fixtures/_config/variant.yml.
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
        if ($variant === 'profileclosed') {
            Config::modify()->set(CMSProfileController::class, 'required_permission_codes', 'CMS_ACCESS');
        }
        return $delegate($request);
    }
}
