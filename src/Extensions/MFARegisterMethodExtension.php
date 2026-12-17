<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Extensions;

use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Core\Extension;
use SilverStripe\MFA\Authenticator\LoginHandler;
use SilverStripe\MFA\Method\MethodInterface;
use SilverStripe\MFA\Service\MethodRegistry;
use SilverStripe\TOTP\Method as TOTPMethod;
use SilverStripe\View\Requirements;

/**
 * Upstream's MFA screen (Security/login/default/mfa) with ?register=<method>: opens that method's
 * registration straight away instead of upstream's introduction ("Add extra security to your account").
 * The passkey offer's "Use an authenticator app instead" sends the member there with ?register=totp
 * (1.16.0, mic's decision 16 of 2026-12-17).
 *
 * Upstream's React app has no URL or option for this, so the screen gets one small script,
 * client/dist/js/mfa-register-method.js, which transforms upstream's 'mfaRegister' reducer through the
 * Injector (see there). Nothing else of upstream's changes: its action, its schema and its registration
 * endpoints check the member, sudo mode and the method as they always do.
 *
 * Only for a method the site has and can use (registered with MFA, available, not the backup method):
 * otherwise the screen stays upstream's as it is.
 *
 * @extends Extension<LoginHandler>
 */
class MFARegisterMethodExtension extends Extension
{
    /**
     * The query parameter that names the method to open
     */
    public const PARAM = 'register';

    /**
     * The authenticator app (TOTP) method when the site has it and can use it, else null: registered with
     * MFA (MethodRegistry.methods) and available (TOTP needs SS_MFA_SECRET_KEY). Where it is not, the
     * offer does not show "Use an authenticator app instead".
     */
    public static function authenticatorAppMethod(): ?MethodInterface
    {
        foreach (MethodRegistry::singleton()->getMethods() as $method) {
            if ($method instanceof TOTPMethod) {
                return $method->isAvailable() ? $method : null;
            }
        }
        return null;
    }

    /**
     * After upstream's mfa() action has added its own scripts (injector.js, bundle.js), so this one runs
     * after them and before their Injector.load(). Runs for every action of the handler; returns nothing,
     * which leaves upstream's result as it is.
     *
     * @param mixed $result the action's result
     */
    public function afterCallActionHandler(HTTPRequest $request, $action, $result): void
    {
        if ($action !== 'mfa' || $result instanceof HTTPResponse) {
            # Another action, or the mfa() redirect of a member who is not logging in
            return;
        }
        $segment = (string) $request->getVar(static::PARAM);
        if ($segment === '' || !static::registrableMethod($segment)) {
            return;
        }
        Requirements::javascript('restruct/silverstripe-mfa-bundle: client/dist/js/mfa-register-method.js');
    }

    /**
     * Whether $segment is the URL segment of a method the site has and can use, other than the backup
     * method (upstream sets that up after the first method by itself)
     */
    protected static function registrableMethod(string $segment): bool
    {
        $registry = MethodRegistry::singleton();
        $method = $registry->getMethodByURLSegment($segment);
        return $method instanceof MethodInterface
            && $method->isAvailable()
            && !$registry->isBackupMethod($method);
    }
}
