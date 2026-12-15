<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Passkey;

use SilverStripe\Control\HTTPRequest;
use SilverStripe\MFA\State\Result;
use SilverStripe\MFA\Store\StoreInterface;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\WebAuthn\RegisterHandler;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * The MFA screen's registration of the WebAuthn ("Passkey") method, replacing upstream's handler
 * through the Injector (SilverStripe\WebAuthn\Method creates it with Injector::create()).
 *
 * While passkey login is enabled it asks the browser for a discoverable credential with user
 * verification where the authenticator can make one (preferred, not required: older security keys
 * still register), and stores the name and date this bundle shows in the member's passkey list.
 * Disabled, it behaves exactly as upstream's handler.
 *
 * Always (passkey login on or off) it names the user entity as PasskeyService does: upstream's
 * getName() is null for a member without a name, which webauthn-lib refuses with a TypeError.
 *
 * Registering through the MFA screen still replaces the member's passkeys with the new one (upstream's
 * reset(), "only one key is registered at a time"): there it means "start over". Extra passkeys are
 * added from the passkey list on the member's profile.
 */
class PasskeyRegisterHandler extends RegisterHandler
{
    protected function getUserEntity(Member $member): PublicKeyCredentialUserEntity
    {
        return PasskeyService::userEntityFor($member);
    }

    protected function getAuthenticatorSelectionCriteria(): AuthenticatorSelectionCriteria
    {
        if (!PasskeyLogin::isEnabled()) {
            return parent::getAuthenticatorSelectionCriteria();
        }
        return PasskeyService::selectionCriteria();
    }

    public function register(HTTPRequest $request, StoreInterface $store): Result
    {
        $result = parent::register($request, $store);
        if (!$result->isSuccessful() || !PasskeyLogin::isEnabled()) {
            return $result;
        }
        # The context is the member's credentials as upstream will store them (only the new one, after
        # its reset()): add the name and date to entries that have none yet. Upstream's client does not
        # send the browser's credProps report, so "discoverable" stays unknown here and
        # PasskeyCredentials::isLoginCapable() falls back to the backup-eligible flag.
        $context = $result->getContext();
        foreach ($context as $ref => $data) {
            if (!is_array($data) || isset($data['created'])) {
                continue;
            }
            $aaguid = $data['source']['aaguid'] ?? null;
            $context[$ref] = $data + [
                'name' => PasskeyCredentials::defaultName(is_string($aaguid) ? $aaguid : null),
                'created' => DBDatetime::now()->getValue(),
                'lastUsed' => null,
                'discoverable' => null,
            ];
        }
        return $result->setContext($context);
    }
}
