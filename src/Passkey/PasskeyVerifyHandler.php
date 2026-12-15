<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Passkey;

use SilverStripe\Security\Member;
use SilverStripe\WebAuthn\VerifyHandler;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * The MFA screen's verification with the WebAuthn ("Passkey") method, replacing upstream's handler
 * through the Injector (SilverStripe\WebAuthn\Method creates it with Injector::create()).
 *
 * Only names the user entity as PasskeyService does. Upstream's CredentialRepositoryProviderTrait uses
 * Member::getName(), which is null for a member with neither first name nor surname (a front-end
 * sign-up with only an email), and webauthn-lib's PublicKeyCredentialUserEntity::create() refuses a null
 * name with a TypeError: the MFA step answered a 500 and such a member could not sign in with their
 * passkey. Everything else is upstream's.
 */
class PasskeyVerifyHandler extends VerifyHandler
{
    protected function getUserEntity(Member $member): PublicKeyCredentialUserEntity
    {
        return PasskeyService::userEntityFor($member);
    }
}
