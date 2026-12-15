<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Passkey;

use Cose\Algorithm\Manager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithms;
use Psr\Log\LoggerInterface;
use SilverStripe\Control\Session;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\SiteConfig\SiteConfig;
use SilverStripe\WebAuthn\BaseHandlerTrait;
use SilverStripe\WebAuthn\RegisterHandler as WebAuthnRegisterHandler;
use Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use Throwable;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AuthenticationExtensions\AuthenticationExtension;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * The two WebAuthn ceremonies behind passkey login, outside the MFA flow:
 *
 * - login: a challenge without a username (empty allowCredentials), answered by a discoverable
 *   credential whose user handle names the member (webauthn-authenticator uses the member ID as user
 *   handle, CredentialRepositoryProviderTrait::getUserEntity());
 * - registration of an extra passkey from the member's profile or the offer after login.
 *
 * Both keep their challenge in the session for one use only and for a few minutes. Parsing and
 * checks are webauthn-lib's, configured as webauthn-authenticator configures them (same attestation
 * formats, ES256 only), so a credential registered here works in upstream's second-factor step and
 * the other way round.
 */
class PasskeyService
{
    use BaseHandlerTrait;
    use Injectable;

    public const SESSION_LOGIN = 'MFABundle.Passkey.LoginChallenge';

    public const SESSION_REGISTER = 'MFABundle.Passkey.RegisterChallenge';

    /**
     * Seconds a challenge stays valid; also the timeout the browser is given.
     */
    public const CHALLENGE_TTL = 300;

    private static $dependencies = [
        'Logger' => '%$' . LoggerInterface::class . '.mfa',
    ];

    protected ?LoggerInterface $logger = null;

    public function setLogger(?LoggerInterface $logger): static
    {
        $this->logger = $logger;
        return $this;
    }

    /**
     * Options for navigator.credentials.get(), as the JSON the browser expects (binary values base64url).
     */
    public function loginOptions(Session $session): array
    {
        $options = PublicKeyCredentialRequestOptions::create(
            $this->newChallenge($session, static::SESSION_LOGIN),
            rpId: PasskeyLogin::relyingPartyId(),
            allowCredentials: [],
            # Required: the passkey is the whole login, so it must prove the person (fingerprint, face or
            # PIN), not just possession of the device
            userVerification: PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            timeout: static::CHALLENGE_TTL * 1000
        );
        return $this->normalise($options);
    }

    /**
     * Verify a login assertion and return the member it belongs to. Every failure is a
     * PasskeyException with the same message, so the response never tells whether the member, the
     * credential or the signature was wrong. The one exception: an assertion that passes every check
     * but was made without user verification gets PasskeyException::notVerified(), and changes nothing.
     *
     * @param array $credential The PublicKeyCredential as JSON (binary values base64url)
     */
    public function verifyLogin(array $credential, Session $session): Member
    {
        $challenge = $this->takeChallenge($session, static::SESSION_LOGIN);
        try {
            $publicKeyCredential = $this->deserialise($credential);
            $response = $publicKeyCredential->response;
            if (!$response instanceof AuthenticatorAssertionResponse) {
                throw new PasskeyException('Unexpected response type');
            }
            $userHandle = (string) $response->userHandle;
            # Member IDs only: anything else cannot be one of ours
            if (!ctype_digit($userHandle)) {
                throw new PasskeyException('Malformed user handle');
            }
            $member = Member::get()->byID((int) $userHandle);
            if (!$member) {
                throw new PasskeyException('Unknown member', PasskeyException::CODE_UNKNOWN_CREDENTIAL);
            }
            $credentials = PasskeyCredentials::forMember($member);
            $record = $credentials->findRecord($publicKeyCredential->rawId);
            if (!$record) {
                throw new PasskeyException('Unknown credential', PasskeyException::CODE_UNKNOWN_CREDENTIAL);
            }
            # UV preferred here, not required as in loginOptions(): webauthn-lib's own UV refusal throws the
            # same exception class as every other assertion failure, so the missing check could only be
            # told apart by its message text. With "preferred" the validator checks everything else first,
            # and user verification is checked below, on an assertion already known to be genuine.
            $options = PublicKeyCredentialRequestOptions::create(
                $challenge,
                rpId: PasskeyLogin::relyingPartyId(),
                allowCredentials: [],
                userVerification: PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_PREFERRED
            );
            # Checks origin, RP ID hash, challenge, signature and the signature counter
            $updated = $this->assertionValidator()->check(
                $record,
                $response,
                $options,
                PasskeyLogin::relyingPartyId(),
                $userHandle
            );
            # Required: the passkey is the whole login, so it must prove the person (fingerprint, face or
            # PIN), not just possession of the device. Refused before save(): no "last used", no counter
            # write, as for any other refused login.
            if (!$response->authenticatorData->isUserVerified()) {
                throw PasskeyException::notVerified();
            }
            # A login with it proves it is discoverable (the browser found it without a username)
            $credentials->save($updated, [
                'lastUsed' => DBDatetime::now()->getValue(),
                'discoverable' => true,
            ]);
            return $member;
        } catch (Throwable $e) {
            # Told as such only after every other check passed (see above); anything else stays uniform
            if ($e instanceof PasskeyException && $e->getCode() === PasskeyException::CODE_NOT_VERIFIED) {
                $this->log('Passkey login refused: the authenticator did not verify the user');
                throw $e;
            }
            $this->log('Passkey login failed: ' . $e->getMessage());
            # An unknown member or credential keeps its code (for the Signal API hint), with the uniform
            # message; both are told the same, so a user handle alone never tells whether a member exists
            $unknown = $e instanceof PasskeyException && $e->getCode() === PasskeyException::CODE_UNKNOWN_CREDENTIAL;
            throw PasskeyException::loginFailed($e, $unknown ? PasskeyException::CODE_UNKNOWN_CREDENTIAL : 0);
        }
    }

    /**
     * Options for navigator.credentials.create() to add a passkey for this member.
     */
    public function registrationOptions(Member $member, Session $session): array
    {
        # The member's passkeys so far: the browser refuses to register the same authenticator twice
        $existing = array_map(
            fn (CredentialRecord $record) => $record->getPublicKeyCredentialDescriptor(),
            array_values(PasskeyCredentials::forMember($member)->getRepository()
                ->findAllForUserEntity($this->userEntity($member)))
        );
        $options = PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create(
                (string) SiteConfig::current_site_config()->Title,
                PasskeyLogin::relyingPartyId()
            ),
            $this->userEntity($member),
            $this->newChallenge($session, static::SESSION_REGISTER, $member),
            [PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_ES256)],
            authenticatorSelection: static::selectionCriteria(),
            attestation: PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            # The same authenticator cannot register twice
            excludeCredentials: $existing,
            timeout: static::CHALLENGE_TTL * 1000,
            # Ask the browser to report whether it made a discoverable credential
            extensions: AuthenticationExtensions::create([AuthenticationExtension::create('credProps', true)])
        );
        return $this->normalise($options);
    }

    /**
     * Verify a registration and store the new passkey. Returns its metadata.
     *
     * @param array $credential The PublicKeyCredential as JSON (binary values base64url)
     */
    public function register(Member $member, array $credential, Session $session): array
    {
        $challenge = $this->takeChallenge($session, static::SESSION_REGISTER, $member);
        try {
            $publicKeyCredential = $this->deserialise($credential);
            $response = $publicKeyCredential->response;
            if (!$response instanceof AuthenticatorAttestationResponse
                || !$response->attestationObject->authData->hasAttestedCredentialData()
            ) {
                throw new PasskeyException('Unexpected response type');
            }
            $options = PublicKeyCredentialCreationOptions::create(
                PublicKeyCredentialRpEntity::create(
                    (string) SiteConfig::current_site_config()->Title,
                    PasskeyLogin::relyingPartyId()
                ),
                $this->userEntity($member),
                $challenge,
                [PublicKeyCredentialParameters::create('public-key', Algorithms::COSE_ALGORITHM_ES256)],
                authenticatorSelection: static::selectionCriteria(),
                attestation: PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE
            );
            $record = AuthenticatorAttestationResponseValidator::create(
                $this->getCeremonyStepManagerFactory($this->getAttestationStatementSupportManager())
                    ->creationCeremony()
            )->check($response, $options, PasskeyLogin::relyingPartyId());
            $credentials = PasskeyCredentials::forMember($member);
            # webauthn-lib 5 leaves duplicate credential IDs to the application (as RegisterHandler does)
            if ($credentials->findRecord($record->publicKeyCredentialId)) {
                throw new PasskeyException('The credential ID is already registered');
            }
            $discoverable = $credential['clientExtensionResults']['credProps']['rk'] ?? null;
            $meta = PasskeyCredentials::newMeta($record, is_bool($discoverable) ? $discoverable : null);
            # add(), not save(): a new passkey is notified to the member (save() is for login updates)
            $credentials->add($record, $meta);
            return $meta;
        } catch (Throwable $e) {
            $this->log('Passkey registration failed: ' . $e->getMessage());
            throw PasskeyException::registrationFailed($e);
        }
    }

    /**
     * Prefer, not require, a discoverable credential with user verification: an older security key
     * that cannot store a passkey (or has no PIN) still registers, and works as second factor only
     * (mic, 2026-12-14). Shared with PasskeyRegisterHandler, the MFA screen's registration.
     */
    public static function selectionCriteria(): AuthenticatorSelectionCriteria
    {
        return AuthenticatorSelectionCriteria::create(
            authenticatorAttachment: WebAuthnRegisterHandler::config()->get('authenticator_attachment') ?: null,
            userVerification: AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED,
            residentKey: AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_PREFERRED
        );
    }

    protected function userEntity(Member $member): PublicKeyCredentialUserEntity
    {
        return static::userEntityFor($member);
    }

    /**
     * The WebAuthn user entity of a member. As CredentialRepositoryProviderTrait::getUserEntity(): the
     * member ID is the user handle; the name falls back to the email, because getName() is null for a
     * member with neither first name nor surname and webauthn-lib refuses a null name (a TypeError).
     * Also used by the MFA screen's handlers (PasskeyRegisterHandler, PasskeyVerifyHandler).
     */
    public static function userEntityFor(Member $member): PublicKeyCredentialUserEntity
    {
        $name = (string) $member->getName() ?: (string) $member->Email;
        return PublicKeyCredentialUserEntity::create(
            $name,
            (string) $member->ID,
            $name
        );
    }

    /**
     * As BaseHandlerTrait's, plus: a localhost relying party counts as secure over plain HTTP, as browsers
     * treat it (webauthn-lib otherwise demands an https origin). PasskeyLogin::isSecureContext() only
     * lets plain HTTP through for localhost, so this never relaxes a real site.
     */
    protected function getCeremonyStepManagerFactory(
        AttestationStatementSupportManager $attestationStatementSupportManager
    ): CeremonyStepManagerFactory {
        $factory = new CeremonyStepManagerFactory();
        $factory->setAttestationStatementSupportManager($attestationStatementSupportManager);
        $rpId = PasskeyLogin::relyingPartyId();
        if ($rpId === 'localhost' || str_ends_with($rpId, '.localhost')) {
            $factory->setSecuredRelyingPartyId([$rpId]);
        }
        return $factory;
    }

    protected function assertionValidator(): AuthenticatorAssertionResponseValidator
    {
        # ES256 only, as webauthn-authenticator's VerifyHandler (registration offers ES256 only)
        $factory = $this->getCeremonyStepManagerFactory($this->getAttestationStatementSupportManager());
        $factory->setAlgorithmManager(Manager::create()->add(ES256::create()));
        return AuthenticatorAssertionResponseValidator::create($factory->requestCeremony());
    }

    protected function deserialise(array $credential): PublicKeyCredential
    {
        # Only the members webauthn-lib reads; clientExtensionResults is the browser's own report
        $json = json_encode(array_intersect_key($credential, array_flip(['id', 'rawId', 'type', 'response'])));
        $publicKeyCredential = $this->getSerializer($this->getAttestationStatementSupportManager())
            ->deserialize((string) $json, PublicKeyCredential::class, 'json');
        if (!$publicKeyCredential instanceof PublicKeyCredential) {
            throw new PasskeyException('Not a public key credential');
        }
        return $publicKeyCredential;
    }

    protected function normalise(object $options): array
    {
        # webauthn-lib 5 options are not JsonSerializable; skip nulls, or they reach the browser as "null"
        return $this->getSerializer($this->getAttestationStatementSupportManager())
            ->normalize($options, 'json', [AbstractObjectNormalizer::SKIP_NULL_VALUES => true]);
    }

    /**
     * A new challenge, kept in the session (bound to the member for a registration).
     */
    protected function newChallenge(Session $session, string $key, ?Member $member = null): string
    {
        $challenge = random_bytes(32);
        $session->set($key, [
            'challenge' => base64_encode($challenge),
            'expires' => DBDatetime::now()->getTimestamp() + static::CHALLENGE_TTL,
            'member' => $member?->ID,
        ]);
        return $challenge;
    }

    /**
     * The stored challenge, removed from the session whatever happens next: one use only.
     */
    protected function takeChallenge(Session $session, string $key, ?Member $member = null): string
    {
        $stored = $session->get($key);
        $session->clear($key);
        if (!is_array($stored)
            || empty($stored['challenge'])
            || (int) ($stored['expires'] ?? 0) < DBDatetime::now()->getTimestamp()
            || ($member && (int) ($stored['member'] ?? 0) !== (int) $member->ID)
        ) {
            throw $key === static::SESSION_LOGIN
                ? PasskeyException::loginFailed()
                : PasskeyException::registrationFailed();
        }
        return (string) base64_decode($stored['challenge'], true);
    }

    protected function log(string $message): void
    {
        $this->logger?->info($message);
    }
}
