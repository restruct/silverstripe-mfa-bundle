<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Passkey;

use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\MFA\Model\RegisteredMethod;
use SilverStripe\MFA\Service\Notification;
use SilverStripe\MFA\Service\RegisteredMethodManager;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\WebAuthn\CredentialRepository;
use SilverStripe\WebAuthn\Method as WebAuthnMethod;
use Webauthn\CredentialRecord;

/**
 * A member's passkeys: the credentials of their WebAuthn ("Passkey") registered method, with the
 * metadata this bundle keeps next to each one (name, when added, last used, whether it can sign in
 * without a username).
 *
 * The credentials stay in upstream's storage, RegisteredMethod.Data, in the shape
 * webauthn-authenticator's CredentialRepository::toArray() writes: `{<ref>: {counter, source}}`. The
 * metadata is extra keys in that same per-credential array; CredentialRepository::fromArray() and
 * toArray() carry unknown keys through untouched, so upstream's own login (the second-factor step)
 * reads and writes these records without losing them.
 */
class PasskeyCredentials
{
    use Configurable;
    use Injectable;

    /**
     * Display names for authenticator AAGUIDs, used as a passkey's default name. A short list of the
     * common synced-passkey providers; anything else (security keys included) is named "Passkey".
     * Source: aaguid.json of https://github.com/passkeydeveloper/passkey-authenticator-aaguids,
     * checked 2026-12-14. Extend it in YAML when a provider is missing.
     *
     * @config
     */
    private static array $aaguid_names = [
        'fbfc3007-154e-4ecc-8c0b-6e020557d7bd' => 'Apple Passwords',
        'dd4ec289-e01d-41c9-bb89-70fa845d4bf2' => 'iCloud Keychain (Managed)',
        'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4' => 'Google Password Manager',
        'adce0002-35bc-c60a-648b-0b25f1f05503' => 'Chrome on Mac',
        '08987058-cadc-4b81-b6e1-30de50dcbe96' => 'Windows Hello',
        '9ddd1817-af5a-4672-a2b9-3e3dd95000a9' => 'Windows Hello',
        '6028b017-b1d4-4c02-b4b3-afcdafc96bb2' => 'Windows Hello',
        'bada5566-a7aa-401f-bd96-45619a55120d' => '1Password',
        'd548826e-79b4-db40-a3d8-11116f7e8349' => 'Bitwarden',
        '531126d6-e717-415c-9320-3d9aa6981239' => 'Dashlane',
        'b5397666-4885-aa6b-cebf-e52262a439a2' => 'Chromium Browser',
        '50726f74-6f6e-5061-7373-50726f746f6e' => 'Proton Pass',
    ];

    private Member $member;

    private ?RegisteredMethod $registeredMethod;

    private ?CredentialRepository $repository = null;

    public function __construct(Member $member)
    {
        $this->member = $member;
        $this->registeredMethod = RegisteredMethodManager::singleton()->getFromMember($member, new WebAuthnMethod());
    }

    public static function forMember(Member $member): static
    {
        return static::create($member);
    }

    public function getMember(): Member
    {
        return $this->member;
    }

    public function getRegisteredMethod(): ?RegisteredMethod
    {
        return $this->registeredMethod;
    }

    /**
     * The stored credentials, keyed by upstream's reference (base64 of the credential ID).
     *
     * @return array<string, array>
     */
    public function all(): array
    {
        if (!$this->registeredMethod) {
            return [];
        }
        return (array) json_decode($this->registeredMethod->Data ?? '', true);
    }

    /**
     * The member's passkeys as the WebAuthn Signal API takes them, for a signed-in member only (it lists
     * every credential ID and the user handle): signalAllAcceptedCredentials() (rpId, userId,
     * allAcceptedCredentialIds) and signalCurrentUserDetails() (rpId, userId, name, displayName). IDs are
     * base64url, as the API requires; the user handle is the member ID, as at registration. An empty
     * list is meant: the member has no passkey here (removed, reset or deleted by an administrator).
     *
     * @return array{rpId: string, userId: string, allAcceptedCredentialIds: string[], name: string, displayName: string}
     */
    public function signalDetails(): array
    {
        $entity = PasskeyService::userEntityFor($this->member);
        $ids = [];
        foreach (array_keys($this->all()) as $ref) {
            # upstream's reference is standard base64 of the raw credential ID
            $ids[] = rtrim(strtr((string) $ref, '+/', '-_'), '=');
        }
        return [
            'rpId' => PasskeyLogin::relyingPartyId(),
            'userId' => rtrim(strtr(base64_encode($entity->id), '+/', '-_'), '='),
            'allAcceptedCredentialIds' => $ids,
            'name' => $entity->name,
            'displayName' => $entity->displayName,
        ];
    }

    /**
     * The credentials for display: name, added, last used, and whether it can sign in on its own:
     * discoverable (isLoginCapable()) and not known to answer without user verification
     * (isUserVerifying()). Shown as "Second step only" when it cannot.
     *
     * @return array<int, array{ref: string, name: string, created: ?string, lastUsed: ?string, loginCapable: bool}>
     */
    public function describe(): array
    {
        $list = [];
        foreach ($this->all() as $ref => $data) {
            $list[] = [
                'ref' => (string) $ref,
                'name' => (string) ($data['name'] ?? '') ?: static::defaultName($data['source']['aaguid'] ?? null),
                'created' => $data['created'] ?? null,
                'lastUsed' => $data['lastUsed'] ?? null,
                'loginCapable' => static::isLoginCapable($data) && static::isUserVerifying($data),
            ];
        }
        return $list;
    }

    /**
     * Whether the member has at least one passkey that can sign in without a username.
     */
    public function hasLoginCapable(): bool
    {
        foreach ($this->all() as $data) {
            if (static::isLoginCapable($data)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Discoverable as reported at registration (credProps), or proven by a passkey login. A credential
     * registered before this bundle recorded it is unknown; a synced passkey (backup eligible) is always
     * discoverable, which covers iCloud, Google and the password managers.
     */
    public static function isLoginCapable(array $data): bool
    {
        if (array_key_exists('discoverable', $data) && $data['discoverable'] !== null) {
            return (bool) $data['discoverable'];
        }
        return !empty($data['source']['backupEligible']);
    }

    /**
     * False only when the authenticator is known to answer without user verification: webauthn-lib
     * records the registration's UV flag as the source's uvInitialized and turns it true on the first
     * assertion that does verify (WebAuthn's "uvInitialized", so a member who switches the check on in
     * their passkey app loses the note after one sign-in). Unknown (older records) counts as verifying.
     *
     * Not part of isLoginCapable()/hasLoginCapable(): those decide the offer after a password login,
     * and offering such a member another passkey does not help, the fix is the setting in their app.
     */
    public static function isUserVerifying(array $data): bool
    {
        return ($data['source']['uvInitialized'] ?? null) !== false;
    }

    public static function defaultName(?string $aaguid): string
    {
        $names = static::config()->get('aaguid_names') ?: [];
        if ($aaguid && isset($names[strtolower($aaguid)])) {
            return $names[strtolower($aaguid)];
        }
        return _t(__CLASS__ . '.DEFAULT_NAME', 'Passkey');
    }

    /**
     * Upstream's repository for this member's credentials, loaded from RegisteredMethod.Data.
     */
    public function getRepository(): CredentialRepository
    {
        if (!$this->repository) {
            $this->repository = CredentialRepository::fromArray($this->all(), (string) $this->member->ID);
        }
        return $this->repository;
    }

    public function findRecord(string $credentialId): ?CredentialRecord
    {
        return $this->getRepository()->findOneByCredentialId($credentialId);
    }

    /**
     * Store a credential record (new, or updated after a login) and merge metadata into its entry.
     * Creates the member's WebAuthn registered method when it has none yet.
     */
    public function save(CredentialRecord $record, array $meta = []): void
    {
        $repository = $this->getRepository();
        $repository->saveCredentialSource($record);
        $data = $repository->toArray();
        $ref = base64_encode($record->publicKeyCredentialId);
        # toArray() rebuilds each entry from the repository, which kept the earlier metadata keys
        $data[$ref] = $meta + ($data[$ref] ?? []);
        $this->write($data);
    }

    /**
     * Store a newly registered credential with its metadata, through upstream's registerForMember(), so
     * every added passkey (not only the first) sends the "method added" notification and runs the
     * onRegisterMethod hook: a passkey is a complete login, and the member should hear of each one.
     */
    public function add(CredentialRecord $record, array $meta): void
    {
        $repository = $this->getRepository();
        $repository->saveCredentialSource($record);
        $data = $repository->toArray();
        $ref = base64_encode($record->publicKeyCredentialId);
        $data[$ref] = $meta + ($data[$ref] ?? []);
        # Creates the method when it is the first passkey, else updates its Data; either way it notifies
        RegisteredMethodManager::singleton()->registerForMember($this->member, new WebAuthnMethod(), $data);
        $this->registeredMethod = RegisteredMethodManager::singleton()->getFromMember($this->member, new WebAuthnMethod());
        $this->repository = null;
    }

    /**
     * Change metadata of one credential; returns false when the member has no such credential.
     */
    public function updateMeta(string $ref, array $meta): bool
    {
        $data = $this->all();
        if (!isset($data[$ref])) {
            return false;
        }
        $data[$ref] = $meta + $data[$ref];
        $this->write($data);
        return true;
    }

    /**
     * Remove one credential. Removing the last one removes the registered method itself, as removing
     * the method in the MFA screen does.
     *
     * @throws PasskeyException When the last passkey may not go: upstream keeps a member's only MFA method
     *   while MFA is required (RegisteredMethodManager::canRemoveMethod())
     */
    public function remove(string $ref): bool
    {
        $data = $this->all();
        if (!isset($data[$ref])) {
            return false;
        }
        unset($data[$ref]);
        if (!$data) {
            # deleteFromMember() refuses (returns false) when this is the member's only method and MFA is
            # required; the passkey is then still stored and still signs in, so never report it removed
            if (!RegisteredMethodManager::singleton()->deleteFromMember($this->member, new WebAuthnMethod())) {
                throw PasskeyException::removalRefused();
            }
            $this->registeredMethod = null;
            $this->repository = null;
            return true;
        }
        $this->write($data);
        # One of several removed: the method stays, so upstream's deleteFromMember() (which notifies) does
        # not run. Send its "method removed" notification here, as for an added passkey.
        Injector::inst()->get(Notification::class)->send(
            $this->member,
            'SilverStripe/MFA/Email/Notification_removed',
            [
                'subject' => _t(
                    RegisteredMethodManager::class . '.MFAREMOVED',
                    'A multi-factor authentication method was removed from your account'
                ),
                'MethodName' => (new WebAuthnMethod())->getName(),
                'BackupAlsoRemoved' => false,
            ]
        );
        return true;
    }

    /**
     * The metadata for a credential added now.
     */
    public static function newMeta(CredentialRecord $record, ?bool $discoverable): array
    {
        return [
            'name' => static::defaultName($record->aaguid->toRfc4122()),
            'created' => DBDatetime::now()->getValue(),
            'lastUsed' => null,
            # credProps when the browser reported it; otherwise unknown (isLoginCapable() falls back)
            'discoverable' => $discoverable,
        ];
    }

    private function write(array $data): void
    {
        if ($this->registeredMethod) {
            $this->registeredMethod->Data = json_encode($data);
            $this->registeredMethod->write();
        } else {
            # First credential: register the method through upstream, so the member gets it as default
            # method and the "method added" notification, as with a registration in the MFA screen
            RegisteredMethodManager::singleton()->registerForMember($this->member, new WebAuthnMethod(), $data);
            $this->registeredMethod = RegisteredMethodManager::singleton()
                ->getFromMember($this->member, new WebAuthnMethod());
        }
        $this->repository = null;
    }
}
