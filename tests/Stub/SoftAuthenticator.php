<?php

namespace Restruct\MFABundle\Tests\Stub;

use SilverStripe\Dev\TestOnly;

/**
 * A software WebAuthn authenticator for the passkey tests: a real P-256 key pair, real CBOR and real
 * ECDSA signatures, so the server side runs webauthn-lib's complete checks (origin, RP ID hash,
 * challenge, flags, signature, counter) rather than a mock. Produces the JSON a browser's
 * PublicKeyCredential gives passkey.js, binary values base64url.
 *
 * Attestation format "none", which is what the bundle asks for.
 */
class SoftAuthenticator implements TestOnly
{
    public const FLAG_UP = 0x01;
    public const FLAG_UV = 0x04;
    public const FLAG_BE = 0x08;
    public const FLAG_BS = 0x10;
    public const FLAG_AT = 0x40;

    public string $credentialId;

    public string $aaguid;

    private $key;

    private int $counter = 0;

    public function __construct(
        private string $rpId = 'localhost',
        private string $origin = 'http://localhost',
        string $aaguid = '00000000-0000-0000-0000-000000000000'
    ) {
        $this->key = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
        $this->credentialId = random_bytes(16);
        $this->aaguid = $aaguid;
    }

    /**
     * Answer navigator.credentials.create() options (the server's JSON). $userVerified false answers as
     * an authenticator (or passkey app) that did no fingerprint, face or PIN check: user present only.
     */
    public function create(array $options, ?bool $discoverable = true, int $extraFlags = 0, bool $userVerified = true): array
    {
        $clientData = json_encode([
            'type' => 'webauthn.create',
            'challenge' => $options['challenge'],
            'origin' => $this->origin,
            'crossOrigin' => false,
        ]);
        $details = openssl_pkey_get_details($this->key);
        $coseKey = static::cbor([
            1 => 2,
            3 => -7,
            -1 => 1,
            -2 => static::bytes(str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT)),
            -3 => static::bytes(str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT)),
        ]);
        $authData = hash('sha256', $this->rpId, true)
            . chr(static::FLAG_UP | ($userVerified ? static::FLAG_UV : 0) | static::FLAG_AT | $extraFlags)
            . pack('N', $this->counter)
            . hex2bin(str_replace('-', '', $this->aaguid))
            . pack('n', strlen($this->credentialId))
            . $this->credentialId
            . $coseKey;
        $attestationObject = static::cbor([
            'fmt' => 'none',
            'attStmt' => [],
            'authData' => static::bytes($authData),
        ]);
        $credential = [
            'id' => static::b64url($this->credentialId),
            'rawId' => static::b64url($this->credentialId),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => static::b64url($clientData),
                'attestationObject' => static::b64url($attestationObject),
                'transports' => ['internal'],
            ],
            'clientExtensionResults' => [],
        ];
        if ($discoverable !== null) {
            $credential['clientExtensionResults']['credProps'] = ['rk' => $discoverable];
        }
        return $credential;
    }

    /**
     * Answer navigator.credentials.get() options with this credential, for $userHandle.
     */
    public function get(array $options, string $userHandle, int $flags = self::FLAG_UP | self::FLAG_UV): array
    {
        $clientData = json_encode([
            'type' => 'webauthn.get',
            'challenge' => $options['challenge'],
            'origin' => $this->origin,
            'crossOrigin' => false,
        ]);
        $authData = hash('sha256', $this->rpId, true) . chr($flags) . pack('N', ++$this->counter);
        openssl_sign($authData . hash('sha256', $clientData, true), $signature, $this->key, OPENSSL_ALGO_SHA256);
        return [
            'id' => static::b64url($this->credentialId),
            'rawId' => static::b64url($this->credentialId),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => static::b64url($clientData),
                'authenticatorData' => static::b64url($authData),
                'signature' => static::b64url($signature),
                'userHandle' => static::b64url($userHandle),
            ],
            'clientExtensionResults' => [],
        ];
    }

    public static function b64url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    /**
     * Marks a string as a CBOR byte string (plain PHP strings encode as text).
     */
    public static function bytes(string $value): object
    {
        return (object) ['bytes' => $value];
    }

    /**
     * Minimal CBOR encoder: integers, text, byte strings (bytes()) and maps (PHP arrays).
     */
    public static function cbor(mixed $value): string
    {
        if (is_int($value)) {
            return $value >= 0 ? static::head(0, $value) : static::head(1, -1 - $value);
        }
        if (is_object($value)) {
            return static::head(2, strlen($value->bytes)) . $value->bytes;
        }
        if (is_string($value)) {
            return static::head(3, strlen($value)) . $value;
        }
        $out = static::head(5, count($value));
        foreach ($value as $key => $item) {
            $out .= static::cbor($key) . static::cbor($item);
        }
        return $out;
    }

    private static function head(int $major, int $length): string
    {
        $major <<= 5;
        if ($length < 24) {
            return chr($major | $length);
        }
        if ($length < 256) {
            return chr($major | 24) . chr($length);
        }
        return chr($major | 25) . pack('n', $length);
    }
}
