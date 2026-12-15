<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Passkey;

use RuntimeException;
use Throwable;

/**
 * A failed passkey login or registration. The message is the one shown to the visitor: deliberately
 * the same for every cause, so it never tells whether the member, the credential or the signature
 * was wrong. The cause is logged (PasskeyService::log()) and kept as the previous exception.
 *
 * One exception to the uniform message: notVerified(), for a login assertion that passed every other
 * check. Only the holder of a valid passkey gets it, and it tells them nothing beyond what their own
 * device did.
 */
class PasskeyException extends RuntimeException
{
    /**
     * Exception code of notVerified(), so PasskeyService can pass it on instead of the uniform message.
     */
    public const CODE_NOT_VERIFIED = 1;

    /**
     * Exception code of a login failure because this site does not know the passkey: no such member for
     * its user handle, or no such credential for that member. The message stays the uniform one; the
     * passkey login answer adds a hint for the WebAuthn Signal API (PasskeySecurityExtension).
     */
    public const CODE_UNKNOWN_CREDENTIAL = 2;

    /**
     * @param int $code 0, or CODE_UNKNOWN_CREDENTIAL (same message, see there)
     */
    public static function loginFailed(?Throwable $previous = null, int $code = 0): static
    {
        return new static(
            _t(__CLASS__ . '.LOGIN_FAILED', 'That passkey could not be used to sign in. Try again, or use your email and password.'),
            $code,
            $previous
        );
    }

    /**
     * A genuine assertion (signature, challenge, origin, RP ID and counter all checked) whose
     * authenticator did not verify the person: no fingerprint, face or PIN. A passkey app set to unlock
     * without any check answers like this; registration only prefers user verification, so such a
     * passkey can be set up and then never sign in alone.
     */
    public static function notVerified(?Throwable $previous = null): static
    {
        return new static(
            _t(__CLASS__ . '.NOT_VERIFIED', 'Your passkey app did not confirm it is you (fingerprint, face or PIN). Turn that on in the app, or sign in with email and password.'),
            static::CODE_NOT_VERIFIED,
            $previous
        );
    }

    /**
     * The member's last passkey is their only MFA method and MFA is required: it cannot be removed.
     */
    public static function removalRefused(): static
    {
        return new static(
            _t(__CLASS__ . '.REMOVAL_REFUSED', 'This passkey is your only second step, which this site requires. Add another passkey or an authenticator app first.')
        );
    }

    public static function registrationFailed(?Throwable $previous = null): static
    {
        return new static(
            _t(__CLASS__ . '.REGISTRATION_FAILED', 'The passkey could not be added. Please try again.'),
            0,
            $previous
        );
    }
}
