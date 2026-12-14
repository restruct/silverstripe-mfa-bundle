<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Passkey;

use RuntimeException;
use Throwable;

/**
 * A failed passkey login or registration. The message is the one shown to the visitor: deliberately
 * the same for every cause, so it never tells whether the member, the credential or the signature
 * was wrong. The cause is logged (PasskeyService::log()) and kept as the previous exception.
 */
class PasskeyException extends RuntimeException
{
    public static function loginFailed(?Throwable $previous = null): static
    {
        return new static(
            _t(__CLASS__ . '.LOGIN_FAILED', 'That passkey could not be used to sign in. Try again, or use your email and password.'),
            0,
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
