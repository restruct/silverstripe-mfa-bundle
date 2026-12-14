<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Service;

use Psr\Log\LoggerInterface;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\MFA\Service\MethodRegistry;
use SilverStripe\MFA\Store\StoreInterface;
use SilverStripe\Security\Member;
use Throwable;

/**
 * Recovery codes ("backup codes", upstream's BackupCode method) for a member who gets an MFA method
 * outside the MFA flow: the passkey offer after login and the passkey list in the CMS profile (mic,
 * 2026-12-14). The MFA flow itself always registers them after the first method; without them here, a
 * member whose only method is a passkey would be locked out on losing it, because every password login
 * of a member with a method asks for MFA (the bundle's EnforcementManager) and so does the password reset
 * (the bundle's ChangePasswordHandler, CVE-2026-55186).
 *
 * The codes are generated and stored by upstream's own BackupCode RegisterHandler (start() registers the
 * method with the hashed codes and returns them plain), so they verify in the MFA step as any other set.
 * Upstream sends no email for a new set of codes (RegisteredMethodManager notifies only for non-backup
 * methods).
 */
class BackupCodeIssuer
{
    use Injectable;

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
     * When the member has a registered method but no recovery codes yet: generate and store a set and
     * return the codes in plain text, to be shown to the member this once (only their hashes are kept).
     * Otherwise null: they already have codes (never a second set), they have no method yet, or no
     * backup method is configured (MethodRegistry.default_backup_method).
     *
     * A failure is logged and answered with null: the method itself is already added, and the member's
     * next password login walks them through the codes in the MFA step (upstream's login app registers
     * the backup method after a verification when it is missing).
     *
     * @return string[]|null
     */
    public function issueIfMissing(Member $member): ?array
    {
        $backupMethod = MethodRegistry::singleton()->getBackupMethod();
        if (!$backupMethod) {
            return null;
        }
        $registered = $member->RegisteredMFAMethods();
        if (!$registered->exists() || $registered->find('MethodClassName', get_class($backupMethod))) {
            return null;
        }
        try {
            $store = Injector::inst()->create(StoreInterface::class, $member);
            $codes = $backupMethod->getRegisterHandler()->start($store)['codes'] ?? null;
        } catch (Throwable $e) {
            $this->logger?->warning('Recovery codes could not be generated: ' . $e->getMessage());
            return null;
        }
        return is_array($codes) && $codes ? array_values(array_map('strval', $codes)) : null;
    }
}
