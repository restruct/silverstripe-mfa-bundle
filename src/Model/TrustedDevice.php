<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Model;

use SilverStripe\Control\Cookie;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\ORM\DataObject;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;
use SilverStripe\Security\Security;

/**
 * A browser a member chose to trust after completing the MFA check: for `lifetime_days` (absolute, not
 * sliding) a login from it skips the second factor. Opt-in per project (`enabled`), and per login (the
 * member ticks the checkbox on the login form).
 *
 * The cookie holds `<ID>:<token>`. The token is 32 random bytes, stored only as a SHA-256 hash, so the
 * cookie is useless without its row and a database read does not yield a usable cookie. The row is
 * bound to one member: a cookie presented for another member's login is ignored.
 *
 * Revoked by deleting the row: the member (or an admin with MFA_ADMINISTER_REGISTERED_METHODS) in the
 * member's CMS fields, and all of a member's rows on a password change (TrustedDeviceMemberExtension).
 *
 * @property string $TokenHash
 * @property string $Expires
 * @property string $LastUsed
 * @property string $Label
 * @property int $MemberID
 * @method Member Member()
 */
class TrustedDevice extends DataObject
{
    private static string $table_name = 'MFABundle_TrustedDevice';

    /**
     * @config
     * Off by default: a project switches it on, and only then does the login form show the checkbox.
     */
    private static bool $enabled = false;

    /**
     * @config
     * How long a trusted device skips MFA, counted from the check that trusted it (not extended by use).
     */
    private static int $lifetime_days = 30;

    /**
     * @config
     */
    private static string $cookie_name = 'mfa_trusted_device';

    private static array $db = [
        'TokenHash' => 'Varchar(64)',
        'Expires' => 'Datetime',
        'LastUsed' => 'Datetime',
        'Label' => 'Varchar(255)',
    ];

    private static array $has_one = [
        'Member' => Member::class,
    ];

    private static array $indexes = [
        'Expires' => true,
    ];

    private static array $summary_fields = [
        'Label' => 'Device',
        'Created.Nice' => 'Trusted since',
        'LastUsed.Nice' => 'Last used',
        'Expires.Nice' => 'Expires',
    ];

    private static string $default_sort = 'Created DESC';

    /** the list's column titles, translated (summary_fields labels with a dot in the key are not) */
    public function summaryFields()
    {
        return [
            'Label' => _t(__CLASS__ . '.LABEL', 'Device'),
            'Created.Nice' => _t(__CLASS__ . '.CREATED', 'Trusted since'),
            'LastUsed.Nice' => _t(__CLASS__ . '.LAST_USED', 'Last used'),
            'Expires.Nice' => _t(__CLASS__ . '.EXPIRES', 'Expires'),
        ];
    }

    public static function isEnabled(): bool
    {
        return (bool) static::config()->get('enabled');
    }

    public static function lifetimeDays(): int
    {
        return max(1, (int) static::config()->get('lifetime_days'));
    }

    /**
     * Trust the current browser for this member: write the row and set the cookie.
     * Returns the cookie value (for tests; the browser gets it through the Cookie API).
     */
    public static function trust(Member $member, ?HTTPRequest $request = null): string
    {
        $token = bin2hex(random_bytes(32));
        $device = static::create();
        $device->MemberID = $member->ID;
        $device->TokenHash = hash('sha256', $token);
        $device->Expires = date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() + static::lifetimeDays() * 86400);
        $device->Label = mb_substr((string) ($request ? $request->getHeader('User-Agent') : ''), 0, 255);
        $device->write();

        $value = $device->ID . ':' . $token;
        # httpOnly, secure on https; SameSite comes from Cookie.default_samesite (Lax)
        Cookie::set(static::config()->get('cookie_name'), $value, static::lifetimeDays(), null, null, Director::is_https(), true);

        return $value;
    }

    /**
     * The member's valid, unexpired device row matching the cookie, or null. Any mismatch (malformed
     * value, unknown ID, other member, wrong token, expired) is null, never an error.
     */
    public static function findForCookie(Member $member, ?string $value): ?TrustedDevice
    {
        if (!$value || !preg_match('/^(\d+):([0-9a-f]{64})$/', $value, $m)) {
            return null;
        }
        /** @var TrustedDevice|null $device */
        $device = static::get()->byID((int) $m[1]);
        if (!$device || (int) $device->MemberID !== (int) $member->ID) {
            return null;
        }
        if (!hash_equals((string) $device->TokenHash, hash('sha256', $m[2]))) {
            return null;
        }
        if (strtotime((string) $device->Expires) <= DBDatetime::now()->getTimestamp()) {
            return null;
        }

        return $device;
    }

    /**
     * Whether the current request comes from a browser this member trusted; records the use.
     */
    public static function isTrustedBrowser(Member $member): bool
    {
        if (!static::isEnabled()) {
            return false;
        }
        $device = static::findForCookie($member, Cookie::get(static::config()->get('cookie_name')));
        if (!$device) {
            return false;
        }
        $device->LastUsed = DBDatetime::now()->getValue();
        $device->write();

        return true;
    }

    /**
     * The checkbox field name on the login form; its value travels with the login data through the MFA store.
     */
    public static function formFieldName(): string
    {
        return 'MFATrustDevice';
    }

    /** the member themselves, or an MFA administrator */
    private function isOwnerOrAdmin(?Member $member): bool
    {
        $member = $member ?: Security::getCurrentUser();
        if (!$member) {
            return false;
        }

        return (int) $member->ID === (int) $this->MemberID
            || Permission::checkMember($member, 'MFA_ADMINISTER_REGISTERED_METHODS');
    }

    public function canView($member = null)
    {
        return $this->isOwnerOrAdmin($member);
    }

    public function canDelete($member = null)
    {
        return $this->isOwnerOrAdmin($member);
    }

    /** rows are only made by trust(), and never edited */
    public function canEdit($member = null)
    {
        return false;
    }

    public function canCreate($member = null, $context = [])
    {
        return false;
    }
}
