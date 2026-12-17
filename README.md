# Silverstripe MFA bundle

Multi-factor authentication for Silverstripe in one install: every member, CMS user or not, sets up an
authenticator app (TOTP) or a passkey (WebAuthn: Touch ID, Windows Hello, a password manager or a
security key), with a grace period to do it in. A passkey also signs a member in on its own. Administrators can reset one member's MFA, and your users get help pages
in their own language. For Silverstripe 5 and 6.

![The Silverstripe login screen after the password: "Add extra security to your account", explaining how multi-factor authentication works, with a "Get started" button and a "Setup later" link for the grace period](docs/images/login-mfa-prompt.png)

*Maintained by [Restruct](https://github.com/restruct). If this module saves you time, you can
[support ongoing maintenance](https://github.com/sponsors/restruct).*

## Upstream MFA is a framework, not a finished setup

`silverstripe/mfa` provides the multi-factor login flow, but on its own MFA stays optional and it
brings no authenticator method of its own: you install the methods yourself, set a secret key,
switch on "MFA required" in Settings and choose a grace period. The security key method then
accepts external keys only (USB/NFC), so Touch ID, Windows Hello and other built-in authenticators
are not offered. The help links point your editors to
Silverstripe's user guide, and to reset one member's authenticator an administrator has only the
account reset email, which resets their password as well. A few upstream defects get in the way
too: a site title that is empty or contains a colon makes authenticator-app registration fail with
a 500, and every wrong password counts twice towards the account lockout.

## One install: MFA required, two methods, tools for administrators

- **MFA required for every member** from the first `dev/build`, CMS access or not (since 1.14), with
  a 6-month grace period in which they can choose "Setup later"
  ([section 4](#4-mfa-requirement-enabled-by-default), [section 10](#10-mfa-for-every-member-on-by-default)).
- **Two methods to choose from**: an authenticator app (TOTP: Google Authenticator, 1Password,
  Authy and the like) and a security key or the device's own biometrics (WebAuthn: USB/NFC keys,
  Touch ID, Face ID, Windows Hello, passkeys), plus upstream's recovery codes. It bundles
  `silverstripe/mfa`, `silverstripe/totp-authenticator` and `silverstripe/webauthn-authenticator`.
- **Authenticator-app settings that hold**: issuer name, period and algorithm are configurable, and
  period and algorithm are used to check the code, not only to build the QR code. Tokens registered
  on a dev or test site are labelled `(DEV)` or `(TEST)`. An empty site title, or one with a colon,
  no longer breaks registration ([section 2](#2-configure-totp-settings-optional)).
- **Password reset cannot skip MFA** (CVE-2026-55186). On CMS 5, upstream asks for the second factor
  only when the change password form is shown, so posting the form directly changed the password
  and logged the member in without it; upstream disclosed this without a fix for CMS 5. The bundle
  requires a completed MFA check, made for that same member, before a reset is accepted. Projects
  that run `composer audit` can ignore `PKSA-xxk3-rjxm-jftv` with that reason once this release is
  installed.
- **A "Registered MFA Methods" list on each member**, so an administrator can delete a method and
  have that member register again.
- **Help pages** at `/mfa-help/` in five languages, linked from the login screens.
- **Optional: each login attempt counted once** instead of twice
  ([section 6](#6-count-each-login-attempt-once-optional-opt-in)).
- **Sign in with a passkey**: a passkey with fingerprint, face or PIN is the whole login, several
  named passkeys per member, offered once after a password login
  ([section 8](#8-sign-in-with-a-passkey-on-by-default)).
- **A second factor for every member who set one up**, also without CMS access: a password login of
  a member with a registered method always asks for it, and the first passkey comes with recovery
  codes ([section 9](#9-mfa-for-members-without-cms-access)).
- **Every member's own CMS profile** (`admin/myprofile`), also without CMS access: their details,
  passkeys, MFA methods and recovery codes, and nothing else of the CMS
  ([section 11](#11-your-own-profile-for-every-member)).
- **MFA for every member, as one setting** (on by default since 1.14): the setup prompt at login for
  members without CMS access too, and one line of YAML to limit it to CMS users again
  ([section 10](#10-mfa-for-every-member-on-by-default)).

### Members register an authenticator app or a passkey

![The "Register with authenticator app" step of the login: a QR code to scan and, next to it, the same secret as a code to type into the app by hand, with Next and Back buttons](docs/images/totp-scan.png)

The screenshot is from a throwaway test host: the secret shown belongs to a test account that no
longer exists.

**Authenticator app (TOTP)**
1. A secret is generated and encrypted with `SS_MFA_SECRET_KEY`
2. The QR code shows your configured issuer name, with the environment label on dev and test sites (e.g. `My Site (DEV)`)
3. User scans with Google Authenticator, Authy, 1Password, etc.
4. On login, user enters the 6-digit code from their app

**Passkey (WebAuthn)**, shown to members as "Passkey"
1. User registers their authenticator (Touch ID, Windows Hello, a password manager, a USB key)
2. A credential is stored, tied to your domain
3. On login, user taps their key or uses biometrics; a passkey can also be the whole login ([section 8](#8-sign-in-with-a-passkey-on-by-default))

**Note:** WebAuthn credentials are domain-specific. Not recommended with `silverstripe/subsites` as each subsite domain would need separate credentials.

### Administrators can reset one member's MFA

![A member's edit form in Security: upstream's MFA summary ("Authenticator app (default): Registered", "Recovery codes: Created") and below it the bundle's "Registered MFA Methods" list with the authenticator app and the recovery codes, each with a Delete action](docs/images/admin-registered-methods.png)

Admins with the `MFA_ADMINISTER_REGISTERED_METHODS` permission can manage MFA for other users:

1. Go to **Security > Users** and edit a user
2. Find the **Registered MFA Methods** GridField, directly below the user's MFA settings (only shown for users with MFA configured)
3. Delete any MFA methods to force the user to re-register

When all MFA methods are removed, the user will be prompted to set up MFA again on their next login.

**Note:** This GridField only appears when viewing other users' accounts, not your own (use the standard MFA interface for self-management).

#### Alternative: Account Reset Email

SilverStripe MFA also includes a built-in "Send account reset email" button that sends the user a link to reset both their password and MFA settings. This is useful when you want the user to verify their identity via email.

### Help pages for your users

![The bundle's help page "Setting Up Authenticator App", with tabs for Overview, Authenticator App, Security Key and Backup Codes, and sections on what you need, setup, logging in and problems](docs/images/help-totp.png)

This bundle includes translatable help pages served at `/mfa-help/`:

| URL | Content |
|-----|---------|
| `/mfa-help/` | Overview of MFA |
| `/mfa-help/totp` | Authenticator app setup |
| `/mfa-help/webauthn` | Passkey setup (security keys included) |
| `/mfa-help/backup-codes` | Backup codes explanation |

Help pages automatically display in the logged-in user's CMS locale (from `Member.Locale`), falling back to the site's default locale. Translations are included for: English, Dutch, German, French, and Spanish.

The login screens link to these pages: the bundle sets `user_help_link` on the MFA handlers (see
[Help link settings](#help-link-settings-set-by-this-bundle)).

#### Disabling Help Pages

To disable the built-in help pages entirely, set `DISABLE_MFA_HELP` as an environment variable:

```env
# .env
DISABLE_MFA_HELP=1
```

A `define('DISABLE_MFA_HELP', true)` in `app/_config.php` does not work: the route is decided when
the configuration is built, before `_config.php` files run, so the pages keep answering.

The login screens still link to `/mfa-help/` after that: point the help links elsewhere, or set
them to empty strings (see [Customizing Help Content](#customizing-help-content)).

#### Changing the URL Segment

To serve help pages at a different URL (e.g., `/hulp/`):

1. Disable the default route via `DISABLE_MFA_HELP`
2. Configure your custom URL segment and Director rule:

```yaml
# app/_config/mfa-help.yml
Restruct\MFABundle\Controllers\MFAHelpController:
  url_segment: 'hulp'

SilverStripe\Control\Director:
  rules:
    'hulp': 'Restruct\MFABundle\Controllers\MFAHelpController'
```

3. Update the help URLs to match your custom segment:

```yaml
SilverStripe\TOTP\RegisterHandler:
  user_help_link: '/hulp/totp'

SilverStripe\WebAuthn\RegisterHandler:
  user_help_link: '/hulp/webauthn'

SilverStripe\MFA\Authenticator\LoginHandler:
  user_help_link: '/hulp/'

SilverStripe\MFA\BackupCode\RegisterHandler:
  user_help_link: '/hulp/backup-codes'
```

#### Customizing Help Content

Override the translations via lang files in your project, or point to your own URLs:

```yaml
SilverStripe\TOTP\RegisterHandler:
  user_help_link: 'https://your-site.com/help/totp'

SilverStripe\WebAuthn\RegisterHandler:
  user_help_link: 'https://your-site.com/help/security-keys'

SilverStripe\MFA\Authenticator\LoginHandler:
  user_help_link: 'https://your-site.com/help/mfa'

SilverStripe\MFA\BackupCode\RegisterHandler:
  user_help_link: 'https://your-site.com/help/backup-codes'
```

To disable help links entirely, set them to empty strings.

### Touch ID, security key or passkey: WebAuthn authenticator types

WebAuthn supports different authenticator types with different trade-offs:

#### Platform vs Cross-Platform

| Type | Examples | Pros | Cons |
|------|----------|------|------|
| **Platform** | Touch ID, Face ID, Windows Hello | Free, built-in, convenient | Tied to single device |
| **Cross-platform** | YubiKey, USB/NFC security keys | Portable, works anywhere | Requires purchasing hardware |

#### Passkeys (Synced Credentials)

Modern browsers support **passkeys**: WebAuthn credentials that sync across devices:

- **iCloud Keychain**: Syncs across Apple devices (Mac, iPhone, iPad)
- **Google Password Manager**: Syncs across Chrome browsers logged into same Google account
- **Password managers**: 1Password, Bitwarden, Proton Pass can store passkeys

When a user registers WebAuthn with `authenticator_attachment: ~` (both), the browser offers choices:
1. **This device** (platform): Touch ID/Face ID, may sync via iCloud/Google
2. **Security key** (cross-platform): USB/NFC hardware key
3. **Phone/tablet**: Use another device via QR code

Users can register multiple authenticators for redundancy.

#### Recommendation

This bundle defaults to `authenticator_attachment: ~` (allow both) for maximum flexibility. Users can choose based on their needs:
- Office workers with one machine -> Touch ID
- Mobile workers -> Synced passkey or hardware key
- High-security environments -> Hardware keys only (`'cross-platform'`)

## Requirements

- Silverstripe 5.4 or newer, or 6
- PHP 8.1 or newer (Silverstripe 6 itself requires PHP 8.3)
- `ext-bcmath` PHP extension (required by WebAuthn)
- HTTPS for the security key (WebAuthn) method: on plain HTTP upstream shows it as unsupported

## Version compatibility

| Branch | Module version | Silverstripe | PHP |
|--------|----------------|--------------|-----|
| `main` | `1.5.0` and later | `^5.4 \|\| ^6` | `^8.1` |
| (tags only) | `0.1` - `1.4.x` | `^5` | `^8.1` |

`main` is the only maintained line: it supports every Silverstripe version this module targets, so
there is no separate maintenance branch. Silverstripe 4 is not supported.

**`composer.json` is the source of truth** for exact constraints; this table is a quick reference.

## Installation

```bash
composer require restruct/silverstripe-mfa-bundle
```

Then add `SS_MFA_SECRET_KEY` to `.env` ([section 1](#1-set-encryption-key-required)) and run
`dev/build`. That's it. MFA is enforced with a 6-month grace period out of the box.

### Upgrading to 1.16: the authenticator-app link opens its setup

**Behaviour change.** On the passkey offer that replaces upstream's setup prompt, **"Use an authenticator
app instead" now opens the authenticator app's setup straight away** (its QR code), not upstream's
introduction ("Add extra security to your account", "Get started", "Setup later") with its list of
methods. "Back" on that screen still leads to upstream's list, and the recovery codes follow as before.
Where the site cannot use the authenticator app (no `SS_MFA_SECRET_KEY`, or TOTP left out of
`MethodRegistry.methods`) the offer no longer shows the link; the member still has "Set up a passkey"
and "Not now".

How, in upstream terms: the link sends the member to upstream's MFA screen with `?register=totp`. A new
extension on `SilverStripe\MFA\Authenticator\LoginHandler` (`MFARegisterMethodExtension`, its
`afterCallActionHandler` hook) adds one small script there, `client/dist/js/mfa-register-method.js`,
only when that parameter names a method the site has and can use. The script registers an Injector
transformation of upstream's `mfaRegister` Redux reducer (the documented way to customise another
module's React state): when the app has loaded the methods and still shows its introduction, it opens
that method's registration, as "Get started" and the method's tile would. Upstream's React bundle,
templates and endpoints are not replaced; every registration request is checked by upstream as before.
New dependency on upstream internals: that reducer's action type and screen numbers; a change there
shows up in the browser tests (`ui-review.spec.ts`), and the screen then falls back to upstream's
introduction.

1.16 also changes the offer's copy and layout (mic's passkey UI review, 2026-12-17): the line for a
member without a second factor reads "If you sign in with your password, you'll also need your passkey.
You'll get recovery codes in case you lose your device."; the authenticator-app link sits above "Not
now"; the sign-in helper and the signed-in login screen follow the same type scale. Nothing to run: no
schema change.

### Upgrading to 1.15: the passkey offer instead of the setup prompt

**Behaviour change.** A member without a second factor who may still skip setting one up (the grace
period, or "MFA Required" off) no longer meets upstream's MFA setup prompt ("Add extra security to your
account") after the password: **they are signed in and get the passkey offer** instead, with "Set up a
passkey", "Not now" and "Use an authenticator app instead"
([section 8](#8-sign-in-with-a-passkey-on-by-default)). Nothing else moves:

- **Where setting up is mandatory** (the grace period is over, or "MFA Required" without a grace period),
  upstream's setup screen stays: the member is not signed in before a second factor exists.
- **Where the browser cannot use passkeys**, or passkeys do not work on the site (no HTTPS, webauthn-lib
  older than 5.3.13, `PasskeyLogin.enabled: false`), upstream's setup prompt stays, with "Setup later".
- **Members with a method** get the MFA step as before (section 9), a trusted browser still skips it
  (section 7), the CMS re-login stays password-only, and the passkey login is unchanged.
- **"Not now" is upstream's "Setup later"**: same database and session state, and the next login asks
  again. It no longer snoozes the offer for 30 days for these members; the snooze stays for members whose
  MFA setup is complete.
- **A front end with its own login form** gets the offer only where it renders the bundle's passkey block
  (the framework's `MemberLoginForm`, which carries the `PasskeySupported` field passkey.js fills in);
  any other form keeps upstream's prompt.

To keep upstream's prompt everywhere, as up to 1.14:

```yaml
Restruct\MFABundle\Passkey\PasskeyLogin:
  offer_replaces_setup_prompt: false
```

A project that replaces `SilverStripe\MFA\Service\EnforcementManager` with its own class (not the
bundle's) keeps upstream's prompt. Nothing to run: no schema change.

**What 1.15 changes in upstream's code: nothing replaced.** No upstream template, React component or
controller is overridden; upstream's setup screen and its skip run as shipped. 1.15 works through hooks
the bundle already had:

| Upstream class | How the bundle touches it | Since | 1.15 |
|----------------|---------------------------|-------|------|
| `SilverStripe\MFA\Service\EnforcementManager` | Injector replacement (subclass) | 1.10 | changed: `shouldRedirectToMFA()` answers false on the login POST where the offer replaces the prompt |
| `SilverStripe\Security\MemberAuthenticator\LoginHandler` (and mfa's subclass) | extension, `afterLogin` | 1.11 | changed: flags the offer in place of the prompt |
| `SilverStripe\Security\Security` | extension, passkey actions | 1.11 | changed: `passkeyofferothermethod`; "Not now" calls upstream's public `skipRegistration()` |
| `SilverStripe\Security\MemberAuthenticator\MemberLoginForm` | extension, passkey block | 1.11 | changed: the hidden `PasskeySupported` field |
| `SilverStripe\Control\Director` | middleware (`PasskeyOfferMiddleware`) | 1.11 | unchanged |
| `SilverStripe\MFA\Authenticator\LoginHandler` | opt-in Injector replacement `SingleCheckLoginHandler` (1.6); extension, trusted devices (1.10) | 1.6 | unchanged |
| `SilverStripe\MFA\Authenticator\ChangePasswordHandler` | Injector replacement (subclass) | 1.9.1 | unchanged |
| `SilverStripe\TOTP\RegisterHandler`, `SilverStripe\TOTP\VerifyHandler` | Injector replacements (subclasses, 1.8); extension `TOTPConfigExtension` (1.7) | 1.7 | unchanged |
| `SilverStripe\WebAuthn\RegisterHandler`, `SilverStripe\WebAuthn\VerifyHandler` | Injector replacements (subclasses) | 1.11 | unchanged |
| `SilverStripe\SiteConfig\SiteConfig`, `SilverStripe\Security\Member`, `SilverStripe\MFA\Model\RegisteredMethod`, `SilverStripe\Admin\LeftAndMain` | extensions | 1.x | unchanged |
| `SilverStripe\Admin\CMSProfileController`, `EnforcementManager.requires_admin_access`, the handlers' `user_help_link`, WebAuthn `authenticator_attachment`, login-forms' `excluded_actions` | config values | 1.x | `excluded_actions`: one more action |

One new dependency on upstream internals: "Use an authenticator app instead" sets up the session state
upstream's `doLogin()` sets up before its MFA screen (the `StoreInterface` store, sudo mode,
`MFALogin.additionalData` and `.mustLogin`), so a change to those in silverstripe/mfa shows up in the
bundle's tests (`PasskeyOfferReplacesPromptTest`), not silently.

### Upgrading to 1.14: MFA for every member

**Behaviour change.** From 1.14 the bundle sets `EnforcementManager.requires_admin_access: false`
(upstream: `true`; opt-in in 1.13): **every member without a method gets upstream's MFA setup prompt
after the password at their next login**, CMS access or not, under the same "MFA Required" and grace
period as CMS users ([section 10](#10-mfa-for-every-member-on-by-default)). Before you deploy:

- **Check the grace period** (Settings > Access with `show_mfa_settings: true`, otherwise
  `SiteConfig.MFAGracePeriodExpires` in the database). It dates from the `dev/build` that first
  installed the bundle; once it is over, a member without a method cannot sign in until they have set
  one up. On a site that installed the bundle more than 180 days ago that is every front-end member, at
  once. Move the date on (Settings > Access, or the database) if your members need time.
- **Check that the members can set up a method.** The authenticator app needs `SS_MFA_SECRET_KEY`
  ([section 1](#1-set-encryption-key-required)); the passkey (WebAuthn) method needs HTTPS. Without
  either, a member past the grace period has nothing to register and cannot sign in.
- **Check your front-end login flows.** A login through the framework's login form (`Security/login`,
  login-forms, a themed copy) continues to upstream's MFA screen, `Security/login/default/mfa`, and
  signs in only after it. A JavaScript login that posts the form and expects a signed-in session now
  gets that screen instead; send the member to it. Logins that bypass the framework's login handler
  (single sign-on, API tokens, your own `IdentityStore::logIn()`) get no MFA at all, as before.
- **The passkey offer after login** goes only to members whose MFA setup is complete; the others meet
  the setup prompt, which offers the passkey too ([section 8](#8-sign-in-with-a-passkey-on-by-default)).
- **A passkey without recovery codes** (added on 1.11) no longer signs a member without CMS access in on
  its own: their next password login asks for the passkey and shows the recovery codes, as for CMS users.

To keep MFA for CMS users only, as up to 1.13, set upstream's value in your project's YAML:

```yaml
SilverStripe\MFA\Service\EnforcementManager:
  requires_admin_access: true
```

Members who registered a method keep getting the MFA step either way (section 9). Nothing to run: no
schema change.

### Upgrading to 1.13: every member can open their own CMS profile

**Behaviour change.** From 1.13 a signed-in member without CMS access can open `admin/myprofile`: the
CMS shell with an empty menu and their own profile, where they change their name, email, password
and language, and manage their passkeys, MFA methods and recovery codes
([section 11](#11-your-own-profile-for-every-member)). No other admin section opens for them. Check
the email point in section 11 if your site trusts a member's email address. To keep the profile
closed, set upstream's value back in your project's YAML:

```yaml
SilverStripe\Admin\CMSProfileController:
  required_permission_codes: 'CMS_ACCESS'
```

To show these members a plainer page (no empty menu, logo or help menu, the site name as title),
add `restruct/silverstripe-login-branding` ^2.2 and set its
`Restruct\SilverStripe\AdminBranding\CMSProfileBrandingExtension.tone_down: 'no_cms_access'`
(section 11).

The passkey offer after login links to the profile ("Manage your passkeys") where it is open. Who
gets the MFA step is unchanged; MFA for every member is a setting of its own
([section 10](#10-mfa-for-every-member-on-by-default)), off in this release (on since 1.14). Nothing to run: no
schema change.

### Upgrading to 1.12: front-end members with a passkey get the MFA step

**Behaviour change.** On 1.11 a member without CMS access who added a passkey (the offer after login)
still signed in with email and password alone. From 1.12 every member with a registered method gets
the MFA step after the password and confirms with the passkey or a recovery code
([section 9](#9-mfa-for-members-without-cms-access)). Signing in with the passkey itself works as
before. Members without a passkey or other method see no change.

Members who added a passkey on 1.11 have no recovery codes yet. The first password login after the
upgrade asks for the passkey and then shows them a set of recovery codes to save before it completes
(upstream's MFA screen does this for any member whose setup lacks them); adding another passkey also
gives them a set. Until they have done either, losing that passkey means an administrator must delete
all their methods, the recovery codes included (Security > Users, "Registered MFA Methods"). Nothing to run: no schema change.

### WebAuthn advisories: use the webauthn-lib 5 fork

`silverstripe/webauthn-authenticator` (5.3.x for CMS 5, 6.0.x for CMS 6) requires
`web-auth/webauthn-lib ^4.4`. Several advisories against webauthn-lib are fixed only in 5.3.13 and
later, so `composer audit` reports them and Composer may refuse the install. Upstream has no
webauthn-lib 5 release yet: the change
([silverstripe/silverstripe-webauthn-authenticator#229](https://github.com/silverstripe/silverstripe-webauthn-authenticator/pull/229),
for #228) is merged to branch `6` but not tagged (checked 2026-12-14). Passkey login
([section 8](#8-sign-in-with-a-passkey-on-by-default)) stays off until webauthn-lib 5.3.13 or newer is installed.
[restruct/silverstripe-webauthn-authenticator](https://github.com/restruct/silverstripe-webauthn-authenticator)
is a fork on webauthn-lib 5 with the package name unchanged. Its tags are `5.3.3-p1` for CMS 5 (PHP
8.2 or newer) and `6.0.1-p1` for CMS 6. Keys registered before the switch keep working. The bundle
needs no change for it: its `^5 || ^6` constraint accepts the fork's tags. Add the fork ahead of
Packagist:

```json
"repositories": [
    {"type": "vcs", "url": "https://github.com/restruct/silverstripe-webauthn-authenticator", "only": ["silverstripe/webauthn-authenticator"]}
]
```

If the project has a Packagist entry with an `exclude` list, add `silverstripe/webauthn-authenticator`
to it. Then run `composer update silverstripe/webauthn-authenticator web-auth/webauthn-lib -W` and
check with `composer audit`. Remove the repository entry again once upstream releases webauthn-lib 5
support.

## Configuration

### 1. Set encryption key (required)

Add to your `.env`:

```env
SS_MFA_SECRET_KEY="your-secure-random-key-here"
```

Generate a key:

```bash
php -r "echo bin2hex(random_bytes(32));"
```

### 2. Configure TOTP settings (optional)

Create `app/_config/mfa.yml`:

```yaml
# Settings via this bundle's extension
Restruct\MFABundle\Extensions\TOTPConfigExtension:
  issuer: 'My Company CMS'      # Name shown in authenticator apps
  period: 30                     # Seconds per code (default: 30)
  algorithm: 'sha1'              # sha1, sha256, sha512 (default: sha1)
  environment_label: ~           # null = automatic (see below), a string = always, false = never
  environment_label_format: '%s (%s)'  # sprintf: issuer, label

# Settings on SilverStripe's TOTP classes (set directly)
SilverStripe\TOTP\Method:
  code_length: 6                 # Digits per code, 6 to 8 (default: 6; see below)

SilverStripe\TOTP\RegisterHandler:
  secret_length: 16              # Length of generated secret (default: 16)
  user_help_link: 'https://example.com/mfa-help'  # Help link during setup
```

`period`, `algorithm` and `code_length` apply to new registrations: they go into the QR code, the
code is checked with them, and they are stored with the registration. A login is always checked
with the settings the member registered with (the login field also asks for the number of digits
the member registered with), so changing them later does not lock anyone out; members who should
move to the new settings register their app again. Registrations made before 1.8.0 keep 30 s /
SHA1, and registrations made before 1.9.0 keep 6 digits, which is what they were checked with.
Upstream applies `code_length` to the input field only, so without the bundle a value other than 6
accepts no code at all ([#7](https://github.com/restruct/silverstripe-mfa-bundle/issues/7)). Not
every authenticator app honours a non-default period, algorithm or number of digits; one that
ignores them cannot register.

To do this the bundle replaces `SilverStripe\TOTP\RegisterHandler` and `VerifyHandler` with
subclasses through the Injector (upstream has no hook where the code is checked). A project that
replaces those handlers itself should extend `Restruct\MFABundle\TOTP\RegisterHandler` /
`VerifyHandler` instead. Replace both or neither: a `VerifyHandler` that does not extend the
bundle's checks every login with 30 s / SHA1 / 6 digits and would lock out members registered with
other settings, so with a non-default period, algorithm or `code_length` the bundle then refuses the
registration (the member is asked to contact an administrator, and an error is logged).

**Rollback:** with a non-default `period` or `algorithm`, going back to 1.7.0 or earlier, or
removing the bundle, locks out every member registered with those settings: logins are then checked
with 30 s / SHA1 again. Likewise, with a `code_length` other than 6, going back to 1.8.0 or earlier,
or removing the bundle, locks out every member registered with that number of digits. Those members
have to register their app again (an administrator can reset their MFA).

#### Issuer

The issuer (the name most authenticator apps show) is the `issuer` config, else the SiteConfig
title, else `LeftAndMain.application_name`. Colons (`:` and `%3A`) are removed from each of them,
because the issuer is written into the otpauth URI as `issuer:account` and the TOTP library refuses
a colon. Without this, upstream `silverstripe/totp-authenticator` fails the registration with a 500
when the site title is empty or contains a colon (upstream issues #64 and #106): the bundle's
`RegisterHandler` builds the issuer safely in those two cases and leaves every other registration
to upstream unchanged. If no issuer is left at all, the token is registered without one.

#### Environment label on the issuer

So a token registered on a dev or test site is not mistaken for the live one, the bundle adds the
environment to the issuer (the title most authenticator apps show): `My Site (DEV)`,
`My Site (TEST)`. On live, and on any other environment type, nothing is added.

- `environment_label: ~` (default): automatic. Environment type `dev` gives `DEV`, `test` gives
  `TEST`. Anything else gets no label: `live`, and also an unexpected `SS_ENVIRONMENT_TYPE` value
  such as `Live` or `staging` (use a string label for those).
- `environment_label: 'STAGING'`: always use this string, whatever the environment type, live
  included (e.g. a staging site that runs as `live`).
- `environment_label: false`: never add a label.
- `SS_MFA_TOTP_ENVIRONMENT_LABEL` in `.env` wins over the config when it is set. Set it to a string
  to use that label. Leave it empty (`SS_MFA_TOTP_ENVIRONMENT_LABEL=` or
  `SS_MFA_TOTP_ENVIRONMENT_LABEL=""`) or set it to `false` to switch the label off. When the
  variable is not there at all, the config applies. Use `false` to switch it off: the `.env` parser
  reads `0`, `1` and `off` as text, so those become the label.
- `environment_label_format` is a `sprintf()` format with the issuer as the first argument and the
  label as the second. The default is `'%s (%s)'`; `'[%2$s] %1$s'` gives `[DEV] My Site`. A format
  that cannot be rendered, or that leaves the label out (`'%s'`), falls back to the default.

The label is added after the issuer is resolved (`issuer` config, then the SiteConfig title, then
`LeftAndMain.application_name`). If the issuer already carries the label (`issuer: 'My Site (DEV)'`,
or `'[DEV] My Site'` with a prefix format) it is not added a second time. Colons are
removed from the label and the result, because the issuer is written into the otpauth URI as
`issuer:account` and a colon would make registration fail.

Two things to know:

- **The label is baked into the token when it is registered.** The authenticator app stores the
  issuer it was given, so changing the config later does not rename existing tokens. To change the
  label on a token, remove it in the app and register the authenticator again.
- **A live database copied to a test site carries live's tokens, without the label.** They are the
  same secrets, so the codes keep working on the test site; the app simply shows them under the
  live name. Members who register again on the test site get a separate, labelled token.

### 3. Configure WebAuthn settings (optional)

By default, this bundle allows both platform authenticators (Touch ID, Windows Hello, Face ID) and cross-platform authenticators (USB security keys). You can restrict this:

```yaml
SilverStripe\WebAuthn\RegisterHandler:
  # null = both types (default set by this bundle)
  # 'platform' = biometrics only (Touch ID, Windows Hello)
  # 'cross-platform' = security keys only (SilverStripe default)
  authenticator_attachment: ~

  # Custom help link shown during setup
  user_help_link: 'https://example.com/webauthn-help'
```

**Note:** WebAuthn requires HTTPS and a supported browser (Chrome, Firefox, Safari, Edge).


### 4. MFA requirement (enabled by default)

This bundle enables "MFA Required" on every `dev/build`, including the very first one on an empty database, and hides the SiteConfig MFA settings (Settings > Access). Users will be prompted to set up MFA on their next login.

A **grace period of 6 months** is set by default, allowing users to skip MFA setup temporarily. After the grace period expires, MFA becomes mandatory.

```yaml
# Customize grace period (default: 180 days = 6 months)
Restruct\MFABundle\Extensions\SiteConfigMFAExtension:
  grace_period_days: 90   # 3 months
  # grace_period_days: 0  # No grace period - MFA required immediately
```

To show the MFA settings in SiteConfig:

```yaml
Restruct\MFABundle\Extensions\SiteConfigMFAExtension:
  show_mfa_settings: true
```

With the fields shown, "MFA Required" is the administrator's setting. `dev/build` switches it on
only when it creates the SiteConfig record, which is the first build of a fresh database; after
that, a build leaves it as it is, so an administrator who turns it off in Settings > Access keeps it
off. Adding the bundle to an existing site with `show_mfa_settings: true` therefore does not turn
MFA on: switch it on in Settings > Access. The grace period follows the same rule: `dev/build`
fills in an empty grace-period date only on a fresh database, so a date the administrator cleared
stays cleared. In either mode a grace-period date that is already set is never overwritten.

**Check "MFA Required" after the first build of a new site** (with `show_mfa_settings: true`). The
bundle tells a fresh database from an existing site by whether the current `dev/build` creates the
SiteConfig row. If other code (another module, a `requireDefaultRecords()` of your own) creates that
row earlier in the same build, the bundle sees an existing site and leaves "MFA Required" off. Real
fresh builds with recipe-cms on CMS 5 and 6 switch it on; your build order may differ, so look at
Settings > Access once (mic, 2026-12-15: documented instead of a schema marker,
[#2](https://github.com/restruct/silverstripe-mfa-bundle/issues/2)). With the default
`show_mfa_settings: false` every build switches it on and this does not apply.

### 5. Disable during development (optional)

Add to `.env`:

```env
BYPASS_MFA=1
```

### 6. Count each login attempt once (optional, opt-in)

`silverstripe/mfa` checks the password twice on every login form submit that does not continue to
the MFA step: a wrong password, or a member who does not need MFA. Each check records a
`LoginAttempt`. So one wrong password counts as two failed attempts, and an account locks after 5
wrong passwords instead of the 10 set in `Member.lock_out_after_incorrect_logins`. A valid login
without MFA is also recorded twice. Upstream issue:
[silverstripe/silverstripe-mfa#421](https://github.com/silverstripe/silverstripe-mfa/issues/421).

This bundle ships a login handler that checks once per submit. It is off by default. Enable it in
your project's YAML:

```yaml
SilverStripe\Core\Injector\Injector:
  SilverStripe\MFA\Authenticator\LoginHandler:
    class: Restruct\MFABundle\Authenticator\SingleCheckLoginHandler
```

The handler only keeps the result of the first check and gives it to the second. The rest of the
login runs through the MFA and framework code unchanged, with the same extension hooks. Once you
enable it, the lockout follows `lock_out_after_incorrect_logins` again. If you doubled that value to
compensate, set it back.

### 7. Remember a device for 30 days (optional, opt-in)

Members who log in to the CMS every day can skip the second factor on a browser they trust. It is off
by default. Enable it in your project's YAML:

```yaml
Restruct\MFABundle\Model\TrustedDevice:
  enabled: true
  # lifetime_days: 30
```

Once enabled, the login form shows an unticked "Remember this device for 30 days" checkbox. A member
who ticks it and then passes the MFA check is not asked for the second factor from that browser
until the period ends. The period is counted from that check. Using the device does not extend it.

- The browser gets an httpOnly cookie that holds a random token. The database stores only a hash of
  it, so the cookie is useless without its row, and reading the database yields no usable cookie.
- A device row belongs to one member. Another member's login from the same browser still asks for
  the second factor.
- A member sees their trusted devices in their profile and can delete one. So can an administrator
  with "Administer MFA methods" on that member's record. The next login from that browser asks again.
- A password change deletes all of the member's devices: by the member, by a reset link, or set by an
  administrator in the member's CMS form.
- A member who has not registered a method yet is never skipped.

`silverstripe/mfa` has no hook before it decides to ask for MFA, so this replaces
`SilverStripe\MFA\Service\EnforcementManager` through the Injector. While the feature is off, the
replacement gives upstream's answers apart from the rule in [section 9](#9-mfa-for-members-without-cms-access). A project that replaces the same class must extend
`Restruct\MFABundle\Service\EnforcementManager` to keep the feature.

### 8. Sign in with a passkey (on by default)

The login form gets a **"Sign in with a passkey"** button above the email and password fields, with
"Or use email and password" between them. A passkey with the device's fingerprint, face or PIN signs
the member in on its own: no password, and no second step, because the passkey is both factors. Saved
passkeys are also offered in the email field's autofill. Email and password, followed by MFA, keep
working as before. A line under the button tells a member without a passkey to sign in with their
password first: a passkey is set up after a password login (the offer below, or the profile), and the
browser never tells the site that a visitor has none, so cancelling the browser's passkey dialog
repeats that hint.

- **It is the WebAuthn method, renamed "Passkey".** There is no second method: the same registration
  is the second step after a password and the passkey login. New registrations ask the browser for a
  passkey that can sign in without a username where the authenticator can make one, with user
  verification preferred. An older security key that cannot store one still registers and works as
  second step only; the member's list marks it "Second step only". So does a passkey registered
  without user verification (for example a password manager set to unlock without any check): it
  cannot sign in alone until the member turns the check on in that app, and the note goes after the
  first sign-in that does verify them.
- **Several passkeys per member, with names.** The member's CMS profile lists their passkeys: name
  (from the provider where known, such as "iCloud Keychain" or "1Password", and renamable), when it
  was added and last used. Members add, rename and remove them there, in sudo mode: the profile form
  is read-only until the member has confirmed their password. (`fresh_login_minutes` after a password
  login covers adding a passkey on the offer only, not the profile. The window belongs to the password
  login: reloading the offer does not start a new one, so an unattended signed-in browser cannot add
  a passkey without the password. Once it ends, the offer shows "This page has expired", with the way
  on: the profile after confirming the password, or signing in again where the profile is closed.
  It shows before a click when the tab becomes visible or regains focus, and after a click the server
  answers `{"code": "expired"}`; it looks like login-branding's expired login page notice.) Every passkey added or removed sends the member
  upstream's "method added/removed" email. While MFA is required, the last passkey of a member who
  has no other method cannot be removed (upstream's rule for the last method); the member is told so.
- **MFA "Reset" replaces all passkeys.** "Reset" on the Passkey method in the MFA screen (the
  member's own, or registering it again during login) is upstream's registration, which keeps only
  the new passkey and drops every other one of that member: there it means "start over". An
  administrator who deletes a member's Passkey method (Security > Users, "Registered MFA Methods")
  removes all their passkeys too.
- **The first passkey comes with recovery codes.** A member who adds a passkey on the offer or in their
  profile and has no recovery codes yet gets a set straight away, shown once with "Copy codes",
  "Download" and "I have saved them", as the MFA screen shows them after a first method. Without them, a
  member whose only method is that passkey could not sign in after losing it: the password login and
  the password reset both ask for the second factor ([section 9](#9-mfa-for-members-without-cms-access)).
  A member who already has recovery codes never gets a second set this way.
- **Offered once after a password login** to a member without a passkey that can sign in on its own,
  on the first page after the login. That includes the signed-in login screen: a login without a
  BackURL lands there (`Security/login/default`), and since 1.15.1 the offer comes there too, in place
  of the setup prompt as well as after it. "Not now" asks again after 30 days. Not offered to a member who
  still has to finish their MFA setup (for example the backup codes), because a passkey could not
  sign them in yet.
- **"Add a passkey on this device" (offer variant C, since 1.17).** A member who already has a passkey
  that signs in on its own, but signs in with their password, gets the offer too, with its own button,
  help line and text. The site cannot know which device holds a passkey, but a password login by such a
  member hints that this one has none (a passkey that does not sync, a new computer). It comes also when
  the MFA step of that login was done with a passkey, for example from a phone through the browser's QR
  code: that was still a password login on this device. A passkey login never shows it. "Not now" is for
  that login only: nothing is stored, and the next password login, on any device, may offer it again (an
  earlier 30-day snooze of the offer without a passkey does not hold it back either). To snooze it for some
  days instead, set `PasskeyLogin.offer_new_device_snooze_days`. On a device that does hold one of the member's passkeys, the browser refuses a second one and the
  offer says so ("Not now" is the way on). Switch it off with `PasskeyLogin.offer_on_new_device: false`.
- **In place of upstream's MFA setup prompt (since 1.15).** Since 1.14 MFA applies to every member
  ([section 10](#10-mfa-for-every-member-on-by-default)), so a member without any method meets
  upstream's setup prompt after the password. Where that prompt would let them skip ("Setup later":
  the grace period, or "MFA Required" off) and their browser can use passkeys, they get the offer
  instead, signed in as "Setup later" would sign them in:
  - **"Set up a passkey"** adds the passkey and its recovery codes: their MFA setup is complete, and
    the next password login asks for the passkey (or a recovery code).
  - **"Not now"** is upstream's "Setup later" itself (`skipRegistration()`): it sets
    `HasSkippedMFARegistration`, runs upstream's `onSkipRegistration` hook and asks again at the next
    login, as upstream's prompt does. No 30-day snooze here.
  - **"Use an authenticator app instead"** opens upstream's own setup screen for the member, with every
    method it offers and its "Setup later", for a member whose device cannot store a passkey. Since
    1.16 that screen opens on the authenticator app's setup, not on upstream's introduction ("Upgrading
    to 1.16" above), and the link is only there where the site can use the authenticator app. Like
    "Set up a passkey" it works within `fresh_login_minutes` of the password login: upstream's screen
    needs sudo mode, which the bundle starts for it only on that fresh password, as upstream starts it
    at login, and upstream ends it once the setup is complete or skipped.
  - **Where setting up is mandatory** (the grace period is over, or "MFA Required" without one),
    upstream's screen stays: the member is not signed in until a second factor exists, and the offer
    runs signed in. The passkey is one of the choices there (over HTTPS).
  - **Without passkeys** upstream's prompt stays: a browser without WebAuthn (the login form's
    `PasskeySupported` field, filled in by passkey.js, stays empty), or a site where passkey login is
    off (see "When it switches on" below). The CMS re-login form has no passkey block, so it keeps
    upstream's prompt too.
  - Switch it off with `PasskeyLogin.offer_replaces_setup_prompt: false`.
- **The offer's layout.** Since 1.14.1 it opens with the "Set up a passkey" button (no
  heading above it), then a help line, a line on what the password login does afterwards, "Not now",
  "How it works" in two lines, and "Manage your settings". Since 1.16 "Use an authenticator app instead"
  (where shown) comes before "Not now", and both lines have one size and colour. The line on the password login: for a member
  without a second factor yet (only where a site limits MFA to CMS users again), that it will also need
  the passkey and that recovery codes come with it; for a member who has one (an authenticator app, a
  security key), that their usual second step still works. Recovery codes alone do not count as a
  second factor here. "Manage your settings" opens the member's profile, where it is open to them
  ([section 11](#11-your-own-profile-for-every-member)).
- **What still applies to a passkey login:** a locked-out member stays locked out, the BackURL is only
  followed on this site, an expired password still has to be changed, and a member whose MFA
  registration is incomplete is sent to the password login. Every failure gets the same message, so
  it never tells whether the member, the passkey or the signature was wrong. One exception: a passkey
  that passes every other check but did not verify the person (no fingerprint, face or PIN) is told
  so, with what to do; only the holder of a valid passkey sees it, and nothing is stored or signed
  in. The endpoints sit under
  `Security/`, behind the framework's login rate limiter.
- **A passkey login is recorded** as a successful `LoginAttempt`, as a password login is. It never
  trusts the device (only a passed MFA check after the password does, [section 7](#7-remember-a-device-for-30-days-optional-opt-in)).
- **Not on the CMS's "session expired" re-login**, which stays password-only.
- **Passkeys the site no longer knows** (WebAuthn Signal API, since 1.14). The site tells the browser
  which passkeys it knows, so a password manager can hide or drop one that was removed: after a
  passkey login, on the member's profile and after a change there it passes the member's current list
  and name (`signalAllAcceptedCredentials()`, `signalCurrentUserDetails()`); a passkey login with a
  passkey the site does not know passes that one credential (`signalUnknownCredential()`). Supported
  by Chrome 132 and Safari 26 and newer, not by Firefox (MDN browser compat data, checked 2026-12-15);
  elsewhere nothing happens. What the password manager does with it is up to the manager: Google
  Password Manager applies it, others may ignore it, and the browser never reports back. A login never
  waits for it more than half a second. **What it reveals:** the failed login keeps the same status
  and message as every other failure and only adds a flag that the site does not know the passkey just
  offered; an unknown member gets the same flag, so it cannot be used to find accounts, and a known
  passkey whose check fails gets none. The lists and names go only to the signed-in member, about
  themselves. Switch it off with `PasskeyLogin.signal_credentials: false` when another application on
  the same host name has passkeys of its own: to this site those are unknown.
- **A passkey survives a password change or reset.** It is a login of its own, so after an account
  takeover changing the password is not enough: remove the passkeys the member does not recognise
  (their profile), or delete the member's Passkey method as an administrator.

**When it switches on.** All of these must hold, or the feature stays off without any setting:

- webauthn-lib **5.3.13 or newer**: the passkey login puts the library in front of visitors who are
  not signed in yet, where the second-factor step only runs it after a correct password. Upstream's
  `silverstripe/webauthn-authenticator` 6.0.1 and 5.3.3 still require webauthn-lib 4, so use the
  restruct fork ([WebAuthn advisories](#webauthn-advisories-use-the-webauthn-lib-5-fork)).
- HTTPS, or a `localhost` host name for local development (an IP address never works for passkeys).
- The WebAuthn method registered with MFA (it is, by this bundle).

To switch it off:

```yaml
Restruct\MFABundle\Passkey\PasskeyLogin:
  enabled: false
  # offer_after_login: true      # the offer after a password login
  # offer_snooze_days: 30        # "Not now" asks again after this
  # offer_on_new_device: true    # "Add a passkey on this device" to a member who has one (variant C)
  # offer_new_device_snooze_days: 0  # "Not now" on variant C: 0 = this login only
  # offer_replaces_setup_prompt: true  # the offer instead of upstream's setup prompt while it can be skipped (1.15)
  # fresh_login_minutes: 10      # adding a passkey without sudo mode just after a password login
  # signal_credentials: true     # tell the browser which passkeys the site knows (Signal API)
```

A project that replaces `SilverStripe\MFA\Service\EnforcementManager` with its own class must extend
`Restruct\MFABundle\Service\EnforcementManager` to keep the rule above for incomplete MFA setups.

### 9. MFA for members without CMS access

Upstream asks for MFA only from members with CMS access (`EnforcementManager.requires_admin_access`,
true by default): for anyone else it skips MFA before looking at their methods. Since 1.12 the bundle
asks **every member who has a registered MFA method** for it after a password login, CMS access or
not, and they confirm with any of their methods: a passkey, an authenticator app or a recovery code.
A front-end member who set up a passkey (offered to them after login since 1.11) therefore no longer
signs in with the password alone.

- **Members without a method get the setup prompt since 1.14**, through the bundle's default
  `requires_admin_access: false` ([section 10](#10-mfa-for-every-member-on-by-default)). Where a site sets it back to `true`, they get no
  setup prompt and no MFA step, and nothing changes on a front-end site until a member opts in by adding
  a passkey. CMS members get upstream's rules either way (MFA required with the grace period,
  [section 4](#4-mfa-requirement-enabled-by-default)).
- **Email is not a second factor here**, by design: there is no "send me a code" method.
- **A trusted browser still skips the step** when [section 7](#7-remember-a-device-for-30-days-optional-opt-in)
  is enabled. A passkey login is unchanged: the passkey is both factors.
- **Recovery.** The MFA screen and the passkey offer both give the member recovery codes with their
  first method ([section 8](#8-sign-in-with-a-passkey-on-by-default)). A member who lost their passkey
  signs in with email, password and a recovery code. A member who has neither left needs an
  administrator, who deletes all their methods, the recovery codes included, under Security > Users,
  "Registered MFA Methods" (or sends upstream's account reset email); the member then signs in with
  the password alone again. Deleting only the passkey leaves the recovery codes as their one method,
  and the MFA step then asks them to set up a new method after the code.
- **Members manage their methods in their own profile** (`admin/myprofile`), which the bundle opens to
  every member since 1.13 ([section 11](#11-your-own-profile-for-every-member)): passkeys, the
  authenticator app, "Reset codes" for the recovery codes. Upstream's method list lives in the CMS
  profile only (upstream's `docs/en/09_broadening-the-scope-of-mfa.md`); where a site closes the
  profile again, an administrator handles it as above.

`requires_admin_access` keeps its meaning for members without a method. At `false`, the bundle's
default since 1.14, every member is in upstream's rules, including the setup prompt and the grace
period ([section 10](#10-mfa-for-every-member-on-by-default)).

### 10. MFA for every member (on by default)

Since 1.14 MFA applies to **every member**, CMS access or not: the bundle sets upstream's own setting
(opt-in in 1.13, upstream's default is `true`):

```yaml
SilverStripe\MFA\Service\EnforcementManager:
  requires_admin_access: false
```

To limit it to CMS users again, set `requires_admin_access: true` in your project's YAML. **A member
without CMS access and without a method then signs in with email and password alone**, whatever "MFA
Required" and the grace period say: those apply to CMS users only. On a site where front-end accounts
matter (orders, personal data, member-only content), that is a password as the only lock. Members who
registered a method keep getting the MFA step ([section 9](#9-mfa-for-members-without-cms-access)).

What it does with the bundle's default:

- **The setup prompt for every member at login.** After the password, a member without a method gets
  upstream's MFA screen: register an authenticator app or a passkey, then save the recovery codes it
  shows (upstream requires them with the first method). Members with a method get the MFA step as
  before (section 9). **Since 1.15, while the member may still skip it** (the grace period), and their
  browser can use passkeys, the passkey offer replaces that prompt: "Set up a passkey" (with recovery
  codes), "Not now" (upstream's "Setup later") or "Use an authenticator app instead" (the authenticator
  app's setup on upstream's screen)
  ([section 8](#8-sign-in-with-a-passkey-on-by-default)). Where setting up is mandatory, upstream's
  screen stays.
- **The skip rules are upstream's, and "MFA Required" now covers every member**
  ([section 4](#4-mfa-requirement-enabled-by-default)). During the grace period (the bundle's default:
  180 days from the first `dev/build`) "Setup later" signs them in, and they are asked again at every
  login. After the grace period, or with MFA required and no grace period, they cannot sign in until
  they have set up a method. With "MFA Required" off (only possible with `show_mfa_settings: true`),
  "Setup later" is asked once: a member who skipped is not asked again.
- **Recovery codes** come with the first method, from the MFA screen as from the passkey offer. A
  member who loses every method needs an administrator (section 9).
- **A passkey alone signs in only after a complete setup** (a method and the recovery codes), as for
  CMS users; until then the member signs in with email and password, which walks them through it.
- **Members manage their methods in their own profile** ([section 11](#11-your-own-profile-for-every-member)).

- **Front-end logins get the same MFA screen.** A login through the framework's login form
  (`Security/login`, with login-forms or the site's theme) continues to upstream's MFA screen at
  `Security/login/default/mfa`, rendered in the same Security page, and signs the member in after it.
  The passkey method there needs HTTPS (upstream's `Method::isAvailable()` is `Director::is_https()`);
  on plain HTTP the authenticator app is the only method offered. A front end that posts the login form
  with JavaScript and expects a signed-in session must follow the redirect to that screen. Logins that
  bypass the framework's login handler (single sign-on, API tokens, a custom `IdentityStore::logIn()`)
  get no MFA at all.

**What can lock a member out**, and what to do about it:

- **The grace period is over.** It dates from the first `dev/build` with the bundle, so on an older
  site it may already be over when the default arrives: members without a method must then set one up
  before they can sign in. Move `MFAGracePeriodExpires` on if they need time.
- **No method they can register.** The authenticator app needs `SS_MFA_SECRET_KEY`, the passkey needs
  HTTPS. Without both, a member past the grace period is stuck at the MFA screen.
- **A member who lost every method** needs an administrator (section 9). Recovery codes come with the
  first method, so this is the member who lost those too.
- **The default admin** (`SS_DEFAULT_ADMIN_USERNAME`) is a CMS user and already had these rules.

Plan the upgrade for a site with many front-end members: each of them meets the MFA screen at their
next login, and after the grace period cannot sign in without a method. "Upgrading to 1.14" has the
checklist.

### 11. Your own profile for every member

Since 1.13 the bundle opens the member's own CMS profile, `admin/myprofile`, to every signed-in member.
Upstream requires `CMS_ACCESS` (access to at least one CMS section), so a member without CMS access had
no page to manage their passkeys, MFA methods or recovery codes. The bundle sets:

```yaml
SilverStripe\Admin\CMSProfileController:
  required_permission_codes: false
```

What a member without CMS access gets, and what they do not (tested on CMS 5 and 6, unit and browser):

- **The profile only.** The CMS shell with an empty menu and their own record: first name, surname,
  email, password (the current one is asked for), interface language, their MFA methods, passkeys and, with silverstripe/session-manager, their login
  sessions. No groups, permissions or lockout fields: Member adds the groups field only for
  `EDIT_PERMISSIONS`. Upstream also shows the failed-login counter while lockout is on (the member could
  reset their own); since 1.14 the bundle leaves it out of the own profile (redacted fields, below).
- **Every other admin URL stays closed**: every section and endpoint the host routes was checked,
  not a fixed list. Since 1.14.1 a page load of a section (a bookmark, an old link, the log-out link's
  `BackURL=admin` after signing in again) goes to the signed-in login screen ("You're logged in as
  ...", with "Manage your settings") instead of upstream's 403 page; requests of the CMS client
  (XHR/PJAX) and `fetch()` calls for JSON keep the 403. Members with any CMS section get upstream's
  behaviour (a section they can open, or 403), and anonymous visitors the login form. Open to every signed-in member with or without the bundle, by upstream's design:
  sudo mode's password check (`admin/sudomode`), MFA's registration endpoints (`admin/mfa`, which the
  profile's MFA field uses), on CMS 6 the read-only file picker (`admin/assets-open`, every file
  checked with `canView()`), and on CMS 5 `admin/graphql`, which refuses every query ("Not
  authorised").
- **Saving needs sudo mode** (the password again), and only their own record: a posted group, another
  member's ID, a new record or another member's email are refused.
- **It does not bring anyone into MFA.** Upstream's "has CMS access" test walks the CMS menu, which the
  profile is not in; who gets the MFA step is decided by sections 9 and 10 alone.
- **The page sends the CMS client config**, as for any CMS user: the URLs of every admin section and
  endpoint (not their content). On a site where the list of installed CMS modules is sensitive, close
  the profile.
- **Email can be changed without confirmation**, as for CMS users: after the password check the member
  sets any address no other member has. Where your site treats a member's email as verified (granting
  access by email domain, matching invoices, single sign-on by email), close the profile or redact the
  field (below).
- **Fields left out of the own profile** (since 1.14): `ProfileFormExtension.redact_profile_fields`
  lists Member fields removed from the member's own profile form, and so not saved from it. The
  default is the failed-login counter, which the member could otherwise reset for themselves. An
  administrator editing the member in Security keeps every field. Add your own, or `[]` for upstream's
  form:

  ```yaml
  Restruct\MFABundle\Extensions\ProfileFormExtension:
    redact_profile_fields:
      - FailedLoginCount
      - Email
  ```
- **Before sudo mode** the profile is read-only: the member's details as text and the passkey list
  without its buttons ("Verify your password to add or change passkeys."). Upstream's MFA settings field
  showed only its raw value there (the member ID); since 1.14 it is left out until the password check,
  after which the CMS shows the form again with it.
- **The interface language** the member picks applies to the CMS pages they see (the profile, the MFA
  screens in the CMS).

**A plainer page for members without CMS access.** The profile opens in the CMS shell, with an empty
menu, the CMS logo and the help menu. `restruct/silverstripe-login-branding` ^2.2 (not a dependency of
this bundle) can tone it down: the menu list, logo and help menu hidden, and the site name as page
title.

```yaml
Restruct\SilverStripe\AdminBranding\CMSProfileBrandingExtension:
  tone_down: 'no_cms_access'   # members who can open no CMS section; 'all' for everyone; false (default) for nobody
```

**Logging out from the profile.** The CMS log-out link keeps upstream's `BackURL=admin`: signed out, the
login form follows, and signing in again lands on the signed-in login screen with "Manage your
settings" back to the profile (since 1.14.1; it was the 403 page before).

**"Manage your settings"** links to the profile from the passkey offer and, since 1.14.1, from the
signed-in login screen (`Security/login`: "You're logged in as ..."). There it has a row of its own
above the "Log in as someone else" button, and since 1.15.1 it always opens the profile: a passkey offer
that was not shown at the login no longer waits for that click.

**To close it again**, set upstream's value in your project's YAML; the passkey offer and the signed-in
login screen then show no "Manage your settings" link (admin URLs still go to the signed-in login
screen):

```yaml
SilverStripe\Admin\CMSProfileController:
  required_permission_codes: 'CMS_ACCESS'
```

## Configuration Reference

### Bundle settings

| Class | Setting | Default | Description |
|-------|---------|---------|-------------|
| `SiteConfigMFAExtension` | `grace_period_days` | 180 | Days users can skip MFA (0 = no grace period) |
| `SiteConfigMFAExtension` | `show_mfa_settings` | false | Show MFA fields in SiteConfig |
| `TOTPConfigExtension` | `issuer` | SiteConfig Title | App name shown in authenticator |
| `TOTPConfigExtension` | `period` | 30 | Seconds per code |
| `TOTPConfigExtension` | `algorithm` | sha1 | Hash algorithm (sha1/sha256/sha512) |
| `TOTPConfigExtension` | `environment_label` | null (automatic) | Label added to the issuer: null = `DEV`/`TEST` on dev/test only, string = always, false = never. Overridden by `SS_MFA_TOTP_ENVIRONMENT_LABEL` (empty or `false` = off) |
| `TOTPConfigExtension` | `environment_label_format` | `'%s (%s)'` | `sprintf()` format: issuer, label |
| `TrustedDevice` | `enabled` | false | Show the "remember this device" checkbox and skip MFA on a trusted browser |
| `TrustedDevice` | `lifetime_days` | 30 | Days a trusted browser skips MFA, from the check that trusted it |
| `TrustedDevice` | `cookie_name` | `mfa_trusted_device` | Name of the httpOnly cookie |
| `PasskeyLogin` | `enabled` | true | The passkey button, the passkey list and the offer (only where safe, [section 8](#8-sign-in-with-a-passkey-on-by-default)) |
| `PasskeyLogin` | `offer_after_login` | true | Offer a passkey once after a password login |
| `PasskeyLogin` | `offer_snooze_days` | 30 | Days before "Not now" offers again |
| `PasskeyLogin` | `offer_on_new_device` | true | "Add a passkey on this device" after a password login by a member who has a passkey that signs in (offer variant C, [section 8](#8-sign-in-with-a-passkey-on-by-default)); needs `offer_after_login` |
| `PasskeyLogin` | `offer_new_device_snooze_days` | 0 | Days before "Not now" on variant C offers it again; 0 = that login only |
| `PasskeyLogin` | `offer_replaces_setup_prompt` | true | The offer instead of upstream's MFA setup prompt while the member may skip it, where the browser can use passkeys (1.15, [section 8](#8-sign-in-with-a-passkey-on-by-default)) |
| `PasskeyLogin` | `fresh_login_minutes` | 10 | Minutes after a password login in which a passkey can be added without sudo mode (the offer; the profile needs sudo mode) |
| `PasskeyLogin` | `signal_credentials` | true | Tell the browser which passkeys the site knows (WebAuthn Signal API, [section 8](#8-sign-in-with-a-passkey-on-by-default)) |
| `PasskeyCredentials` | `aaguid_names` | common providers | Default passkey names by authenticator AAGUID |
| `ProfileFormExtension` | `redact_profile_fields` | `['FailedLoginCount']` | Member fields left out of the member's own profile (`admin/myprofile`) only ([section 11](#11-your-own-profile-for-every-member)) |

### SilverStripe TOTP settings (set directly on SS classes)

| Setting | Class | Default | Description |
|---------|-------|---------|-------------|
| `code_length` | `Method` | 6 | Digits per code (6 to 8): QR code, check and input field. Stored per registration, so a change applies to new registrations only (since 1.9.0, [#7](https://github.com/restruct/silverstripe-mfa-bundle/issues/7)) |
| `secret_length` | `RegisterHandler` | 16 | Secret key length |

### SilverStripe WebAuthn settings (set directly on SS classes)

| Setting | Class | Default | Description |
|---------|-------|---------|-------------|
| `authenticator_attachment` | `RegisterHandler` | `null`* | Allowed authenticator types |

*This bundle sets the default to `null` (allow both). SilverStripe's default is `cross-platform` (security keys only).

### Help link settings (set by this bundle)

| Class | Setting | Default |
|-------|---------|---------|
| `SilverStripe\TOTP\RegisterHandler` | `user_help_link` | `/mfa-help/totp` |
| `SilverStripe\WebAuthn\RegisterHandler` | `user_help_link` | `/mfa-help/webauthn` |
| `SilverStripe\MFA\Authenticator\LoginHandler` | `user_help_link` | `/mfa-help/` |
| `SilverStripe\MFA\BackupCode\RegisterHandler` | `user_help_link` | `/mfa-help/backup-codes` |

Override these if you use a custom URL segment or external help pages.

**Authenticator attachment options:**
- `~` or `null`: Both platform and cross-platform (recommended)
- `'platform'`: Only biometrics (Touch ID, Windows Hello, Face ID)
- `'cross-platform'`: Only USB/NFC security keys

### MFA enforcement

| Setting | Class | Default | Description |
|---------|-------|---------|-------------|
| `required_mfa_methods` | `EnforcementManager` | 1 | Minimum methods required |
| `requires_admin_access` | `EnforcementManager` | false* | `false`: MFA for every member ([section 10](#10-mfa-for-every-member-on-by-default)). `true` (upstream's default): only members with CMS access are asked to set up MFA; since 1.12 a member who has a method is asked for it regardless ([section 9](#9-mfa-for-members-without-cms-access)) |

*Set by this bundle since 1.14; upstream's default is `true`.

### Profile access (set by this bundle)

| Setting | Class | Default | Description |
|---------|-------|---------|-------------|
| `required_permission_codes` | `SilverStripe\Admin\CMSProfileController` | `false`* | `admin/myprofile` for every signed-in member ([section 11](#11-your-own-profile-for-every-member)); `'CMS_ACCESS'` closes it again |

*Upstream's default is `'CMS_ACCESS'`.

## Troubleshooting

### "This method has not been configured yet"

The `SS_MFA_SECRET_KEY` environment variable is not set.

### WebAuthn "Security key" option not showing

- Ensure you're using HTTPS (required by WebAuthn)
- Check browser support (Chrome, Firefox, Safari, Edge)
- Verify `authenticator_attachment` isn't set to `'cross-platform'` if you want biometrics

### WebAuthn not working with Touch ID / Windows Hello

The default SilverStripe setting only allows USB security keys. This bundle changes it to allow both, but if you've overridden `authenticator_attachment`, ensure it's set to `~` (null) or `'platform'`.

### Testing locally

Use `BYPASS_MFA=1` in `.env` to skip MFA during development.

**Note:** WebAuthn passkeys require a trusted HTTPS certificate. Self-signed certificates may cause registration to fail with Chrome's native passkey storage.

## Running the tests

The suite needs a booted Silverstripe project. Require the module into a Silverstripe 5 or 6 project
through a **path repository with `"symlink": true`** (`/tests` is `export-ignore`, so a Packagist or
mirrored install contains no tests), add `silverstripe/recipe-testing`, map the
`Restruct\MFABundle\Tests\` namespace to `vendor/restruct/silverstripe-mfa-bundle/tests/` in
`autoload-dev`, then flush the test manifest as the runner requires:

```bash
# Silverstripe 5 (PHPUnit 9): the path first, then flush=1
vendor/bin/phpunit --fail-on-empty-test-suite vendor/restruct/silverstripe-mfa-bundle/tests flush=1

# Silverstripe 6 (PHPUnit 11): a bare flush=1 is read as a test path, use the environment variable
SS_PHPUNIT_FLUSH=1 vendor/bin/phpunit --fail-on-empty-test-suite \
    vendor/restruct/silverstripe-mfa-bundle/tests
```

`.github/workflows/ci.yml` builds exactly such a host for each supported major.

Browser tests (Playwright) live in `tests/browser/`. The screenshots in this README are generated
from a test host by `tests/browser/screenshots/readme.shot.ts`; see the README in that directory.

## Further Reading

### SilverStripe Documentation
- [MFA Module](https://github.com/silverstripe/silverstripe-mfa) - Core MFA framework
- [TOTP Authenticator](https://github.com/silverstripe/silverstripe-totp-authenticator/blob/6/docs/en/index.md) - Authenticator app configuration
- [WebAuthn Authenticator](https://github.com/silverstripe/silverstripe-webauthn-authenticator/blob/master/docs/en/readme.md) - Security keys configuration

### WebAuthn Specifications
- [WebAuthn Guide](https://webauthn.guide/) - Introduction to WebAuthn
- [Authenticator Selection Criteria](https://github.com/web-auth/webauthn-framework/blob/1.2.x/doc/webauthn/PublicKeyCredentialCreation.md#authenticator-selection-criteria) - Technical details on authenticator filtering

## License

MIT
