# Changelog

## 1.17.2 (2026-12-23)

### Fixed

- **A failed passkey attempt is readable in dark mode.** Its message ("That passkey could not be used to
  sign in", "We couldn't set up your passkey") was the same dark red in both modes: 1.1:1 on the dark
  sign-in note, 1.5:1 on the offer's dark card. Its lightness now follows login-forms' text colour, so it
  is a light red in dark mode (WCAG AA) and practically the same red as before in light mode. A browser
  without relative CSS colours keeps the old red.

## 1.17.1 (2026-12-23)

### Changed

- **The sign-in "No passkey yet?" line is a subtle grey note** (mic, 2026-12-23). It read as body text
  squeezed between "Sign in with a passkey" and the "Or use email and password" divider. Now a light grey
  box: login-forms' page background (`--color-page-background`) on the white login card, login-forms'
  field radius (3px), 10px 12px padding, the text the form colour mixed 85% into that grey (WCAG AA:
  5.0:1, dark mode 5.8:1), still 14px on 20px with "No passkey yet?" in medium weight, 8px under the
  button and 16px before the divider. Neutral on purpose, so it stays apart from login-branding's yellow
  "This page has expired" notice. A page without the login-forms theme gets the same light values.
  No copy change.
- **A message under the button takes the same box**, 8px under the note: the "cancelled" message (which
  repeats the hint) as the note itself, a failed attempt in the error colour (6.1:1 on the light grey).
  `passkey.js` marks a cancelled attempt with `passkey-login__message--note`. The offer's messages are
  unchanged.

## 1.17.0 (2026-12-17)

### Added

- **Offer variant C, "Add a passkey on this device"** (mic's item 19, 2026-12-17). After a password login
  by a member who already has a passkey that signs in on its own, the offer now comes too, with its own
  button, help line and text (until now `PasskeyLoginHandlerExtension::afterLogin()` skipped such a
  member). A password login by such a member hints that this device has no passkey (one that does not
  sync, a new computer). Also when the MFA step of that login used a passkey (from a phone through the
  browser's QR code, or on this device: the server cannot tell them apart); never after a passkey login.
  Same offer page, middleware and "Manage your settings". New setting `PasskeyLogin.offer_on_new_device`,
  on by default.
- **"Not now" on variant C snoozes this device, not the member** (mic 267, 2026-12-17): a cookie,
  `mfab_passkey_offer_snoozed`, for `offer_snooze_days` (30), holding the IDs of the members who chose it
  there (at most 20). Another device of the same member still gets the offer. The same cookie is set when
  "Add a passkey on this device" finds that the device already holds one of the member's passkeys (new
  endpoint `Security/passkeyofferdevicehaspasskey`, posted by passkey.js). HttpOnly, Secure over HTTPS,
  SameSite Lax (the framework's default), path `/`; it only holds back a suggestion. An earlier 30-day
  snooze from variant A or B does not hold back C. Variants A and B keep their per-member 30-day snooze
  (`PasskeyOfferSnoozedUntil`), unchanged. On a device that holds one of
  the member's passkeys already, the browser refuses a second one (`InvalidStateError`, the registration's
  `excludeCredentials`), and the offer now says so instead of the general failure message. Copy approved
  by mic on 2026-12-17 (266): `OFFER_NEW_DEVICE_BUTTON`, `OFFER_NEW_DEVICE_INTRO`, `OFFER_NEW_DEVICE_TEXT`,
  `OFFER_EXISTS`, en and nl.

### Changed

- **Behaviour change: a member with a passkey is offered one after a password login** (see above), where
  before they never were. `PasskeyLogin.offer_on_new_device: false` restores the old behaviour. The unit
  test that pinned the old behaviour changed its expectation on purpose, in its own commit; so did the
  variant C tests that pinned its first, per-member "Not now" (mic 267).

## 1.16.0 (2026-12-17)

mic's decisions on the passkey UI review of 2026-12-17.

### Changed

- **Behaviour change: "Use an authenticator app instead" opens the authenticator app's setup** (decision
  16). On the passkey offer that replaces upstream's setup prompt, the link now lands on the authenticator
  app's registration (QR code and secret), not on upstream's introduction ("Add extra security to your
  account", "Get started", "Setup later") and its list of methods. The label stays ("Use an authenticator
  app instead", nl "Liever een authenticator-app gebruiken"). Where the site cannot use the authenticator
  app (no `SS_MFA_SECRET_KEY`, or TOTP not in `MethodRegistry.methods`) the link is no longer shown; a
  stale offer form posted anyway gets upstream's screen as it is.
- **How the authenticator link works.** `passkeyofferothermethod` sets up upstream's MFA screen as before
  and redirects to it with `?register=totp`. A new extension on upstream's
  `SilverStripe\MFA\Authenticator\LoginHandler`, `MFARegisterMethodExtension` (the framework's
  `afterCallActionHandler` hook, on the `mfa` action only), then adds `client/dist/js/mfa-register-method.js`,
  but only when the parameter names a method the site has and can use, other than the backup method.
  Upstream's React app has no URL or option to start on a method: it starts its `mfaRegister` reducer on
  the introduction screen and builds its store from `Injector.reducer.getAll()`. The script registers an
  Injector transformation of that reducer (react-injector's documented customisation point): on the
  app's `SET_AVAILABLE_METHODS`, while it still shows the introduction with no method chosen, it selects
  the requested method and moves to its registration screen, as "Get started" plus the method's tile
  would. From there everything is upstream's: the method's component, "Back" to the method list, the
  recovery codes, the server-side checks on every registration request. No upstream bundle, template or
  endpoint is replaced. Same on Silverstripe 5 (mfa 5.x) and 6 (mfa 6.x).
- **The offer's copy, variant A** (decision 17), for a member without a second factor: "If you sign in
  with your password, you'll also need your passkey. You'll get recovery codes in case you lose your
  device." (nl "Als je inlogt met je wachtwoord, heb je ook je passkey nodig. Je krijgt herstelcodes voor
  als je je apparaat kwijtraakt."). Variant B is unchanged.
- **The offer's layout:** "Set up a passkey", the benefit line, the password line, "Use an authenticator
  app instead", "Not now", then "How it works" and "Manage your settings" (which stays). Both lines 14px
  on 20px in the form's text colour, 8px apart; 16px around the two choices; the link centred with a
  44px tap area; "Not now" a full-width neutral outline (the form's text colour and the fields' border).
- **The sign-in helper:** "No passkey yet?" in medium weight, the rest regular, left aligned, 14px on
  20px, 8px under the button and 16px before the divider. Same text and lang string (`NO_PASSKEY_YET`,
  split after its first question mark).
- **The signed-in login screen** ("You're logged in as ..."): as wide as the login card, the name line
  semibold 18px on 24px and wrapping long names, "Manage your settings" at body size, "Log in as someone
  else" an outline button (login-forms' secondary button tokens). The framework's own strings are kept.
- login-forms' tokens where they exist (`--spacing-field-content`, `--sizing-content-width`,
  `--color-form-text`, `--color-field-border`, the secondary button colours); type sizes and the 16px
  spacing in px, as login-forms has no tokens for them and its root size is 13px.

### Tests

- Browser fixture: the `mfab-browser-locale` cookie shows the Security pages in another locale; the
  Dutch offer is checked at 320px wide. Four more seeded members for the new specs.
- Changed on purpose, old assertions kept commented: the authenticator-app spec no longer clicks "Get
  started"; "Manage your settings" on the signed-in screen is no longer smaller than the button; variant
  A's text in `PasskeyEndpointTest` and in the offer's layout spec (`passkey.spec.ts`).

## 1.15.1 (2026-12-17)

### Fixed

- **The passkey offer after a login without a BackURL** (device check, 2026-12-17). Such a login lands on
  `Security/login/default`, the signed-in login screen (the framework's `LoginHandler::getReturnReferer()`
  answers the handler's own link), and 1.15.0 showed no offer there: it came on the next ordinary page,
  usually "Manage your settings". The offer now follows the login page in every form (`Security`,
  `Security/login`, `Security/login/<authenticator>`; never the MFA steps below it), in place of the setup
  prompt and after the login (`offer_after_login`) alike. A member who replaced the setup prompt was
  otherwise signed in without being asked.
- **"Manage your settings" on the signed-in login screen opens the profile**, never the offer: a pending
  offer is cleared when that screen is shown without it (for example a login form loaded by script).
- **Layout:** on the signed-in login screen "Manage your settings" has a row of its own, with space between
  it and the "Log in as someone else" button; same small-link style as on the offer.
- `PasskeyOfferMiddleware::isLoginPageInPlaceOfPrompt()` is deprecated and no longer used; the middleware
  asks the new `isLoginLandingPage()`.

## 1.15.0 (2026-12-15)

### Changed

- **Behaviour change: the passkey offer instead of upstream's MFA setup prompt** for a member without a
  second factor who may still skip setting one up (the grace period, or "MFA Required" off), where the
  browser can use passkeys and passkey login works on the site (mic, 2026-12-15). After the password the
  member is signed in, as upstream's "Setup later" would sign them in, and gets the offer: "Set up a
  passkey" adds the passkey with its recovery codes (MFA setup complete); "Not now" runs upstream's own
  "Setup later" (`skipRegistration()`: `HasSkippedMFARegistration`, the `onSkipRegistration` hook; the
  next login asks again, no 30-day snooze); "Use an authenticator app instead" opens upstream's setup
  screen for the member. Upstream's screen stays where setting up is mandatory (grace period over, or
  no grace period), for a browser without WebAuthn, where passkey login is off, and on the CMS re-login.
  Members with a method get the MFA step as before. Switch off with
  `PasskeyLogin.offer_replaces_setup_prompt: false` (README "Upgrading to 1.15", sections 8 and 10).
- The login form carries a `PasskeySupported` field, filled in by passkey.js where the browser can use
  passkeys; the server routes on it only for members who may skip the setup anyway.
- New copy on the offer: "Use an authenticator app instead" (en), "Liever een authenticator-app
  gebruiken" (nl). de, fr and es show the English text until translated.
- Upstream code: nothing new replaced, no upstream template, React component or controller overridden.
  Changed hooks the bundle already had: the `EnforcementManager` Injector replacement
  (`shouldRedirectToMFA()`), the `afterLogin` extension on the framework's `LoginHandler`, the Security
  extension (new action `passkeyofferothermethod`; "Not now" calls upstream's public
  `skipRegistration()`), the `MemberLoginForm` extension (the `PasskeySupported` field). New dependency on
  upstream internals: the session state of its MFA screen (store, sudo mode, `MFALogin.*` keys). Full list
  of the bundle's touch points, existing and changed: README "Upgrading to 1.15".

## 1.14.1 (2026-12-15)

### Changed

- The passkey offer after login in the layout and copy approved on 2026-12-15 (en, nl): "Set up a passkey"
  first, with no heading above it, then the error line (on failure: "We couldn't set up your passkey. Try
  again or choose "Not now"."), a help line, the line on what the password login does afterwards, "Not
  now" as a full-width outline button, "How it works" in two lines, and "Manage your settings" (was
  "Manage your passkeys"). de, fr and es show the English text until translated.

### Fixed

- A member without CMS access who logged out from their profile and signed in again got upstream's 403
  ("I'm sorry, but you can't access that part of the CMS"): the CMS log-out link returns to `admin`, which
  forwards to `admin/pages`. A page load of any admin section they may not see now goes to the signed-in
  login screen. XHR/PJAX and JSON requests keep the 403; members with any CMS section and anonymous
  visitors are unchanged (`AdminFallbackExtension`; README section 11).
- "Manage your settings" also on the signed-in login screen ("You're logged in as ..."), where the
  member's profile is open to them.
- The passkey offer opened and used after its fresh-login window (`PasskeyLogin.fresh_login_minutes`)
  said "The passkey could not be added. Please try again.", which a retry cannot fix. The endpoints now
  answer that case as JSON with `"code": "expired"`, and the offer shows "This page has expired" with the
  way on (the profile, or signing in again), styled as login-branding's expired login page notice; also
  before a click, when the tab becomes visible or regains focus once the window has ended. A reload does
  not start a new window (README section 8).
- Tests: the browser hosts run with `restruct/silverstripe-login-branding`, whose theme hides the page
  header on Security pages.

## 1.14.0 (2026-12-15)

### Changed

- **Behaviour change: MFA for every member by default.** The bundle sets
  `SilverStripe\MFA\Service\EnforcementManager.requires_admin_access: false` (upstream: `true`; opt-in in
  1.13). Every member without a method gets upstream's MFA setup prompt after the password at login, CMS
  access or not, under "MFA Required" and the grace period; front-end logins through the framework's login
  form continue to the same MFA screen. The passkey offer after login goes to members whose MFA setup is
  complete; a passkey without recovery codes no longer signs a member without CMS access in on its own.
  Check the grace period, `SS_MFA_SECRET_KEY`/HTTPS and front-end login flows before upgrading; set
  `requires_admin_access: true` to keep MFA for CMS users only. README section 10 and "Upgrading to 1.14".

### Added

- WebAuthn Signal API: the site tells the browser which passkeys it knows (`signalAllAcceptedCredentials()`,
  `signalCurrentUserDetails()` for the signed-in member; `signalUnknownCredential()` after a passkey login
  with a passkey the site does not know), so a password manager can hide one the site removed.
  Feature-detected, never blocking; the failed login's answer stays uniform. `PasskeyLogin.signal_credentials`
  (default true). README section 8.

- `Restruct\MFABundle\Extensions\ProfileFormExtension.redact_profile_fields`: Member fields left out of
  the member's own profile (`admin/myprofile`) only, default `['FailedLoginCount']` (the member could reset
  their own failed-login counter); an administrator editing the member in Security keeps them. README
  section 11.
- README section 4: with `show_mfa_settings: true`, check "MFA Required" after the first build of a new
  site; other code that creates the SiteConfig row earlier in the same build leaves it off (#2, documented
  instead of a schema marker).

### Fixed

- The own profile before sudo mode showed upstream's MFA settings field as its raw value (the member
  ID); it is left out until the password check and shown after it.
- A member with neither first name nor surname could not register or use a passkey on upstream's MFA
  screen: upstream's WebAuthn handlers passed `Member::getName()` (null) to webauthn-lib, a TypeError and
  a 500. The bundle's handlers (`PasskeyRegisterHandler`, the new `PasskeyVerifyHandler`) use the email
  as name then.
- README section 8: in the profile, passkeys are managed in sudo mode only (the fresh-login window
  covers the offer after login).

## 1.13.0 (2026-12-15)

### Changed

- **Behaviour change: every signed-in member can open their own CMS profile (`admin/myprofile`)**, also
  without CMS access, to manage their passkeys, MFA methods and recovery codes there. The bundle sets
  `SilverStripe\Admin\CMSProfileController.required_permission_codes: false` (upstream: `'CMS_ACCESS'`).
  Only the member's own record; every other admin URL stays closed; saving needs sudo mode; who gets
  the MFA step is unchanged. To close it again, set `'CMS_ACCESS'` in the project's YAML. README
  section 11 and "Upgrading to 1.13".
- The passkey offer's text (en, nl): why a passkey is safer (the check stays on the device, a fake
  login page cannot steal it), and what the password login does afterwards, in two variants: a member
  without a second factor yet is told it will also ask for the passkey and that recovery codes come
  with it; a member who has one is told it works as before. de, fr and es show the English text until
  translated.

### Added

- "Manage your passkeys" on the passkey offer after login, linking to the member's profile (only
  where the profile is open to them).
- README section 10, MFA for every member: what `EnforcementManager.requires_admin_access: false`
  does with the bundle installed (setup prompt for every member, skip rules, recovery codes), and the
  risk while it is off: members without CMS access and without a method sign in with the password
  alone. Off by default in this release.
- Tests: the profile's access boundaries (every admin URL of the host, the form's fields, saves), the
  MFA opt-in, and browser specs for both on CMS 5 and 6.

## 1.12.0 (2026-12-14)

### Changed

- **Behaviour change: every member with a registered MFA method gets the MFA step after a password
  login, CMS access or not** (README section 9). Upstream's `EnforcementManager.requires_admin_access`
  (true by default) skipped MFA for members without CMS access before looking at their methods, so a
  front-end member who set up a passkey on 1.11 still signed in with the password alone. They now
  confirm with any of their methods (passkey, authenticator app, recovery code). Members without a
  method and CMS members are unchanged; a trusted browser still skips the step; the passkey login
  itself is unchanged. Upgrade notes: README "Upgrading to 1.12".

### Added

- A passkey added outside the MFA screen (the offer after login, the CMS profile) comes with
  recovery codes when the member has none yet, shown once with "Copy codes", "Download" and "I have
  saved them". Generated and stored by upstream's BackupCode method, so they work in the MFA step as
  any other set; never a second set. `Restruct\MFABundle\Service\BackupCodeIssuer`, and a
  `backupCodes` member in the `Security/passkeyregister` answer when a set was made.
- `Restruct\MFABundle\Service\EnforcementManager::canSkipMFA()`.

## 1.11.1 (2026-12-14)

### Fixed

- Passkey login: a passkey whose app did not verify the person (no fingerprint, face or PIN, for
  example a password manager set to unlock without any check) got the uniform "could not be used to
  sign in". The member is now told what happened and what to do. The assertion is fully validated
  first (signature, challenge, origin, RP ID, counter), so anything else still gets the uniform
  message; the refused login stores nothing (no "last used", no counter update).
- A passkey registered without user verification shows as "Second step only" in the member's
  profile, until a sign-in with it does verify them (webauthn-lib's `uvInitialized`).
- Login form: "No passkey yet? Sign in with your password first; you can add one after that." under
  the passkey button, and cancelling the browser's passkey dialog says the same: the browser never
  tells the site that a visitor has no passkey, and its dialog read as "passkeys cannot be set up
  here".
- The passkey autofill request that runs unasked on page load no longer shows a message when it
  fails (a browser without a passkey store refuses it at once); only after the person picked a
  passkey is a failure shown.
- The browser's own technical error text (for example "Resident credentials or empty
  'allowCredentials' lists are not supported at this time.") no longer reaches the page: only the
  server's translated messages are shown as is, anything else gives the generic message.
- The passkey offer after login was wider than the login card (about 700 against 390px); it now
  keeps the width of the login fields.

## 1.11.0 (2026-12-14)

### Added

- **Sign in with a passkey** (on by default, `PasskeyLogin.enabled`; README section 8). A "Sign in
  with a passkey" button above the email and password fields, and saved passkeys in the email
  field's autofill: a passkey with user verification is the whole login, as both factors.
  - Switches on only with webauthn-lib 5.3.13 or newer (the restruct fork until upstream tags its
    webauthn-lib 5 support), on HTTPS or localhost, with the WebAuthn method registered.
  - The WebAuthn method is presented as "Passkey" (help pages too). New registrations prefer a
    discoverable credential with user verification; older security keys still register, as second
    step only.
  - Several named passkeys per member in the CMS profile: add, rename, remove (sudo mode), with the
    date added and last used. Default names from the authenticator's AAGUID.
  - Offered once after a password login to members who can use a passkey alone; "Not now" snoozes it
    for 30 days. New `Member.PasskeyOfferSnoozedUntil` column: run `dev/build`.
  - A passkey login keeps the lockout, BackURL, expired-password and incomplete-MFA rules, and gives
    one message for every failure. It is recorded as a successful `LoginAttempt` and never trusts the
    device.
  - Every passkey added or removed sends upstream's "method added/removed" email. While MFA is
    required, a member's last passkey cannot be removed when it is their only method.
  - MFA "Reset" on the Passkey method (upstream's registration) still keeps only the new passkey.
- `Restruct\MFABundle\Service\EnforcementManager::passkeySignInAllowed()`.

### Fixed

- Trusted devices: on Silverstripe 6 a refused password change (e.g. too weak) revoked all of the
  member's trusted devices; the check used a ValidationResult class that only exists on 5.

### Changed

- `SilverStripe\WebAuthn\RegisterHandler` is replaced through the Injector by
  `Restruct\MFABundle\Passkey\PasskeyRegisterHandler` (upstream's behaviour while passkeys are off).

## 1.10.0 (2026-12-02)

### Added

- **Remember a device** (opt-in, `TrustedDevice.enabled`). With it on, the login form shows an unticked
  "Remember this device for 30 days" checkbox. A member who ticks it and passes the MFA check skips the
  second factor from that browser for `TrustedDevice.lifetime_days` (30, absolute).
  - The cookie carries a random token; only its hash is stored, bound to one member.
  - Members see and delete their devices in their profile; MFA administrators can do the same on a
    member's record.
  - A password change deletes all of them, also one an administrator sets in the member's CMS form.
  - `SilverStripe\MFA\Service\EnforcementManager` is replaced through the Injector. It behaves as
    upstream's class while the feature is off.

## 1.9.2 (2026-11-25)

### Tests

- `WebAuthnRegistrationStartTest`: starting a security-key registration under the bundle's config
  (`authenticator_attachment: null`, both platform and cross-platform keys). `BundleConfigTest` only
  pinned the config value. A webauthn-lib 5 port that turned that null into `''` made every
  registration throw, while the authenticator's own suite stayed green.

### Docs

- README: how to use the webauthn-lib 5 fork of `silverstripe/webauthn-authenticator` for the
  webauthn-lib advisories that upstream does not fix yet.

## 1.9.1 (2026-11-12)

### Security

- **A password reset now requires the MFA check** (CVE-2026-55186, `PKSA-xxk3-rjxm-jftv`). On CMS 5,
  silverstripe/mfa asks for the second factor only when the change password form is shown: a POST
  straight to the form changed the password and logged the member in without it. Upstream disclosed
  this without a fix for CMS 5 (CMS 6 is not affected). The bundle replaces
  `SilverStripe\MFA\Authenticator\ChangePasswordHandler` through the Injector with
  `Restruct\MFABundle\Authenticator\ChangePasswordHandler`, which refuses the reset until the member
  of the reset link has completed the MFA check, and sends them back to it. A completed check now
  counts only for the member it was made for: upstream recorded it as a plain session flag, so a check
  completed for one account also counted for another reset link opened later in the same session.
  The class is applied on CMS 6 too, which upstream reports as not affected; there it refuses only
  what upstream's own check refuses. A project that replaces the same class itself must extend the
  bundle's class to keep the fix.

## 1.9.0 (2026-11-02)

### Fixed

- **`SilverStripe\TOTP\Method.code_length` now sets the number of digits of the TOTP code, not only
  of the input field** (#7). Upstream passes `code_length` to the input field only: the QR code and
  the server check stayed 6 digits, so with `code_length: 8` no code was ever accepted. The bundle's
  `RegisterHandler` now puts the configured digits in the QR code (`digits=` in the otpauth URI),
  checks the code with them and stores them with the registration, next to the period and algorithm
  (1.8.0). A login is checked with the stored digits, and the login field asks for that many, so
  changing `code_length` later does not lock anyone out. Registrations made before this release
  have no digits stored and keep 6. As with a non-default period or algorithm, a registration with a
  `code_length` other than 6 is refused when `SilverStripe\TOTP\VerifyHandler` is replaced by a class
  that does not extend the bundle's. **Rollback:** with a `code_length` other than 6, going back to
  1.8.0 or earlier, or removing the bundle, locks out every member registered with that number of
  digits (they must register their app again).

## 1.8.0 (2026-10-11)

### Fixed

- **`TOTPConfigExtension.period` and `.algorithm` now apply to checking the code, not only to the
  QR code** (#3). With either set to a non-default value, an authenticator app that follows the
  period and algorithm in the QR code could never register: the server checked with 30 s / SHA1.
  Apps that ignore those settings (and make 30 s / SHA1 codes anyway) did register on 1.7.0 and
  earlier; on this release they cannot, because the code is now checked with the configured
  settings. Those members keep their existing registration. The TOTP handlers are
  now replaced through the Injector by `Restruct\MFABundle\TOTP\RegisterHandler` and
  `VerifyHandler`, which check with the configured settings at registration and store them with the
  registration; a login is checked with the stored settings. Registrations made before this release
  have none stored and keep 30 s / SHA1, so no existing member is locked out. A project that
  replaces `SilverStripe\TOTP\RegisterHandler` or `VerifyHandler` itself must now extend the
  bundle's classes instead (README section 2). Replacing only the `VerifyHandler` with a class that
  does not extend the bundle's would check logins with 30 s / SHA1 and lock out members registered
  with other settings, so with a non-default period or algorithm such a registration is now refused
  with a message to contact an administrator, and an error is logged. **Rollback:** going back to
  1.7.0 or earlier, or removing the bundle, locks out every member registered with a non-default
  period or algorithm (they must register their app again).
- **TOTP registration no longer fails on an empty site title or one with a colon** (upstream
  silverstripe/silverstripe-totp-authenticator#106 and #64). Upstream passes the SiteConfig title to
  the TOTP issuer before any extension hook runs: an empty title gave a `TypeError` (or "Issuer must
  not be empty" on spomky-labs/otphp 11.5) and a title such as `Foo: Bar` gave "Issuer must not
  contain a colon", both a 500 when a member set up an authenticator app. For those titles the
  bundle's `RegisterHandler` now strips colons (`:`, `%3A`) and lets an empty issuer fall back to
  `LeftAndMain.application_name`, or registers without an issuer when nothing is left; a valid title
  still goes through upstream unchanged. The `issuer` config and `application_name` are stripped of
  colons too. The environment label from 1.7.0 applies as before (README section 2, "Issuer").

## 1.7.0 (2026-10-10)

### Added

- **Environment label on the TOTP issuer.** Tokens registered on dev and test sites now show the
  environment in authenticator apps, e.g. `My Site (DEV)` or `My Site (TEST)`, so they are not
  mistaken for the live token. New `TOTPConfigExtension` config: `environment_label` (null =
  automatic for `dev` and `test` only, a string = always, also on live, false = never) and
  `environment_label_format` (default `'%s (%s)'`). The `SS_MFA_TOTP_ENVIRONMENT_LABEL` environment
  variable overrides the config; empty (`VAR=`, `VAR=""`) or `false` switches the label off. Colons
  are stripped so a label can never make registration fail. Existing tokens keep the issuer they
  were registered with. **Behaviour change on dev and test sites:** newly registered tokens get the
  label by default; set `environment_label: false` to keep the old issuer.

## 1.6.0 (2026-10-06)

### Added

- **Opt-in `SingleCheckLoginHandler`** (#4). `silverstripe/mfa` checks the password twice on a
  login submit that does not continue to MFA (a wrong password, or a member without MFA), so each
  try records two `LoginAttempt`s and an account locks after 5 wrong passwords instead of 10
  (upstream silverstripe/silverstripe-mfa#421). The new handler checks once. Off by default; enable
  it with an Injector replacement, see README section 6.

## 1.5.0 (2026-09-25)

Silverstripe 6 support, alongside Silverstripe 5, from the same `main` line. Three defects that
affected Silverstripe 5 installs are fixed as well, so updating is worthwhile on 5 too.

### Added

- **Silverstripe 6 support.** `silverstripe/mfa`, `silverstripe/totp-authenticator` and
  `silverstripe/webauthn-authenticator` are now required at `^5 || ^6`, and
  `silverstripe/framework` at `^5.4 || ^6`. PHP 8.1 is the declared floor (Silverstripe 6 itself
  needs 8.3).
- `silverstripe/admin` (`^2 || ^3`) and `silverstripe/siteconfig` (`^5.4 || ^6`) are now required
  directly. The bundle uses both (`LeftAndMain.application_name` for the TOTP issuer, the
  SiteConfig extension) but had them only through `silverstripe/mfa`. Every install already has
  both. A site that pins `silverstripe/siteconfig` below 5.4 will see it move to 5.4.
- A behavioural test suite (41 tests) and a CI workflow that runs it on Silverstripe 5 and 6.

### Fixed

- **The first `dev/build` on an empty database did not enable MFA.** The enforcement ran before
  SiteConfig had created its row, so it updated nothing while printing "MFA requirement enforced";
  MFA only took effect on the second build. It now creates the row first.
- **The SiteConfig MFA settings were not hidden.** The bundle's extension ran before the upstream
  MFA module added the fields, so it had nothing to remove and "Multi-factor authentication (MFA)"
  stayed on Settings > Access despite `show_mfa_settings: false`. The bundle's config now loads after
  the upstream MFA extensions. The two fields are removed, then their group (with its heading)
  if that left it empty; a field other code added to the group stays.
- **The admin "Registered MFA Methods" grid was placed above the member's MFA settings**, instead
  of directly below them as intended: it ran before the upstream MFA module had added that field. The lookup also used the field's class name rather than its name (`MFASettings`);
  that is corrected too, though with the ordering fixed the grid lands in the same place either way,
  because the upstream field is currently the last one on the tab.

### Changed

- **With `show_mfa_settings: true`, `dev/build` no longer overrides the administrator's "MFA
  Required" choice.** It switches MFA on only in the build that creates the SiteConfig record (a
  fresh database). Before, every build forced it back on, so an administrator who made MFA optional
  in Settings > Access found it required again after the next deploy. The grace period follows
  the same rule: in that mode a build fills in an empty "MFA grace period expires" date only on a
  fresh database, so an administrator who clears it (to make MFA mandatory at once) no longer gets
  a new 180-day skip window back on the next deploy. With the default `show_mfa_settings: false`
  nothing changes: every build still enforces MFA and fills in a missing grace date.

- `MemberMFAAdminExtension` and `RegisteredMethodExtension` extend `SilverStripe\Core\Extension`
  instead of `SilverStripe\ORM\DataExtension` (deprecated in framework 5.3, removed in 6). This only
  matters to code that checks `instanceof DataExtension` on them.
- `SiteConfigMFAExtension` implements the dev/build hook under both names:
  `requireDefaultRecords()` (Silverstripe 5) and `onRequireDefaultRecords()` (Silverstripe 6, which
  renamed it). Each major calls one of them.

### Upgrading

1.5.0 is a minor release, so a site constrained to `~1.0`, `^1.3` or `^1.4` picks it up on its next
`composer update`, together with the two visible CMS changes described below.

- **`show_mfa_settings: true` sites:** "MFA Required" now stays as the administrator set it across
  builds, and so does a cleared grace-period date. A site that relied on `dev/build` to switch MFA
  back on, or to set the grace date, must set it in Settings > Access. Adding the bundle to an
  existing site with this setting no longer switches MFA on or sets a grace date either.
- **Silverstripe 5 before 5.4 is no longer supported.** The framework floor on the 5 side is now
  `^5.4` (5.4 is the only Silverstripe 5 minor this release was tested on). A site on 5.0 to 5.3
  stays on 1.4.x until it updates the framework.

Otherwise no code or config changes are needed. After updating, run `dev/build` once. On
Silverstripe 5 you will notice two visible differences, both the documented behaviour that was
not happening before: the MFA fields are gone from Settings > Access (set `show_mfa_settings: true`
to keep them), and the admin MFA grid on a member moves to sit below that member's MFA settings.

## 1.4.0 and earlier

Silverstripe 5 only. See the git history and tags.
