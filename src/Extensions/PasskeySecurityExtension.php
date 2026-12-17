<?php

declare(strict_types=1);

namespace Restruct\MFABundle\Extensions;

use Restruct\MFABundle\Passkey\PasskeyCredentials;
use Restruct\MFABundle\Passkey\PasskeyException;
use Restruct\MFABundle\Passkey\PasskeyLogin;
use Restruct\MFABundle\Passkey\PasskeyService;
use Restruct\MFABundle\Service\BackupCodeIssuer;
use SilverStripe\Control\Controller;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Control\Session;
use SilverStripe\Core\Config\Config;
use SilverStripe\Core\Extension;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Forms\FieldList;
use SilverStripe\Forms\Form;
use SilverStripe\Forms\FormAction;
use SilverStripe\Forms\HiddenField;
use SilverStripe\Forms\LiteralField;
use SilverStripe\MFA\Authenticator\LoginHandler as MFALoginHandler;
use SilverStripe\MFA\Service\MethodRegistry;
use SilverStripe\MFA\Store\StoreInterface;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\ORM\FieldType\DBField;
use SilverStripe\Security\LoginAttempt;
use SilverStripe\Security\Member;
use SilverStripe\Security\MemberAuthenticator\MemberAuthenticator;
use SilverStripe\Security\Security;
use SilverStripe\Security\SecurityToken;
use SilverStripe\Security\SudoMode\SudoModeServiceInterface;
use SilverStripe\View\Requirements;

/**
 * The passkey endpoints, as actions on the Security controller (so they sit behind the framework's
 * login rate limiter, SecurityRateLimitMiddleware on the Security route):
 *
 * - passkeyloginoptions / passkeylogin: sign in with a passkey (anonymous);
 * - passkeyregisteroptions / passkeyregister / passkeyupdate / passkeyremove: manage the current
 *   member's passkeys (signed in, and in sudo mode or just after a password login);
 * - passkeyoffer / passkeyoffersnooze: the offer to set up a passkey, shown once after a password login;
 * - passkeyofferdevicehaspasskey: variant C's add found a passkey on this device, snooze it there (1.17);
 * - passkeyofferothermethod: from the offer that replaced upstream's MFA setup prompt (1.15), upstream's
 *   registration for another method (an authenticator app); since 1.16.0 straight on the authenticator
 *   app's registration (MFARegisterMethodExtension).
 *
 * Every POST needs the form's SecurityID. Everything answers 404 while PasskeyLogin::isAvailable() is
 * false.
 *
 * @extends Extension<Security>
 */
class PasskeySecurityExtension extends Extension
{
    /**
     * Session key: set while a passkey login completes, so the after-login hook does not offer a passkey
     * to a member who just used one.
     */
    public const SESSION_PASSKEY_LOGIN = 'MFABundle.Passkey.LoggingIn';

    /**
     * Session key: when the last password login of this session happened (PasskeyLoginHandlerExtension).
     */
    public const SESSION_FRESH_LOGIN = 'MFABundle.Passkey.FreshLogin';

    /**
     * Session key: the ID of the member whose password login showed the offer in place of upstream's MFA
     * setup prompt (PasskeyLoginHandlerExtension, 1.15). Only for that member, and only while they have
     * no registered method, does the offer's "Not now" run upstream's "Setup later" and may the offer open
     * upstream's registration (replacesPrompt()).
     */
    public const SESSION_REPLACED_PROMPT = 'MFABundle.Passkey.ReplacedPrompt';

    /**
     * "code" of the JSON answer when the member may no longer change passkeys: the fresh-login window
     * ended and they are not in sudo mode. The offer page shows its "page expired" notice for it.
     */
    public const CODE_EXPIRED = 'expired';

    /**
     * Merged into the Security controller's own allowed_actions.
     */
    private static $allowed_actions = [
        'passkeyloginoptions',
        'passkeylogin',
        'passkeyregisteroptions',
        'passkeyregister',
        'passkeyupdate',
        'passkeyremove',
        'passkeyoffer',
        'passkeyoffersnooze',
        'passkeyofferothermethod',
        'passkeyofferdevicehaspasskey',
    ];

    public function passkeyloginoptions(HTTPRequest $request): HTTPResponse
    {
        $this->assertPost($request);
        return $this->json(PasskeyService::singleton()->loginOptions($request->getSession()));
    }

    public function passkeylogin(HTTPRequest $request): HTTPResponse
    {
        $this->assertPost($request);
        $session = $request->getSession();
        try {
            $member = PasskeyService::singleton()->verifyLogin($this->credentialFrom($request), $session);
        } catch (PasskeyException $e) {
            $body = ['error' => $e->getMessage()];
            # A passkey this site does not know: the same status and message, plus a hint for the page to
            # tell the browser (signalUnknownCredential()). It concerns only the credential the caller sent
            # and is given for an unknown member too, so it tells nobody whether a member exists.
            if ($e->getCode() === PasskeyException::CODE_UNKNOWN_CREDENTIAL && PasskeyLogin::signalsEnabled()) {
                $body['unknownCredential'] = true;
            }
            return $this->json($body, 400);
        }

        # The member's own login restrictions still apply (locked out, a canLogIn() extension, ...)
        $result = static::validationResult();
        $member->validateCanLogin($result);
        if (!$result->isValid()) {
            return $this->json(['error' => $this->firstMessage($result)], 400);
        }

        # When MFA demands more than this member has set up (e.g. backup codes), send them through the
        # password login, which walks them through the MFA registration
        if (!PasskeyLogin::passkeySignInAllowed($member)) {
            return $this->json(['error' => _t(
                __CLASS__ . '.COMPLETE_MFA',
                'Please sign in with your email and password once to finish setting up your account.'
            )], 400);
        }

        # Log in as the password login does: the framework's login handler (mfa's, through the Injector)
        # does IdentityStore::logIn(), with "Keep me signed in" when allowed; afterLogin lets other
        # modules act on it
        # MemberAuthenticator is not Injectable; the Injector returns the configured one (mfa's)
        $handler = Injector::inst()->get(MemberAuthenticator::class)->getLoginHandler($this->getOwner()->Link('login/default'));
        $handler->setRequest($request);
        $session->set(static::SESSION_PASSKEY_LOGIN, true);
        # The fresh window (changing passkeys without sudo mode) belongs to the password login that opened
        # it; a passkey login on the same session, possibly by someone else, never inherits it
        $session->clear(static::SESSION_FRESH_LOGIN);
        try {
            $handler->performLogin($member, $request->postVar('Remember') ? ['Remember' => 1] : [], $request);
            $member->registerSuccessfulLogin();
            $this->recordLoginAttempt($member, $request);
            $handler->extend('afterLogin', $member);
        } finally {
            $session->clear(static::SESSION_PASSKEY_LOGIN);
        }

        return $this->json($this->withSignal(
            ['redirect' => $this->redirectAfterLogin($member, (string) $request->postVar('BackURL'))],
            $member
        ));
    }

    public function passkeyregisteroptions(HTTPRequest $request): HTTPResponse
    {
        $member = $this->assertCanManage($request);
        return $this->json(PasskeyService::singleton()->registrationOptions($member, $request->getSession()));
    }

    public function passkeyregister(HTTPRequest $request): HTTPResponse
    {
        $member = $this->assertCanManage($request);
        try {
            PasskeyService::singleton()->register($member, $this->credentialFrom($request), $request->getSession());
        } catch (PasskeyException $e) {
            return $this->json(['error' => $e->getMessage()], 400);
        }
        $result = $this->withSignal(['passkeys' => PasskeyCredentials::forMember($member)->describe()], $member);
        # A member without recovery codes (this passkey is their first method, or they added one on 1.11)
        # gets a set now, in this one response: passkey.js shows it once, only the hashes are stored.
        # Without codes, losing the passkey would lock them out (mic, 2026-12-14).
        $codes = BackupCodeIssuer::singleton()->issueIfMissing($member);
        if ($codes) {
            $result['backupCodes'] = $codes;
        }
        return $this->json($result);
    }

    public function passkeyupdate(HTTPRequest $request): HTTPResponse
    {
        $member = $this->assertCanManage($request);
        $name = trim(strip_tags((string) $request->postVar('Name')));
        if ($name === '' || mb_strlen($name) > 64) {
            return $this->json(['error' => _t(__CLASS__ . '.NAME_INVALID', 'Give the passkey a name of up to 64 characters.')], 400);
        }
        $credentials = PasskeyCredentials::forMember($member);
        if (!$credentials->updateMeta((string) $request->postVar('Ref'), ['name' => $name])) {
            return $this->getOwner()->httpError(404);
        }
        return $this->json($this->withSignal(['passkeys' => $credentials->describe()], $member));
    }

    public function passkeyremove(HTTPRequest $request): HTTPResponse
    {
        $member = $this->assertCanManage($request);
        $credentials = PasskeyCredentials::forMember($member);
        try {
            if (!$credentials->remove((string) $request->postVar('Ref'))) {
                return $this->getOwner()->httpError(404);
            }
        } catch (PasskeyException $e) {
            # The last passkey while MFA is required: kept, and the member is told why
            return $this->json(['error' => $e->getMessage()], 400);
        }
        return $this->json($this->withSignal(['passkeys' => $credentials->describe()], $member));
    }

    /**
     * The offer after a password login: "Sign in faster with a passkey", with "Set up a passkey" and
     * "Not now". PasskeyOfferMiddleware sends the member here once, then on to where they were going.
     * For a member who already has a passkey that signs in, variant C: "Add a passkey on this device".
     */
    public function passkeyoffer(HTTPRequest $request)
    {
        $this->assertAvailable();
        $member = Security::getCurrentUser();
        $backURL = $this->safeBackURL((string) $request->getVar('BackURL'));
        if (!$member) {
            return $this->getOwner()->redirect($backURL);
        }
        Requirements::javascript('restruct/silverstripe-mfa-bundle: client/dist/js/passkey.js', ['defer' => true]);
        Requirements::css('restruct/silverstripe-mfa-bundle: client/dist/css/passkey.css');
        # The offer's own layout (mic, 2026-12-15, v4): no heading above the button, so login-forms' page
        # header (the page title) is hidden on this page, whatever the theme does with it elsewhere; and
        # the "page expired" notice
        Requirements::css('restruct/silverstripe-mfa-bundle: client/dist/css/passkey-offer.css');

        $owner = $this->getOwner();
        $expiresIn = $this->secondsLeftToManage($request);
        $form = Form::create(
            $owner,
            'PasskeyOfferForm',
            FieldList::create(
                LiteralField::create('PasskeyOffer', $owner->customise([
                    'BackURL' => $backURL,
                    # The offer's last paragraph: does the member already have a second factor to sign in
                    # with? Recovery codes alone do not count (they are the fallback of one)
                    'HasSecondFactor' => $this->hasSecondFactor($member),
                    # Variant C, "Add a passkey on this device" (mic's item 19): the member already has a
                    # passkey that signs in, so this offer is for the device they signed in on with their
                    # password; its own button, help line and text in place of A's and B's
                    'OnNewDevice' => PasskeyCredentials::forMember($member)->hasLoginCapable(),
                    # Seconds until "Set up a passkey" stops working (the fresh window), for passkey.js to
                    # show the "page expired" notice before a click; null in sudo mode (see method)
                    'HasExpiry' => $expiresIn !== null,
                    'ExpiresIn' => (int) $expiresIn,
                    # "Manage your settings": the member's own CMS profile, which the bundle opens to every
                    # member; no link where a site closed it again (it would answer 403)
                    'ProfileLink' => ProfileFormExtension::profileLinkFor($member),
                    # In place of upstream's setup prompt (1.15): "Use an authenticator app instead", to
                    # upstream's registration, for a member without a passkey-capable device
                    'ReplacesPrompt' => $this->replacesPrompt($request->getSession(), $member),
                    # ... only where the site has the authenticator app and can use it (1.16.0): the link
                    # opens its registration straight away, and without it there is nothing to open
                    'HasAuthenticatorApp' => MFARegisterMethodExtension::authenticatorAppMethod() !== null,
                    'OtherMethodLink' => $owner->Link('passkeyofferothermethod'),
                    # In PHP, not <%t %> in the attribute: the text has double quotes (ATT escapes them)
                    'MsgFailed' => _t(
                        'Restruct\\MFABundle\\Passkey.OFFER_FAILED',
                        'We couldn\'t set up your passkey. Try again or choose "Not now".'
                    ),
                    # The browser's InvalidStateError: this device holds one of the member's passkeys
                    # already (variant C; approved by mic on 2026-12-17, 266)
                    'MsgExists' => _t(
                        'Restruct\\MFABundle\\Passkey.OFFER_EXISTS',
                        'This device already has a passkey for this site. Choose "Not now" to continue.'
                    ),
                ])->renderWith('Restruct\\MFABundle\\Passkey\\PasskeyOffer')),
                HiddenField::create('BackURL', null, $backURL)
            ),
            # "Not now" is in the template (v4 layout: above "How it works", below the form's fields); the
            # form posts to passkeyoffersnooze whichever button submits it
            FieldList::create(
                // FormAction::create('passkeyoffersnooze', _t(__CLASS__ . '.NOT_NOW', 'Not now'))
                //     ->setUseButtonTag(true)
                //     ->addExtraClass('passkey-offer__later btn-secondary')
            )
        );
        $form->setFormAction($owner->Link('passkeyoffersnooze'));
        $form->addExtraClass('passkey-offer');

        return $owner->customise([
            'Title' => _t(__CLASS__ . '.OFFER_TITLE', 'Sign in faster with a passkey'),
            'Content' => DBField::create_field('HTMLFragment', ''),
            'Form' => $form,
        ])->renderWith($owner->getTemplatesFor('passkeyoffer'));
    }

    /**
     * Seconds left in this session's fresh-login window (0 once it ended), or null while the member is in
     * sudo mode: the endpoints then allow changes for as long as sudo mode lasts, which the framework's
     * SudoModeServiceInterface does not tell (only check()). Without an end the page shows no notice of
     * its own; the endpoints' CODE_EXPIRED answer still covers a click after sudo mode ended.
     */
    protected function secondsLeftToManage(HTTPRequest $request): ?int
    {
        $session = $request->getSession();
        if (Injector::inst()->get(SudoModeServiceInterface::class)->check($session)) {
            return null;
        }
        $end = (int) $session->get(static::SESSION_FRESH_LOGIN) + PasskeyLogin::freshLoginSeconds();
        return max(0, $end - DBDatetime::now()->getTimestamp());
    }

    /**
     * Whether the member has an MFA method to sign in with besides upstream's recovery codes (the
     * offer's text differs: their password login already asks for it).
     */
    protected function hasSecondFactor(Member $member): bool
    {
        $backupMethod = Config::inst()->get(MethodRegistry::class, 'default_backup_method');
        $methods = $member->RegisteredMFAMethods();
        if ($backupMethod) {
            $methods = $methods->exclude('MethodClassName', $backupMethod);
        }
        return $methods->exists();
    }

    /**
     * "Not now" on the offer: do not offer again for PasskeyLogin.offer_snooze_days. On variant C ("Add a
     * passkey on this device") for this device only, with a cookie (mic 267, 2026-12-17).
     *
     * On the offer that replaced upstream's MFA setup prompt (1.15) it is upstream's "Setup later"
     * instead, run by upstream's own code (skipRegistration()): HasSkippedMFARegistration, its
     * onSkipRegistration hook, the end of its sudo mode and store, and the redirect to the BackURL. No
     * snooze: the next login asks again, as upstream's prompt does.
     */
    public function passkeyoffersnooze(HTTPRequest $request): HTTPResponse
    {
        $this->assertPost($request);
        $member = Security::getCurrentUser();
        if ($member && $this->replacesPrompt($request->getSession(), $member)) {
            $request->getSession()->clear(static::SESSION_REPLACED_PROMPT);
            $handler = $this->mfaLoginHandler($request);
            if ($handler) {
                $this->clearForeignStore($request, $member);
                return $handler->skipRegistration($request);
            }
        }
        // if ($member) {
        //     $member->PasskeyOfferSnoozedUntil = DBDatetime::create()
        //         ->setValue(DBDatetime::now()->getTimestamp() + PasskeyLogin::snoozeSeconds())
        //         ->getValue();
        //     $member->write();
        // }
        if ($member && PasskeyCredentials::forMember($member)->hasLoginCapable()) {
            # Variant C: this device only, for offer_snooze_days (mic 267, 2026-12-17)
            PasskeyLogin::snoozeDevice($member);
        } elseif ($member) {
            $member->PasskeyOfferSnoozedUntil = DBDatetime::create()
                ->setValue(DBDatetime::now()->getTimestamp() + PasskeyLogin::snoozeSeconds())
                ->getValue();
            $member->write();
        }
        return $this->getOwner()->redirect($this->safeBackURL((string) $request->postVar('BackURL')));
    }

    /**
     * Posted by passkey.js when "Add a passkey on this device" finds that this device already holds one of
     * the member's passkeys (the browser's InvalidStateError): variant C is snoozed on this device, as its
     * "Not now" does (mic 267, 2026-12-17). Nothing for a member without a passkey that signs in (there is
     * no variant C to snooze). JSON, so the page stays where it is with its message.
     */
    public function passkeyofferdevicehaspasskey(HTTPRequest $request): HTTPResponse
    {
        $this->assertPost($request);
        $member = Security::getCurrentUser();
        if (!$member) {
            $this->getOwner()->httpError(403);
        }
        $snoozed = PasskeyCredentials::forMember($member)->hasLoginCapable();
        if ($snoozed) {
            PasskeyLogin::snoozeDevice($member);
        }
        return $this->json(['snoozed' => $snoozed]);
    }

    /**
     * "Use an authenticator app instead" on the offer that replaced upstream's MFA setup prompt (1.15):
     * upstream's own registration screen (Security/login/default/mfa), with every method it offers and
     * its "Setup later", for the signed-in member.
     *
     * Since 1.16.0 (mic's decision 16, 2026-12-17) that screen opens on the authenticator app's
     * registration, not on upstream's introduction: ?register=totp, which MFARegisterMethodExtension turns
     * into the small script that tells upstream's React app so. Where the site has no usable authenticator
     * app the offer has no link; a form posted all the same gets upstream's screen as it is.
     *
     * It sets up what upstream's doLogin() sets up before that screen: a store for the member, sudo mode
     * (upstream's mfa() action requires it; its doPerformLogin() ends it once the registration is complete
     * or skipped), and the BackURL. Only for the member whose prompt this login replaced, while they have
     * no registered method, and within the fresh-login window of that password login (or in sudo mode):
     * sudo mode is only ever started on a password the member typed minutes ago, as upstream starts it.
     */
    public function passkeyofferothermethod(HTTPRequest $request): HTTPResponse
    {
        $this->assertPost($request);
        $owner = $this->getOwner();
        $member = Security::getCurrentUser();
        if (!$member) {
            $owner->httpError(403);
        }
        $session = $request->getSession();
        $backURL = $this->safeBackURL((string) $request->postVar('BackURL'));
        $handler = $this->mfaLoginHandler($request);
        if (!$handler || !$this->replacesPrompt($session, $member)) {
            return $owner->redirect($backURL);
        }
        if (!$this->isFreshOrSudo($session)) {
            # Too late: back to the offer, which shows its "page expired" notice and the way on
            return $owner->redirect(
                Controller::join_links($owner->Link('passkeyoffer'), '?BackURL=' . urlencode($backURL))
            );
        }

        # As upstream's doLogin() before its MFA screen
        Injector::inst()->create(StoreInterface::class, $member)->save($request);
        Injector::inst()->get(SudoModeServiceInterface::class)->activate($session);
        $session->set(MFALoginHandler::SESSION_KEY . '.additionalData', ['BackURL' => $backURL]);
        $session->clear(MFALoginHandler::SESSION_KEY . '.mustLogin');

        // return $owner->redirect($handler->Link('mfa'));
        # Straight on the authenticator app's registration (1.16.0), where the site has it
        $method = MFARegisterMethodExtension::authenticatorAppMethod();
        $link = $handler->Link('mfa');
        if ($method) {
            $link = Controller::join_links($link, '?' . MFARegisterMethodExtension::PARAM . '=' . urlencode($method->getURLSegment()));
        }
        return $owner->redirect($link);
    }

    /**
     * Whether this session's password login of this member showed the offer in place of upstream's MFA
     * setup prompt, and the member still has no registered method (once they have one, there is nothing
     * left to skip or to register first).
     */
    protected function replacesPrompt(Session $session, Member $member): bool
    {
        return (int) $session->get(static::SESSION_REPLACED_PROMPT) === (int) $member->ID
            && !$member->RegisteredMFAMethods()->exists();
    }

    /**
     * Upstream's MFA login handler (the configured MemberAuthenticator's), for its skip and its
     * registration screen; null where a project does not use silverstripe/mfa's authenticator.
     */
    protected function mfaLoginHandler(HTTPRequest $request): ?MFALoginHandler
    {
        # The Security controller's "default" authenticator: silverstripe/mfa installs its own there (Security's
        # Authenticators property), not as an Injector replacement of the framework's MemberAuthenticator
        $authenticator = $this->getOwner()->getAuthenticators()['default'] ?? null;
        $handler = $authenticator ? $authenticator->getLoginHandler($this->getOwner()->Link('login/default')) : null;
        if (!$handler instanceof MFALoginHandler) {
            return null;
        }
        $handler->setRequest($request);
        return $handler;
    }

    /**
     * Upstream's skip acts on the member of its session store when there is one: a store left in this
     * session by another member's unfinished login is cleared first, so "Not now" only ever skips for the
     * signed-in member.
     */
    protected function clearForeignStore(HTTPRequest $request, Member $member): void
    {
        $spec = Injector::inst()->getServiceSpec(StoreInterface::class);
        $class = is_string($spec) ? $spec : ($spec['class'] ?? null);
        if (!$class || !is_callable([$class, 'load'])) {
            return;
        }
        $store = call_user_func([$class, 'load'], $request);
        if ($store && (int) $store->getMember()?->ID !== (int) $member->ID) {
            call_user_func([$class, 'clear'], $request);
        }
    }

    /**
     * Within PasskeyLogin.fresh_login_minutes of this session's password login, or in sudo mode.
     */
    protected function isFreshOrSudo(Session $session): bool
    {
        $fresh = (int) $session->get(static::SESSION_FRESH_LOGIN) + PasskeyLogin::freshLoginSeconds()
            >= DBDatetime::now()->getTimestamp();
        return $fresh || Injector::inst()->get(SudoModeServiceInterface::class)->check($session);
    }

    /**
     * A successful LoginAttempt, as MemberAuthenticator::recordLoginAttempt() writes for a password login
     * and under the same condition: the attempts log shows passkey sign-ins too, and a success ends a run
     * of failed password attempts for Member::isLockedOut(), which counts the last attempts by email.
     * A failed passkey login is not recorded against a member: it cannot be tied to one before the
     * signature is checked, and counting it would let anyone lock a member out by ID.
     */
    protected function recordLoginAttempt(Member $member, HTTPRequest $request): void
    {
        if (!Security::config()->get('login_recording')
            && !Member::config()->get('lock_out_after_incorrect_logins')
        ) {
            return;
        }
        $attempt = LoginAttempt::create();
        $attempt->MemberID = $member->ID;
        $attempt->Status = LoginAttempt::SUCCESS;
        $attempt->Email = $member->Email;
        $attempt->IP = $request->getIP();
        $attempt->write();
    }

    /**
     * Where to go after a passkey login, as LoginHandler::redirectAfterSuccessfulLogin(): change an
     * expired password first, else the BackURL (this site only), else Security.default_login_dest, else
     * the home page.
     */
    protected function redirectAfterLogin(Member $member, string $backURL): string
    {
        $owner = $this->getOwner();
        if ($member->isPasswordExpired()) {
            return $owner->Link('changepassword');
        }
        return $this->safeBackURL($backURL);
    }

    protected function safeBackURL(string $backURL): string
    {
        if ($backURL !== '' && Director::is_site_url($backURL)) {
            return $backURL;
        }
        return Security::config()->get('default_login_dest') ?: Director::baseURL();
    }

    /**
     * The signed-in member, when they may add or change passkeys: in sudo mode, or within
     * PasskeyLogin.fresh_login_minutes of a password login in this session (the offer after login).
     */
    protected function assertCanManage(HTTPRequest $request): Member
    {
        $this->assertPost($request);
        $member = Security::getCurrentUser();
        if (!$member) {
            $this->getOwner()->httpError(403);
        }
        $session = $request->getSession();
        $fresh = (int) $session->get(static::SESSION_FRESH_LOGIN) + PasskeyLogin::freshLoginSeconds()
            >= DBDatetime::now()->getTimestamp();
        $sudo = Injector::inst()->get(SudoModeServiceInterface::class)->check($session);
        if (!$fresh && !$sudo) {
            # JSON with its own code, not httpError()'s page: passkey.js shows "this page has expired" on
            # the offer (a retry cannot help there) and this message in the profile
            // $this->getOwner()->httpError(403, _t(
            //     __CLASS__ . '.SUDO_REQUIRED',
            //     'For your security, please verify your password again before changing your passkeys.'
            // ));
            throw new HTTPResponse_Exception($this->json([
                'error' => _t(
                    __CLASS__ . '.SUDO_REQUIRED',
                    'For your security, please verify your password again before changing your passkeys.'
                ),
                'code' => static::CODE_EXPIRED,
            ], 403));
        }
        return $member;
    }

    protected function assertPost(HTTPRequest $request): void
    {
        $this->assertAvailable();
        if (!$request->isPOST() || !SecurityToken::inst()->checkRequest($request)) {
            $this->getOwner()->httpError(400);
        }
    }

    protected function assertAvailable(): void
    {
        if (!PasskeyLogin::isAvailable()) {
            # httpError() throws an HTTPResponse_Exception, so nothing after it runs
            $this->getOwner()->httpError(404);
        }
    }

    /**
     * The browser's PublicKeyCredential, posted as JSON in the "Credential" field.
     */
    protected function credentialFrom(HTTPRequest $request): array
    {
        $credential = json_decode((string) $request->postVar('Credential'), true);
        return is_array($credential) ? $credential : [];
    }

    /**
     * @param \SilverStripe\ORM\ValidationResult|\SilverStripe\Core\Validation\ValidationResult $result
     */
    protected function firstMessage($result): string
    {
        foreach ($result->getMessages() as $message) {
            return (string) $message['message'];
        }
        return PasskeyException::loginFailed()->getMessage();
    }

    /**
     * A new ValidationResult: SilverStripe\ORM\ValidationResult on Silverstripe 5,
     * SilverStripe\Core\Validation\ValidationResult on 6 (the bundle supports both).
     */
    protected static function validationResult(): object
    {
        $class = class_exists('SilverStripe\\Core\\Validation\\ValidationResult')
            ? 'SilverStripe\\Core\\Validation\\ValidationResult'
            : 'SilverStripe\\ORM\\ValidationResult';
        return $class::create();
    }

    /**
     * Adds the signed-in member's passkeys for the WebAuthn Signal API (PasskeyCredentials::signalDetails())
     * to an answer, while signal_credentials is on.
     */
    protected function withSignal(array $data, Member $member): array
    {
        if (PasskeyLogin::signalsEnabled()) {
            $data['signal'] = PasskeyCredentials::forMember($member)->signalDetails();
        }
        return $data;
    }

    protected function json(array $data, int $status = 200): HTTPResponse
    {
        return HTTPResponse::create(json_encode($data), $status)
            ->addHeader('Content-Type', 'application/json')
            # Never cached: every answer carries a one-time challenge or a member's data
            ->addHeader('Cache-Control', 'no-store');
    }
}
