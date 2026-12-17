<%-- Passkey login block above the email and password fields (PasskeyLoginFormExtension).
     Hidden until passkey.js has checked the browser supports passkeys. --%>
<div class="passkey-login" data-passkey-login hidden
     data-options-url="$OptionsURL.ATT" data-login-url="$LoginURL.ATT" data-back-url="$BackURL.ATT"
     data-msg-unsupported="<%t Restruct\MFABundle\Passkey.UNSUPPORTED 'This browser cannot use passkeys.' %>"
     data-msg-cancelled="<%t Restruct\MFABundle\Passkey.CANCELLED 'Signing in with a passkey was cancelled. No passkey yet? Sign in with your email and password; you can set one up after that.' %>"
     data-msg-failed="<%t Restruct\MFABundle\Passkey\PasskeyException.LOGIN_FAILED 'That passkey could not be used to sign in. Try again, or use your email and password.' %>">
    <button type="button" class="btn btn-primary passkey-login__button" data-passkey-login-button>
        <%t Restruct\MFABundle\Passkey.SIGN_IN_WITH_PASSKEY 'Sign in with a passkey' %>
    </button>
    <%-- Always shown: the browser never tells the site there is no passkey, and its "use a saved passkey"
         dialog reads as "passkeys cannot be set up here"; setting one up only happens after a password login --%>
    <%-- Until 1.15.1 the line was the lang string NO_PASSKEY_YET as one run of text. Since 1.16.0 (mic, passkey UI
         review 2026-12-17) its opening question has medium weight: PasskeyLoginFormExtension splits the same
         translated string after its first question mark, so the text and the translations stay as they are.
         A translation without one renders whole, as before. --%>
    <p class="passkey-login__help"><% if $HelpLead %><span class="passkey-login__help-lead">$HelpLead</span> <% end_if %>$HelpRest</p>
    <p class="passkey-login__message" data-passkey-message role="alert" hidden></p>
    <%-- Filled in with "1" by passkey.js where the browser can use passkeys: the server then shows the passkey
         offer instead of upstream's MFA setup prompt to a member who may still skip it (1.15) --%>
    <input type="hidden" name="PasskeySupported" value="" data-passkey-supported>
    <p class="passkey-login__divider"><span><%t Restruct\MFABundle\Passkey.OR_EMAIL_PASSWORD 'Or use email and password' %></span></p>
</div>
