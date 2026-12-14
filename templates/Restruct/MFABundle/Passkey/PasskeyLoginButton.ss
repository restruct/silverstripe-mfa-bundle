<%-- Passkey login block above the email and password fields (PasskeyLoginFormExtension).
     Hidden until passkey.js has checked the browser supports passkeys. --%>
<div class="passkey-login" data-passkey-login hidden
     data-options-url="$OptionsURL.ATT" data-login-url="$LoginURL.ATT" data-back-url="$BackURL.ATT"
     data-msg-unsupported="<%t Restruct\MFABundle\Passkey.UNSUPPORTED 'This browser cannot use passkeys.' %>"
     data-msg-cancelled="<%t Restruct\MFABundle\Passkey.CANCELLED 'Signing in with a passkey was cancelled.' %>"
     data-msg-failed="<%t Restruct\MFABundle\Passkey\PasskeyException.LOGIN_FAILED 'That passkey could not be used to sign in. Try again, or use your email and password.' %>">
    <button type="button" class="btn btn-primary passkey-login__button" data-passkey-login-button>
        <%t Restruct\MFABundle\Passkey.SIGN_IN_WITH_PASSKEY 'Sign in with a passkey' %>
    </button>
    <p class="passkey-login__message" data-passkey-message role="alert" hidden></p>
    <p class="passkey-login__divider"><span><%t Restruct\MFABundle\Passkey.OR_EMAIL_PASSWORD 'Or use email and password' %></span></p>
</div>
