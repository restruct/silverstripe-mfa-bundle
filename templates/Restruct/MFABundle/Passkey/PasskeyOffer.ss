<%-- The offer after a password login (PasskeySecurityExtension::passkeyoffer()). The "Set up a passkey"
     button registers one through passkey.js; the form's own button is "Not now". --%>
<div class="passkey-offer__body" data-passkey-offer hidden
     data-options-url="$Link('passkeyregisteroptions').ATT" data-register-url="$Link('passkeyregister').ATT"
     data-back-url="$BackURL.ATT"
     data-msg-cancelled="<%t Restruct\MFABundle\Passkey.SETUP_CANCELLED 'Setting up the passkey was cancelled.' %>"
     data-msg-failed="<%t Restruct\MFABundle\Passkey\PasskeyException.REGISTRATION_FAILED 'The passkey could not be added. Please try again.' %>">
    <p><%t Restruct\MFABundle\Passkey.OFFER_INTRO 'Next time, sign in with your fingerprint, face or device PIN instead of your password and a code. Your passkey stays on your device or in your password manager.' %></p>
    <button type="button" class="btn btn-primary passkey-offer__setup" data-passkey-register-button>
        <%t Restruct\MFABundle\Passkey.SET_UP_PASSKEY 'Set up a passkey' %>
    </button>
    <p class="passkey-login__message" data-passkey-message role="alert" hidden></p>
</div>
<% include Restruct\MFABundle\Passkey\BackupCodes %>
