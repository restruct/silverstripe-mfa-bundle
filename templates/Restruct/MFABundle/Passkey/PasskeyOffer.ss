<%-- The offer after a password login (PasskeySecurityExtension::passkeyoffer()). The "Set up a passkey"
     button registers one through passkey.js; the form's own button is "Not now". --%>
<div class="passkey-offer__body" data-passkey-offer hidden
     data-options-url="$Link('passkeyregisteroptions').ATT" data-register-url="$Link('passkeyregister').ATT"
     data-back-url="$BackURL.ATT"
     data-msg-cancelled="<%t Restruct\MFABundle\Passkey.SETUP_CANCELLED 'Setting up the passkey was cancelled.' %>"
     data-msg-failed="<%t Restruct\MFABundle\Passkey\PasskeyException.REGISTRATION_FAILED 'The passkey could not be added. Please try again.' %>">
    <p><%t Restruct\MFABundle\Passkey.OFFER_INTRO 'A passkey is safer and faster than a password and a code. You sign in with your fingerprint, face or device PIN, and that check happens on your device: your fingerprint, face or PIN is never sent to or stored by this website. Your passkey stays on your device and only works on this website, so a fake login page cannot steal it.' %></p>
    <%-- What the password login does once the passkey exists (mic, 2026-12-15): A for a member without a
         second factor yet (it will ask for the passkey; recovery codes come with it), B for one who has one --%>
    <% if $HasSecondFactor %>
        <p><%t Restruct\MFABundle\Passkey.OFFER_BACKUP_SECOND_FACTOR 'Signing in with your password and current second factor stays possible as a backup.' %></p>
    <% else %>
        <p><%t Restruct\MFABundle\Passkey.OFFER_BACKUP_NO_SECOND_FACTOR 'Signing in with your password stays possible as a backup, and from then on it also asks for your passkey. You get recovery codes in case you lose your device.' %></p>
    <% end_if %>
    <button type="button" class="btn btn-primary passkey-offer__setup" data-passkey-register-button>
        <%t Restruct\MFABundle\Passkey.SET_UP_PASSKEY 'Set up a passkey' %>
    </button>
    <p class="passkey-login__message" data-passkey-message role="alert" hidden></p>
    <%-- Only where the member can open their profile (a site may close it again, README) --%>
    <% if $ProfileLink %>
        <p class="passkey-offer__manage"><a href="$ProfileLink.ATT"><%t Restruct\MFABundle\Passkey.MANAGE_PASSKEYS 'Manage your passkeys' %></a></p>
    <% end_if %>
</div>
<% include Restruct\MFABundle\Passkey\BackupCodes %>
