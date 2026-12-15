<%-- The offer after a password login (PasskeySecurityExtension::passkeyoffer()). The "Set up a passkey"
     button registers one through passkey.js; "Not now" submits the form (passkeyoffersnooze).
     Layout and copy as approved by mic on 2026-12-15 (v4), top to bottom: the button, the error line (only
     on failure), the help line, the A/B line, "Not now", "How it works" with two lines, "Manage your
     settings". No heading above the button (passkey-offer.css hides the page header). --%>
<div class="passkey-offer__body" data-passkey-offer hidden
     data-options-url="$Link('passkeyregisteroptions').ATT" data-register-url="$Link('passkeyregister').ATT"
     data-back-url="$BackURL.ATT"
     data-msg-cancelled="<%t Restruct\MFABundle\Passkey.SETUP_CANCELLED 'Setting up the passkey was cancelled.' %>"
     data-msg-failed="$MsgFailed.ATT"
     <%-- "This page has expired": seconds left in the fresh-login window (none in sudo mode), and what to
          do then; passkey.js shows it before a click once the window ended, or on the server's "expired" --%>
     <% if $HasExpiry %>data-expires-in="$ExpiresIn"<% end_if %>
     <% if $ProfileLink %>
     data-msg-expired="<%t Restruct\MFABundle\Passkey.OFFER_EXPIRED 'This page has expired. You can still add a passkey from your profile, after confirming your password.' %>"
     data-msg-expired-link="<%t Restruct\MFABundle\Passkey.OFFER_EXPIRED_LINK 'Go to your profile' %>"
     data-expired-url="$ProfileLink.ATT"
     <% else %>
     data-msg-expired="<%t Restruct\MFABundle\Passkey.OFFER_EXPIRED_NO_PROFILE 'This page has expired. Log out and sign in again to set up your passkey.' %>"
     <% end_if %>>
    <button type="button" class="btn btn-primary passkey-offer__setup" data-passkey-register-button>
        <%t Restruct\MFABundle\Passkey.SET_UP_PASSKEY 'Set up a passkey' %>
    </button>
    <%-- The error line, directly under the button, only on failure --%>
    <p class="passkey-login__message" data-passkey-message role="alert" hidden></p>
    <p class="passkey-offer__help"><%t Restruct\MFABundle\Passkey.OFFER_INTRO "Next time, sign in with your fingerprint, face or device PIN. It's faster and safer than a password and a code." %></p>
    <%-- What the password login does once the passkey exists (mic, 2026-12-15): A for a member without a
         second factor yet (it will ask for the passkey; recovery codes come with it), B for one who has one --%>
    <% if $HasSecondFactor %>
        <p class="passkey-offer__text"><%t Restruct\MFABundle\Passkey.OFFER_BACKUP_SECOND_FACTOR 'You can still sign in with your password and your usual second step.' %></p>
    <% else %>
        <p class="passkey-offer__text"><%t Restruct\MFABundle\Passkey.OFFER_BACKUP_NO_SECOND_FACTOR "You can still use your password, but you'll also need your passkey. You'll get recovery codes in case you lose your device." %></p>
    <% end_if %>
</div>
<% include Restruct\MFABundle\Passkey\BackupCodes %>
<%-- Outside the passkey block, so a browser without passkeys can still move on --%>
<button type="submit" name="action_passkeyoffersnooze" class="btn btn-outline-secondary passkey-offer__later">
    <%t Restruct\MFABundle\Extensions\PasskeySecurityExtension.NOT_NOW 'Not now' %>
</button>
<%-- In place of upstream's MFA setup prompt only (1.15): upstream's registration for another method, so a
     member without a passkey-capable device is not stuck. Outside the passkey block, like "Not now". The
     label awaits mic's approval. --%>
<% if $ReplacesPrompt %>
    <button type="submit" name="action_passkeyofferothermethod" formaction="$OtherMethodLink.ATT"
            class="btn btn-link passkey-offer__other" data-passkey-offer-other>
        <%t Restruct\MFABundle\Passkey.OFFER_OTHER_METHOD 'Use an authenticator app instead' %>
    </button>
<% end_if %>
<%-- Shown by passkey.js with the passkey block (pointless where the browser has no passkeys) --%>
<div class="passkey-offer__how" data-passkey-offer-how hidden>
    <h3 class="passkey-offer__how-title"><%t Restruct\MFABundle\Passkey.OFFER_HOW_TITLE 'How it works' %></h3>
    <p class="passkey-offer__how-line"><%t Restruct\MFABundle\Passkey.OFFER_HOW_CHECK 'Your device checks your fingerprint, face or PIN. This site never receives or stores any of them.' %></p>
    <p class="passkey-offer__how-line"><%t Restruct\MFABundle\Passkey.OFFER_HOW_SAVE "Your device saves the passkey for this site. A fake sign-in page can't use it." %></p>
</div>
<%-- Only where the member can open their profile (a site may close it again, README) --%>
<% if $ProfileLink %>
    <% include Restruct\MFABundle\Passkey\Includes\ManageSettingsLink %>
<% end_if %>
