<%-- The offer after a password login (PasskeySecurityExtension::passkeyoffer()). The "Set up a passkey"
     button registers one through passkey.js; "Not now" submits the form (passkeyoffersnooze).
     Layout and copy as approved by mic on 2026-12-15 (v4), top to bottom: the button, the error line (only
     on failure), the help line, the A/B line, "Not now", "How it works" with two lines, "Manage your
     settings". No heading above the button (passkey-offer.css hides the page header).
     Since 1.16.0 (mic, 2026-12-17, passkey UI review): the authenticator-app link above "Not now", so the
     order is the button, the benefit line, the A/B line, the link, "Not now", "How it works", "Manage your
     settings"; both lines one size and colour (passkey-offer.css).
     Variant C (mic's item 19, 2026-12-17), for a member who already has a passkey that signs in: the same
     layout, with "Add a passkey on this device" and its own help line and text in place of A's and B's. --%>
<div class="passkey-offer__body" data-passkey-offer hidden
     data-options-url="$Link('passkeyregisteroptions').ATT" data-register-url="$Link('passkeyregister').ATT"
     data-back-url="$BackURL.ATT"
     data-msg-cancelled="<%t Restruct\MFABundle\Passkey.SETUP_CANCELLED 'Setting up the passkey was cancelled.' %>"
     data-msg-failed="$MsgFailed.ATT"
     <%-- The browser refused because this authenticator already holds one of the member's passkeys
          (excludeCredentials): most likely on variant C, after a password login on a device that has one --%>
     data-msg-exists="$MsgExists.ATT"
     <%-- ... and then snoozes variant C on this device (mic 267, 2026-12-17) --%>
     data-device-has-passkey-url="$Link('passkeyofferdevicehaspasskey').ATT"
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
        <%-- Variant C (mic's item 19): the member has a passkey already, this one is for this device.
             Copy approved by mic on 2026-12-17 (266) --%>
        <% if $OnNewDevice %>
            <%t Restruct\MFABundle\Passkey.OFFER_NEW_DEVICE_BUTTON 'Add a passkey on this device' %>
        <% else %>
            <%t Restruct\MFABundle\Passkey.SET_UP_PASSKEY 'Set up a passkey' %>
        <% end_if %>
    </button>
    <%-- The error line, directly under the button, only on failure --%>
    <p class="passkey-login__message" data-passkey-message role="alert" hidden></p>
    <% if $OnNewDevice %>
    <%-- Variant C: why this offer comes to a member who has a passkey, then that nothing else changes
         (in place of A's and B's lines). Copy approved by mic on 2026-12-17 (266) --%>
    <p class="passkey-offer__help"><%t Restruct\MFABundle\Passkey.OFFER_NEW_DEVICE_INTRO 'You signed in with your password, so this device may not have your passkey yet. Add one to sign in here with your fingerprint, face or device PIN.' %></p>
    <p class="passkey-offer__text"><%t Restruct\MFABundle\Passkey.OFFER_NEW_DEVICE_TEXT 'Your other passkeys keep working. If this device already has one, choose "Not now".' %></p>
    <% else %>
    <p class="passkey-offer__help"><%t Restruct\MFABundle\Passkey.OFFER_INTRO "Next time, sign in with your fingerprint, face or device PIN. It's faster and safer than a password and a code." %></p>
    <%-- What the password login does once the passkey exists (mic, 2026-12-15): A for a member without a
         second factor yet (it will ask for the passkey; recovery codes come with it), B for one who has one.
         A's text as approved by mic on 2026-12-17 (decision 17); B unchanged --%>
    <% if $HasSecondFactor %>
        <p class="passkey-offer__text"><%t Restruct\MFABundle\Passkey.OFFER_BACKUP_SECOND_FACTOR 'You can still sign in with your password and your usual second step.' %></p>
    <% else %>
        <%-- Until 1.15.1 A read: "You can still use your password, but you'll also need your passkey. You'll get
             recovery codes in case you lose your device." (kept out of a tag here: the text collector would
             read a second default for the same key) --%>
        <p class="passkey-offer__text"><%t Restruct\MFABundle\Passkey.OFFER_BACKUP_NO_SECOND_FACTOR "If you sign in with your password, you'll also need your passkey. You'll get recovery codes in case you lose your device." %></p>
    <% end_if %>
    <% end_if %>
</div>
<% include Restruct\MFABundle\Passkey\BackupCodes %>
<%-- The choices (1.16.0): the authenticator-app link, then "Not now", in one group with space around it --%>
<div class="passkey-offer__choices">
<%-- In place of upstream's MFA setup prompt only (1.15): upstream's registration for another method, so a
     member without a passkey-capable device is not stuck. Outside the passkey block, like "Not now". The
     label awaits mic's approval. --%>
<%-- Label approved by mic on 2026-12-17 (item 15). Since 1.16.0 it opens the authenticator app's
     registration straight away (decision 16), so it is only there where the site has a usable one
     ($HasAuthenticatorApp); above "Not now" --%>
<% if $ReplacesPrompt && $HasAuthenticatorApp %>
    <button type="submit" name="action_passkeyofferothermethod" formaction="$OtherMethodLink.ATT"
            class="btn btn-link passkey-offer__other" data-passkey-offer-other>
        <%t Restruct\MFABundle\Passkey.OFFER_OTHER_METHOD 'Use an authenticator app instead' %>
    </button>
<% end_if %>
<%-- Outside the passkey block, so a browser without passkeys can still move on --%>
<button type="submit" name="action_passkeyoffersnooze" class="btn btn-outline-secondary passkey-offer__later">
    <%t Restruct\MFABundle\Extensions\PasskeySecurityExtension.NOT_NOW 'Not now' %>
</button>
</div>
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
