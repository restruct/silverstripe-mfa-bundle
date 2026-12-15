<%-- The member's passkeys (PasskeyListField). Rows are re-rendered by passkey-admin.js from the
     endpoints' JSON after a change; this is the first render. The buttons are found by CLASS: entwine
     never matches a presence-only [data-x] selector on an empty attribute. --%>
<div class="passkey-list" data-passkey-list
     data-options-url="$SecurityLink('passkeyregisteroptions').ATT" data-register-url="$SecurityLink('passkeyregister').ATT"
     data-update-url="$SecurityLink('passkeyupdate').ATT" data-remove-url="$SecurityLink('passkeyremove').ATT"
     data-readonly="<% if $isReadonly %>1<% end_if %>"
     <%-- WebAuthn Signal API: the passkeys this site knows, signalled on load (passkey-admin.js) --%>
     <% if $SignalDetails %>data-signal="$SignalDetails.ATT"<% end_if %>
     data-msg-cancelled="<%t Restruct\MFABundle\Passkey.SETUP_CANCELLED 'Setting up the passkey was cancelled.' %>"
     data-msg-failed="<%t Restruct\MFABundle\Passkey\PasskeyException.REGISTRATION_FAILED 'The passkey could not be added. Please try again.' %>"
     data-msg-confirm-remove="<%t Restruct\MFABundle\Passkey.CONFIRM_REMOVE 'Remove this passkey? You can no longer sign in with it.' %>"
     data-msg-rename="<%t Restruct\MFABundle\Passkey.RENAME_PROMPT 'Name for this passkey' %>"
     data-msg-never="<%t Restruct\MFABundle\Passkey.NEVER_USED 'Not yet' %>"
     data-msg-second-factor="<%t Restruct\MFABundle\Passkey.SECOND_FACTOR_ONLY 'Second step only' %>"
     data-msg-rename-button="<%t Restruct\MFABundle\Passkey.RENAME 'Rename' %>"
     data-msg-remove-button="<%t Restruct\MFABundle\Passkey.REMOVE 'Remove' %>">
    <table class="table passkey-list__table" data-passkey-rows<% if not $Passkeys %> hidden<% end_if %>>
        <thead>
            <tr>
                <th><%t Restruct\MFABundle\Passkey.NAME 'Name' %></th>
                <th><%t Restruct\MFABundle\Passkey.ADDED 'Added' %></th>
                <th><%t Restruct\MFABundle\Passkey.LAST_USED 'Last used' %></th>
                <th></th>
            </tr>
        </thead>
        <tbody>
            <% loop $Passkeys %>
                <tr data-ref="$Ref.ATT">
                    <td>$Name<% if not $LoginCapable %> <span class="passkey-list__note">(<%t Restruct\MFABundle\Passkey.SECOND_FACTOR_ONLY 'Second step only' %>)</span><% end_if %></td>
                    <td><% if $Created %>$Created.Nice<% end_if %></td>
                    <td><% if $LastUsed %>$LastUsed.Nice<% else %><%t Restruct\MFABundle\Passkey.NEVER_USED 'Not yet' %><% end_if %></td>
                    <td class="text-end">
                        <% if not $Up.isReadonly %>
                            <button type="button" class="btn btn-sm btn-outline-secondary passkey-list__rename"><%t Restruct\MFABundle\Passkey.RENAME 'Rename' %></button>
                            <button type="button" class="btn btn-sm btn-outline-danger passkey-list__remove"><%t Restruct\MFABundle\Passkey.REMOVE 'Remove' %></button>
                        <% end_if %>
                    </td>
                </tr>
            <% end_loop %>
        </tbody>
    </table>
    <% if not $Passkeys %>
        <p class="passkey-list__note" data-passkey-empty><%t Restruct\MFABundle\Passkey.NONE 'You have no passkeys yet. With a passkey you sign in with your fingerprint, face or device PIN, without a password or code.' %></p>
    <% end_if %>
    <% if $isReadonly %>
        <p class="passkey-list__note"><%t Restruct\MFABundle\Passkey.VERIFY_TO_MANAGE 'Verify your password to add or change passkeys.' %></p>
    <% else %>
        <button type="button" class="btn btn-outline-primary passkey-list__add" hidden><%t Restruct\MFABundle\Passkey.ADD 'Add a passkey' %></button>
        <p class="passkey-list__message" data-passkey-message role="alert" hidden></p>
        <% include Restruct\MFABundle\Passkey\BackupCodes %>
    <% end_if %>
</div>
