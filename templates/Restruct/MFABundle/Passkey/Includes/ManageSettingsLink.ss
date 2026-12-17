<%-- "Manage your settings": the member's own profile (admin/myprofile), on the passkey offer and on the
     signed-in login screen. Only rendered where the profile is open to the member ($ProfileLink set). --%>
<%-- On the signed-in login screen ($OnSignedInScreen, 1.15.1) a modifier class gives it a row of its own,
     clear of the "Log in as someone else" button (client/dist/css/passkey.css) --%>
<p class="passkey-offer__manage<% if $OnSignedInScreen %> passkey-offer__manage--signed-in<% end_if %>"><a href="$ProfileLink.ATT"><%t Restruct\MFABundle\Passkey.MANAGE_SETTINGS 'Manage your settings' %></a></p>
