<%-- Recovery codes that come with a member's first passkey outside the MFA flow (BackupCodeIssuer), on the
     offer after login and in the CMS profile list. Filled and shown by passkey.js from the passkeyregister
     answer, once: the codes exist in plain text only in that answer, the page never loads them. Buttons are
     found by CLASS, as in PasskeyListField.ss (entwine). --%>
<div class="passkey-codes" data-passkey-codes hidden>
    <p class="passkey-codes__title"><strong><%t Restruct\MFABundle\Passkey.CODES_TITLE 'Save your recovery codes' %></strong></p>
    <p class="passkey-codes__intro"><%t Restruct\MFABundle\Passkey.CODES_INTRO 'If you lose your passkey, sign in with your email, your password and one of these codes. Each code works once. Keep them somewhere safe, for example in your password manager: they are shown only now.' %></p>
    <ul class="passkey-codes__list" data-passkey-codes-list></ul>
    <p class="passkey-codes__actions">
        <button type="button" class="btn btn-outline-secondary passkey-codes__copy" data-msg-copied="<%t Restruct\MFABundle\Passkey.CODES_COPIED 'Copied' %>"><%t Restruct\MFABundle\Passkey.CODES_COPY 'Copy codes' %></button>
        <button type="button" class="btn btn-outline-secondary passkey-codes__download" data-filename="<%t Restruct\MFABundle\Passkey.CODES_FILENAME 'recovery-codes' %>.txt"><%t Restruct\MFABundle\Passkey.CODES_DOWNLOAD 'Download' %></button>
        <button type="button" class="btn btn-primary passkey-codes__done"><%t Restruct\MFABundle\Passkey.CODES_DONE 'I have saved them' %></button>
    </p>
</div>
