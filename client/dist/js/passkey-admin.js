// The passkey list in the member's CMS profile (PasskeyListField): add, rename, remove.
//
// The CMS edit form is rendered and swapped by LeftAndMain (entwine), so the behaviour lives in entwine
// rules on the field's markup, not in a standalone listener. The WebAuthn helpers come from passkey.js
// (window.MFABundlePasskey), loaded before this file by the field.
//
// Rules select by class, not by data attribute: entwine compiles attribute selectors itself and a
// presence-only [data-x] never matches an empty attribute (SSKB elemental-inline-editing topic).
(function ($) {
    'use strict';

    $.entwine('ss', function ($) {
        $('.passkey-list').entwine({
            onmatch: function () {
                this._super();
                var passkey = window.MFABundlePasskey;
                // Adding needs a browser with passkeys; the read-only list (no sudo mode yet) has no button
                if (passkey && passkey.supported() && !this.data('readonly')) {
                    this.find('.passkey-list__add').prop('hidden', false);
                }
                // WebAuthn Signal API: the passkeys this site still knows for the member (an administrator
                // may have deleted some, or an MFA reset replaced them). jQuery's data() has parsed the JSON.
                if (passkey && passkey.signalAccepted && this.data('signal')) {
                    passkey.signalAccepted(this.data('signal'));
                }
            },

            onunmatch: function () {
                this._super();
            },

            // Rebuild the rows from an endpoint's JSON ({passkeys: [...]}), so the list matches the server
            render: function (passkeys) {
                var list = this;
                var tbody = list.find('[data-passkey-rows] tbody').empty();
                $.each(passkeys || [], function (i, passkey) {
                    var row = $('<tr/>').attr('data-ref', passkey.ref);
                    var name = $('<td/>').text(passkey.name);
                    if (!passkey.loginCapable) {
                        name.append(' ', $('<span class="passkey-list__note"/>')
                            .text('(' + list.data('msgSecondFactor') + ')'));
                    }
                    row.append(
                        name,
                        $('<td/>').text(list.formatDate(passkey.created)),
                        $('<td/>').text(passkey.lastUsed ? list.formatDate(passkey.lastUsed) : list.data('msgNever')),
                        $('<td class="text-end"/>').append(
                            $('<button type="button" class="btn btn-sm btn-outline-secondary passkey-list__rename"/>')
                                .text(list.data('msgRenameButton')),
                            ' ',
                            $('<button type="button" class="btn btn-sm btn-outline-danger passkey-list__remove"/>')
                                .text(list.data('msgRemoveButton'))
                        )
                    );
                    tbody.append(row);
                });
                list.find('[data-passkey-rows]').prop('hidden', !passkeys || !passkeys.length);
                list.find('[data-passkey-empty]').prop('hidden', !!(passkeys && passkeys.length));
            },

            // Stored as 'Y-m-d H:i:s' in the site's time zone: shown as the browser formats a local date
            formatDate: function (value) {
                if (!value) {
                    return '';
                }
                var date = new Date(String(value).replace(' ', 'T'));
                return isNaN(date.getTime()) ? String(value) : date.toLocaleString();
            },

            fail: function (error, fallback) {
                // Only the server's own message is shown as is, never the browser's (see passkey.js)
                window.MFABundlePasskey.showMessage(this[0], window.MFABundlePasskey.messageFor(
                    error, this.data('msgCancelled'), fallback || this.data('msgFailed')));
            }
        });

        $('.passkey-list .passkey-list__add').entwine({
            onclick: function (e) {
                e.preventDefault();
                var button = this;
                var list = this.closest('.passkey-list');
                var passkey = window.MFABundlePasskey;
                passkey.showMessage(list[0], '');
                button.prop('disabled', true);
                passkey.post(list.data('optionsUrl'), list[0]).then(function (options) {
                    return navigator.credentials.create({ publicKey: passkey.creationOptions(options) });
                }).then(function (credential) {
                    return passkey.post(list.data('registerUrl'), list[0], {
                        Credential: JSON.stringify(passkey.credentialJSON(credential))
                    });
                }).then(function (body) {
                    list.render(body.passkeys);
                    passkey.signalAccepted(body.signal);
                    // Recovery codes with the member's first method (BackupCodeIssuer): shown once, here
                    passkey.showCodes(list.find('.passkey-codes')[0], body.backupCodes);
                }).catch(function (error) {
                    list.fail(error);
                }).then(function () {
                    button.prop('disabled', false);
                });
            }
        });

        $('.passkey-list .passkey-codes__copy').entwine({
            onclick: function (e) {
                e.preventDefault();
                window.MFABundlePasskey.copyCodes(this.closest('.passkey-codes')[0]);
            }
        });

        $('.passkey-list .passkey-codes__download').entwine({
            onclick: function (e) {
                e.preventDefault();
                window.MFABundlePasskey.downloadCodes(this.closest('.passkey-codes')[0]);
            }
        });

        // "I have saved them": the codes leave the page
        $('.passkey-list .passkey-codes__done').entwine({
            onclick: function (e) {
                e.preventDefault();
                window.MFABundlePasskey.hideCodes(this.closest('.passkey-codes')[0]);
            }
        });

        $('.passkey-list .passkey-list__rename').entwine({
            onclick: function (e) {
                e.preventDefault();
                var list = this.closest('.passkey-list');
                var row = this.closest('tr');
                var current = row.find('td').first().contents().first().text();
                var name = window.prompt(list.data('msgRename'), current);
                if (name === null || $.trim(name) === '') {
                    return;
                }
                window.MFABundlePasskey.post(list.data('updateUrl'), list[0], { Ref: row.data('ref'), Name: name })
                    .then(function (body) {
                        list.render(body.passkeys);
                        // What the site knows now (WebAuthn Signal API): a removed passkey drops out
                        window.MFABundlePasskey.signalAccepted(body.signal);
                    }).catch(function (error) {
                        list.fail(error, ' ');
                    });
            }
        });

        $('.passkey-list .passkey-list__remove').entwine({
            onclick: function (e) {
                e.preventDefault();
                var list = this.closest('.passkey-list');
                var row = this.closest('tr');
                if (!window.confirm(list.data('msgConfirmRemove'))) {
                    return;
                }
                window.MFABundlePasskey.post(list.data('removeUrl'), list[0], { Ref: row.data('ref') })
                    .then(function (body) {
                        list.render(body.passkeys);
                        // What the site knows now (WebAuthn Signal API): a removed passkey drops out
                        window.MFABundlePasskey.signalAccepted(body.signal);
                    }).catch(function (error) {
                        list.fail(error, ' ');
                    });
            }
        });
    });
})(jQuery);
