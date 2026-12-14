// Passkey login and setup on the Security pages (mfa-bundle).
//
// - [data-passkey-login]: the "Sign in with a passkey" block on the login form
//   (PasskeyLoginFormExtension). Shown only when the browser supports passkeys; also offers saved
//   passkeys in the email field's autofill (conditional mediation) where the browser can.
// - [data-passkey-offer]: "Set up a passkey" on the offer after a password login
//   (PasskeySecurityExtension::passkeyoffer()).
//
// Plain script, no build step: these pages are rendered by login-forms without a JS framework, and the
// bundle ships its assets as authored (client/dist holds them as is).
(function () {
    'use strict';

    // base64url <-> ArrayBuffer: WebAuthn JSON carries binary values as base64url strings
    function toBuffer(value) {
        var base64 = value.replace(/-/g, '+').replace(/_/g, '/');
        var padded = base64 + '==='.slice((base64.length + 3) % 4);
        var binary = atob(padded);
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function toBase64url(buffer) {
        if (!buffer) {
            return null;
        }
        var bytes = new Uint8Array(buffer);
        var binary = '';
        for (var i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function descriptors(list) {
        return (list || []).map(function (item) {
            return Object.assign({}, item, { id: toBuffer(item.id) });
        });
    }

    // The server's options JSON -> the objects navigator.credentials expects
    function requestOptions(json) {
        return Object.assign({}, json, {
            challenge: toBuffer(json.challenge),
            allowCredentials: descriptors(json.allowCredentials)
        });
    }

    function creationOptions(json) {
        return Object.assign({}, json, {
            challenge: toBuffer(json.challenge),
            user: Object.assign({}, json.user, { id: toBuffer(json.user.id) }),
            excludeCredentials: descriptors(json.excludeCredentials)
        });
    }

    // A PublicKeyCredential -> JSON for the server, built by hand (only the members webauthn-lib reads),
    // because PublicKeyCredential.toJSON() is missing in older browsers
    function credentialJSON(credential) {
        var response = credential.response;
        var json = {
            id: credential.id,
            rawId: toBase64url(credential.rawId),
            type: credential.type,
            response: { clientDataJSON: toBase64url(response.clientDataJSON) },
            clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {}
        };
        if (response.attestationObject) {
            json.response.attestationObject = toBase64url(response.attestationObject);
            json.response.transports = response.getTransports ? response.getTransports() : [];
        } else {
            json.response.authenticatorData = toBase64url(response.authenticatorData);
            json.response.signature = toBase64url(response.signature);
            json.response.userHandle = toBase64url(response.userHandle);
        }
        return json;
    }

    // POST with the page's SecurityID; resolves with the JSON body, rejects with the server's message
    function post(url, block, fields) {
        var data = new FormData();
        var form = block.closest('form') || document.querySelector('form');
        var token = form && form.querySelector('input[name="SecurityID"]');
        if (token) {
            data.append('SecurityID', token.value);
        }
        Object.keys(fields || {}).forEach(function (key) {
            data.append(key, fields[key]);
        });
        return fetch(url, { method: 'POST', body: data, credentials: 'same-origin' })
            .then(function (response) {
                return response.json().catch(function () {
                    return {};
                }).then(function (body) {
                    if (!response.ok) {
                        // Marked, so only the server's own (translated) message is shown to the person
                        var error = new Error(body.error || '');
                        error.fromServer = true;
                        throw error;
                    }
                    return body;
                });
            });
    }

    // What to tell the person about a failed attempt: the browser's own error text is technical and
    // English ("Resident credentials ... are not supported at this time"), so only a message from the
    // server is shown as is
    function messageFor(error, cancelled, failed) {
        if (error && error.name === 'NotAllowedError') {
            return cancelled;
        }
        return (error && error.fromServer && error.message) || failed;
    }

    function showMessage(block, text) {
        var message = block.querySelector('[data-passkey-message]');
        if (!message) {
            return;
        }
        message.textContent = text || '';
        message.hidden = !text;
    }

    function supported() {
        return !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.get);
    }

    // --- Sign in with a passkey -------------------------------------------------------------------

    function initLogin(block) {
        var button = block.querySelector('[data-passkey-login-button]');
        var form = block.closest('form');
        var conditional = null;

        function finish(credential) {
            // Signing in: no second attempt from the button while this one completes (the page's
            // SecurityID changes with the login)
            if (button) {
                button.disabled = true;
            }
            var remember = form && form.querySelector('input[name="Remember"]');
            return post(block.dataset.loginUrl, block, {
                Credential: JSON.stringify(credentialJSON(credential)),
                Remember: remember && remember.checked ? '1' : '',
                BackURL: block.dataset.backUrl || ''
            }).then(function (body) {
                window.location.assign(body.redirect || '/');
            });
        }

        // fromButton: only a failed button attempt restarts the autofill request; an autofill request
        // that fails on its own is not retried, so it can never loop
        function fail(error, fromButton) {
            // An aborted autofill request is ours (the button took over); a NotAllowedError is the
            // person closing the browser's prompt
            if (error && error.name === 'AbortError') {
                return;
            }
            showMessage(block, messageFor(error, block.dataset.msgCancelled, block.dataset.msgFailed));
            if (button) {
                button.disabled = false;
            }
            if (fromButton) {
                startConditional();
            }
        }

        // Saved passkeys in the email field's autofill, where the browser supports it
        function startConditional() {
            if (!window.PublicKeyCredential.isConditionalMediationAvailable) {
                return;
            }
            window.PublicKeyCredential.isConditionalMediationAvailable().then(function (available) {
                if (!available) {
                    return;
                }
                conditional = new AbortController();
                var signal = conditional.signal;
                // Set once the person picked a passkey from the autofill: only then is a failure theirs to
                // see. Before that the request runs unasked, on page load, so its failures stay silent (a
                // browser without a passkey store rejects it at once)
                var picked = false;
                post(block.dataset.optionsUrl, block).then(function (options) {
                    return navigator.credentials.get({
                        publicKey: requestOptions(options),
                        mediation: 'conditional',
                        signal: signal
                    });
                }).then(function (credential) {
                    if (credential) {
                        picked = true;
                        return finish(credential);
                    }
                }).catch(function (error) {
                    if (picked) {
                        fail(error, false);
                    } else if (error && error.name !== 'AbortError' && window.console) {
                        window.console.warn('Passkey autofill unavailable:', error.name, error.message);
                    }
                });
            });
        }

        if (button) {
            button.addEventListener('click', function () {
                showMessage(block, '');
                button.disabled = true;
                // One request at a time: the autofill request would hold the authenticator
                if (conditional) {
                    conditional.abort();
                    conditional = null;
                }
                post(block.dataset.optionsUrl, block).then(function (options) {
                    return navigator.credentials.get({ publicKey: requestOptions(options) });
                }).then(finish).catch(function (error) {
                    fail(error, true);
                });
            });
        }

        block.hidden = false;
        startConditional();
    }

    // --- Set up a passkey (offer after login) -----------------------------------------------------

    function initOffer(block) {
        var button = block.querySelector('[data-passkey-register-button]');
        block.hidden = false;
        if (!button) {
            return;
        }
        button.addEventListener('click', function () {
            showMessage(block, '');
            button.disabled = true;
            post(block.dataset.optionsUrl, block).then(function (options) {
                return navigator.credentials.create({ publicKey: creationOptions(options) });
            }).then(function (credential) {
                return post(block.dataset.registerUrl, block, {
                    Credential: JSON.stringify(credentialJSON(credential))
                });
            }).then(function () {
                window.location.assign(block.dataset.backUrl || '/');
            }).catch(function (error) {
                showMessage(block, messageFor(error, block.dataset.msgCancelled, block.dataset.msgFailed));
                button.disabled = false;
            });
        });
    }

    // Shared with passkey-admin.js (the passkey list in the CMS profile)
    window.MFABundlePasskey = {
        supported: supported,
        requestOptions: requestOptions,
        creationOptions: creationOptions,
        credentialJSON: credentialJSON,
        post: post,
        messageFor: messageFor,
        showMessage: showMessage
    };

    function init() {
        if (!supported()) {
            return;
        }
        document.querySelectorAll('[data-passkey-login]').forEach(initLogin);
        document.querySelectorAll('[data-passkey-offer]').forEach(initOffer);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
