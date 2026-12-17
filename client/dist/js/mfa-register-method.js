// Opens one method's registration straight away on upstream's MFA screen (Security/login/default/mfa),
// instead of its introduction ("Add extra security to your account", "Get started"). Used by the passkey
// offer's "Use an authenticator app instead" (1.16.0, mic's decision 16 of 2026-12-17), which sends the
// member to that screen with ?register=totp.
//
// How: silverstripe/mfa's React app keeps its registration screen in a Redux reducer registered with
// the Injector ('mfaRegister', client/src/boot/registerReducers.js), starts it on the introduction
// (state/mfaRegister/reducer.js initialState) and builds its store from Injector.reducer.getAll()
// (client/src/boot/index.js). Upstream reads no URL or option to start elsewhere, so this adds an Injector
// transformation of that reducer: the documented way to customise another module's Redux state. When the
// app receives the methods it may register (SET_AVAILABLE_METHODS, once its schema is loaded) and still
// shows the introduction with no method chosen, the transformed reducer chooses the requested one and
// moves to its registration screen, as "Get started" and a click on the method's tile would. Everything
// after that is upstream's: the method's own component, "Back" to the list of methods, the recovery codes.
//
// Only added by MFARegisterMethodExtension when ?register= names a method the member can register on this
// site; the server still checks every registration request itself. No build step, as passkey.js: it runs
// after upstream's injector.js and bundle.js, before their Injector.load() (deferred to after
// DOMContentLoaded), which is when transformations must be in place.
(function () {
    'use strict';

    // upstream's injector.js puts the react-injector module on window.Injector; the Injector itself is its
    // default export (what `import Injector from 'lib/Injector'` gives upstream's bundle)
    var Injector = window.Injector && (window.Injector.default || window.Injector);
    var segment = new window.URLSearchParams(window.location.search).get('register');
    if (!Injector || typeof Injector.transform !== 'function' || !segment) {
        return;
    }

    // upstream's action type (state/mfaRegister/actionTypes.js) and screen (components/Register.js
    // SCREEN_INTRODUCTION = 1, SCREEN_REGISTER_METHOD = 2)
    var SET_AVAILABLE_METHODS = 'MFA_REGISTER.SET_AVAILABLE_METHODS';
    var SCREEN_INTRODUCTION = 1;
    var SCREEN_REGISTER_METHOD = 2;
    // Once per page: a later SET_AVAILABLE_METHODS (the schema changed) must not pull the member back
    var applied = false;

    Injector.transform('mfa-bundle-register-method', function (updater) {
        updater.reducer('mfaRegister', function (originalReducer) {
            return function () {
                return function (state, action) {
                    var next = originalReducer(state, action);
                    if (applied || !action || action.type !== SET_AVAILABLE_METHODS) {
                        return next;
                    }
                    if (next.screen !== SCREEN_INTRODUCTION || next.method) {
                        return next;
                    }
                    var method = (next.availableMethods || []).filter(function (m) {
                        return m && m.urlSegment === segment;
                    })[0];
                    if (!method) {
                        // Not one this member can register (already registered, or not on the site):
                        // upstream's introduction, as without this script
                        return next;
                    }
                    applied = true;
                    return Object.assign({}, next, { method: method, screen: SCREEN_REGISTER_METHOD });
                };
            };
        });
    });
}());
