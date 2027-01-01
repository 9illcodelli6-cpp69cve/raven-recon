---
name: mobile-oauth-app-redirects
description: Load when a mobile or desktop app signs in through OAuth or OIDC in a browser, to test how the code returns to the app and whether another app could redeem it.
pack: mobile-desktop
mode: guided
when: file:apk+has:oauth, file:ipa+has:oauth, file:electron+has:oauth, path:*/oauth*/authorize+file:apk
cwe: CWE-346, CWE-940, CWE-601
checks: oauth.metadata, oauth.pkce_downgrade, oauth.redirect_uri, oauth.missing_state_pkce
tools: mobile
ops: analyzers.oauth_oidc_authorization_request, analyzers.oauth_oidc_callback
---
# OAuth Redirects Back into an App

## Purpose
For an installed app the code travels over the operating system, and other software may be listening. This playbook checks the three controls that make that safe (claimed redirect, PKCE, user interaction) and builds the smallest proof when one is missing.

## Boundaries
- Authorization requests are made for the operator's own account, in their browser.
- The listening app or local server prints the code; it redeems it only for that same account and only if the operator agrees.
- Identity providers such as Google or Apple are outside the program. Test the client's registration and behaviour, not the provider.

## Workflow
1. Collect the client settings from the package: `client_id`, redirect addresses, scopes, issuer. Sources are the AppAuth configuration, `RedirectUriReceiverActivity` in the manifest, `CFBundleURLTypes`, Auth0 or MSAL JSON files.
2. Take the real authorization address from the operator's capture and run `analyzers.oauth_oidc_authorization_request` on it. Note `response_type`, `code_challenge`, `code_challenge_method`, `state`, `nonce`, `prompt`.
3. Safe checks on the in-scope authorization server:
   `active_scan(urls=[<authorize address>], checks=["oauth.pkce_downgrade","oauth.redirect_uri","oauth.metadata"])`.
4. Classify the redirect:
   | Redirect | Who else can receive it |
   |---|---|
   | `com.example.app:/cb` custom scheme | any installed app that registers the scheme |
   | `https://app.example.com/cb` with a verified link | nobody, as long as verification holds |
   | `http://127.0.0.1:<port>/cb` (desktop) | local processes that bind the port first |
   | embedded WebView that reads the address | the app itself, which also sees the password |
5. PKCE decides the rest. An attacker who only *captures* a code cannot redeem it without the verifier. Two gaps remain: the server accepts the exchange when `code_verifier` is left out, or the attacker *starts* the flow with their own challenge and the real client id.
6. Test the second gap: the operator, already signed in to the provider in the system browser, opens an authorization address with their own challenge and the app's `client_id` and custom scheme. If the provider returns a code without showing a consent or account page, a malicious app can sign in silently. RFC 8252 asks servers not to process such requests from public clients without user interaction unless the client's identity is assured.
7. Token exchange: a `client_secret` from the package does not prove the app's identity. Check whether the same secret opens `client_credentials`, by reading metadata and documentation, not by using it.
8. In-app details: is `state` compared on return, does the app accept an unsolicited callback (login into the sender's account), and does it follow an `issuer` or `server` parameter in the link?

## Evidence to keep
- The authorization request and callback with code and state masked.
- Manifest or plist entry of the redirect, and the association file state if it is https.
- For silent issue: recording of the browser from start to callback, no tap in between.

## When to stop
Receiving a code in the test app and the server's answer to an exchange with your own verifier closes the proof. Do not go on to call APIs with the token.

## Common mistakes
- "Custom scheme used" as a finding although PKCE is enforced and consent is always shown.
- Testing in an emulator without a provider session, which hides the silent case.
- Overlooking iOS `ASWebAuthenticationSession`, which keeps the callback away from other apps but lets any app *start* a session.
