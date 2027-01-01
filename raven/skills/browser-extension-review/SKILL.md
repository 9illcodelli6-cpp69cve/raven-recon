---
name: browser-extension-review
description: Load when the source or package of a browser extension is in scope, to trace messages from web pages through content scripts to its privileged background code.
pack: mobile-desktop
mode: offline
when: file:javascript+tech:browser-extension, file:javascript+tech:chrome-extension, file:source+tech:browser-extension
cwe: CWE-346, CWE-79, CWE-269
ops: analyzers.postmessage_review, analyzers.dom_sinks_scan, analyzers.secrets
---
# Browser Extension Review

## Purpose
An extension runs next to every page that its manifest names and holds rights that no page has. The question is always the same: can a page, or another extension, make it use those rights, or read what it stores?

## Boundaries
- Load the extension unpacked in a fresh browser profile with no private accounts.
- Demonstrations read one page of your own on a second origin that you control, not the operator's mail or bank.
- Nothing is uploaded to an extension store.

## Workflow
1. Unpack. A `.crx` is a ZIP with a header in front, so `unzip` works and only warns; `.xpi` is a plain ZIP. Record the version from `manifest.json`.
2. Read the manifest as a list of trust decisions:
   | Key | Ask |
   |---|---|
   | `host_permissions`, `permissions` | what would a hijacked background script reach |
   | `content_scripts.matches`, `all_frames`, `world` | on which pages and frames does it run |
   | `externally_connectable` | which sites may message it directly; a wildcard subdomain inherits every XSS there |
   | `web_accessible_resources` | which extension pages a site can frame |
   | `content_security_policy` | anything looser than the default of Manifest V3 |
3. Page to content script: `window.addEventListener("message"`, DOM attributes, custom events. The page controls all of these on purpose. A check for `event.source === window` keeps other frames out, but not the page itself.
4. Content script to background: `chrome.runtime.onMessage`. List each message type with its effect. Is there a check on `sender.tab.url`, `sender.origin` or `sender.frameId`, or does "came from our content script" count as trusted? Typical bad handlers: `fetch(msg.url)` with the answer returned (reads other origins with the user's cookies), `tabs.executeScript` or `scripting.executeScript` with text from the message, `storage.get(null)`.
5. Direct entry: `onMessageExternal` and `onConnectExternal` have to check `sender.id` or `sender.url` themselves.
6. Extension pages: popup, options and injected panels. Find `innerHTML` and similar with page title, selected text, or server data. The default policy blocks inline script, but form, link and style injection remain, and a framed options page brings clickjacking.
7. Storage: `chrome.storage.local` is open to content scripts unless `setAccessLevel` restricts it. After a renderer compromise, or through a lenient content script, tokens there are reachable.
8. Remote configuration: rules, selectors or templates fetched from a server and then executed or inserted. Who controls that host?
9. Native messaging (`connectNative`): the host program becomes part of the attack surface, see `desktop-ipc-and-local-service`.

## Reading the answers
- Any website makes the background fetch a foreign origin and gets the body: universal cross-origin read, top severity.
- Only the vendor's own site can send the message: needs an XSS there, report it as a chain or as defence in depth.
- Fingerprinting by a web-accessible file: usually informational.

## Evidence to keep
- Message path with file and line for each hop, including the missing check.
- A single HTML page that triggers it, browser version, extension id and version.

## When to stop
Stop after one foreign read or one privileged action. Broad permissions without a path from a page are an observation.

## Common mistakes
- Looking for classic XSS only and ignoring message handlers.
- Running the proof inside the extension's own console.
- Overlooking Firefox and Chrome differences when one manifest serves both.
