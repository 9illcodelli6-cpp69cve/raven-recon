---
name: desktop-ipc-and-local-service
description: Load when a desktop product runs a background service, daemon, helper or localhost web server, and a web page or an unprivileged local user might command it.
pack: mobile-desktop
mode: guided
when: file:electron, file:cpp+tech:daemon, file:rust+tech:daemon, file:go+tech:daemon, file:csharp+tech:windows-service
cwe: CWE-306, CWE-862, CWE-346, CWE-269
ops: analyzers.cors, analyzers.websocket_inspect_handshake
---
# Local Services and IPC

## Purpose
VPN clients, launchers, password managers and updaters split into a user interface and a privileged helper. Test the channel between the two from both sides: a website that reaches `127.0.0.1`, and a second local user who talks to the socket or pipe.

## Boundaries
- All of it happens on the operator's own computer or virtual machine, with a second unprivileged account made for the test.
- Calls that change routes, firewall, drivers or start at boot are tried in the virtual machine only, after a snapshot.
- Privilege is shown by the identity of a file's owner in a temp directory, nothing more.

## Workflow
1. Inventory, by the operator: `ss -ltnxp` (Linux), `lsof -nP -iTCP -sTCP:LISTEN` and `launchctl list` (macOS), `Get-NetTCPConnection -State Listen` and `[IO.Directory]::GetFiles('\\.\pipe\')` (Windows PowerShell). Map port, socket and pipe to process and user.
2. With source, find the listener and the dispatcher: `bind`, `QLocalServer`, `CreateNamedPipe`, `NSXPCListener`, D-Bus names, JSON-RPC method tables. Write a table of method, effect and required caller.
3. Localhost HTTP or WebSocket, seen from a website:
   - does it check `Origin`, and refuse unknown values rather than merely leave out CORS headers? State-changing GET or simple POST needs no CORS permission;
   - does it check `Host`? If any name is accepted, DNS rebinding gives a page full same-origin access;
   - WebSocket: no CORS at all, only the handshake's `Origin` protects;
   - is there a per-session token, and where does the web page get it from?
   Recent Chrome versions ask the user before a public page may contact the local network. Test that, and state it as a precondition.
4. Unix socket: mode and owner of the socket *and its directory*, then peer credentials (`SO_PEERCRED`, `getpeereid`). Checking the group only makes every member an administrator of the service.
5. Named pipe: the security descriptor (`accesschk \pipe\name`), creation with `FILE_FLAG_FIRST_PIPE_INSTANCE`, and impersonation level when a privileged client connects.
6. XPC: does `listener(_:shouldAcceptNewConnection:)` verify the client's code signature through the audit token or a code-signing requirement? A process id is reusable and not proof.
7. D-Bus: read the policy file and the polkit action; `allow_active` set to `yes` needs no password.
8. Methods with the best yield: file path arguments (write, log, import, diagnostic ZIP), "run" or "install", configuration that names a library, script or plug-in, and links in user-writable directories that a root process follows.

## Reading the answers
| Caller | Effect | Weight |
|---|---|---|
| Any website | privileged action or secret read | high to critical |
| Unprivileged local user | code or file write as root or SYSTEM | high |
| Same user | what that user can do anyway | none |
| Administrators | anything | none |

## Evidence to keep
- Listener details, access rights, the dispatcher line without a check, and the raw message.
- Output of `id` or `whoami /all` of the calling account, and the owner of the created file.
- For the web case: the page, its origin, and every browser prompt.

## When to stop
One privileged effect, then restore the snapshot. Crashes of the service are noted and not repeated.

## Common mistakes
- Calling the service as the installing administrator.
- Trusting a path check done on the string before links are resolved.
- Missing a second listener that appears only while connected or updating.
