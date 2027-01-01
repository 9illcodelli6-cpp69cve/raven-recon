---
name: desktop-custom-protocol-handlers
description: Load when a desktop program registers its own URL scheme, so that a web page can start it with chosen arguments on Windows, macOS or Linux.
pack: mobile-desktop
mode: guided
when: file:electron, file:cpp+tech:windows*, file:csharp+tech:windows*, tech:custom-protocol
cwe: CWE-88, CWE-939, CWE-78
---
# Desktop Custom Protocol Handlers

## Purpose
A scheme such as `exampleapp://` is an entry point reachable from any website with one click. Determine how the address becomes arguments, and what the program does before the user can object.

## Boundaries
- Links are opened by hand from a local HTML page on the operator's computer.
- Parameters stay harmless: a marker text, a folder that is empty, a `raven-check.example` address. No UNC path to a foreign host, because Windows would send it the user's credential hash.
- If argument injection works, show it with a flag that only changes display or logging.

## Workflow
1. Get the registration from the operator:
   - Windows: `reg query HKCR\exampleapp\shell\open\command /ve` and the key under `HKCU\Software\Classes`;
   - macOS: `CFBundleURLTypes` in the app's Info.plist;
   - Linux: `grep -l x-scheme-handler ~/.local/share/applications/*.desktop /usr/share/applications/*.desktop`, then its `Exec=` line.
2. Judge the command line. On Windows `"C:\...\app.exe" "%1"` keeps the address in quotes; without quotes a space starts a new argument. Programs parsing the raw command line themselves can still be split by an encoded quote that the program decodes too early.
3. Electron: a second start delivers the address in `second-instance` as part of `argv`, macOS uses `open-url`. Look for `argv.find(a => a.startsWith("exampleapp://"))`: good programs take this one value and ignore the rest. Chromium accepts switches from the command line, so an address that turns into `--something` is serious; a `"--"` before `"%1"` in the registration prevents it.
4. In the source follow the parsed address: `new URL(link)`, host as command, query as parameters. Sinks to search for: open file or folder, clone or import from an address, connect to server, set configuration, login token, `shell.openExternal`, run task.
5. Confirmation: which action happens without a dialog? If there is a dialog, does it show the real target, or a label from the link?
6. Path values: `..`, absolute paths, `file:` addresses, and device names on Windows.
7. Build the test page:
   ```html
   <a href="exampleapp://open?path=raven-marker">1 plain</a>
   <a href="exampleapp://open?path=a%20--version">2 space</a>
   <a href="exampleapp://open?path=a%22%20--version">3 quote</a>
   ```
   Repeat it in Chrome and Firefox: they encode spaces and quotes differently.
8. Record the process arguments the program really received: Process Explorer, `ps -ww -o args`, or the app's own debug log.

## Reading the answers
| Behaviour | Rating help |
|---|---|
| Link changes the server the client talks to, silently | high, credentials follow |
| Injected switch reaches the program | high; proof with a harmless switch is enough |
| Link opens a local file chosen by the page | depends on file type and prompt |
| Browser prompt, then an action the user expects | no finding |

## Evidence to keep
- Registration string, browser and version, the clicked address and the received `argv`, side by side.
- Recording showing every dialog that appeared, browser prompt included.

## When to stop
One reliable link with a marker effect. Leave chains that need a second program, such as a mail client or an archive tool, until the operator agrees.

## Common mistakes
- Starting the program from a terminal with crafted arguments and calling that remote.
- Forgetting that the browser asks before it opens an external program; include this in the severity.
- Testing with the app closed only: the running instance takes another code path.
