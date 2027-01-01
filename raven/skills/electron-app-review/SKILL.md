---
name: electron-app-review
description: Load when you hold an Electron desktop app or its app.asar, to check window settings, preload bridge, IPC handlers, navigation rules and fuses for a path from web content to the computer.
pack: mobile-desktop
mode: offline
when: file:electron
cwe: CWE-94, CWE-749, CWE-829
ops: analyzers.dom_sinks_scan, analyzers.dependency_manifest_inventory
---
# Electron App Review

## Purpose
In an Electron app a script injection can become code execution on the computer. Read the main process and the preload scripts, decide what a hostile page inside the window could call, and then look for the injection that gets it there.

## Boundaries
- Run the app only on the operator's own machine with a test account; the agent works on the unpacked source.
- A proof starts the calculator or writes an empty marker file in the temp directory. No download, no autostart, no shell back.
- Messages with a payload go to a second account of the operator, not into a shared workspace.

## Workflow
1. Find the archive: `resources/app.asar` (Windows, Linux) or `Contents/Resources/app.asar` (macOS), plus `app.asar.unpacked`. Unpack with the operator's `npx @electron/asar extract app.asar src`, or offline through the header, which is JSON behind 16 bytes:
   ```python
   import json, struct, sys
   d = open("app.asar", "rb").read()
   _, head, _, size = struct.unpack_from("<4I", d)
   def walk(node, path=""):
       for name, e in node["files"].items():
           if "files" in e: yield from walk(e, path + name + "/")
           elif "offset" in e: yield path + name, 8 + head + int(e["offset"]), e["size"]
   for path, at, size_ in walk(json.loads(d[16:16 + size])):
       if len(sys.argv) < 2: print(size_, path)
       elif path == sys.argv[1]: sys.stdout.buffer.write(d[at:at + size_])
   ```
2. Start at `package.json`: `main`, and the Electron version (also in the `Electron/x.y.z` user agent string). Old major versions change the defaults below.
3. `grep -rnE 'webPreferences|nodeIntegration|contextIsolation|sandbox|webSecurity|allowRunningInsecureContent|webviewTag'`.
4. Preload: list everything in `contextBridge.exposeInMainWorld`. Passing `ipcRenderer.send` or `invoke` with a free channel name exposes every handler.
5. For each `ipcMain.handle` and `ipcMain.on`: which arguments reach `child_process`, `fs`, `shell.openExternal`, `shell.openPath`, `loadURL`, `app.relaunch`? Is `event.senderFrame.url` checked?
6. Navigation: `will-navigate`, `setWindowOpenHandler`, `setPermissionRequestHandler`. Missing handlers let a link replace the app's page while the preload stays attached.
7. Injection side: message rendering, Markdown, previews, file names, notifications. Use `dom_sinks_scan` and the `xss-*` skills.
8. Fuses: the operator runs `npx @electron/fuses read --app <path>`. `RunAsNode` and the inspect arguments matter for local abuse of a trusted, signed binary.

## Reading the answers
| Setting | Default | Dangerous when |
|---|---|---|
| `nodeIntegration` | false since 5 | true together with any remote or injected content |
| `contextIsolation` | true since 12 | false: page script can tamper with preload code |
| `sandbox` | true since 20 | off and the renderer is outdated |
| `webSecurity` | true | false: every origin readable |

`shell.openExternal(url)` without a scheme allowlist: `file:` and registered OS schemes turn a click into a program start.

## Evidence to keep
- File and line of setting, bridge function and handler, as one chain.
- App and Electron version, operating system, and the harmless marker that appeared.

## When to stop
Complete chain shown once: done. Insecure settings with only local, trusted content are a note. Ask before testing anything that reaches other members of a workspace.

## Common mistakes
- Reporting that an attacker with disk access can edit `app.asar`.
- Calling `nodeIntegration` true in a window that never shows outside data critical.
- Ignoring secondary windows: login, print preview and help often have weaker settings.
