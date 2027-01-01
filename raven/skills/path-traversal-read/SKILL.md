---
name: path-traversal-read
description: Load when a parameter names a file, document, template or language and the response depends on it. Covers a harmless marker read, prefix and suffix inference, and encoding differences on Linux and Windows.
pack: server
mode: auto
when: param:file, param:filename, param:path, param:doc, param:document, param:download, param:template, param:attachment, param:folder, param:dir, param:lang, has:download+has:params
cwe: CWE-22, CWE-73
checks: lfi.read
ops: analyzers.path_traversal_review, reqlab.encoders_chain
---
# Path Traversal File Read

## Purpose
Prove that a name supplied by the client is joined to a directory without checking where the result ends up. One world-readable system file is the whole demonstration.

## Boundaries
- The permitted markers are `/etc/passwd` and `windows/win.ini`. Configuration, keys, logs, `/proc/self/environ` and application source with settings are not needed for a valid report.
- Do not aim at requests that delete, move, save or overwrite the named file. `lfi.read` skips them; keep it that way by hand.
- Files of other customers reached by climbing one tenant directory are personal data: first foreign name is enough, without opening it.

## Workflow
1. Collect points: `list_endpoints(contains="file=")`, then `path=`, `download`, `template=`, `lang=`, `attachment`. Path segments count too: `/files/report.pdf` and `/static/..`.
2. `active_scan(urls, checks=["lfi.read"])`. It needs the real, working value in the URL, since it learns prefix and extension from it.
3. Behind a login the operator runs the same check with `raven-active scan --import traffic.har --scope HOST --check lfi.read -H 'Cookie: ...'`.
4. With no hit, probe the join by hand using a file you know exists:
   - `report.pdf` versus `./report.pdf`: same answer means the value is a path, not a database key.
   - `x/../report.pdf`: accepted when the application normalises text, refused when the operating system insists that `x` exists.
   - `report.pdf%00.txt`: a 400 shows that null bytes are handled.
5. Determine suffixes: if `name` works and `name.pdf` fails, an extension is appended, which restricts you to files of that type.
6. On a PHP page that renders the file instead of sending it, switch to `local-file-inclusion-php`. If only the web server is involved, use `path-traversal-normalisation`.

## Reading the answers
| Behaviour | Likely cause |
|---|---|
| `../` removed, `....//` works | single-pass replacement |
| `%2e%2e%2f` fails, `%252e%252e%252f` works | decoded once more after the check |
| `/etc/passwd` absolute works, relative does not | `os.path.join` or Node `path.resolve` semantics discard the base |
| `..\` works, `../` does not | Windows back end |
| Error shows `/var/app/uploads/x` | full path disclosed; compute the depth instead of guessing |
| 500 for a directory, 404 for a missing name | existence oracle, low on its own |

## Evidence to keep
- The marker request and one line of the file (`root:x:0:0`), plus the same path below a random directory without it.
- Resolved base directory if an error named it.
- Which account role could send the request; anonymous reads weigh more.

## When to stop
One marker, repeated in a second spelling. Ask the operator before requesting any other file, even a boring one.

## Common mistakes
- Using a guessed value: a page that fails for every unknown file looks protected.
- Trusting a browser or a client library that collapses `../` before sending.
- Calling a search page vulnerable because it prints the words "etc/passwd".
