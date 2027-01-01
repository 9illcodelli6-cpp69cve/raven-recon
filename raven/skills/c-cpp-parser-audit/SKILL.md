---
name: c-cpp-parser-audit
description: Load when native code parses untrusted bytes, such as file formats, network protocols, codecs or JNI and Node addons. Tracks each length from the wire to the allocation, copy and index that use it.
pack: code-report
mode: offline
when: file:c, file:cpp
cwe: CWE-787, CWE-125, CWE-190, CWE-416
---
# C and C++ Parser Audit

## Purpose
Find memory corruption by following sizes. In parsers nearly every serious bug is an attacker-chosen number that met the wrong type, the wrong order of checks, or a freed object.

## Boundaries
- Crash inputs are used against a local build only, never against a live service, an upload form or someone's device.
- Proof ends at a sanitizer report with the controlled size or content. Reliable exploitation, ROP and mitigation bypass are outside this workbench.
- A pure crash or null dereference is availability only; see whether the program pays for that before continuing.

## Workflow
1. Describe the format on half a page: header, counts, lengths, offsets, nesting, compression. Each of these numbers is a source.
2. For every number follow the same chain: read, endian swap, type, check, arithmetic, allocation, copy, index. Typical breaks:

| Step | Look for |
|---|---|
| Type | `int len` compared with `sizeof`, negative passes, becomes huge as `size_t` |
| Arithmetic | `malloc(count * size)`, `len + header`, `end - start` before the order is checked |
| Check | `ptr + len > end` overflows; safe form is `len > end - ptr` |
| Two values | buffer sized from field A, filled from field B |
| Index | table lookup with a 16-bit id against a 256-entry array |
| Loop | terminator expected from the file, `<=` at the end |

3. Strings: `strncpy` may leave no terminator; `snprintf` returns the length it wanted, not what it wrote, and adding that to an offset walks out of the buffer; `sscanf("%s")`; format strings from data.
4. Lifetime: error paths with `goto fail` that free twice, `realloc` while an old pointer is kept, callbacks that delete the object in use, C++ iterators and references after `push_back`, `string_view` or `span` on temporaries.
5. State: fields read before the header was validated, a second chunk of the same type replacing a buffer whose size is cached, recursion without depth limit.
6. Output side: uninitialised struct padding or buffers returned to the caller are an information leak without any crash.
7. Language borders: JNI `GetArrayLength` versus a length passed separately, Node buffers that are detached, Python buffer objects resized in a callback.
8. Lab, on the operator's machine: build the library with `-fsanitize=address,undefined -g`, write a small harness around the parse function, start from valid sample files, and minimise the crash. Supply the harness file with `write_file` and let the operator run it.

## Evidence to keep
- Minimised input with a hex view of the bytes that matter and the field each belongs to.
- Sanitizer report: access type, size, stack, allocation and free site.
- Version and compile flags, and whether the distributed binary contains the function.

## When to stop
- After the table has been applied to every number in the format.
- As soon as the sanitizer shows a controlled write: report it, do not develop it.

## Common mistakes
- Fuzzing for days before reading the code for an hour.
- Reporting a crash in the harness itself, or one reachable only through an API misuse that no caller commits.
- Ignoring 32-bit targets, where the multiplication that is safe on 64-bit wraps.
