---
name: go-http-services
description: Load for Go services, recognised by pprof paths, grpc-gateway errors or Go decoder messages. Covers profilers, JSON key handling, zero values, client address trust and metadata headers.
pack: stack
mode: guided
when: path:*/debug/pprof*, path:*/debug/vars*, path:*/swagger/doc.json, has:grpc+has:json, file:go
cwe: CWE-436, CWE-489, CWE-348, CWE-915
checks: exposure.files, access.bypass_403
ops: analyzers.error_leak, analyzers.debug_endpoints_review, analyzers.shadow_api_collapse
---
# Go HTTP Services

## Purpose
Go applications rarely announce themselves, and generic injection checks seldom pay. Their typical faults are a profiler on the public mux, lenient JSON decoding beside a stricter component, and missing fields that silently become zero.

## Boundaries
- `/debug/pprof/profile` and `/debug/pprof/trace` load the process for the requested seconds, `heap` may hold secrets. The index page and `cmdline` are enough.
- Header spoofing is shown on your own rate limit or your own log entry.
- Numbers near the integer limits go into fields of your own draft objects, never into payments.

## Workflow
1. Recognise Go by text:

| Answer | Source |
|---|---|
| `404 page not found` as plain text | standard library, also gin |
| `{"message":"Not Found"}` | echo |
| `{"code":5,"message":"Not Found","details":[]}` | grpc-gateway |
| `json: cannot unmarshal string into Go struct field X.role of type int` | `encoding/json` error passed to the client |

2. Importing `net/http/pprof` registers it on the default mux without any visible route. `exposure.files` tests `/debug/pprof/` and `/debug/vars`. `cmdline` can contain flags with credentials; report the flag name.
3. Use decoder errors as documentation. Send a wrong type for one guessed key at a time: a known key produces a type error with struct and field, an unknown key is ignored. This maps writable fields without writing anything.
4. Exploit decoder leniency. `encoding/json` matches keys without letter case and lets the last duplicate win. If a gateway, a signature check or another service reads the same body, send `{"role":"user","Role":"admin"}` for your own record and see which one each side used.
5. Zero values: leave out a field that carries a decision, such as `limit`, `amount`, `type`, `tenant_id`. An absent value equals `0`, `""` or `false`, and checks like `if req.TenantID != 0` then skip.
6. Path handling: the standard mux answers `//x` and `/a/../x` with a redirect to the clean address. Third-party routers differ. When an outer proxy blocks by prefix, compare the two readings with `access.bypass_403`.
7. Client address: gin trusts every proxy unless `SetTrustedProxies` is called, so `X-Forwarded-For` decides `ClientIP()`. Meaningful when an allow list or limiter depends on it.
8. grpc-gateway forwards HTTP headers named `Grpc-Metadata-<key>` to the back end as metadata `<key>`. If internal services read `user-id` or `role` from metadata, the prefix lets a client supply them. One request with your second account's id in the likely key tests it.
9. Files: `http.FileServer` lists directories without an index page. `filepath.Join(base, userValue)` cleans the path but does not hold it inside `base`.
10. In source, search for `text/template` used for HTML, `exec.Command("sh", "-c"`, `fmt.Sprintf` near `Query(`, and `http.Get(` with request data.

## Evidence to keep
- Profiler index with the list of profiles, no downloaded dump.
- For duplicates: one body, two interpretations, shown by the two answers or by the stored record.
- For metadata: the header pair and the changed identity in the answer, own accounts only.

## When to stop
When decoder mapping gives no decision field and no second parser sits in front. Move to ownership tests, where Go APIs are as weak as all others.

## Common mistakes
- Expecting template or type-juggling bugs from a compiled service.
- Reading a 200 with an unknown key as acceptance.
- Downloading `heap` to make the case stronger. It makes it worse.
