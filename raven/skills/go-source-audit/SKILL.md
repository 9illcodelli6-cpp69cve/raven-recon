---
name: go-source-audit
description: Load when the target is written in Go, such as an API, proxy, operator, CLI or node. Concentrates on ignored errors, missing returns, shared state, path and JSON semantics, and ORM conditions that vanish.
pack: code-report
mode: offline
when: file:go
cwe: CWE-22, CWE-362, CWE-755, CWE-190
tools: routes
---
# Go Source Audit

## Purpose
Go removes many memory bugs and adds its own: errors nobody looks at, execution that continues after a refusal, and zero values that silently widen a query.

## Boundaries
- `go build`, `go generate` and `go test` belong on the operator's lab machine. In the sandbox, read and use small single-file programs if a toolchain exists.
- A panic that one HTTP handler recovers from is not an outage. Do not argue denial of service unless the program pays for it.

## Workflow
1. Read `go.mod` for the language version and router. Since Go 1.22 loop variables are per iteration, but only when the `go` line in the module says 1.22 or later.
   Get the route table from `raven-active routes ./src` (net/http, gin, echo, chi, gorilla, fiber); groups and the middleware attached to them are where it pays.
2. Refusal without exit. Search `http.Error(`, `w.WriteHeader(4`, `c.JSON(4`, `c.Abort` and check for a `return` on the next line. In Gin, `Abort` stops later handlers, not the current function.
3. Errors: `_ =`, `, _ :=` near auth, crypto, parsing and `rows.Err()`; an inner `err :=` that shadows the checked one; `errors.Is(err, sql.ErrNoRows)` leading to an allow branch.
4. Zero values: GORM `Where(&User{ID: id, OrgID: org})` leaves out fields that are 0 or empty, so a missing id removes the condition. Also GORM inline string conditions `db.First(&u, input)` and `Order(input)` are raw SQL.
5. JSON: `encoding/json` matches keys without regard to case, ignores unknown fields and lets the last duplicate win. A validator in another language or an upstream proxy may read a different value from the same body.
6. Paths: `filepath.Join(base, x)` cleans, and the cleaned result may lie outside `base`. Accept `filepath.IsLocal`, `os.Root`, or a prefix check with separator. Archives: `hdr.Name` and symlink entries.
7. Outbound: `http.Get` uses the default client, which follows up to ten redirects. Is the address check placed in the dialer's `Control` hook, or only on the URL text?
8. Concurrency:
   - fields of a handler struct written per request
   - maps without a lock (concurrent writes abort the process and cannot be recovered)
   - goroutines started by a handler: a panic there is not caught by `net/http`
   - check-then-act across two database calls without a transaction
9. Numbers: `int32(n)` after `strconv.Atoi`, `uint64` subtraction below zero, lengths from the wire used in `make`.
10. Output and trust: `text/template` for HTML, `template.HTML(x)`, `InsecureSkipVerify`, `math/rand` for tokens, JWT key functions that do not test the signing method, `c.ClientIP()` when trusted proxies were left at the default.

## Evidence to keep
- The function with the missing `return` or ignored error and what runs afterwards, quoted to the end.
- For races: both accesses with their goroutines; `-race` output from the lab when available.

## When to stop
- The checks above were applied to every package that handles external input; generated protobuf code is skipped.
- Ask if a lab build is needed to settle ordering or concurrency doubts.

## Common mistakes
- Suspecting shell metacharacters in `exec.Command`; without `sh -c` the risk is option injection.
- Missing middleware applied with `r.Use` after the routes were registered, whose effect depends on the router.
- Reporting `unsafe` or `cgo` by presence alone.
