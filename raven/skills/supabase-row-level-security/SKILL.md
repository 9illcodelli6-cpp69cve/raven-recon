---
name: supabase-row-level-security
description: Load when a site talks to supabase.co or a self-hosted Supabase with a public key. Covers table access with anon and signed-in roles, views and functions that skip RLS, storage and key types.
pack: stack
mode: guided
when: tech:supabase, path:*/rest/v1/*, header:x-supabase-api-version
cwe: CWE-862, CWE-863, CWE-639
checks: storage.public
tools: jsrecon
ops: analyzers.jwt_inspect_decode, analyzers.cloud_assets_find, analyzers.js_endpoints_extract, analyzers.json_diff_classify_access
---
# Supabase Row Level Security

## Purpose
In a Supabase application the browser talks to the database API itself. The public key is not a secret; row policies are the only access control. Check that each table, view, function and bucket really has one.

## Boundaries
- `<ref>.supabase.co` is hosted by a third party. Confirm that the program lists the project, or get its consent, before the first request there.
- A `service_role` or `sb_secret_` key ignores all policies. If you find one, decode or recognise it, report it, and do not send it once.
- Count with a header, read one row, write only rows that belong to your two accounts.

## Workflow
1. Take project address and key from the bundle with `jsrecon`. Classify the key: a JWT whose `role` is `anon`, or the prefix `sb_publishable_`, is normal.
2. Collect names from the code: `.from('...')`, `.rpc('...')`, `.storage.from('...')`, `functions.invoke('...')`. The old shortcut of reading the specification at `/rest/v1/` with the public key was closed on hosted projects in 2026 (`Access to schema is forbidden`) but may still work on self-hosted ones.
3. Ask each table as anonymous, then as your own signed-in user. The check `storage.public` covers the anonymous half for up to three tables named in the page; the signed-in half is never automatic. Send `apikey` and `Authorization: Bearer`, `?select=*&limit=1`, and `Prefer: count=exact`; `Content-Range: 0-0/5123` gives the size.

| Answer | Meaning |
|---|---|
| 200 with a foreign row | no policy, or `using (true)` |
| 200 `[]`, count 0 | policy filters, or the table is empty |
| 401 or 403 with code `42501` | no grant, or a write refused by the policy |
| 404 with `PGRST205` | no such table in the exposed schema |

4. Compare `authenticated` with `anon`. "Enabled for signed-in users" together with open registration means everybody. `/auth/v1/settings` shows whether sign-up is open.
5. Ways around a correct table policy:
   - Views run with the owner's rights unless created with `security_invoker`. Look for names such as `*_view`, `public_*`, `stats`.
   - Functions marked `SECURITY DEFINER` at `/rest/v1/rpc/<name>`: call those whose arguments you know from the code, with your own ids, then the second account's.
   - Embedded relations `select=*,profiles(*)`: each table applies its own policy, so the weakest one shows.
6. Columns: a row you may read comes with all granted columns. In `profiles`, look for `role`, `email`, `stripe_customer_id`, `is_admin`.
7. Writes: `PATCH /rest/v1/profiles?id=eq.<own id>` with one privilege column, `Prefer: return=representation`. An update policy limited to the own row still lets the user change `role` in it. Revert.
8. Policies or edge functions that read `user_metadata` trust a field that the user edits through `PUT /auth/v1/user`. `app_metadata` is the safe one.
9. Storage: list with `POST /storage/v1/object/list/<bucket>`, body `{"prefix":"","limit":1}`. Public buckets serve `/storage/v1/object/public/...` without a token, and listing is a separate policy.

## Evidence to keep
- Table name, role used, count, and one row reduced to column names plus one masked value.
- For functions and views: the same data refused at the table and delivered here.

## When to stop
One foreign row per table, at most three tables, then report the pattern. Policies are written one by one, so name the remaining untested tables instead of reading them.

## Common mistakes
- Reporting the anon key.
- Calling `[]` a leak, or calling it safe without testing a signed-in account.
- Forgetting that UPDATE and DELETE answer success with zero rows when the policy matched nothing.
