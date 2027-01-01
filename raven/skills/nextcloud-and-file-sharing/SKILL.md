---
name: nextcloud-and-file-sharing
description: Load when Nextcloud, ownCloud or another self-hosted file sharing product answers, to test share links, WebDAV permissions, app routes and federation with your own files.
pack: stack
mode: guided
when: path:*/remote.php/*, path:*/public.php/*, path:*/ocs/v2.php/*, path:*/index.php/s/*
cwe: CWE-863, CWE-639, CWE-538
tools: authz
---
# Nextcloud and File Sharing Servers

## Purpose
A share is a set of promises: read only, no download, password, expiry, one folder. The web page keeps them; WebDAV, preview, and app routes must keep them too. Test every promise on every route, with files you made.

## Boundaries
- Share tokens are bearer secrets. Never try tokens at random, and never open a stranger's link that turned up in an archive: report that it is public.
- Work with two own accounts, or a local container of the same version when registration is closed.
- Federation and "external storage" make the server contact other hosts; use only a host the operator owns.

## Workflow
1. Version: `/status.php` gives `versionstring`, `edition`, `maintenance`. `/ocs/v2.php/cloud/capabilities?format=json` with header `OCS-APIRequest: true` lists public capabilities. Compare with supported releases through `search_trusted`.
2. ownCloud 10 only: the `graphapi` app versions 0.2.0 and 0.3.0 (fixed in 0.2.1 and 0.3.1) exposed `phpinfo` with environment secrets (CVE-2023-49103). Report from version and app evidence; that page would show an administrator password.
3. Create shares from account A: read-only folder, "hide download", file drop, password, and expiry of yesterday. Note the `permissions` number: 1 read, 2 update, 4 create, 8 delete, 16 share.
4. For each link compare routes:
   - page `/s/<token>` and `/s/<token>/download`
   - WebDAV `/public.php/dav/files/<token>/` (older builds: `/public.php/webdav` with the token as user name)
   - preview `/index.php/apps/files_sharing/publicpreview/<token>?file=...`
   - version, text editor and Office routes such as `/apps/richdocuments/`
   A password or expiry must hold on all of them. Hidden download is only a hint in the interface; treat it as a finding only if the product's text promises more.
5. Internal shares: account B with read-only access tries `MOVE` and `COPY` on a file inside `/remote.php/dav/files/B/...`, reshare with higher `permissions`, and access to `/remote.php/dav/versions/B/` and `/trashbin/B/` after A revoked the share.
6. File drop: may the uploader list names, overwrite, or read back? `PROPFIND` with `Depth: 1` tells.
7. Apps: Talk, Deck, Calendar, Mail and Forms each have own routes under `/ocs/v2.php/apps/<app>/` or `/index.php/apps/<app>/`. Use the numeric ids of B's objects as A.
8. Other products: for managed transfer servers such as MOVEit or GoAnywhere stay with version and advisory; their flaws were mass-exploited and the data is highly sensitive.

## Reading the answers
| WebDAV answer | Meaning |
|---|---|
| 207 with `oc:permissions` | letters show what the server will allow: `G` readable, `W` writable, `D` deletable, `R` shareable |
| 403 `Sabre\DAV\Exception\Forbidden` | permission held |
| 404 on the parent of a shared folder | path is confined |
| 423 | file locked, test again later |

## Evidence to keep
- Share settings as returned by the sharing API, and the route that ignored them.
- File hash of your own test file, read through the wrong route.

## When to stop
When each promise was checked on all routes, or the first broken one is reproduced twice.

## Common mistakes
- Counting a screenshot-like preview as a bypass when previews are allowed by the share.
- Testing signed in, so that your own rights answer instead of the link's.
