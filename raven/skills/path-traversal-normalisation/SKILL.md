---
name: path-traversal-normalisation
description: Load when static files, an alias or a reverse proxy serve part of the site and no parameter is involved. Covers the nginx alias mistake, encoded dot segments and known server versions with traversal flaws.
pack: server
mode: auto
when: tech:*nginx*, tech:*openresty*, tech:apache*, tech:*jetty*, tech:*tomcat*, path:/static/*, path:/assets/*, path:/media/*
cwe: CWE-22, CWE-23
checks: lfi.normalisation, lfi.alias_folder
ops: analyzers.path_confusion_review
---
# Traversal Through Path Normalisation

## Purpose
Here the web server itself leaves its directory, because the prefix match and the file lookup disagree. No application code takes part, so the same mistake tends to repeat on every host with that configuration.

## Boundaries
- Show the escape with a file that is public anyway, or a neighbouring directory answer. Do not fetch `.env`, database files or application source through it.
- Requests per host are limited; the check uses fewer than twenty. Long lists of encodings are noise for the target and for you.
- A CDN answer is not the origin. Never try to find the origin address to avoid the CDN.

## Workflow
1. Find static prefixes from page sources: `list_endpoints(contains="/static")`, `/assets`, `/media`, `/uploads`, `/img`, `/files`, `/docs`.
2. `active_scan([home_page], checks=["lfi.normalisation"])` tests the host for the alias mistake and encoded climbing. `lfi.alias_folder` does the same for static folders deeper in the site: give it several pages (`/shop/`, `/blog/`), because it takes the folders from what those pages load, at most ten per host.
3. To confirm by hand, take a file you already know under the prefix, for example `/static/app.css`, and ask for `/static../static/app.css`. nginx with `location /static { alias /srv/app/static/; }` maps this to `/srv/app/static/../static/app.css` and returns the same file.
4. Then request `/static../` and a random name `/static../rvn123`. Different status codes for "directory" and "missing" confirm that you look at the parent.
5. Repeat for each prefix that is served from disk, not for those proxied to a bucket.
6. Compare the `Server` header with the version facts below, using `search_trusted` to read the advisory before you claim anything.

## Reading the answers
| Sign | Meaning |
|---|---|
| `/static../static/app.css` is byte-identical to the original | alias without trailing slash in `location` |
| The same URL gives 404 from the application | request was routed to the back end: no alias here |
| `403` for `/static../`, `404` for a random name | parent exists and is reachable, listing is off |
| Identical 400 for everything containing `..` | normalised or refused in front |

Version facts: Apache httpd 2.4.49 (CVE-2021-41773) and 2.4.49 to 2.4.50 (CVE-2021-42013, double encoding) decode dot segments after the check, and need `Require all denied` to be missing for the target directory. Distribution packages backport fixes without changing the visible number.

## Evidence to keep
- Two hashes: the file through its normal URL and through the climbing URL.
- Prefix, host and one guess at the responsible configuration line.
- The directory-versus-missing pair if no second public file exists in the parent.

## When to stop
Once the parent directory is proven. What lies in it is for the owner to check; offer a list of typical siblings in the report instead of requesting them.

## Common mistakes
- Believing the check sees every alias: when the directory on disk has another name than the URL folder, step 4 by hand is the only way.
- Testing `/static/../` with a tool that cleans the path first. The bug needs `..` directly attached to the prefix.
- Reporting a version number as the finding without any behaviour.
- Overlooking regex locations, which use captured groups and are not affected in the same way.
