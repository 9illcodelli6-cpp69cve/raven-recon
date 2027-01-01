---
name: wordpress-core-and-rest
description: Load when a host runs WordPress and you need its version, routes, user exposure and leftover files before deciding whether core, a plugin or the hosting is worth time.
pack: stack
mode: auto
when: tech:wordpress
cwe: CWE-200, CWE-538, CWE-862
checks: exposure.files, exposure.backup_of_page
tools: fingerprint, crawl
---
# WordPress Core and REST

## Purpose
Build the map of one WordPress install: core version, active plugins and theme with versions, every REST namespace, and what an anonymous visitor can read. Core itself is rarely the bug; the map tells you which plugin skill to open next.

## Boundaries
- No login attempts at `wp-login.php`, and no `system.multicall` through `xmlrpc.php`: both are credential guessing whatever the count.
- A `wp-config.php` backup holds database credentials and salts. Note the file, mask the values, never connect with them.
- Comment, registration and `pingback.ping` requests write or cause traffic to a third host; leave them to the operator.

## Workflow
1. Let the engine run `exposure.files` (config backups, `wp-content/debug.log`, archives) and read `active_result`.
2. `http_request` GET `/wp-json/`. If it is 404 or rewritten, use `/?rest_route=/`, which works without pretty permalinks and often when a proxy rule blocks only the path `/wp-json`.
3. Read `namespaces` and `routes`. Every namespace outside `wp/v2`, `wp-site-health/v1`, `wp-block-editor/v1`, `wp-abilities/v1` (since 6.9), `oembed/1.0` and `batch/v1` comes from a plugin, theme or host. List their routes, methods and `args`: that is the custom attack surface.
4. Anonymous reads to compare: `/wp/v2/posts`, `/pages`, `/media`, `/types`, `/taxonomies`, `/search`. Custom post types registered with `show_in_rest` appear in `/types`; check whether `content.rendered` or `meta` holds something the public page hides (member articles, form entries, prices).
5. Version: generator tag, `?ver=` on `wp-includes` files, `/feed/` generator element. Plugins: `?ver=` in `/wp-content/plugins/<slug>/` URLs and `Stable tag` in the plugin's `readme.txt`.
6. Look the exact core version up with `search_trusted`. A match needs the vulnerable route to answer here, not only a number.
7. Custom namespaces: load `wordpress-plugin-hunting` and `wordpress-ajax-and-nonces`.

## Reading the answers
| Answer | Meaning |
|---|---|
| `rest_forbidden` / `rest_cannot_view`, 401 | permission callback works |
| `rest_missing_callback_param`, 400, while anonymous | parameters were validated before the permission check; says nothing about access yet |
| 200 with attachments whose parent is a draft | leak worth a look: unpublished media |
| `/wp/v2/users` lists authors | by design; most programs exclude it |

## Evidence to keep
- The route index saved as JSON, with the custom namespaces marked.
- The version and the response line it came from, for core and each plugin.
- For a leak: the anonymous request, and the public page that does not show the same field.

## When to stop
Once versions and custom routes are listed and step 4 showed nothing hidden. Further value is in the plugin code, not in more requests to core.

## Common mistakes
- Reporting author names, `readme.html`, an enabled `xmlrpc.php` or the login page.
- Trusting `?ver=` blindly: a theme may pass its own version, and a cache may serve an old tag.
- Calling draft access a bug because you were signed in as an editor while testing.
