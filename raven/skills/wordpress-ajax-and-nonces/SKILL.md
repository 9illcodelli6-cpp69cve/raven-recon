---
name: wordpress-ajax-and-nonces
description: Load when a WordPress page calls admin-ajax.php, admin-post.php or a custom REST route, to learn which actions skip the role check and where a nonce is mistaken for one.
pack: stack
mode: guided
when: path:*/admin-ajax.php*, path:*/admin-post.php*, tech:wordpress+has:login
cwe: CWE-862, CWE-352
tools: jsrecon, authz
---
# WordPress AJAX Actions and Nonces

## Purpose
Test the live action handlers of a WordPress site when you may not have the plugin source: who can call each action, whether the nonce is checked, and whether a low role gets an administrator's function.

## Boundaries
- Actions named `delete`, `import`, `reset`, `install`, `update_option` or `send` change the site. Do not fire them to "see what happens"; read the script or the source first and ask.
- Use a subscriber or customer account that the operator registered. Do not ask for an editor account of a real person.

## Workflow
1. Collect actions: `list_endpoints(contains="admin-ajax")`, `list_traffic`, and page scripts. Plugins print configuration with `wp_localize_script`, so look in the HTML for objects holding `ajaxurl`, `ajax_url`, `nonce`, `_wpnonce`, `security` next to an `action` name. Ask the operator for `raven-active jsrecon` when the bundles are large.
2. Collect again while signed in as a subscriber: `/wp-admin/profile.php` loads scripts of many plugins and hands out nonces that guests never see.
3. For each read-only action build three requests: with nonce, without nonce, with nonce but without login. Keep all other fields the same.
4. Compare with the table. A handler that gives the same data in all three has neither check.
5. For actions seen only in an administrator's script, send them as the subscriber with a nonce the subscriber can obtain. Nonces are bound to action name, user and session, not to a role; if the plugin uses one shared action name such as `ajax-nonce`, any user's own nonce passes.
6. REST routes: a cookie without `X-WP-Nonce` is treated as anonymous by core. Test with a `wp_rest` nonce before you conclude that the session has no access.

## Reading the answers
| Body | Usual meaning |
|---|---|
| `0` | no handler for this login state, or the handler ended without output |
| `-1`, often 403 | `check_ajax_referer` failed |
| `{"success":false}` | the handler ran; read `data` to see how far it got |
| `{"success":true}` without a nonce | no CSRF check: matters only if the action changes something |

Facts that decide severity: a nonce lives 12 to 24 hours and can be used repeatedly in that time; logged-out visitors all share user id 0, so a guest nonce printed on a public page protects nothing; `check_ajax_referer($a, $q, false)` only returns false, and a handler ignoring that result goes on.

## Evidence to keep
- Action name, the page that leaked the nonce, and the three variants with their bodies.
- Role of the account used, shown by its own profile page.
- For CSRF: the cross-site form and the changed setting on your own account.

## When to stop
When each action has a verdict for guest and subscriber, or when the next step would write to the site: hand over the exact request.

## Common mistakes
- Treating `0` as "action does not exist" when it only lacks the `nopriv` twin.
- Reporting a missing nonce on a read-only public action.
- Testing in a browser where the administrator cookie is still set.
