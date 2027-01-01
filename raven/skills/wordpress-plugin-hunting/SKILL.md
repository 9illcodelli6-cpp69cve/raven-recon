---
name: wordpress-plugin-hunting
description: Load when you hold the source of a WordPress plugin or theme, or know a slug in use on the target, and want an exploitable flaw with the lowest possible role.
pack: stack
mode: offline
when: file:php+tech:wordpress, file:php+path:*/wp-content/plugins/*
cwe: CWE-862, CWE-89, CWE-79, CWE-434, CWE-502
tools: routes, code
---
# WordPress Plugin Hunting

## Purpose
Read a plugin the way its attacker would: start at hooks that an anonymous visitor, subscriber or contributor can fire, and follow input to a dangerous call. The role needed decides the value, so find it first.

## Boundaries
- Prove it on a local WordPress with the same plugin version. On the live target send at most the one harmless request that shows the code path answers.
- Only install packages from the vendor or the official directory; treat a "nulled" copy as hostile code.
- A zero-day in a third-party plugin goes to the vendor or a plugin bounty unless the program says it accepts it.

## Workflow
1. Get the exact version: the operator downloads `downloads.wordpress.org/plugin/<slug>.<version>.zip` and the next version. Diff both first; a quiet "security hardening" release points at the bug and at its siblings.
2. List entry points. `raven-active routes ./plugin` gives REST routes, ajax and admin-post actions, shortcodes and early hooks with their guard, and the leads `nonce_only`, `login_only`, `public_write` and `permission_missing`. `raven-active code --path ./plugin` follows request and shortcode values to `$wpdb`, files and output. To cross-check with `run_command`:
   `grep -rnE "add_action\(\s*['\"](wp_ajax_|admin_post_|init|admin_init|wp_loaded|parse_request|template_redirect)|register_rest_route|add_shortcode" .`
3. Rank them by role:
   - anonymous: `wp_ajax_nopriv_*`, `admin_post_nopriv_*`, `init`, `wp_loaded`, and `admin_init`, which also runs for `admin-ajax.php` and `admin-post.php` without a login;
   - subscriber: every `wp_ajax_*` that lacks `current_user_can`;
   - contributor: shortcode and block attributes.
4. Check the guard. `is_admin()` only says that the URL is under `/wp-admin/`; it is not a role check. `__return_true` as `permission_callback` is public. A nonce alone is not authorization.
5. Follow input to sinks (table below).
6. Install locally, reproduce as the lowest role, then count what an install needs: default settings, a published form, WooCommerce present.

## Sinks that matter here
| Sink | The mistake |
|---|---|
| `$wpdb->get_results`, `query` | variable inside the string handed to `prepare()`, `ORDER BY` from input, `esc_sql()` without surrounding quotes |
| `update_option($_POST[...])` | name and value both controlled: `users_can_register` plus `default_role` gives an administrator |
| `wp_handle_upload` | `test_type => false`, or a custom `mimes` list |
| `maybe_unserialize`, `unserialize` | data from a cookie, import file or request |
| `update_user_meta`, `wp_update_user`, `wp_set_auth_cookie` | user id or `wp_capabilities` key from input |
| shortcode return value | attribute echoed without `esc_attr`; stored XSS from contributor |
| `include`, `file_get_contents`, `unlink` | template name or path from input; deleting `wp-config.php` reopens setup, so never fire it |

## Evidence to keep
- Slug, version, file and line of the hook, the missing guard and the sink.
- The local request as the lowest role, and the same request against the fixed version when one exists.

## When to stop
Stop when every anonymous and subscriber hook has a verdict in your notes. Administrator-only flaws are out unless it is a multisite, where site administrators lack `unfiltered_html`.

## Common mistakes
- Believing `sanitize_text_field()` prevents SQL injection or attribute breakout: it keeps quotes.
- Forgetting that WordPress adds slashes to `$_POST`; `wp_unslash` or JSON bodies remove that accidental protection.
- Reporting stored XSS by an administrator who may post raw HTML anyway.
