---
name: moodle-and-lms
description: Load when a learning platform such as Moodle, Canvas or Open edX is in scope, to test course, grade, file and group boundaries with own student and teacher accounts.
pack: stack
mode: guided
when: tech:moodle, path:*/pluginfile.php*, path:*/webservice/rest/*, path:*/api/v1/courses/*
cwe: CWE-862, CWE-639, CWE-79
tools: authz
---
# Moodle and Other Learning Platforms

## Purpose
A learning platform has many roles in many contexts: a person is teacher in one course and student in the next. Access bugs appear where a page checks the login but not the capability in the right context. Find them in plugins, files, group modes and web service functions.

## Boundaries
- Users may be children. Show a foreign record with your own second account only, and never open a class list to count people.
- Use a test course of the program or a local Moodle. Do not enrol into real courses, post to forums or start a graded quiz.
- Trusted roles may post scripts by design in Moodle (`RISK_XSS`); a teacher's script is no finding unless it hits a role that Moodle protects.

## Workflow
1. Version: `/lib/upgrade.txt` shows the newest developer note, which gives the branch. `/admin/environment.xml` is another shipped file. Look up fixed releases with `search_trusted`; Moodle publishes MSA notices with affected branches.
2. Plugins: `mod_`, `block_`, `local_`, `theme_` names in URLs, in `M.cfg` and in `/lib/javascript.php` or `/theme/yui_combo.php` addresses. Third-party ones in `/local/<name>/` are the first place to read code.
3. Files: `/pluginfile.php/<contextid>/<component>/<filearea>/<itemid>/<name>`. Upload a submission as student A, then open its link as student B, as a guest, and through `/webservice/pluginfile.php` and `/tokenpluginfile.php`. Feedback files use another `filearea` than submissions.
4. Page ids with two students: `/mod/assign/view.php?id=`, `/mod/quiz/review.php?attempt=`, `/user/view.php?id=&course=`, `/grade/report/user/index.php?id=&userid=`, `/calendar/export_execute.php`. Repeat in a course with separate groups.
5. AJAX: `/lib/ajax/service.php?sesskey=...&info=<function>` takes `[{"index":0,"methodname":"...","args":{}}]`. Change `userid`, `courseid`, `contextid`. Functions marked for no login answer on `/lib/ajax/service-nologin.php`.
6. Mobile tokens: `/login/token.php` with `service=moodle_mobile_app` gives the operator a token for their own user. The function list in `core_webservice_get_site_info` is the real API surface; compare it with what the website allows.
7. With source: a page needs `require_login($course, false, $cm)`, `require_capability()` in that module's context and, for writes, `require_sesskey()`. Search `/local` and `/blocks` for files that include `config.php` and have only the first.
8. Other products: Canvas exposes `/api/v1/courses/<id>/...` with `include[]=` options that can add fields; Open edX has `/api/courses/v1/`, `/courses/<key>/instructor` and `certificates` pages. LTI launches carry signed roles: check that the tool verifies the signature and refuses a reused `nonce`.

## Reading the answers
| Answer | Meaning |
|---|---|
| `nopermissions` with a capability name | correct check; the name shows the context |
| `requireloginerror`, redirect to enrol page | course boundary works |
| `invalidrecord` | passed login, id not found: vary with own ids |
| `cannotgetgrades`, `notingroup` | group or grade rule works |

## Evidence to keep
- Role and course of each account, context id, function or page, and the field that leaked.
- The same request as the entitled user.

## When to stop
One foreign submission, grade or profile field from your second account settles the class. Move to the next component.

## Common mistakes
- Testing with a site administrator cookie, which passes every capability.
- Reporting a profile visible to course mates: the policy may allow it.
