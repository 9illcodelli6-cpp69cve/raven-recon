---
name: java-servlet-and-struts
description: Load for Java web applications on Tomcat, Jetty, JBoss or WebLogic with .do, .action, .jsf or .jsp addresses. Covers container constraints, path parameters, WEB-INF reads, Struts and JSF triage.
pack: stack
mode: auto
when: tech:apache-tomcat, tech:javaserver-faces, tech:java+path:*.do, tech:java+path:*.action, tech:java+path:*.jsp, tech:jetty, tech:undertow
cwe: CWE-863, CWE-22, CWE-917, CWE-1104
checks: access.bypass_403, lfi.read, exposure.files, xss.path_echo, evali.expression
tools: crawl, discover
ops: analyzers.deserialization_markers, analyzers.path_confusion_review, analyzers.error_leak
---
# Java Servlet Containers and Struts

## Purpose
Classic Java applications protect addresses in `web.xml` or in a hand-written filter. Test whether container and filter read the address alike, whether `WEB-INF` can be read through the application, and whether an old framework is still in place.

## Boundaries
- OGNL, serialised objects and JMX calls that execute code stay unsent. Struts is reported from version evidence plus, at most, an arithmetic result.
- Container managers (`/manager/html`, `/console`, `/admin-console`) are noted from their login prompt. No sign-in attempts.
- `web.xml` is a good proof file; `context.xml` or property files with passwords are not needed.

## Workflow
1. Fingerprint from a 404 page (`Apache Tomcat/9.0.x`), `JSESSIONID`, and extensions. A reverse proxy with `/app` in front and `/context` behind is normal, so note both paths.
2. `active_scan` with the listed checks on refused pages and on parameters named `page`, `file`, `template`, `report`, `forward`.
3. Filters in source often use `getRequestURI()`, which keeps path parameters, while mapping uses the cleaned path.

| Request | Passes a filter that |
|---|---|
| `/public/..;/admin/x` | lets `/public/` through by prefix; proxies may leave `..;` alone |
| `/admin;x=1/list` | compares to `/admin/` |
| `/admin/list;.css`, `/admin/list.do;a.js` | exempts static suffixes |
| `/faces/admin.xhtml` beside `/admin.xhtml` | covers one JSF mapping only |

4. A `<security-constraint>` that names `<http-method>` protects only those. Compare GET with HEAD and, with operator consent, an unusual verb on a read page.
5. `WEB-INF`: the container refuses it directly, but `RequestDispatcher.forward(userValue)` and download servlets do not. Ask for `/WEB-INF/web.xml` through the parameter. It lists servlets, filters and their order.
6. Struts signs: `.action`, `.do`, `struts.token.name`, `/struts/utils.js`, an error that begins with `There is no Action mapped for namespace`. Versions that matter:

| Advisory | Affected | Needs |
|---|---|---|
| CVE-2017-5638 | 2.3.5 to 2.3.31, 2.5 to 2.5.10 | Jakarta multipart parser |
| CVE-2023-50164 | before 2.5.33 and 6.3.0.2 | an upload action |
| CVE-2024-53677 | before 6.4.0, and later if the old upload interceptor is still used | an upload action |

7. JSF: `javax.faces.ViewState` (or `jakarta.`). A short value such as `-123:456` is kept on the server. A long base64 that starts with `rO0` is an unprotected Java object and deserves a report; run `toolkit_run("analyzers.deserialization_markers", ...)`. Encrypted state has no readable start.
8. Tomcat releases: partial PUT, CVE-2025-24813, was fixed in 9.0.99, 10.1.35 and 11.0.3 and needs a writable default servlet. CVE-2026-65182 is a constraint bypass up to 9.0.120, 10.1.57 and 11.0.24; it needs a constraint for a longer path declared before a stricter one for a shorter path. Look up details with `search_trusted`.
9. Leftovers: `/examples/`, `/docs/`, `/dwr/index.html`, `/axis2/`, `/services` and GWT `*.rpc` policies.

## Evidence to keep
- For a filter gap: refused and accepted address, the same cookies, one line of protected content.
- For `WEB-INF`: the first twenty lines, with host names masked.

## When to stop
Stop when the four path forms fail on two protected pages, and when a version is unknown after error page, static files and documentation. Do not probe exploits to learn a version.

## Common mistakes
- Believing `/..;/` works everywhere; it needs a proxy that forwards it untouched and a container that strips the parameter.
- Reporting `JSESSIONID` in a link as session hijacking without showing who receives it.
- Listing advisories whose precondition, an upload or a setting, was never checked.
