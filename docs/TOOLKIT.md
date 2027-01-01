# RAVEN offline toolkit

The offline toolkit is a set of Python modules that analyse data you already hold: a captured
response, a HAR file, a JavaScript bundle, a certificate, a program's scope page, a report
draft. **None of them sends traffic.** They do not open sockets, start processes or contact a
target. Anything that reaches a target still goes through RAVEN's single scoped send path and
its approval rules (see the safety model in the [README](../README.md#safety-model)).

Signals produced here are **review candidates, not vulnerability verdicts**. Confirm a signal
by hand, with evidence, before it becomes a finding or a report.

## Status

| Part | State |
|---|---|
| Analysis, import, report and request-lab modules (208) | Implemented and tested. Usable today as Python libraries. |
| Toolkit registry (`raven.toolkit`) | Implemented and tested. |
| Command line (`raven toolkit`, `python -m raven.toolkit`) | Implemented and tested. |
| Local API (`/api/v7/toolkit/...`) | Implemented and tested. |
| Web UI "Toolkit" view | Implemented, covered by static and scripted tests. Not yet checked by hand in a browser or the desktop window. |
| Agent tools (`toolkit_list`, `toolkit_run`) | Implemented and tested. |
| Built-in operations (382) | Implemented and tested. Every module below is reachable as one or more operations: 197 analyzers, 63 importers, 63 reportkit, 59 reqlab. |

## Design rules

- Standard library only. PyYAML is used when it happens to be installed and every module that
  reads YAML has a fallback without it.
- Every input is bounded (size, depth, item counts) and every module is written to stay fast on
  hostile input.
- Text inside a result can come from a target. Treat it as data: escape it before display and
  never follow instructions found in it.
- Secrets found in input are redacted in signals (`raven.analyzers.base.redact`).
- A workspace scope, where a function accepts one, is read-only context used for filtering. No
  module can widen or edit it.

## Shared contracts

- `raven.analyzers.base`: `Signal` (analyzer, kind, title, severity, confidence, evidence,
  location, detail, references), `SEVERITIES`, `clip`, `redact`, `bound`, `sort_signals`.
- `raven.importers.base`: `ImportedRequest`, `ImportResult`, `ImportError_`, `in_scope`.

## Modules

### Analyzers (`raven.analyzers`)

| Module | What it does |
|---|---|
| `pipeline` | One captured HTTP exchange in, one list of signals out. Runs the registered analyzers under a time and signal budget. |
| `security_headers` | Passive audit of HTTP response security headers. |
| `csp` | Content-Security-Policy parser and evaluator. |
| `cookies` | `Set-Cookie` parsing and review of cookie attributes. |
| `cors` | Passive CORS policy review. |
| `cache_analysis` | HTTP caching review of captured responses. |
| `redirects` | Review of redirects, redirect chains and method exposure. |
| `error_leak` | Error messages, stack traces and debug output in responses. |
| `secrets` | Credential and secret pattern scanner for JavaScript and response bodies. |
| `pii_scan` | Personal-data detector for response bodies, with salted hashing of matches. |
| `jwt_inspect` | Offline JWT (JWS compact) decoder and auditor. |
| `oauth_oidc` | Review of captured OAuth 2.0 and OpenID Connect requests, callbacks, tokens and metadata. |
| `saml_inspect` | Offline SAML 2.0 message decoder and reviewer. |
| `x509_inspect` | Offline X.509 certificate parser and reviewer (PEM or DER), hostname matching, chain description. |
| `js_endpoints` | Static extraction of endpoints from JavaScript bundle text. |
| `sourcemap` | JavaScript source map (revision 3) toolkit. |
| `dom_sinks` | Static source and sink review for client-side JavaScript. |
| `html_forms` | Forms, links, resources, meta tags and comments from HTML. |
| `graphql_intel` | GraphQL operations found in captured text, and schema review. |
| `api_schema` | Shape of JSON APIs inferred from response samples. |
| `json_diff` | Semantic JSON-path diff for the access-control lab and the Repeater. |
| `param_miner` | Parameter intelligence over collected requests. |
| `endpoint_graph` | API surface map from observed URLs: resources, version siblings, id-bearing routes, an OpenAPI stub. |
| `surface_diff` | Attack-surface snapshots and diffs between runs. |
| `tech_fingerprint` | Technology fingerprinting from one captured response. |
| `waf_detect` | WAF, CDN and bot-management identification. |
| `rate_limit` | Rate-limit understanding from captured responses, with a pacing suggestion. |
| `takeover` | Subdomain-takeover indicator matching. |
| `cloud_assets` | Cloud-hosted asset references and review of captured storage responses. |
| `dns_mail` | Review of SPF, DMARC, DKIM, CAA, MX and NS record text. |
| `robots_sitemap` | Parsing of `robots.txt`, sitemaps, `security.txt` and other discovery files. |
| `mobile_manifest` | Review of Android manifests, network security configs, plists and entitlements. |
| `solidity_lint` | Static review helper for Solidity source that is in scope of an audit or bounty program. |
| `wordlist_builder` | Target-specific word lists (paths, parameters, subdomain labels, extensions) built from captured content. |
| `dedupe` | De-duplication and clustering of signals and candidate findings. |
| `html_intel` | Review leads from a saved HTML page: links, comments, meta tags, inline data, third-party references. Never follows a link. |
| `websocket_inspect` | Review of a captured WebSocket handshake and captured frames, with capped inflation of compressed messages. |
| `iac_review` | Review of Dockerfile, compose, Kubernetes, Terraform and env file text. |
| `ci_workflow` | Review of GitHub Actions and GitLab CI workflow text. |
| `dependency_manifest` | Review of dependency manifests and lock files, an inventory and a CycloneDX document. It has no advisory data and never says a package is vulnerable. |
| `authz_matrix` | Captures of the same requests under several of your own test identities, lined up as a matrix with ranked review candidates and coverage gaps. Identical bodies never prove a flaw. |
| `id_patterns` | Kind of an object identifier (integer, UUID version, ULID, ObjectId, Snowflake, KSUID and others), what its format encodes and a predictability label. It never generates identifiers. |
| `reflection_map` | Where each request input comes back in a captured response and in which output context. Harmless tracing markers only; no payloads. |
| `mass_assignment` | Object properties sent in write requests against properties returned, per resource, with review classes for privilege, ownership, state and money fields. |
| `shadow_api` | Documented API (OpenAPI or a path list) against observed traffic: undocumented endpoints, method gaps, version siblings, parameter gaps, coverage still to test. |
| `upload_review` | Upload and download handling in captured exchanges: declared type, extension and magic bytes, where the file is stored and how it is served. |
| `evm_abi` | Contract surface from ABI JSON with selectors (pure-Python Keccak-256), selector clashes between two ABIs and an upgrade diff. No calldata, no chain access. |
| `storage_layout` | Slot map and upgrade diff of compiler storage-layout JSON: shifted or retyped variables, packing changes, gap arithmetic. |
| `request_smuggling` | HTTP/1.x request-framing review of a raw captured request: conflicting or obfuscated Content-Length and Transfer-Encoding, ambiguous chunked framing, header oddities. Flags framing to confirm by hand; never builds a smuggling payload. |
| `race_conditions` | TOCTOU and race review over captured requests: repeated state-changing calls, missing idempotency key or nonce, single-use operations worth a parallel-submission review. Sends and submits nothing. |
| `ssrf_surface` | SSRF review surface from captured requests: inputs whose name or value looks like a URL, host or internal address. Flags your own captured inputs; never emits a URL to try. |
| `deserialization_sinks` | Detection-only catalogue of serialized-object markers (Java, PHP, Python pickle, .NET, Ruby Marshal, Node) by shape, with where each sat. Never deserializes; no gadget chains or payloads. |
| `auth_tokens` | Review of auth, reset, verify and session token hygiene: tokens in URLs, low-entropy or sequential reset tokens (a heuristic), reuse across requests, missing expiry. Token values are redacted. |
| `path_traversal` | Path-traversal and local-file-inclusion review surface of captured requests: dot-dot, encoded and absolute-path shapes, stream wrappers, null-byte tricks and path-named inputs. Flags your own captured inputs; never reads a file or emits a path to try. |
| `xxe_surface` | XXE review surface: XML-accepting bodies and fields, DOCTYPE, ENTITY, SYSTEM/PUBLIC and XInclude markers by shape, and echoed content. No XML is parsed and nothing is fetched. |
| `csrf_review` | CSRF-defence review of state-changing requests with no visible anti-CSRF token, read against SameSite cookie attributes and Origin/Referer. Flags defences to confirm by hand; builds no cross-site request. |
| `host_header` | Host-header and routing-trust review: Host mismatch, duplicate Host, `X-Forwarded-*`/`Forwarded`/`X-Rewrite-URL`, and host reflected in `Location` or body. Reads your own captures; sends nothing. |
| `nosql_surface` | NoSQL-operator review surface: bracketed `field[$op]`, operator objects where a scalar is expected, operator-keyed documents and `$where` server-side JavaScript, by shape. Flags inputs to confirm; runs no query. |
| `open_redirect` | Open-redirect review surface of captured requests: redirect-named params carrying a URL/host/path, off-host `Location` headers, and protocol-relative / encoded / host-confusion redirect shapes. Flags shapes to confirm; invents no redirect. |
| `ssti_surface` | Detection-only catalogue of server-side template-injection markers in captured inputs (`{{ }}`, `${ }`, `#{ }`, `<% %>` shapes), their reflection in a captured response, and templating-context hints. Evaluates nothing. |
| `cmd_injection_surface` | OS-command-injection review surface: command-sink-named fields and captured values that already carry shell metacharacters or path/binary shapes. Detection-only; builds no command and runs nothing. |
| `ldap_injection_surface` | LDAP-injection review surface: directory/search-named fields and captured values carrying LDAP filter metacharacters, by shape. Flags inputs to confirm; invents no filter. |
| `xpath_injection_surface` | XPath/XQuery-injection review surface: XML-query-named fields, captured values with XPath metacharacters/tokens, and an XML request/response context. No XML parser; invents no payload. |
| `prototype_pollution` | JavaScript prototype-pollution review surface: `__proto__`, `constructor` and `prototype` keys (plain, bracketed or encoded) at any JSON path or param name, with the path reported. Parses JSON only; never executes. |
| `resource_integrity` | Subresource-trust review of captured HTML: cross-origin scripts/styles missing SRI, http subresources on https pages, third-party hosts, and integrity-without-crossorigin. Parses HTML offline; never fetches. |
| `clickjacking` | Framing / clickjacking posture of captured responses: missing X-Frame-Options and CSP frame-ancestors, ignored XFO values, permissive frame-ancestors, and XFO/CSP disagreement. Reads only the framing controls. |
| `http_methods` | HTTP-method / verb-tampering review of captured responses: dangerous or broad advertised method sets, TRACE/TRACK (cross-site tracing), method-override headers, and observed state-changing verbs that were not rejected. |
| `graphql_security` | GraphQL security-posture review of captured traffic: introspection responses, `Did you mean` field-suggestion leakage, array batching, mutations over GET, and high query complexity. Parses JSON; crafts no query. |
| `cache_poisoning` | Web-cache-poisoning review of captured request/response pairs: an unkeyed request-header value reflected into a cacheable response, cacheable responses that set cookies, and missing `Vary`. Reads your own captures. |
| `unicode_normalization` | Unicode-spoofing review of captured identifiers: mixed scripts, ASCII-confusable homoglyphs, `xn--` punycode, NFKC/casefold collisions, and combining / zero-width / bidi characters, reported as `U+XXXX`. Resolves nothing. |
| `csv_injection` | CSV / spreadsheet-formula-injection review: captured values whose leading character is a formula trigger (`=` `+` `-` `@`) or a DDE shape, and export contexts that raise their priority. Recognises leading-character shapes only. |
| `referrer_leak` | Referer-leakage review of captured responses: weak or absent Referrer-Policy, secret-looking query parameters in the URL or its links, and cross-origin links that would carry the page URL in a Referer. |
| `jsonp_callback` | JSONP review of captured responses: a callback-style URL param wrapping the body, a JavaScript content-type serving a `func(...)` wrapper, and a caller-chosen callback name reflected into script. Reads your own captures. |
| `email_injection` | Email-header-injection review: captured mail-composition fields (to/from/cc/bcc/subject/name) whose value carries a CR/LF or a leading mail-header token, by shape. Recognises shapes; crafts no header. |
| `crlf_injection` | CRLF / response-splitting review of captured request/response pairs: CR/LF shapes in inputs, inputs reflected into a response header, and header-sink-named params. Shapes only; never a split payload. |
| `security_txt` | RFC 9116 review of a captured `/.well-known/security.txt`: fields present, missing Contact/Expires, an Expires past a date you supply, an insecure contact, and signature presence. Reads no clock. |
| `content_type_review` | MIME / content-type review of captured responses: missing `nosniff`, Content-Type that disagrees with a body sniff, HTML/SVG served inline, and missing charset. Stays narrow to content-type handling. |
| `path_confusion` | URL-path-confusion review of captured request paths: encoded / double-encoded separators, dot segments, double slashes, trailing / matrix variants and mixed case that layers may resolve differently. Shapes only. |
| `client_storage` | Client-side-storage review of captured browser localStorage/sessionStorage/cookies/IndexedDB: token-shaped values, PII shapes and secret-named keys, every value reduced to a redacted shape. |
| `sql_injection_surface` | Classic SQL-injection review of captured request/response pairs: SQL metacharacter/keyword shapes in inputs, database error signatures in the response, and query-named fields. Shapes only; never a crafted payload. |
| `webhook_security` | Webhook-receiver review of captured inbound traffic: endpoints with no signature header, and signed webhooks with no timestamp/nonce (replay). Reports header names only, never a signature value. |
| `cache_deception` | Web-cache-deception review: authenticated requests to static-looking or path-confusion URLs whose response looks shared-cacheable. Distinct from cache correctness and cache poisoning. Credentials noted by presence only. |
| `user_enumeration` | Account-enumeration review of captured auth/login/reset/register responses: pairs that differ by status, length or account-existence message, and account-revealing phrases. No timing claims. |
| `cleartext_transport` | Request-side cleartext review: credentials or PII carried over `http://`, and reversible HTTP Basic auth. Values redacted; a Basic blob is noted present, never decoded. |
| `tabnabbing` | Reverse-tabnabbing review of captured HTML: off-origin `target="_blank"` links without `rel=noopener`, and inline `window.open` without a noopener feature. Parses HTML offline; never fetches. |
| `autocomplete_review` | Browser-autocomplete hygiene of captured HTML form controls that take a secret (password, card number/expiry/CVV, SSN, one-time code) and do not disable autocomplete. Reads attributes only, never a value. |
| `password_reset` | Password-reset-flow review of captured requests: Host / X-Forwarded-Host override on a reset endpoint (link poisoning), a reset token in a URL, and identity-only reset requests. Token values redacted. |
| `oauth_flow` | OAuth2/OIDC request-security review of captured authorize/token requests: missing `state` (CSRF), implicit flow, missing PKCE, a front-channel `client_secret`, and a broad/off-origin `redirect_uri`. Secrets redacted. |
| `postmessage_review` | Cross-document-messaging review of captured HTML/JS: `message` listeners with no origin check and `postMessage(data, "*")` sends. Regex shape scan; never executes JS. |
| `debug_endpoints` | Exposed-debug-surface review of captured responses: debug/management paths (`/actuator`, `/phpinfo`, `/_profiler`, …), debug-console bodies, and GraphQL/Swagger playgrounds. Distinct from error-string review. |
| `client_redirect` | Client-side/DOM open-redirect review of captured HTML/JS: a navigation sink (`location`, `location.assign/replace`, `window.open`) driven by a URL-derived source, and `meta refresh` targets. Shapes only. |
| `form_action` | Form-action trust review of captured HTML: forms posting cross-origin or over http on an https page, and `formaction` overrides. Reads the submission-target trust only, never field values. |
| `csti_surface` | Client-side template-injection review of captured HTML: an AngularJS/Angular/Vue context with interpolation shapes or raw-HTML bindings (`v-html`, `ng-bind-html`, `[innerHTML]`). Regex markers only; distinct from server-side SSTI. |
| `iframe_embed` | Embedded-iframe trust review of captured HTML: off-origin frames with no/weak `sandbox`, broad `allow` grants, third-party frame hosts, and `srcdoc` with inline script. Reviews frames the page embeds, not framing of it. |
| `service_worker` | Service-worker review of captured HTML/JS: a registration at origin root (broad scope), a script URL or scope derived from a user-controllable source, and off-host `importScripts`. Shapes only; never executes JS. |
| `permissions_policy` | Permissions-Policy / Feature-Policy review of captured responses: powerful features (camera, geolocation, payment, …) granted broadly, missing policy on HTML, legacy Feature-Policy, and malformed directives. |
| `otp_review` | OTP / 2FA / verification response review: a one-time code echoed in the body or a redirect (redacted), a very short numeric code field, a verify endpoint with no rate-limit header, or the same code reused across responses. Delivery/echo posture only, distinct from user-enumeration. |
| `param_pollution` | HTTP parameter-pollution review of captured requests: the same parameter name repeated in the query string, in a urlencoded body, or across both (backends may parse differently). Duplicate-name hints only; values redacted. |
| `html_comments` | Sensitive HTML-comment review of captured HTML: `<!-- -->` comments carrying an internal host/IP, a secret-shaped token (redacted), a dev note (TODO/FIXME/DEBUG) naming a path, or commented-out code referencing an endpoint. Comment context only. |
| `log_injection` | Log-forging review of captured requests: a commonly-logged header or log-flavoured parameter whose value already carries a raw CR/LF, an ANSI escape, or a fake-log-line shape after a newline. Shapes only; distinct from CRLF response-header splitting. |
| `meta_refresh` | `<meta http-equiv="refresh">` redirect review of captured HTML: an off-origin target, a target carrying a parameter/template marker, a protocol-relative or non-http(s) scheme, or a 0-second off-origin bounce. The meta mechanism only, distinct from JS and server redirects. |
| `mixed_content` | Mixed-content review of captured HTML: when the page is https, `http://` subresources — active (`script`/`link`/`iframe`/form action) or passive (`img`/`audio`/`video`) — and protocol-relative notes. Scheme only; distinct from SRI. |
| `error_verbosity` | Verbose-error review of captured responses: stack traces, database error strings, absolute server paths (redacted), server/framework version banners, and debug-page markers in bodies/headers. Disclosure content, distinct from debug-endpoint paths. |
| `hsts` | Strict-Transport-Security header review of https responses: missing HSTS, max-age=0 or below ~6 months, no includeSubDomains, no preload, or a malformed header. Header posture only, distinct from using http at all. |
| `webauthn` | WebAuthn/FIDO2 ceremony-options review of captured options JSON: userVerification discouraged, a short or low-entropy or reused challenge (redacted), an rpId broader than the origin, attestation none, or a long/absent timeout. |
| `cross_origin_isolation` | COOP / COEP / CORP header review of https responses: absent or unsafe-none COOP, absent COEP, absent or cross-origin CORP, an isolation-intent pair that does not grant crossOriginIsolated, or a malformed value. Distinct from clickjacking and permissions-policy. |
| `reporting_endpoints` | Browser reporting-config review of responses: Report-To / Reporting-Endpoints / NEL and CSP report directives pointing at an off-origin or cleartext collector (report data egress), or NEL sampling successful traffic. |
| `etag_tracking` | ETag "supercookie" review of responses: a long high-entropy opaque ETag (redacted), an ETag kept despite Cache-Control no-store/private, or the same ETag across different paths. Distinct from the cache-keying analyzers. |
| `webmanifest` | PWA Web App Manifest review of a captured manifest.json: an off-origin start_url or scope, a root ("/") scope, an off-origin related_application or share_target, or an http icon on an https manifest. Mostly informational. |
| `directory_listing` | Auto-index review of a captured response body: Apache "Index of", nginx autoindex, IIS listing, or a generic file-link listing, detected by body shape (regex, no HTML parser). Evidence is a clipped sample of entry names. |
| `viewstate` | Shape-level ASP.NET ViewState review of captured HTML: __VIEWSTATE present (with a note to confirm MAC/encryption server-side), no sibling __EVENTVALIDATION, an oversized value, or an exposed __VIEWSTATEGENERATOR. Never decodes the value; it is redacted to its length. |
| `legacy_plugin` | Deprecated browser-plugin embed review of captured HTML: Flash (`.swf` / x-shockwave-flash / classid), Silverlight (`.xap`), Java applet (`<applet>` / `.jar`), and generic ActiveX `classid`. A legacy-surface map; modern browsers no longer run these. |

### Importers (`raven.importers`)

| Module | What it does |
|---|---|
| `openapi` | OpenAPI and Swagger documents into request templates. |
| `graphql_sdl` | GraphQL SDL into a schema summary and request templates. |
| `har` | HAR 1.2 importer, exporter and sanitiser. |
| `postman` | Postman collections (v2.0, v2.1), with an Insomnia v4 reader. |
| `collections_misc` | Other API-client formats: Insomnia, `.http` files, Bruno, Thunder Client, curl lists. |
| `burp_xml` | Burp Suite XML exports. |
| `tool_output` | Output files of common open-source recon tools. |
| `scope_import` | A published bug-bounty scope into a strict scope proposal for you to review. |
| `scanner_reports` | Saved reports of common scanners (ZAP, SARIF, Nikto, WPScan, testssl, Trivy, Semgrep, CSV) into leads to verify by hand. It never runs a scanner. |
| `proto` | Protocol Buffers and gRPC definitions into request drafts, and schema-less decoding of captured messages. |
| `wsdl` | WSDL and WADL service descriptions into request drafts and signals. DOCTYPE and entity declarations are refused. |
| `mitmproxy_flows` | mitmproxy / mitmdump JSON flow exports (array or JSONL) into request templates, exactly like the HAR importer. Parses only; never fetches or follows references; credential headers are masked. |
| `charles_session` | Charles Proxy JSON session exports into request templates, like the HAR importer. Parses only; never fetches or follows references; credential headers are masked. |
| `graphql_introspection` | A captured GraphQL `__schema` introspection JSON into a schema inventory and per-root-field POST request drafts. Parses only; never fetches; invents no operation the schema omits. |
| `nuclei_output` | nuclei's own JSON / JSONL result output into leads to verify by hand, complementing the SARIF path. Never runs nuclei; parses only; credential headers in any request/response block are masked. |
| `zap_report` | OWASP ZAP's native JSON report (traditional `site`/`alerts` shape or a flat alert list) into verify-by-hand leads: alert name, ZAP risk mapped to a neutral review priority, affected URL and masked evidence. Never runs ZAP; parses only. |
| `copy_as_fetch` | A browser DevTools "Copy as fetch" / "Copy as Node.js fetch" snippet into request templates. The JavaScript is scanned as text, never executed (no eval); credential headers and URL userinfo are masked. |
| `eml` | A raw RFC 822 / .eml email into phishing-review material: one GET template per link in the body (deduped, userinfo stripped), plus a neutral header summary (From / Reply-To mismatch, Received hops, SPF/DKIM/DMARC results). Parses only; never fetches. |
| `openid_config` | An OpenID Connect / OAuth2 discovery document (`/.well-known/openid-configuration`) into an endpoint inventory of GET templates, plus a neutral summary (advertised flows, PKCE presence, id_token signing algs). Parses only. |
| `access_log` | An Apache/Nginx access log (common or combined format) into request records for review: method, path, status, size and user-agent, deduped, with URL userinfo and secret-named query values redacted. Parses only. |
| `semgrep` | Semgrep's native JSON output into verify-by-hand source-code leads: rule id, file:line, message, and ERROR/WARNING/INFO mapped to a neutral review priority, with CWE/OWASP metadata as references. Never runs Semgrep. |
| `gitleaks` | gitleaks' JSON report into verify-by-hand secret-scan leads at file:line with the rule id and description. The leaked Secret/Match value and the author/email are redacted — only presence is reported. Never runs gitleaks. |
| `trivy` | Trivy's JSON (vulnerability + misconfiguration scan) into verify-by-hand leads: id, target and package@version, severity mapped to a neutral review priority, fixed version as a remediation note, and CWE/references. Never runs Trivy. |
| `nikto` | Nikto's JSON web-scan output into verify-by-hand leads: the test id, the reconstructed URL and method, and the message, at a neutral (unrated) review priority. Scope-filtered. Never runs Nikto. |
| `testssl` | testssl.sh's JSON into verify-by-hand TLS/config leads: the id, the host:port, the finding text, and the severity mapped to a neutral review priority (OK/INFO not flooded in). Never runs testssl. |
| `wpscan` | WPScan's JSON into verify-by-hand WordPress leads: version/plugin/theme advisories and interesting findings, with the component and version, CVE references, and fixed_in as a remediation note. Never runs WPScan. |
| `snyk` | Snyk's JSON (`snyk test --json`) into verify-by-hand dependency leads: id, package@version and dep-path, severity mapped to a neutral review priority, CVE/CWE references and fixedIn as a remediation note. Never runs Snyk. |
| `dependency_check` | OWASP Dependency-Check's JSON into verify-by-hand leads: the CVE, the dependency file, severity mapped to a neutral review priority, CWE/reference URLs and the CVSS score as a note. Never runs the tool. |
| `iis_log` | An IIS / W3C extended-format access log into request records: columns mapped by the `#Fields:` header (any order), method/path/query/status/user-agent, deduped, with URL userinfo and secret-named query values redacted. Parses only. |
| `checkmarx` | Checkmarx SAST JSON results into verify-by-hand source-code leads: the query/rule name, file:line (top-level fields or the first path node), severity mapped to a neutral review priority, and the CWE as a reference. Never runs Checkmarx. |
| `bandit` | Bandit's `-f json` Python SAST output into verify-by-hand source-code leads: test id + name, file:line, severity and confidence mapped to neutral values, with the CWE and more-info URL as references. Never runs Bandit. |
| `retirejs` | Retire.js JSON into verify-by-hand leads for known-vulnerable JavaScript libraries: component@version tied to the scanned JS file, severity mapped to a neutral review priority, and CVE / advisory URLs as references. Never runs Retire.js. |
| `npm_audit` | `npm audit --json` (v6 and v7+ schemas) into verify-by-hand dependency leads: the package and affected range, severity mapped to a neutral review priority, CWE / advisory URLs as references, and the fix as a note. Never runs npm. |
| `osv` | OSV-Scanner JSON (`osv-scanner --format json`) into verify-by-hand dependency leads: the OSV id, package@version and ecosystem at the lockfile path, a review priority from the record's CVSS score, and CVE/GHSA aliases + references. Never runs the scanner. |
| `grype` | Grype JSON (`grype -o json`, container/SBOM scan) into verify-by-hand leads: the CVE/GHSA id, artifact@version and location, severity mapped to a neutral review priority, and data-source / related-vuln references. Never runs Grype. |
| `pip_audit` | pip-audit JSON into verify-by-hand Python dependency leads: the advisory id, package@version, a neutral (unrated) review priority, CVE/GHSA aliases and fix_versions as a note. Never runs pip-audit. |
| `trufflehog` | TruffleHog v3 JSON / JSONL secret-scan output into verify-by-hand leads: the detector name and source location (file:line / repository / url), the detector's verified flag as a neutral note. The captured secret (Raw/RawV2) is never emitted, only a length-only masked preview. Never runs TruffleHog. |
| `checkov` | Checkov JSON (`checkov -o json`, IaC policy scan of Terraform/CloudFormation/Kubernetes/Dockerfile) into verify-by-hand leads: the CKV check id and name, file_path:line and resource, severity mapped to a neutral review priority, and the guideline URL as a reference. Only failed_checks; never runs Checkov. |
| `safety` | safety JSON (Python dependency scanner, modern object or legacy array form) into verify-by-hand leads: the advisory / CVE id, package@version, a review priority from safety's severity (neutral when unrated), the affected spec as a note and CVE / more-info URL as references. Never runs safety. |
| `tfsec` | tfsec JSON (`tfsec --format json`, Terraform static analysis) into verify-by-hand leads: the rule id and description, filename:line and resource, severity mapped to a neutral review priority, doc links as references and the resolution as a note. Never runs tfsec. |
| `kube_bench` | kube-bench JSON (`kube-bench --json`, CIS Kubernetes benchmark) into verify-by-hand leads: only FAIL/WARN results, at control/section, the test number and description, FAIL→medium / WARN→low review priority and the remediation as a note. Never runs kube-bench. |
| `clair` | Clair v4 vulnerability-report JSON (clairctl) into verify-by-hand container leads: the CVE id, package@version and repository, normalized severity mapped to a neutral review priority, the fixed version as a note and advisory links as references. Never runs Clair. |
| `govulncheck` | Go `govulncheck -json` streaming output into verify-by-hand leads: the GO advisory id, CVE/GHSA aliases, the affected module/package (and function from the call trace), at a neutral unrated review priority with the advisory URL as a reference. Never runs govulncheck. |
| `cargo_audit` | `cargo audit --json` (RustSec scan of Cargo.lock) into verify-by-hand leads: the RUSTSEC id, crate@version, a review priority from the advisory CVSS (neutral when absent), patched versions as a note and CVE / advisory URL as references; warnings (unmaintained, yanked) as lower-priority leads. Never runs cargo-audit. |
| `sonarqube` | SonarQube / SonarCloud `api/issues/search` JSON into verify-by-hand leads: only VULNERABILITY and SECURITY_HOTSPOT issues, at file:line, the rule and message, severity mapped to a neutral review priority; BUG / CODE_SMELL are counted but not imported. |

Importers never send the requests they read and never follow references to other files or
URLs. `ImportResult` records what was imported, what was skipped and why, and credential
headers are masked when a request is displayed or exported.

### Report kit (`raven.reportkit`)

| Module | What it does |
|---|---|
| `cvss` | CVSS v2.0, v3.0 and v3.1 scoring, v4.0 vector handling. |
| `taxonomy` | Weakness labels for candidate findings and reports. |
| `templates` | Platform-shaped report drafts from a finding you verified by hand. |
| `triage_check` | Pre-submission self-triage of a report draft against common rejection reasons. |
| `export` | Signals and candidate findings to SARIF, CSV, JSON, JSONL, Markdown, HTML, JUnit XML and a DefectDojo generic shape. |
| `tracker` | Tracker for your own submitted reports: lifecycle, timeline, metrics, follow-up drafts. |
| `evidence_pack` | One finding's evidence as a redacted bundle: manifest, in-memory zip archive, verifier, preflight check list, Markdown index. Nothing is written to disk. |
| `program_policy` | A program's policy text into a structured summary: assets, exclusions, testing rules, open questions. Unclear wording stays undetermined and a scope proposal is never applied. |
| `hunt_coverage` | Ledger of which review classes you examined on which surface item (50 built-in classes). "Nothing found" needs a note, and a conclusion is not ready while high-priority cells are untested. |
| `poc_scaffold` | Redacted steps to reproduce from your captured requests and an empty Foundry test skeleton, for a finding you already verified by hand. Text only; nothing is sent or run. |
| `worklog` | Append-only engagement work log with a sha256 chain, per-day Markdown, summary and a hand-off note. Stores nothing and never reads the clock. |
| `foundry_poc` | A local Foundry test scaffold (comments and TODO markers) for eight web3 finding classes, for a finding you already verified by hand. No `vm.broadcast`, no keys, addresses or RPC; reentrancy and price-oracle classes get a companion stub. Nothing is compiled, run or deployed. |
| `impact_statement` | Neutral attacker-capability and impact text for a verified finding, a CVSS 3.1 vector and score built per metric (stated vs assumed), and a remediation outline. Absent facts stay "to be confirmed"; no verdict. |
| `poc_builder` | Assembles one PoC package from a verified finding, routing by class (web to the HTTP reproduction, web3 to the Foundry scaffold) and adding impact and suggested CVSS. |
| `report_builder` | Assembles a review DRAFT in a fixed order (summary, steps to reproduce, affected functions as `file:line`, attacker capability, impact, remediation) with a visible not-submitted banner. |
| `retest_plan` | A remediation-retest plan from a verified finding: preconditions, retest steps that reuse only your own recorded reproduction, outcome-phrased expected results, regression checks and a sign-off checklist. Advice only; nothing sent or run. |
| `disclosure_timeline` | A coordinated-disclosure timeline from your own dated report events (reported, triaged, fixed, disclosed …): events in date order with elapsed days and days-to-triage/fix/disclosure. Reads no clock; invents no date. |
| `finding_dedupe` | Clusters a batch of your candidate findings into likely-duplicate groups (same weakness and endpoint or parameter) with offline string similarity, so you can confirm by hand before submitting. Advice, never a verdict. |
| `remediation_guide` | Maps a finding's weakness class (or CWE) to neutral remediation guidance: a fix summary, concrete root-cause fix steps, wrong fixes to avoid, and OWASP/CWE references, for the report's remediation section. |
| `scope_check` | Classifies the targets you captured or plan to test against a program's published scope as in / out / uncertain, naming the matched rule (excludes win, no match is never widened in). Advice to confirm on the program page, not permission. |
| `cvss_explain` | Reads a CVSS v3.x/v4.0 vector into a neutral plain-English explanation: each metric spelled out, plus the base score and severity band (reusing the scorer). A reading aid for the report's severity section. |
| `redaction_check` | Pre-submission redaction scan of a report draft: secret-shaped tokens/JWTs/keys, session cookies, private hosts/IPs, absolute local paths, and possible other-user PII — each flagged with a redacted preview and "review before submitting". Advisory, not a verdict. |
| `cwe_map` | Offline reference lookup for a report's references section: maps a weakness name or analyzer kind to its canonical CWE id(s), OWASP Top 10 (2021) category, and the standards URLs (cwe.mitre.org / owasp.org). Unknown input returns no guessed CWE. |
| `wstg_map` | Offline methodology reference, complementary to `cwe_map`: maps a weakness name or analyzer kind to the applicable OWASP Web Security Testing Guide (WSTG) test id(s), neutral titles, and canonical owasp.org pages. Unknown input guesses no id. |
| `vrt_map` | Offline Bugcrowd Vulnerability Rating Taxonomy lookup, companion to `cwe_map` / `wstg_map`: maps a weakness to its VRT category and neutral technical priority (P1-P5) with the canonical bugcrowd.com URL. A taxonomy reference, never a bounty value. |
| `sarif_export` | Serializes a set of RAVEN findings into a valid SARIF 2.1.0 log (tool.driver, rules from the distinct kinds, results with severity-mapped levels and locations) for tool interoperability. A formatter; adds no finding. |
| `findings_summary` | Neutral roll-up of a findings list for a report overview: total and counts by severity, analyzer and kind, plus the top kinds, as a small markdown table. A counter; re-ranks nothing and invents no finding. |
| `exchange_render` | Renders one captured request/response pair into a clean, redacted fenced HTTP exchange block for a report's steps-to-reproduce: credential headers and URL userinfo masked, bodies clipped. A formatter; reproduces, never a verdict. |

Nothing in the report kit submits a report or posts anywhere. Drafts stay drafts.

### Request lab helpers (`raven.reqlab`)

| Module | What it does |
|---|---|
| `http_raw` | Raw HTTP/1.x message parsing and serialisation for the Repeater. |
| `curl` | curl command lines to structured requests and back. |
| `encoders` | Encoder and decoder registry with layered "smart decode". |
| `variables` | Extract values from a captured response and reuse them in the next request template. |
| `sequencer` | Statistics on a sample of already-collected tokens. |
| `textdiff` | What really differs between two responses or texts, with volatile values normalised. |
| `assertions` | Declarative checks (status, header, body, JSON path, timing) evaluated against a captured response. |
| `collection` | Request draft collections with folders, variables and ordering, masked export, and a review plan that is marked as not sent. |
| `multipart_builder` | Builds a well-formed `multipart/form-data` body and its Content-Type boundary from the parts you supply, and parses a captured multipart body back into parts. Offline formatter; reads no file from disk and sends nothing. |
| `cookie_editor` | Parses captured `Set-Cookie` / `Cookie` headers into structured cookies and rebuilds them, with neutral attribute-hygiene notes (missing Secure/HttpOnly, SameSite=None without Secure, broad Domain/Path). Offline; sends nothing. |
| `jwt_decode` | Decodes one of your own JWTs into header, payload and standard claims, and whether a signature is present, with secret-shaped values redacted. Decode only: never verifies, signs, forges or re-encodes a token; reads no clock. |
| `hash_tool` | One-way hex digests (md5/sha1/sha256/sha512/blake2b) of your own captured evidence, and whether two captures share a SHA-256 digest. Hashing only: no HMAC, no keys, no signing; md5/sha1 are labelled legacy-comparison. |
| `query_builder` | Parses a captured URL or query string into ordered params, rebuilds and percent-encodes them (optionally onto a base URL), and diffs two query strings. Offline formatter; credential-shaped values redacted in reads; sends nothing. |
| `header_editor` | Parses a captured HTTP header block into ordered fields with neutral hygiene notes (duplicate, unsafe-to-duplicate, obsolete headers), rebuilds it injection-safely, and diffs two blocks. Offline; credential header values masked. |
| `time_tool` | Offline timestamp helper for token/cookie analysis: normalizes a supplied unix-seconds, unix-millis or ISO-8601 value to canonical UTC, and reports the signed gap between two supplied stamps. Never reads the system clock; pure arithmetic on the inputs. |
| `json_tool` | Offline JSON inspector for captured bodies: pretty-print, minify, flatten to dotted paths, and read a value at a path — with credential-keyed values redacted. A formatter/inspector; makes no security claim. |
| `extract_tool` | Offline pattern-extractor over a captured body or JS bundle: deduped URLs, relative endpoints, hosts, emails, credential-shaped tokens (redacted), parameter names, and comments — review targets for endpoint mapping, never verdicts. |
| `entropy_tool` | Offline token-strength inspector: character-diversity statistics (length, distinct count, Shannon bits/char, charset class, a neutral diversity band) for a captured session/CSRF/reset token. The token value is redacted; a description, never a verdict. |
| `uuid_tool` | Offline UUID inspector for identifier-predictability review: version, variant, and the embedded UTC timestamp for v1/v6/v7 (decoded from the value, not the clock), with the node redacted. A parser; makes no security claim. |
| `mime_tool` | Offline media-type / Content-Type parser: top-level type, subtype, structured-syntax suffix (+json/+xml), and parameters (charset, boundary), with neutral notes (charset absent on text/*, boundary on multipart/*). A header parser; sniffs no bytes. |
| `ip_tool` | Offline IP / CIDR inspector for SSRF and scope review: version, normalized form, and the stdlib ipaddress classification (private, loopback, link-local, reserved, global, multicast), plus network size for a CIDR. Resolves nothing; opens no socket. |
| `idn_tool` | Offline IDN / homograph inspector for a suspect hostname: decodes Punycode (xn--) labels to Unicode and back, flags non-ASCII and mixed-script labels (a classic homograph trick) as a neutral review note. Resolves nothing; makes no DNS call. |
| `http_poc` | A minimal HTTP reproduction built from your own captured requests, with a proof assertion and preconditions, for a finding you already verified by hand. Eight web finding classes; sensitive headers and known secrets are redacted. Nothing is sent. |

## Using a module from Python

```python
from raven.analyzers.pipeline import Exchange, analyze_exchange, quick_summary

exchange = Exchange(
    url="https://app.example.com/account",
    status=200,
    response_headers={"Content-Type": "text/html", "Set-Cookie": "sid=abc; Path=/"},
    body="<html>...</html>",
)
result = analyze_exchange(exchange)
print(quick_summary(result))
for signal in result.signals:
    print(signal.severity, signal.kind, signal.title)
```

Each module's docstring lists its public functions, its limits and what it deliberately does
not do.

## Registry (`raven.toolkit`)

The registry gives every surface (CLI, local API, web UI, agent) one way to list and run
offline operations.

- An operation is `Operation(id="<group>.<name>", title, summary, run, params, returns, tags, example)`.
  Groups are `analyzers`, `importers`, `reportkit` and `reqlab`. `returns` is `json`, `signals`
  or `text`.
- Parameters are declared with `Param(name, type, required, default, description, choices, max_chars)`.
  Types: `string`, `text`, `integer`, `number`, `boolean`, `enum`, `json`, `headers`, `list`.
- `run_operation(op_id, params, context=OpContext(scope=..., actor=...))` validates the
  parameters, runs the operation and always returns an envelope, never an exception:

```json
{"ok": true, "operation": "analyzers.example", "returns": "signals", "elapsed_ms": 4, "result": []}
```

```json
{"ok": false, "operation": "analyzers.example", "error": {"code": "missing_parameter", "message": "..."}}
```

Error codes: `unknown_operation`, `invalid_input`, `missing_parameter`, `unknown_parameter`,
`too_large`, `operation_failed`. Input is capped at 4,000,000 characters and output at
2,000,000.

Built-in operations are loaded lazily from `raven/toolkit/ops_*.py` modules, each exposing
`operations() -> list[Operation]`:

| Module | Group | Operations | Wraps |
|---|---|---|---|
| `ops_analyzers_http` | `analyzers` | 46 | pipeline, security headers, CSP, cookies, CORS, caching, redirects, error leaks, secrets, personal data, JWT, OAuth/OIDC, SAML, X.509, rate limits |
| `ops_analyzers_recon` | `analyzers` | 33 | JavaScript endpoints, source maps, DOM sinks, HTML forms, GraphQL, API shape, JSON diff, parameters, endpoint map, surface diff, fingerprints, takeover indicators, cloud assets, DNS mail records, discovery files, mobile manifests, Solidity lint, word lists, de-duplication |
| `ops_importers` | `importers` | 20 | OpenAPI, GraphQL SDL, HAR, Postman, other collections, Burp XML, recon tool output, program scope |
| `ops_reportkit` | `reportkit` | 20 | CVSS, taxonomy, report drafts, self-triage, export, tracker |
| `ops_reqlab` | `reqlab` | 24 | raw HTTP, curl, encoders, variables, sequencer, text diff |
| `ops_extra_analyzers` | `analyzers` | 18 | IaC review, CI workflows, dependency manifests, HTML intel, WebSocket inspection |
| `ops_extra_importers` | `importers`, `reportkit` | 13 | scanner reports, proto and gRPC, WSDL and WADL, evidence pack |
| `ops_extra_report` | `reportkit`, `reqlab` | 12 | program policy, assertions, collections |
| `ops_hunt_access` | `analyzers` | 12 | access-control matrix, identifier patterns, object property gaps |
| `ops_hunt_surface` | `analyzers` | 9 | reflection map, documented versus observed API |
| `ops_hunt_web3` | `analyzers` | 12 | EVM ABI surface, storage layout |
| `ops_hunt_report` | `reportkit` | 17 | hunt coverage ledger, proof-of-concept scaffold, work log |
| `ops_hunt_poc` | `reportkit`, `reqlab` | 6 | HTTP reproduction, Foundry scaffold and catalogue, impact + CVSS, full PoC package, report draft |
| `ops_hunt_vulns` | `analyzers` | 5 | request-smuggling framing, race/TOCTOU, SSRF surface, deserialization markers, auth-token hygiene |
| `ops_hunt_web` | `analyzers` | 5 | path traversal/LFI, XXE surface, CSRF defence, host-header trust, NoSQL-operator surface |
| `ops_hunt_upload` | `analyzers` | 3 | upload and download review |
| `ops_hunt_inject` | `analyzers` | 7 | open redirect, SSTI markers, command / LDAP / XPath injection surface, prototype pollution, subresource integrity |
| `ops_more_formats` | `importers`, `reportkit`, `reqlab` | 3 | mitmproxy flow import, remediation-retest plan, multipart/form-data builder |
| `ops_hunt_web2` | `analyzers` | 7 | clickjacking, HTTP methods, GraphQL security, cache poisoning, unicode spoofing, CSV injection, referrer leakage |
| `ops_more_formats2` | `importers`, `reportkit`, `reqlab` | 6 | Charles session import, disclosure timeline, cookie parse/build (Cookie and Set-Cookie) |
| `ops_hunt_inject2` | `analyzers` | 7 | JSONP, email-header injection, CRLF, security.txt, content-type, path confusion, client storage |
| `ops_more_formats3` | `importers`, `reportkit`, `reqlab` | 4 | GraphQL introspection import, finding de-duplication, JWT decode and claims |
| `ops_hunt_inject3` | `analyzers` | 8 | SQL injection, webhook auth, cache deception, user enumeration, cleartext transport, tabnabbing, autocomplete, password reset |
| `ops_more_formats4` | `reportkit`, `reqlab` | 3 | remediation guide, evidence hash digest and compare |
| `ops_hunt_inject4` | `analyzers` | 5 | OAuth flow, postMessage, debug endpoints, client-side redirect, form action |
| `ops_more_formats5` | `reportkit`, `reqlab` | 4 | scope check, query parse / build / diff |
| `ops_hunt_web5` | `analyzers` | 4 | client-side template injection, iframe embedding, service worker, permissions policy |
| `ops_more_formats6` | `importers`, `reportkit`, `reqlab` | 5 | nuclei import, CVSS explain, header parse / build / diff |
| `ops_hunt_inject5` | `analyzers` | 4 | OTP/2FA review, parameter pollution, HTML comments, log injection |
| `ops_more_formats7` | `reportkit`, `reqlab` | 3 | redaction check, timestamp parse / delta |
| `ops_hunt_web6` | `analyzers` | 3 | meta-refresh redirect, mixed content, verbose errors |
| `ops_more_formats8` | `importers`, `reportkit`, `reqlab` | 5 | ZAP import, CWE map, JSON pretty / flatten / get |
| `ops_hunt_web7` | `analyzers` | 2 | HSTS header, WebAuthn options |
| `ops_more_formats9` | `importers`, `reportkit`, `reqlab` | 3 | fetch-snippet import, exchange render, body extract |
| `ops_hunt_web8` | `analyzers` | 3 | cross-origin isolation, reporting endpoints, ETag tracking |
| `ops_more_formats10` | `reportkit`, `reqlab` | 3 | WSTG map, token entropy, UUID inspect |
| `ops_hunt_web9` | `analyzers` | 1 | web app manifest |
| `ops_more_formats11` | `importers`, `reportkit` | 4 | eml import, OIDC discovery import, VRT map, SARIF export |
| `ops_hunt_web10` | `analyzers` | 2 | directory listing, ASP.NET ViewState |
| `ops_more_formats12` | `importers`, `reqlab`, `reportkit` | 5 | access-log import, Semgrep import, gitleaks import, MIME parse, findings summary |
| `ops_hunt_web11` | `analyzers` | 1 | legacy browser plugins |
| `ops_more_formats13` | `importers`, `reqlab` | 5 | Trivy import, Nikto import, testssl import, WPScan import, IP inspect |
| `ops_more_formats14` | `importers`, `reqlab` | 4 | Snyk import, Dependency-Check import, IIS-log import, IDN inspect |
| `ops_more_formats15` | `importers` | 4 | Checkmarx import, Bandit import, Retire.js import, npm-audit import |
| `ops_more_formats16` | `importers` | 3 | OSV import, Grype import, pip-audit import |
| `ops_more_formats17` | `importers` | 3 | TruffleHog import, Checkov import, safety import |
| `ops_more_formats18` | `importers` | 3 | tfsec import, kube-bench import, Clair import |
| `ops_more_formats19` | `importers` | 3 | govulncheck import, cargo-audit import, SonarQube import |

An operation id starts with the module it wraps, for example `analyzers.jwt_inspect_decode`,
`importers.har_import`, `reportkit.cvss_score`, `reqlab.curl_parse`. Every operation ships an
example that runs as is (`raven toolkit describe <id>` prints it).

Rules every operation keeps:

- Parameters are data, never file paths. No operation reads or writes files, opens a socket or
  starts a process.
- Import operations only parse the document you supply. They return requests with credential
  headers and common secret fields masked (best effort), cap the number returned, and never
  send or store anything. `importers.scope_import_parse` returns a scope *proposal* as data; it
  does not change the workspace scope.
- Report operations return drafts and exports as text or data. Nothing is submitted or posted.
- Request-lab operations convert, decode and compare text. `reqlab.curl_*` never runs curl and
  `reqlab.variables_render_*` returns a rendered template without sending it.
- `analyzers.cors_plan_probes` and `analyzers.cache_analysis_path_variants` return a check list
  for you to run by hand through the Repeater; they send nothing themselves.
- `reportkit.program_policy_scope_proposal` returns a proposal marked `applied: false`. It does
  not read or change the workspace scope; compare every rule with the program page first.
- `reqlab.collection_plan` describes the requests in order for review and marks the result
  `sent: false`. `reqlab.collection_export` always masks stored secrets.
- `reqlab.assertions_*` evaluate a response you paste in; they never fetch one.
- `reportkit.evidence_pack_build` returns the archive as base64 text up to a size cap, otherwise
  the manifest and index only. `importers.proto_decode_*` mask credential-shaped values, best
  effort: a short secret in an unnamed field is not recognised.
- `analyzers.authz_matrix_*`, `analyzers.id_patterns_*`, `analyzers.mass_assignment_*`,
  `analyzers.reflection_map_*`, `analyzers.shadow_api_*` and `analyzers.upload_review_*` only
  line up captures you paste in. They build no requests, hold no payloads and generate no
  identifiers; every result is a review candidate with a note on what the measurement cannot
  show.
- `analyzers.evm_abi_*` and `analyzers.storage_layout_*` read ABI and storage-layout JSON you
  produced locally. They never talk to a chain and never build a transaction or calldata;
  `evm_abi_lookup` reads the 4-byte selector only.
- `reportkit.hunt_coverage_*` and `reportkit.worklog_*` take the current ledger or log as a
  parameter and return the updated one. Saving it is up to you. A time comes from `when` or
  from the context, never from a guess.
- `reportkit.poc_build_report` and `reportkit.poc_build_package` assemble a report draft or
  a PoC package from a finding you already verified by hand; the report draft carries a visible
  not-submitted banner and nothing is ever submitted. `reportkit.poc_foundry_scaffold` emits a
  Foundry test skeleton with the `vm.broadcast` family forbidden and no keys, addresses or RPC.
- `reportkit.poc_scaffold_*` return text for a human reader. Credentials become named
  placeholders, an out-of-scope host is left out when a scope is set, and the Foundry skeleton
  has TODO sections only and no broadcast calls. Redaction is best effort: read the text before
  you paste it into a report.

## Command line

```bash
raven toolkit groups
raven toolkit list
raven toolkit describe <operation-id>
raven toolkit run <operation-id> -p name=value -f body=response.txt --format json
python -m raven.toolkit list        # same commands without RAVEN's optional dependencies
```

For example:

```bash
python -m raven.toolkit run reportkit.cvss_score \
  -p vector=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H --format json
python -m raven.toolkit run analyzers.jwt_inspect_decode --stdin token < token.txt
python -m raven.toolkit run importers.har_summary -f text=session.har
```

- Input comes only from `-p NAME=VALUE`, `-f NAME=PATH` (a local file), `--stdin NAME` and
  `--json-params FILE`.
- `-w WORKSPACE` hands the workspace scope to operations as read-only context.
- `--format` is `pretty`, `json`, `signals` or `text`. `--output PATH` writes the result to a
  new file with owner-only permissions; `--force` allows replacing a file.
- `--fail-on low|medium|high` exits with code 3 when a signal at or above that severity is
  present, for use in scripts.
- Exit codes: 0 ok, 1 the operation returned an error, 2 usage error, 3 `--fail-on` matched.
- Control characters and bidirectional overrides are stripped from text output.

## Local API

Both routes sit behind the same checks as every other local API route: loopback only, the
per-session `X-RAVEN-Token`, and the Host check. The POST route also passes the Origin check.

| Route | Purpose |
|---|---|
| `GET /api/v7/toolkit/operations[?group=<group>]` | Describe the registered operations. |
| `POST /api/v7/toolkit/run` | Run one operation. Body: `{"operation": "<id>", "params": {...}}`. |

`POST /api/v7/toolkit/run` returns the registry envelope. Status codes: 200 ok, 404
`unknown_operation`, 413 `too_large`, 500 `operation_failed`, 400 for every other error. The
scope and the actor are taken from the server's active workspace, never from the request body.
Toolkit runs are offline, so Emergency Stop does not block them.

## Web UI

The sidebar has a **Toolkit** entry. The view lists operations by group, builds a form from an
operation's declared parameters, runs it through the local API and shows signals as a table or
any other result as a JSON tree, with copy and download.

## Agent tools

The built-in agent has two extra tools:

- `toolkit_list`: the catalogue of operations, with optional `group` and `contains` filters.
- `toolkit_run`: run one operation on data the agent already holds.

Both are local and read-only, so they are not approval tools. They cannot reach a target. Any
request to a target goes through `http_request`: in Manual you approve it, in Auto the guard of
[AUTOPILOT.md](AUTOPILOT.md) decides. Results are cut to the
agent's tool-result limit inside the envelope, so the text stays valid JSON.

## Tests

```bash
python -m pytest -q tests/analyzers tests/importers tests/reportkit tests/reqlab tests/toolkit
```
