# raven-active benchmark, 2027-01-01 19:00 UTC

raven dfb01b773a with 1 changed files, Intel(R) Xeon(R) Processor @ 2.10GHz, 4 cores, Linux 6.18.44-fc-v5796, Python 3.13.18, 8 jobs, seed 2027
compared with raven 23c025fb55, 2027-01-01 18:23 UTC. Numbers: old → new.

| Lab, mode | planted | found | wrong class | only a signal | missed | false positives | requests | raven time, s |
|---|---|---|---|---|---|---|---|---|
| lab1, crawl | 90 | 67 → 79 | 0 → 0 | 0 → 0 | 23 → 11 | 0 → 0 | 16516 → 19099 | 187.5 → 646.2 |
| lab1, default | 109 | 71 → 79 | 0 → 0 | 0 → 0 | 38 → 30 | 0 → 0 | 32603 → 34538 | 893.1 → 772.4 |
| lab1, full | 109 | 94 → 103 | 0 → 0 | 0 → 0 | 15 → 6 | 0 → 0 | 43521 → 45821 | 1358.6 → 1702.8 |
| lab2, auto | 26 | 5 → 10 | 0 → 0 | 1 → 0 | 20 → 16 | 0 → 0 | 2812 → 4272 | 143.9 → 218.3 |
| lab2, auto-har | 26 | 8 → 12 | 0 → 0 | 1 → 0 | 17 → 14 | 0 → 0 | 4006 → 5333 | 204.6 → 271.0 |
| lab2, default | 26 | 1 → 1 | 0 → 0 | 1 → 1 | 24 → 24 | 0 → 0 | 843 → 1628 | 11.5 → 28.9 |
| lab2, full | 26 | 2 → 4 | 0 → 0 | 3 → 3 | 21 → 19 | 0 → 0 | 5085 → 5764 | 36.3 → 77.0 |
| lab2, tools | 26 | 14 → 17 | 0 → 0 | 0 → 0 | 12 → 9 | 0 → 0 | 682 → 755 | 25.3 → 36.9 |
| lab3, auto | 55 | 17 → 22 | 0 → 0 | 2 → 3 | 36 → 30 | 0 → 0 | 5315 → 7628 | 272.2 → 393.5 |
| lab3, auto-har | 55 | 24 → 24 | 0 → 0 | 3 → 2 | 28 → 29 | 0 → 0 | 8564 → 8622 | 435.3 → 451.5 |
| lab3, default | 55 | 16 → 17 | 0 → 0 | 3 → 5 | 36 → 33 | 0 → 0 | 2933 → 4254 | 33.9 → 61.2 |
| lab3, full | 55 | 19 → 26 | 0 → 0 | 1 → 6 | 35 → 23 | 0 → 0 | 13969 → 16634 | 659.6 → 306.1 |
| lab3, tools | 55 | 16 → 16 | 1 → 1 | 0 → 0 | 38 → 38 | 0 → 0 | 933 → 958 | 33.8 → 38.3 |

## lab2, each weakness

| App | Weakness | default | full | auto | auto-har | tools |
|---|---|---|---|---|---|---|
| graphql | order-idor | - | - | - | - | yes |
| graphql | customers-open | - | signal | - | - | yes |
| graphql | login-aliases | - | - | - | - | - |
| graphql | suggestions | - | - | - | - | yes |
| saas | project-idor | - | - | - → **yes** | yes | - → **yes** |
| saas | invoice-nested-idor | - | - | - | - → **yes** | - → **yes** |
| saas | invoice-export | - | - | yes | yes | yes |
| saas | admin-users | - | - | yes | yes | yes |
| saas | file-idor | - | - | yes | yes | yes |
| saas | report-body-idor | - | - | - | - | yes |
| saas | billing-header-idor | - | - | - → **yes** | - → **yes** | yes |
| saas | project-write-idor | - | - | - | - | yes |
| shop | review-stored-xss | - | - | - | - | yes |
| shop | coupon-race | - | - | - | - | yes |
| shop | order-idor | - | - | yes | yes | yes |
| shop | share-host | yes | yes | yes | yes | - |
| shop | profile-role | - | - → **yes** | - | - | - |
| shop | account-role | - | - → **yes** | - | - | - |
| shop | cart-price | - | - | - | - | - |
| shop | reset-token | - | signal | - | - | - |
| shop | reset-mail-host | - | - | - | - | - |
| spa | old-user-api | - | yes | - → **yes** | yes | yes |
| spa | debug-vars | signal | signal | signal → **yes** | signal → **yes** | - |
| spa | orders-debug | - | - | - → **yes** | yes | yes |
| spa | orders-user-id | - | - | - | - → **yes** | - → **yes** |
| spa | map-token | - | - | - | - | - |

## lab3, each weakness

| App | Weakness | default | full | auto | auto-har | tools |
|---|---|---|---|---|---|---|
| giving | donation-idor | - | - | - | - | yes |
| giving | supporters-open | - | signal | - | - | yes |
| giving | introspection | - | - | - | - | yes |
| giving | campaigns-gql-sqli | - | - | - | - | - |
| giving | pin-aliases | - | - | - | - | - |
| giving | voucher-race | - | - | - | - | yes |
| giving | negative-transfer | - | - | - | - | - |
| giving | order-price | - | - | - | - | - |
| giving | session-cors | yes | yes | yes | - | - |
| giving | press-cache | yes | yes | yes | yes | - |
| giving | oauth-prefix | - | yes | - | yes | - |
| giving | me-jsonp | - | - | - | - | - |
| giving | image-upload | - | - | - | - | yes |
| giving | preview-ssrf | yes | yes | yes | yes | - |
| giving | statements-param-idor | - | - | - | yes | yes |
| giving | badges-blind-sqli | - | yes | - | - | - |
| lessons | media-alg-none | yes | - → **yes** | yes | yes → **-** | - |
| lessons | lesson-idor | - | - | - → **yes** | yes | yes |
| lessons | instrument-write-idor | - | - | - | - | yes |
| lessons | studio-header-idor | - | - | - | - → **yes** | yes |
| lessons | student-nested-idor | - | - | - | - | - |
| lessons | me-mass-assignment | - | - → **yes** | - | - | - |
| lessons | lessons-nosqli | - | - → **yes** | - | - | - |
| lessons | students-export | - | - | - → **yes** | yes | yes |
| lessons | old-teacher-api | - → **signal** | - → **yes** | - → **signal** | yes | yes |
| lessons | teachers-too-much | - → **signal** | - → **signal** | - → **signal** | signal | yes |
| lessons | bundle-secret | signal | - → **signal** | yes | yes | yes |
| lessons | sourcemap-secret | - | - | - | - | - |
| lessons | welcome-dom-xss | yes | - → **yes** | yes | yes | - |
| lessons | widget-postmessage | yes | - → **yes** | yes | yes | - |
| lessons | otp-no-limit | - | - | - | - | - |
| lessons | courses-debug | - | - | - → **yes** | yes | yes |
| lessons | forgot-token | - | - → **signal** | - | - | - |
| lessons | internal-env | signal | - → **signal** | signal → **yes** | signal → **yes** | - |
| lessons | audit-bypass | - → **yes** | - → **yes** | - → **yes** | yes | - |
| parcels | depots-sqli | yes | yes | yes | yes | - |
| parcels | parcels-order-sqli | - | yes | - | yes | - |
| parcels | rates-sqli | - | yes | - | - | - |
| parcels | track-xss | yes | yes | yes | yes | - |
| parcels | map-xss | yes | yes | yes | yes | - |
| parcels | note-stored-xss | - | - | - | - | yes |
| parcels | labels-lfi | yes | yes | yes | yes | - |
| parcels | go-redirect | yes | yes | yes | yes | - |
| parcels | webhook-ssrf | - | yes | - | - | - |
| parcels | barcode-cmdi | yes | yes | yes | yes → **-** | - |
| parcels | language-crlf | yes | yes | yes | yes | - |
| parcels | parcel-idor | - | - | - | - | - |
| parcels | email-csrf | - | - | - | - | - |
| parcels | share-host | yes | yes | yes | - | - |
| parcels | export-trace | signal | - → **signal** | signal | signal | - |
| parcels | git-config | yes | yes | yes | yes | - |
| parcels | password-enum | - | - | - | - | wrong |
| parcels | staff-manifest | - | - | - | yes | yes |
| parcels | receipt-ssti | yes | yes | yes | yes | - |
| parcels | manifest-xxe | - | yes | - | - | - |

## lab1, not found

- cache/cache_deception: default missed
- cache/cache_unkeyed_header: default missed
- cache/cache_unkeyed_param: default missed
- cmdi/cmdi_blind_oob: default missed
- cmdi/cmdi_blind_time: default missed
- cmdi/cmdi_json: default missed
- cmdi/cmdi_single_quoted: default missed
- host/host_reset_link: crawl missed, default missed
- lfi/lfi_suffix_strict: crawl missed, default missed, full missed
- nosqli/nosql_error: default missed
- nosqli/nosql_form_login: crawl missed, default missed
- nosqli/nosql_json_login: crawl missed, default missed
- redirect/redir_path: crawl missed
- sqli/sqli_insert: default missed
- sqli/sqli_insert_nosleep: crawl missed, default missed, full missed
- sqli/sqli_json_body: default missed
- sqli/sqli_login: default missed
- sqli/sqli_login_nosleep: crawl missed, default missed, full missed
- sqli/sqli_second_order: crawl missed, default missed, full missed
- sqli/sqli_time_only: default missed
- ssrf/ssrf_blind: default missed
- ssrf/ssrf_referer: default missed
- ssrf/ssrf_semi_blind_json: default missed
- ssti/eval_numeric_context: crawl missed, default missed, full missed
- ssti/ssti_dollar: default missed
- xss/xss_filter_strip_tags_once: crawl missed, default missed, full missed
- xss/xss_path: crawl missed
- xss/xss_post_form: default missed
- xxe/xxe_blind: default missed
- xxe/xxe_file: default missed
- xxe/xxe_internal_only: default missed
- xxe/xxe_json_endpoint: default missed

## Lost since 23c025fb55

- lab1/nosqli/nosql_form_login (crawl)
- lab3/lessons/media-alg-none (auto-har)
- lab3/parcels/barcode-cmdi (auto-har)

## Gained since 23c025fb55

- lab1/cmdi/cmdi_json (crawl)
- lab1/host/host_canonical (crawl)
- lab1/host/host_canonical (default)
- lab1/host/host_canonical (full)
- lab1/host/host_reset_link (full)
- lab1/lfi/lfi_alias (crawl)
- lab1/lfi/lfi_alias (default)
- lab1/lfi/lfi_alias (full)
- lab1/lfi/lfi_path_segment (crawl)
- lab1/lfi/lfi_windows (crawl)
- lab1/lfi/lfi_windows (default)
- lab1/lfi/lfi_windows (full)
- lab1/nosqli/nosql_error (crawl)
- lab1/redirect/redir_path (default)
- lab1/redirect/redir_path (full)
- lab1/sqli/sqli_base64_cursor (crawl)
- lab1/sqli/sqli_base64_cursor (default)
- lab1/sqli/sqli_base64_cursor (full)
- lab1/sqli/sqli_json_body (crawl)
- lab1/sqli/sqli_path_segment (crawl)
- lab1/ssrf/ssrf_prefix_check (crawl)
- lab1/ssrf/ssrf_prefix_check (default)
- lab1/ssrf/ssrf_prefix_check (full)
- lab1/ssrf/ssrf_semi_blind_json (crawl)
- lab1/xss/xss_param_name (crawl)
- lab1/xss/xss_param_name (default)
- lab1/xss/xss_param_name (full)
- lab1/xss/xss_path (default)
- lab1/xss/xss_path (full)
- lab1/xxe/xxe_json_endpoint (crawl)
- lab2/saas/billing-header-idor (auto)
- lab2/saas/billing-header-idor (auto-har)
- lab2/saas/invoice-nested-idor (auto-har)
- lab2/saas/invoice-nested-idor (tools)
- lab2/saas/project-idor (auto)
- lab2/saas/project-idor (tools)
- lab2/shop/account-role (full)
- lab2/shop/profile-role (full)
- lab2/spa/debug-vars (auto)
- lab2/spa/debug-vars (auto-har)
- lab2/spa/old-user-api (auto)
- lab2/spa/orders-debug (auto)
- lab2/spa/orders-user-id (auto-har)
- lab2/spa/orders-user-id (tools)
- lab3/lessons/audit-bypass (auto)
- lab3/lessons/audit-bypass (default)
- lab3/lessons/audit-bypass (full)
- lab3/lessons/courses-debug (auto)
- lab3/lessons/internal-env (auto)
- lab3/lessons/internal-env (auto-har)
- lab3/lessons/lesson-idor (auto)
- lab3/lessons/lessons-nosqli (full)
- lab3/lessons/me-mass-assignment (full)
- lab3/lessons/media-alg-none (full)
- lab3/lessons/old-teacher-api (full)
- lab3/lessons/students-export (auto)
- lab3/lessons/studio-header-idor (auto-har)
- lab3/lessons/welcome-dom-xss (full)
- lab3/lessons/widget-postmessage (full)

## False positives

- none
