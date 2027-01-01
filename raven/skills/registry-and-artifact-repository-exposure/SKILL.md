---
name: registry-and-artifact-repository-exposure
description: Load when a Docker registry, Harbor, Nexus, Artifactory or Verdaccio instance is in scope. Finds what anonymous visitors can list and pull, without trying logins or uploading.
pack: cloud-supply
mode: auto
when: tech:jfrog*, tech:sonatype*, tech:harbor*, tech:verdaccio*, header:docker-distribution-api-version, header:x-jfrog-version, path:/artifactory/*, path:/v2/*
cwe: CWE-306, CWE-732
checks: exposure.files
tools: fingerprint
ops: importers.trivy_import
---
# Exposed Registries and Artifact Repositories

## Purpose
Repositories hold a company's compiled products and, in images, its configuration. Many run with an "anonymous read" switch that was meant for the internal network. Establish what that switch opens to the internet.

## Boundaries
- No default passwords, no guessing, no token found elsewhere. The anonymous token that a registry hands to everybody is fine.
- Pull permission is proven by a manifest of a few kilobytes. Downloading layers or packages in bulk copies the company's product.
- Push rights are tempting and dangerous: a stray upload can be deployed. Opening even an empty upload session is a write, so describe the indication and leave the trial to the operator and the program.

## Workflow
1. `active_scan(urls, checks=["exposure.files"])` on the host root. It reads `/v2/_catalog` and recognises an open catalogue.
2. Use the table for the product at hand, one GET each through `http_request`.
3. Registry with 401: read `WWW-Authenticate: Bearer realm="...",service="...",scope="..."`. Ask the realm for a token without credentials: `REALM?service=SERVICE&scope=repository:NAME:pull`. Decode the JWT's `access` list. An empty list means no; `["pull"]` on a private-looking name means yes, and `push` in the answer is a critical sign that needs no further proof.
4. Judge the content by name only: internal project names, `-prod`, `-config`, `-migrations`, release candidates of unreleased products. Public mirrors of open-source images are not a finding.
5. Take one image that is clearly the company's. Get `/v2/NAME/tags/list`, then one manifest, and read the small config blob it names only if the operator agrees. It often shows environment variables.
6. Write access through the back door: a proxying repository that merges public and internal packages is a resolver question, continue with `dependency-confusion-proof`.
7. Compare the shown version with the vendor's advisories through `search_trusted`; confirm by version alone and mark it so.

## Anonymous questions per product
| Product | Request | Open if |
|---|---|---|
| Distribution registry | `/v2/_catalog?n=1`, `/v2/` | 200 and `repositories`, or `{}` on `/v2/` |
| Harbor | `/api/v2.0/systeminfo`, `/api/v2.0/projects?page_size=1` | projects with `public` `true` that should not be |
| Nexus | `/service/rest/v1/repositories`, `/service/rest/v1/components?repository=NAME` | repository list, then component names |
| Artifactory | `/artifactory/api/system/ping`, `/artifactory/api/repositories`, `/artifactory/REPO/` | list or browsable tree |
| Verdaccio | `/-/verdaccio/data/packages`, package page | private scopes in the list |

`/artifactory/api/system/ping` answering `OK` is a health check and nothing more. Some products hide disabled features behind a 200 page of their web interface, so look for JSON.

## Evidence to keep
Version banner, the unauthenticated request, one repository name with one tag and its digest, and the reason you believe it is internal. If a config blob was read: variable names with values masked.

## When to stop
One internal artifact that an anonymous visitor can fetch. Stop earlier if the names show that customers' builds are stored there, and report it.

## Common mistakes
- Filing a public project of an open-source company as a leak.
- Leaving out the token step and concluding from the first 401 that all is closed.
- Sending a catalogue of thousands of names as evidence: one page with one entry carries the same weight.
