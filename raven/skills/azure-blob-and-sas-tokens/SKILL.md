---
name: azure-blob-and-sas-tokens
description: Load when blob.core.windows.net addresses or URLs with sig, se and sp parameters appear. Reads what a shared access signature really allows, tests anonymous container access and finds tokens that outlive their purpose.
pack: cloud-supply
mode: guided
when: tech:azure*blob*storage, header:x-ms-blob-type, header:x-ms-version+has:download, param:sig+param:se, param:sig+param:sp
cwe: CWE-732, CWE-613, CWE-668
checks: storage.public
ops: analyzers.cloud_assets_find, analyzers.cloud_assets_classify_response
---
# Azure Blob and SAS Tokens

## Purpose
A shared access signature is a signed permission slip that anyone can read. Decode it before sending anything: most findings here are a slip for a whole container, with write rights, valid for years, given to every visitor.

## Boundaries
- Use only tokens that the application issued to your own session. A token found in a public repository or an archived page is somebody's credential: read its parameters, report it, do not send it.
- A `w`, `c` or `d` right is proven by its letter in `sp`. Uploading needs an explicit yes, deleting is out of the question.
- Storage accounts share one global name space. Confirm the account belongs to the target through a page or DNS record.

## Workflow
1. Search saved traffic and scripts with `analyzers.cloud_assets_find`. It reports the account, the container, the signature scheme and the permission letters, and masks `sig`.
2. Decode the token with the table below and write one sentence: "anyone with this link can list and overwrite everything in container X until 2031".
3. Compare tokens from two of your accounts. Same `sig` for both means one shared token; a token whose path names your user id but whose `sr` is `c` opens the folders of all users.
4. Check the issuing endpoint: can you ask for another container, another blob name, a longer expiry or more rights? That is ordinary object-level authorization, `idor-file-downloads-and-exports` continues from there.
5. Anonymous access: `GET https://ACCOUNT.blob.core.windows.net/CONTAINER?restype=container&comp=list&maxresults=1` without any token. Classify the reply offline. If the blob host is in scope, `storage.public` sends this listing for every container linked from a scanned page.
6. Ask for a known blob without its query string. If it still loads, the container is public and the token is decoration.
7. With a listing right, versions and snapshots may be visible through `include=versions` or `include=snapshots` (a recent `x-ms-version` header is needed). Ask for one result only.

## Reading the token
| Field | Look for |
|---|---|
| `sr` | `b` one blob, `c` whole container, `d` directory |
| `ss` + `srt` | account SAS: reaches services (`b` `f` `q` `t`) and not only this container |
| `sp` | `r` read, `l` list, `w` write, `c` create, `a` add, `d` delete |
| `se` / `st` | expiry and start; more than a few hours for a download link is long |
| `si` | tied to a stored policy, so it can be withdrawn; absent means rotating the account key |
| `skoid`, `sktid` | user-delegation SAS, seven days at most |
| `sip`, `spr` | address and protocol limits, usually missing |

Error texts: `PublicAccessNotPermitted` is the account-wide switch, `ResourceNotFound` covers both a private and a missing container, `AuthenticationFailed` gives the reason in its detail.

## Evidence to keep
The URL with `sig` masked, its decoded meaning, where the application handed it out, and one harmless request that shows the wider reach, such as a list call with a single result.

## When to stop
One blob name outside your own data proves over-scope. If a container of database backups (`.bacpac`, `.vhd`) appears, tell the operator at once and do not fetch any.

## Common mistakes
- Reporting expired tokens, or public marketing containers.
- Giving `comp=list` a 404 and concluding the container does not exist.
- Overlooking `$web`: a static website container may hold files that no page links to.
