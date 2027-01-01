---
name: sharepoint-and-m365-sites
description: Load when a host runs SharePoint Server or a program includes its Microsoft 365 tenant, to test anonymous lists, search, sharing links and the patch level of on-premises farms.
pack: stack
mode: guided
when: tech:microsoft-sharepoint, path:*/_layouts/15/*, path:*/_api/web*
cwe: CWE-862, CWE-200, CWE-502
tools: fingerprint
---
# SharePoint and Microsoft 365 Sites

## Purpose
Two different jobs share this name. On-premises SharePoint is a server the organisation patches and publishes itself; SharePoint Online is run by Microsoft, and only its sharing settings belong to the customer. Decide which one you have, then test what its owner can fix.

## Boundaries
- Microsoft's service itself belongs to Microsoft's own programs. A tenant's wrong sharing link belongs to the organisation.
- On-premises deserialization flaws were exploited widely in 2025 and lead to theft of machine keys. Do not send those requests; build numbers are your proof.
- Guest invitations put your address in their directory. Only the operator may accept one.

## Workflow
1. `MicrosoftSharePointTeamServices: 16.0.0.<build>` on a host outside `*.sharepoint.com` means Server 2016, 2019 or Subscription Edition. `SPRequestGuid` and `X-SharePointHealthScore` confirm SharePoint. The same header on `*.sharepoint.com` is Online and says nothing useful about patches.
2. On-premises: compare the build with Microsoft's update list through `search_trusted`/`read_trusted`. The ToolShell pair (CVE-2025-53770 and CVE-2025-53771) concerns Server 2016, 2019 and Subscription Edition only. Note whether `/_layouts/15/ToolPane.aspx` is reachable from outside at all, with one plain GET.
3. Anonymous data with `Accept: application/json;odata=nometadata`:
   - `/_api/web?$select=Title,Url`
   - `/_api/web/lists?$select=Title,ItemCount,Hidden`
   - `/_api/web/lists/getbytitle('<name>')/items?$top=1`
   - `/_api/search/query?querytext='*'&rowlimit=1`
4. Sites below the root have their own permissions. Repeat the first call with `/sites/<name>/_api/web` for names found in links, `sitemap.xml` or search engines.
5. Classic pages: `/_layouts/15/viewlsts.aspx`, `/_layouts/15/people.aspx`, `/Lists/<name>/AllItems.aspx`, `/Forms/AllItems.aspx`. A publishing site with "limited-access user permission lockdown" blocks them but may forget the REST route, and the other way round.
6. Sharing links found in public content: shape `/:x:/s/<site>/<token>`; the letter is the file type (`w`, `x`, `p`, `b`, `f` for a folder). Open only links published in a place that is itself in scope, and report the file's title and sensitivity instead of downloading the folder.
7. Custom web parts and add-ins: their own `.asmx`, `.ashx` and `/_vti_bin/<vendor>/` services are the best place for new bugs on a patched farm.

## Reading the answers
| Answer | Meaning |
|---|---|
| 401 with `NTLM`/`Negotiate` | sign-in needed; the challenge may reveal an internal domain name, low value |
| 403 `System.UnauthorizedAccessException` | anonymous is on for the site, not for this object |
| 200 with lists such as "Workflow Tasks" and item counts | list metadata is public: check whether rows follow |
| Search returns a document that the site denies | index trimming problem, strong |

## Evidence to keep
- Build, edition, the update that fixes the issue, and the date seen.
- List title and one row with personal fields masked.

## When to stop
When one non-public row or document title is shown, or when the only thing left is a known flaw that needs a payload.

## Common mistakes
- Reporting ToolShell against SharePoint Online.
- Calling the public "Style Library" or "Site Pages" a leak.
