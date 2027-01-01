---
name: gcp-storage-and-firebase-projects
description: Load when storage.googleapis.com, firebaseapp.com, appspot.com, run.app or a Google API key appears. Maps one project id to its buckets, services and key limits; the database rules themselves are in firebase-rules-review.
pack: cloud-supply
mode: guided
when: tech:google*cloud*storage, tech:firebase, header:x-goog-storage-class, param:x-goog-signature
cwe: CWE-732, CWE-284, CWE-668
checks: exposure.files, storage.public
tools: jsrecon
ops: analyzers.cloud_assets_find, analyzers.cloud_assets_classify_response
---
# Google Cloud Storage and Project Mapping

## Purpose
One project id links many public addresses. Starting from a Firebase config block or a bucket name, list what the project publishes, then test each storage grant precisely instead of guessing from a 403.

## Boundaries
- Only names derived from the application's own configuration. Do not spray likely bucket names: other customers own them.
- Ask for a single result per request (`maxResults=1`, `max-keys=1`), and read no object that is not obviously a public asset.
- Anonymous sign-in and account creation write to the project's user list. Get the operator's word before doing it even once.

## Workflow
1. Run the `jsrecon` tool, or `analyzers.cloud_assets_find` on saved scripts. From `firebaseConfig` take `projectId`, `storageBucket`, `databaseURL`, `authDomain`, `appId`, `apiKey`.
2. Derive the project's usual names: `<project>.appspot.com`, `staging.<project>.appspot.com`, `<project>.firebasestorage.app`, `<project>.web.app`. Anything else must be seen somewhere before you test it.
3. Ask the JSON API what an anonymous caller may do; this is read-only and more exact than trial and error:
   `GET https://storage.googleapis.com/storage/v1/b/BUCKET/iam/testPermissions?permissions=storage.objects.list&permissions=storage.objects.get&permissions=storage.objects.create&permissions=storage.objects.delete&permissions=storage.buckets.getIamPolicy&permissions=storage.buckets.setIamPolicy`
   The answer lists only the permissions you hold.
4. Confirm listing once with `/storage/v1/b/BUCKET/o?maxResults=1` and label the reply with `analyzers.cloud_assets_classify_response`.
5. A Firebase bucket has a second door with its own rules: `https://firebasestorage.googleapis.com/v0/b/BUCKET/o?maxResults=1`. IAM and security rules are independent, so test both. Object URLs there carry a `token` parameter that never expires by itself.
6. With the Google hosts in scope, `active_scan(urls, checks=["storage.public", "exposure.files"])` on the page with the config asks for one object name per bucket, the shallow root of a Realtime Database, and one document of a Firestore collection whose address is in the page. Go on with `firebase-rules-review`.
7. Google API key: public by design in web clients. Note which restrictions it has (referrer, API list) from ordinary error texts. Without an API restriction it works for every key-accepting API enabled in the project, which may include paid ones (Gemini refuses unrestricted keys since June 2026); describe that and leave billing alone.
8. Cloud Run and Functions: a 403 page "Your client does not have permission to get URL" is Google's IAM in front of the service, not the application. A 200 means `allUsers` may invoke it, and the code has to do its own checks.

## Reading the answers
| Sign | Meaning |
|---|---|
| `allUsers` | anyone without sign-in |
| `allAuthenticatedUsers` | anyone with any Google account, often mistaken for "our staff" |
| `storage.buckets.setIamPolicy` in step 3 | full control; report it without using it |
| 401 `Anonymous caller does not have storage.objects.list access` | listing closed; single objects may still be public |

## Evidence to keep
The permissions reply, one object name, and the script line that connects the project id to the program.

## When to stop
- Permission to create or delete is shown by step 3 alone; no upload is needed.
- If a listing starts with exports or user uploads, one masked name is enough.

## Common mistakes
- Submitting the Firebase `apiKey` as a leaked credential.
- Assuming a closed bucket because the XML endpoint said 403, without asking the Firebase door.
- Ignoring `allAuthenticatedUsers` because the anonymous request failed.
