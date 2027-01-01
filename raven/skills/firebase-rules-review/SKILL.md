---
name: firebase-rules-review
description: Load when a web or mobile app contains a Firebase configuration. Covers security rules of Firestore, Realtime Database and Storage, open registration, callable functions and custom claims.
pack: stack
mode: guided
when: tech:firebase, path:*/__/firebase/init.js*, path:*/__/auth/*
cwe: CWE-862, CWE-863, CWE-284
checks: exposure.files, storage.public
tools: jsrecon, mobile
ops: analyzers.cloud_assets_find, analyzers.cloud_assets_classify_response, analyzers.jwt_inspect_decode
---
# Firebase Rules Review

## Purpose
Firebase clients read and write the database directly; rules decide. Three products have three separate rule files, and a project often protects one and forgets another. Find which one answers strangers or any registered user.

## Boundaries
- The services live on Google hosts. Work only on a project that demonstrably belongs to the target and that the program accepts.
- Reads: one document or `shallow=true` keys. Writes: a document under your own user id, or none at all.
- Creating an identity through the API is an account creation. The operator does it, with an address of their own.

## Workflow
1. Get `projectId`, `storageBucket`, `databaseURL`, `apiKey`, `appId` from the bundle, `/__/firebase/init.json` on Firebase Hosting, or the APK's `google_app_id` resources. The API key identifies the project and is meant to be public.
2. Extract collection names from code: `collection(db,"...")`, `doc(`, `ref(db,"...")`, `.child("`. Rules are per path; random names tell nothing.
3. Ask each product without a token. `storage.public` does this for the addresses it finds in a scanned page if the Google host is in scope; it never guesses a collection name, so add those of step 2 yourself.

| Product | Smallest read |
|---|---|
| Realtime Database | `https://<db host>/<path>.json?shallow=true`; the root only if no path is known |
| Firestore | `https://firestore.googleapis.com/v1/projects/<id>/databases/(default)/documents/<collection>?pageSize=1` |
| Storage | `https://firebasestorage.googleapis.com/v0/b/<bucket>/o?maxResults=1` |

   `Permission denied` or `PERMISSION_DENIED` (403) is a rule at work. An empty Firestore answer `{}` means allowed but no documents. `The Cloud Firestore API is not enabled` closes that branch.
4. Repeat with the operator's own ID token: `auth=` for the Realtime Database, `Authorization: Bearer` for Firestore, `Authorization: Firebase` for Storage. Many rules say only `request.auth != null`. If anyone can register, by e-mail or anonymously, that means public. Check whether the product offers sign-up at all; an API that still accepts it is part of the finding.
5. With account A, get a document of account B by its id. `get` and `list` are separate permissions: a refused list with an allowed get is an IDOR wherever ids are known from links.
6. Writes on your own profile document: add `role`, `plan` or `credits`. Rules that compare the owner but not the changed keys (`affectedKeys`) accept it. Read back, then restore.
7. Callable functions: `POST https://<region>-<project>.cloudfunctions.net/<name>`, body `{"data":{}}`. `UNAUTHENTICATED` shows a check; `INVALID_ARGUMENT` before authentication shows none. Second-generation functions use `*.run.app` addresses from the bundle.
8. Decode the ID token. Custom claims such as `admin` or `tenant` are trustworthy. An e-mail claim used for access needs `email_verified` too, as password sign-up does not verify addresses.
9. App Check refusals (`App Check token`) are an extra hurdle. Stop at it and say that rules behind it were not tested.

## Evidence to keep
- Project id with the line that ties it to the target, the request, and one document with values masked.
- Three columns for each path: anonymous, account A, account B.

## When to stop
One open path per product proves the rule file wrong. State likely siblings by name. Stop immediately when documents show health, payment or message content.

## Common mistakes
- Submitting the API key as a leaked credential.
- Testing the Realtime Database and calling Firestore safe.
- Dumping the root with a plain `.json`: that downloads the entire database.
