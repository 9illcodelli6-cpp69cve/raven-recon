---
name: mass-assignment-binding
description: Load when a framework copies request fields straight into a model on sign-up, profile, order or settings forms. Covers finding candidate names, per-framework naming, a neutral probe and one reversible change on your own record.
pack: injection
mode: guided
when: has:form+has:session, has:json+has:login, tech:*rails*, tech:*laravel*, tech:*spring*+has:form, path:*/register*
cwe: CWE-915
checks: massassign.reflected
ops: analyzers.mass_assignment_review, analyzers.mass_assignment_fields
---
# Mass Assignment in Framework Binding

## Purpose
Binders fill every attribute whose name they recognise. The form shows three fields, the model has thirty. This playbook is about the binding layer: what names a framework understands, how to learn them, and how to prove one without giving yourself more than you can hand back. Object-level read and write rules in APIs belong to `object-property-authorization`.

## Boundaries
- Own account or own test object, and the earlier value written down first.
- Prefer a field with a visible but trivial effect. Do not make yourself administrator if `created_at` already proves the point.
- Balances, payout targets, ownership by another tenant and verification of identity documents are not to be set, even on your own record, without the program's agreement.
- `massassign.reflected` writes, and needs the state-changing class. It really changes a field of your record for a moment, so point it at a test account you can lose.

## Workflow
1. Harvest names from: GET answers of the same object, admin bundles, GraphQL types, validation messages, OpenAPI read-only fields, public source. `toolkit_run("analyzers.mass_assignment_review", ...)` compares fields returned with fields accepted.
2. Operator run on a captured update: `raven-active scan --import profile.curl --scope HOST --check massassign.reflected --allow state-changing`. JSON and URL-encoded forms work. It adds a random unknown property; then it changes up to two fields that the object shows and the form does not offer, and writes the old value back. `role` gets its own value with a random ending, a flag the same value written as a number. It never sends a more privileged value, another owner, money or a new status text. Look for `NOT RESTORED` in the finding first: then put the value back by hand.
3. Interpret: an unknown property that is *stored* means the schema is open (typical for document stores). A named field that changed and came back is the stronger proof. Whether `admin` would be accepted is not tested, and a clean result covers only the fields the object shows, so step 4 is needed.
4. Single change by hand, in the order of harmlessness: a timestamp or `locale` missing from the form, then a flag such as `newsletter_forced`, and only with consent `plan`, `role` or `email_verified`. Read the object back with a *separate* GET.
5. Test creation as well as update. Registration is frequently bound by another class with fewer restrictions.

## Names by framework
| Framework | Request shape | Where the gap comes from |
|---|---|---|
| Rails | `user[role]=x`, `user[address_attributes][id]=1` | `permit!`, or nested attributes permitted with `id` |
| Laravel | flat names, `_method=PUT` | `$guarded = []`, `forceFill`, `$request->all()` |
| Spring MVC | dotted paths `owner.role`, `items[0].price` | entity used as `@ModelAttribute` without a DTO |
| ASP.NET Core | `Role`, case-insensitive | entity bound directly, no `[Bind]` or view model |
| Django | form field names | `fields = "__all__"` in a ModelForm or serializer |
| Mongoose | nested JSON | `new Model(req.body)`, `findByIdAndUpdate(id, req.body)` |

## Evidence to keep
- GET before, write, GET after, and the restoring write, all with time stamps.
- Consequence visible in the product: a menu that appears, a limit that rises.

## When to stop
One unexposed field changed and restored. Describe the remaining candidates from step 1 as "bound by the same code" only if the source confirms it; otherwise call them likely.

## Common mistakes
- Believing the write response. Many handlers echo the input without saving it.
- Sending thirty guesses at a time: one invalid type rejects all of them and hides the hit.
- Ignoring casing (`isAdmin`, `is_admin`, `IsAdmin`), or form encoding next to JSON on the same route.
- Reporting fields you can set that have no effect on rights, money or other users.
