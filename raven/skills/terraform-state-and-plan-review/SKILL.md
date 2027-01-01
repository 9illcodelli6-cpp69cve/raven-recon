---
name: terraform-state-and-plan-review
description: Load when you hold Terraform or OpenTofu files, above all a terraform.tfstate, a saved plan or plan output in a pull request or CI log. Shows where secrets sit in clear text and when a plan run executes foreign code.
pack: cloud-supply
mode: offline
when: file:terraform, path:*tfstate*, path:*.tfvars
cwe: CWE-312, CWE-532, CWE-94
ops: analyzers.iac_review_file, analyzers.secrets, importers.tfsec_import, importers.checkov_import
---
# Terraform State and Plans

## Purpose
Configuration files show intentions; the state shows results, including passwords that Terraform generated itself. A published state file is therefore a credential leak by nature, and a plan run on an untrusted branch is code execution.

## Boundaries
- Read the file you already have. Do not use a backend key from it to fetch the next state, and do not run `terraform init` in a foreign directory: providers and modules are executable downloads.
- Report the presence and type of secrets. Extract one field path, mask the value, leave the rest unopened.
- Resource identifiers in a state do not extend the scope by themselves.

## Workflow
1. Identify the file. State is JSON with `"version": 4`, `terraform_version`, `serial`, `lineage`, `outputs`, `resources`. A saved plan is a ZIP archive holding `tfplan`, `tfstate` and the configuration. `.terraform/terraform.tfstate` is small and describes the backend, at times with its access key.
2. List resource types and counts with `run_command`, for example a short `python3 -I` script over `resources[].type`, before looking at any value.
3. Check the fields that hold secrets by design:
   - `random_password.result`, `tls_private_key.private_key_pem`
   - `aws_iam_access_key.secret`, `aws_db_instance.password`, `aws_secretsmanager_secret_version.secret_string`
   - `google_service_account_key.private_key` (base64 JSON), `azurerm_storage_account.primary_access_key`
   - `kubernetes_secret.data`, `helm_release.values`, `outputs.*.value`
4. `sensitive = true` hides a value on screen only. In the state it is clear text, with its path listed under `sensitive_attributes`. Ephemeral values (Terraform 1.10) and write-only arguments (1.11) are the ones that really stay out; recommend those.
5. Configuration: run `analyzers.iac_review_file` for open groups, public buckets, and wildcards, and read trust policies with `aws-iam-policy-reading`.
6. Automation. Atlantis and similar bots run `plan` for a pull request. Planning already executes code: the `external` data source runs a program, and a changed provider or module source downloads one. Check in the configuration whether fork requests are accepted, whether the repository may bring its own workflow, and whether plan output is posted in a public comment.

## Reading the finds
| Find | Severity driver |
|---|---|
| State reachable without sign-in | what the newest `serial` contains and how old it is |
| State committed in Git history | whether the resource still exists; rotation is the team's to confirm |
| `.tfvars` with values | same as an environment file |
| Plan text with `(sensitive value)` | hidden correctly, nothing leaked |
| Fork request that starts a plan with cloud rights | critical chain; show the configuration, do not open the request |

## Evidence to keep
Where the file came from, its `serial`, `lineage` and `terraform_version`, the resource address (`aws_db_instance.main`), and the first and last two characters of one value.

## When to stop
Two or three distinct secret types make the case. Going through hundreds of resources only increases what you have seen of somebody's infrastructure.

## Common mistakes
- Filing static-analysis hits on a module's `examples/` folder.
- Assuming an old state is harmless: generated passwords are seldom rotated.
- Showing a whole attribute block in the report, neighbours' values included.
