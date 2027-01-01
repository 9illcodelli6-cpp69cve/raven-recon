---
name: kubernetes-manifest-review
description: Load when you hold Kubernetes YAML (a repository, a rendered chart, an exposed file) and want the paths from a compromised or hostile pod, or from the internet, to cluster rights. Ranks real paths above hardening noise.
pack: cloud-supply
mode: offline
when: file:kubernetes
cwe: CWE-250, CWE-269, CWE-732
ops: analyzers.iac_review_file, analyzers.iac_review_many, importers.trivy_import, importers.checkov_import
---
# Kubernetes Manifest Review

## Purpose
Scanners print a hundred lines for any manifest. A program pays for a path: an outsider reaches a service they should not, or a tenant's workload gets rights over others. Read the files for those two stories.

## Boundaries
- Files only. No `kubectl` against a cluster, even if a kubeconfig lies next to the manifests: that file is a credential to be reported.
- `Secret` objects hold base64, which is plain text. Name the object and key; decode nothing that you do not need to prove it is a real value.
- Example and test manifests are not deployments. State which overlay or environment you read.

## Workflow
1. Load the set with `toolkit_run("analyzers.iac_review_many", {files})`. Kustomize overlays and Helm charts must be rendered by the operator first, otherwise patches are missing from the picture.
2. **Ways in.** List each `Ingress`, `Gateway` route, and `Service` of type `LoadBalancer` or `NodePort`, with its host and backing port. Questions per entry:
   - Does an admin, metrics or debug port share the public service?
   - Is authentication done in annotations (`auth-url`, `whitelist-source-range`, basic auth) on one path while a second Ingress for the same host and service lacks them?
   - `pathType: Prefix` or a regex path: what else does it match?
3. **What a pod can do.** Follow `serviceAccountName` to its bindings. Token mounted by default unless `automountServiceAccountToken: false`. Rate the rules with the table.
4. **Ways out to the node.** `privileged`, `hostPID`, `hostPath` of `/` or a container runtime socket, `SYS_ADMIN`. They matter when untrusted code runs in that pod: build runners, notebooks, plugin hosts, renderers.
5. **Tenant separation.** If customers get namespaces, look for `NetworkPolicy` in each, the `pod-security.kubernetes.io/enforce` label, and cluster-wide objects a tenant may create (Ingress hosts, webhooks, CRDs).
6. **Cloud identity.** Annotations such as `eks.amazonaws.com/role-arn` or `iam.gke.io/gcp-service-account` tie a pod to cloud rights; continue with `aws-iam-policy-reading`.

## Rights that equal more than they say
| Rule | Consequence |
|---|---|
| `get`/`list` on `secrets` | other service accounts' tokens and credentials; `list` alone returns the values |
| `create` on `pods` or workloads | run as any service account of that namespace |
| `create` on `pods/exec` | enter every pod there |
| `create` on `serviceaccounts/token` | mint tokens |
| `escalate`, `bind` on roles, `impersonate` on users or groups | grant oneself anything |
| `nodes/proxy` | kubelet API, which means commands in pods of that node |
| update on admission webhooks | read and change every object that is created |
| `system:authenticated` as subject | everybody with any valid login |

## Evidence to keep
File, object kind, namespace and name for each link of the path, and the one-sentence chain. Attach the relevant ten lines, not the whole repository.

## When to stop
If the chain begins with "an attacker with cluster-admin", drop it. Missing limits, missing probes and floating image tags go into one closing note at most.

## Common mistakes
- Treating `runAsNonRoot` absence as a vulnerability on its own.
- Forgetting that a `RoleBinding` to a `ClusterRole` grants it in one namespace only.
- Missing that RBAC adds up: three harmless bindings may combine into one dangerous account.
