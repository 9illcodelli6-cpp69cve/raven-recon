---
name: kubernetes-api-and-dashboard-exposure
description: Load when an in-scope host looks like a Kubernetes API server, kubelet, dashboard or Argo CD, or an error text mentions system:anonymous. Separates what is public by default from real anonymous rights.
pack: cloud-supply
mode: guided
when: tech:kubernetes*, tech:argo*cd, header:x-kubernetes-pf-flowschema-uid, header:audit-id
cwe: CWE-306, CWE-284
tools: fingerprint, ports, tls
---
# Exposed Kubernetes Control Surfaces

## Purpose
An API server reachable from the internet is normal for most managed clusters. The question is what the user called `system:anonymous` may do there, and whether a helper component next to it asks for less.

## Boundaries
- Anonymous GET only. No tokens from elsewhere, no login attempts on dashboards, and no `exec`, `attach`, `port-forward` or `proxy` sub-resources.
- The port survey (`raven-active ports`) is an intrusive tool: the operator has to enable that class, and the address must be in scope, not only the name.
- Lists may return the secrets of a whole company in one answer. Always add `limit=1`, and prefer names over contents.

## Workflow
1. Recognise the component. TLS names such as `kubernetes.default.svc` in the certificate (`tls` tool) or a JSON `"kind":"Status"` reply settle it.
2. API server, usually 443, 6443 or 8443. Send `GET /version`, then `GET /api`, then `GET /api/v1/namespaces?limit=1`, one `http_request` each.
3. Read the `message` field. `forbidden: User "system:anonymous" cannot list resource "namespaces"` shows that anonymous requests are processed and refused, which is a healthy answer. 401 `Unauthorized` means anonymous access is switched off.
4. If namespaces came back, ask for the one thing that fixes severity: `GET /api/v1/secrets?limit=1` only with the operator's agreement, or `GET /apis/rbac.authorization.k8s.io/v1/clusterrolebindings?limit=1`, which shows who was given what without showing a secret.
5. Kubelet, 10250: `GET /pods` without a certificate. 401 or 403 is correct. The older read-only port 10255 answers without login when somebody enabled it.
6. Dashboards. A login page is not a finding. An overview without login, or a "Skip" button that leads to real objects, is. For Argo CD read `/api/version` and `/api/v1/settings`, then `/api/v1/applications`: an anonymous role may be set on purpose for a public demo.
7. etcd (2379), a metrics port, or a service mesh admin page (Envoy's `/config_dump` on 15000 or 9901) belong to the same survey; one harmless GET each.

## Reading the answers
| Answer without login | Value |
|---|---|
| `/version`, `/healthz`, `/livez`, `/readyz` | default for everybody, informational |
| `/api`, `/apis` discovery | needs a changed binding in current versions, low by itself |
| pod or namespace list | real finding, internal names and images |
| secret list, or kubelet `/pods` with environment values | critical |

## Evidence to keep
Status line, the `message` text, the component's version, the certificate names that link it to the target, and the first object's name with the rest cut away.

## When to stop
- One listed object of a protected kind. The severity does not grow with the count.
- Any sign that the cluster belongs to a customer or a hosting provider and not to the program.

## Common mistakes
- Reporting `/version` as information disclosure on a managed cluster.
- Matching the version against a CVE list while the fix was backported by the provider.
- Mistaking an ingress controller's default 404 (`default backend`) for the API server.
