---
name: helm-chart-review
description: Load when you hold a Helm chart, values files or a packaged .tgz chart, or the platform lets customers supply chart values. Covers unsafe defaults, template injection through values and secrets kept in release objects.
pack: cloud-supply
mode: offline
when: file:kubernetes, path:*values.yaml, path:*chart.yaml, path:*/index.yaml
cwe: CWE-1188, CWE-94, CWE-312
ops: analyzers.iac_review_many, analyzers.secrets, reqlab.textdiff_text
---
# Helm Chart Review

## Purpose
A chart is a program that writes manifests. Review the program: which output do the documented defaults produce, and can a value supplied by a less trusted party change the structure of the output and not only its content?

## Boundaries
- Rendering (`helm template`) contacts no cluster and is fine for the operator to run locally. `helm install` is not part of this skill, and neither is `--dry-run=server`.
- Chart dependencies are third-party code with their own owners. Report to the program whose chart pins them only if its defaults make them unsafe.
- Platforms that render customer values run on shared machines: test with your own tenant and harmless markers.

## Workflow
1. Read `Chart.yaml` and `Chart.lock`: dependencies, repository addresses (plain HTTP, abandoned hosts), version ranges.
2. Ask the operator for two renders: `helm template demo ./chart` with defaults, and one with the values shown in the README's production section. Load both with `analyzers.iac_review_many`, then rate them with `kubernetes-manifest-review`.
3. Defaults worth a report: a fixed `adminPassword` or signing key, an ingress enabled without authentication, a service account bound to `cluster-admin`, a `hostPath` or Docker socket for convenience.
4. Generated secrets. `randAlphaNum` without a `lookup` guard produces a new value on each upgrade, so users pin a weak one. Passwords printed by `NOTES.txt` end up in CI logs.
5. **Injection through values.** Search the templates for:
   - `{{ .Values.x }}` without `quote` or `toYaml`: a newline in the value adds sibling keys, for example a second annotation or a `securityContext`;
   - `tpl .Values.x .`: the value itself is a template, so it can read every other value and call `lookup` against the cluster when rendered with a live connection;
   - values used in `hostAliases`, `extraContainers`, `podAnnotations`, or an ingress snippet annotation.
   This is a finding only where someone with fewer rights than the cluster administrator supplies the value: a marketplace, an internal platform, a GitOps folder per team.
6. Prove it with a marker label such as `raven-check: "1"` appearing outside its field in the rendered text. No container needs to start.
7. Release storage: Helm keeps each revision in a Secret of type `helm.sh/release.v1`, gzip-compressed and base64-encoded, with all values inside. Read access to secrets in that namespace therefore reveals old passwords; mention it when RBAC allows it.

## Reading the render
| Seen | Judgement |
|---|---|
| Marker label at pod level from a field meant for a name | injection, continue to impact |
| Marker stays inside quotes | safe |
| YAML parse error | structure was reached, adjust indentation once |
| Value rendered as `<no value>` or empty | not used by this template |

## Evidence to keep
Chart version and archive checksum, the template file and line, the values file you supplied, and a diff of the two renders (`reqlab.textdiff_text`).

## When to stop
One structural injection is enough, as the same helper is usually used across the chart. Put the other places in a list without separate proofs.

## Common mistakes
- Reviewing `values.yaml` alone: conditionals in templates may ignore or override it.
- Calling `tpl` a vulnerability in a chart which only administrators install.
- Forgetting subcharts, whose defaults apply even when the parent never mentions them.
