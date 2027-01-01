"""Static review of infrastructure-as-code and deployment configuration text.

Purpose
-------
A researcher working on an authorised program often meets deployment
configuration: a ``Dockerfile`` or ``docker-compose.yml`` in an in-scope source
repository, Kubernetes manifests or Terraform in the same tree, or a ``.env``
file that an in-scope web server serves by mistake. This module reads the
*text* of such a file and returns review signals that say where a human should
look first.

Entry points
------------
``review_dockerfile``, ``review_compose``, ``review_kubernetes``,
``review_terraform`` and ``review_env_file`` each take one file's text and
return a sorted list of ``Signal``. ``parse_dockerfile`` returns the redacted
instruction/stage model the Dockerfile review is built on. ``detect_iac_kind``
guesses the kind from a filename and the text, ``review_file`` dispatches on it
and ``review_many`` reviews a mapping of ``name -> text`` and adds a summary.
``exposure_signal`` describes the separate, caller-made observation that one of
these files is reachable on a web server. ``DETECTORS`` / ``detector_catalog``
list every signal kind with its match rule and known false-positive modes.

Limits
------
* **Offline and pure.** Nothing is executed, built, pulled, applied or
  deployed. No socket is opened, no name is resolved, no file is read or
  written and no process is started. Image names, URLs and hosts found in the
  text are reported as text and never contacted.
* **Signals are review priorities, not verdicts.** Every title ends with
  "(review candidate)". Static matching keeps severities at or below
  ``medium``; only plaintext credentials may reach ``high``. The detector
  catalogue documents, for each signal kind, what it matches and the known
  ways it is wrong, and the same false-positive text is attached to each
  signal.
* **A bounded detector set.** The checks cover a deliberately small set of
  well-understood patterns per file kind (see ``DETECTORS``). The absence of a
  signal says nothing about a file. nginx and other server configuration,
  Helm rendering, Kustomize overlays, CloudFormation, Ansible and Terraform
  plan/state files are out of scope.
* **Secrets are redacted.** A recognised credential value never appears in
  ``evidence``, ``location``, ``detail`` or the Dockerfile model; only a masked
  form and its length do. Recognition is by token shape, URL userinfo,
  credential-looking names and flags; a short secret under an innocent name
  cannot be recognised. Base64 ``data`` of a Kubernetes ``Secret`` is never
  decoded, only its keys are listed.
* **Text only, one file at a time.** Variables, Helm/Jinja templates, Terraform
  references, modules and ``.dockerignore`` are not resolved. Dockerfile
  ``ARG``/``ENV`` values are substituted in one pass where it matters
  (``FROM``, ``USER``, ``EXPOSE``). Nothing is correlated across files.
* **Tolerant readers, not full language implementations.** The Dockerfile
  reader handles continuations, comments, the ``escape`` parser directive,
  multi-stage ``FROM ... AS`` and heredocs on a best-effort basis. Terraform is
  read with a small block/attribute reader that is *not* a full HCL
  implementation: strings, numbers, booleans, lists, objects, heredocs and
  ``jsonencode(...)`` of those are read as values, every other expression is
  kept as opaque text and never evaluated, and the JSON syntax (``*.tf.json``)
  and state files are not handled. YAML is read with PyYAML's pure-Python
  ``safe_load`` when PyYAML is installed and a document passes a size, alias,
  merge-key and nesting pre-check (``PYYAML_MAX_CHARS`` per text in total);
  otherwise, and for anything PyYAML rejects, a built-in reader for the
  block/flow subset that deployment files use takes over. Anchors, aliases and
  merge keys are not resolved by the built-in reader.
* **Hostile input.** Text is cut to ``MAX_IAC_CHARS`` before anything runs,
  work per line, per instruction and per text is bounded, regular expressions
  use bounded quantifiers or single linear passes, nesting depth is capped and
  output is capped per signal kind. Malformed input yields fewer signals, an
  ``iac.parse-error`` signal or an ``iac.review-truncated`` signal, not an
  exception. ``review_file`` and ``exposure_signal`` raise ``ValueError`` for an
  unknown kind, ``exposure_signal`` also for a URL it cannot describe, and
  ``review_many`` raises ``TypeError`` when it is not given a mapping.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

from raven.analyzers.base import SEVERITIES, Signal, bound, clip, redact, sort_signals
from raven.scope import canonical_url

try:  # optional dependency, see the module docstring
    import yaml as _yaml
except ImportError:  # pragma: no cover - exercised by monkeypatching ``_yaml``
    _yaml = None

__all__ = [
    "ANALYZER",
    "IAC_KINDS",
    "MAX_IAC_CHARS",
    "DETECTORS",
    "Detector",
    "DockerInstruction",
    "DockerStage",
    "Dockerfile",
    "FileReview",
    "detector_catalog",
    "parse_dockerfile",
    "review_dockerfile",
    "review_compose",
    "review_kubernetes",
    "review_terraform",
    "review_env_file",
    "detect_iac_kind",
    "review_file",
    "review_many",
    "exposure_signal",
]

ANALYZER = "iac_review"
IAC_KINDS = ("dockerfile", "compose", "kubernetes", "terraform", "env")

# Hard ceilings. Hand-written deployment files stay far below these.
MAX_IAC_CHARS = 1_000_000
MAX_LINES = 60_000
MAX_LINE_CHARS = 4_000          # characters of one line inspected by line-based checks
MAX_INSTRUCTION_CHARS = 16_000  # one joined Dockerfile instruction, heredoc bodies included
MAX_INSTRUCTIONS = 10_000       # Dockerfile instructions read
MAX_COMMANDS = 400              # shell segments / pattern matches inspected per instruction
MAX_COMMAND_SCAN_CHARS = 400_000  # command text checked for credentials per reviewed text
MAX_MODEL_ITEMS = 2_000         # instructions and stages kept in the public Dockerfile model
MAX_YAML_DEPTH = 48
MAX_YAML_NODES = 200_000
MAX_YAML_DOCS = 500
MAX_YAML_JOIN = 200             # continuation lines joined into one scalar or flow collection
MAX_YAML_ALIASES = 64           # more aliases than this skips PyYAML (expansion cost)
MAX_YAML_MERGE_ALIASES = 8      # ... and this many when merge keys are present (they multiply)
PYYAML_MAX_CHARS = 64_000       # pure-Python PyYAML is slow; text beyond this uses the built-in reader
MAX_SCALAR_CHARS = 65_536
MAX_HCL_TOKENS = 120_000
MAX_HCL_DEPTH = 48
MAX_SECRET_PROBE = 2_048        # characters of one value inspected for credential shape
MAX_TEXT_SCAN_LINES = 4_000     # lines of free text scanned for assignments
MAX_PROBES = 20_000             # credential classifications per reviewed text
MAX_LIST_ITEMS = 500            # entries read from one list (ports, volumes, env, rules ...)
MAX_OBJECTS = 5_000             # services, manifests or blocks reviewed per text
MAX_ITEMS = 40                  # per-list ceiling inside ``detail``
MAX_PER_KIND = 100              # signals of one kind per reviewed text
MAX_SIGNALS = 1_000
MAX_FILES = 500
MAX_TOTAL_CHARS = 8_000_000     # characters reviewed by one ``review_many`` call

_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
_SUFFIX = " (review candidate)"

_REF_DOCKER = "https://docs.docker.com/build/building/best-practices/"
_REF_DOCKER_SECRETS = "https://docs.docker.com/build/building/secrets/"
_REF_COMPOSE = "https://docs.docker.com/reference/compose-file/services/"
_REF_DOCKER_SEC = "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html"
_REF_K8S_PSS = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
_REF_K8S_RBAC = "https://kubernetes.io/docs/concepts/security/rbac-good-practices/"
_REF_K8S_SECRET = "https://kubernetes.io/docs/concepts/configuration/secret/"
_REF_K8S_SEC = "https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html"
_REF_IAC = "https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html"
_REF_SECRETS = "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"


# ---------------------------------------------------------------------------
# Detector catalogue
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Detector:
    """Documentation of one signal kind: what it matches and how it goes wrong."""

    kind: str
    ceiling: str          # highest severity this detector may assign
    matches: str
    false_positives: str

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "ceiling": self.ceiling,
            "matches": self.matches,
            "false_positives": self.false_positives,
        }


DETECTORS: dict[str, Detector] = {}


def _d(kind: str, ceiling: str, matches: str, false_positives: str) -> None:
    DETECTORS[kind] = Detector(kind, ceiling, matches, false_positives)


_FP_CRED = ("Test fixtures, documentation samples, local-development values and values that a "
            "deploy step overrides. A credential-looking name can hold a non-secret setting, and "
            "a value may already be revoked. Do not try the value anywhere; report the file.")
_FP_DEFAULT = ("Development-only files, images that force a password change on first start and "
               "services that are never reachable from outside the host.")

_d("iac.input-truncated", "info",
   "Input longer than MAX_IAC_CHARS; only the first part was reviewed.",
   "None; the rest of the text was not inspected at all.")
_d("iac.review-truncated", "info",
   "A work ceiling was reached (lines read, entries per list, objects per text or credential "
   "probes); later parts of the text were not inspected by the checks that hit the ceiling.",
   "None; the evidence names the ceiling that was reached.")
_d("iac.parse-error", "info",
   "A YAML document or Terraform text could not be read structurally (too deep, too large or "
   "malformed); structural checks were skipped for it and only a line-based credential scan ran.",
   "Templated files (Helm, Jinja, ERB) are not valid YAML or HCL before rendering.")
_d("iac.output-truncated", "info",
   "More signals were produced than the per-kind or total ceiling allows.",
   "None; the dropped signals repeat kinds that are already listed.")
_d("iac.exposed-file", "medium",
   "The caller observed a deployment/configuration file reachable on a web server.",
   "Intentionally published samples (open-source project sites, documentation) and soft-404 "
   "pages that only look like the file. Confirm the body is the real file, then stop.")

_d("dockerfile.no-from", "info",
   "Dockerfile instructions were found but no FROM instruction.",
   "A fragment or include file rather than a complete Dockerfile; text that is not a Dockerfile.")
_d("dockerfile.base-image-unpinned", "low",
   "FROM image without a tag or with the tag 'latest' and without a digest (after one pass of "
   "ARG default substitution).",
   "Builds that pin the image elsewhere (a registry mirror, a build argument passed by CI) and "
   "build-only stages whose content never ships.")
_d("dockerfile.base-image-unresolved", "info",
   "FROM image built from a variable that has no default in the file.",
   "The value is supplied with --build-arg at build time and may be fully pinned.")
_d("dockerfile.no-user", "low",
   "No USER instruction in the final stage or the stages it is built FROM.",
   "The base image may already switch to a non-root user, and the runtime (compose 'user', "
   "Kubernetes securityContext) may override the user.")
_d("dockerfile.root-user", "low",
   "The last USER instruction that applies to the final stage is root or UID 0.",
   "An entrypoint that drops privileges (gosu, su-exec) and runtimes that override the user.")
_d("dockerfile.plaintext-credential", "high",
   "A literal value in ENV, ARG, LABEL, RUN, CMD, ENTRYPOINT or HEALTHCHECK that has a known "
   "token shape, sits in a URL's userinfo, follows a credential-looking name or flag, or "
   "follows an Authorization-style header.",
   _FP_CRED)
_d("dockerfile.default-credential", "medium",
   "A credential-looking name in ENV/ARG/RUN with a well-known default value.",
   _FP_DEFAULT)
_d("dockerfile.credential-build-arg", "low",
   "A credential-looking ARG without a literal default, or a credential-looking ENV filled from "
   "a variable. Build arguments and ENV values stay readable in image history and config.",
   "Names that only look like credentials (a token URL, a key id), and build-only stages whose "
   "layers are never pushed.")
_d("dockerfile.add-remote-url", "low",
   "ADD with an http(s)/ftp/git source and without --checksum.",
   "Sources verified by a later checksum step.")
_d("dockerfile.pipe-to-shell", "medium",
   "A download (curl, wget) piped or substituted into a shell or interpreter in RUN.",
   "Vendor installers fetched over HTTPS from the vendor's own host; the script may be "
   "checksum-verified in a way this reader does not follow.")
_d("dockerfile.tls-verification-disabled", "low",
   "Flags or settings in RUN/ENV that turn off certificate or package-signature verification "
   "(--no-check-certificate, --insecure, curl -k, --trusted-host, --allow-unauthenticated ...).",
   "Internal mirrors with private CAs during build; flags inside text that is echoed, not run.")
_d("dockerfile.management-port-exposed", "info",
   "EXPOSE lists a port commonly used by a database, remote shell or admin interface "
   "(inventory only).",
   "EXPOSE is documentation; nothing is published unless the runtime maps the port. Port "
   "numbers are reused by unrelated software.")
_d("dockerfile.copy-build-context", "low",
   "COPY or ADD of the whole build context ('.', './', '*') into the final stage.",
   "A .dockerignore file (not visible here) may exclude VCS data, env files and keys.")
_d("dockerfile.secret-file-copied", "medium",
   "COPY/ADD of a file whose name suggests credentials or key material (SSH identity files or "
   "a .ssh directory, .env, .npmrc, .netrc, *.pem, *.key, kubeconfig, cloud credential files).",
   "Public certificates named *.pem, example/template files, empty placeholders, and files "
   "copied only into a build stage (still present in that stage's layers).")

_d("compose.privileged", "medium",
   "A service with 'privileged: true'.",
   "Local development stacks and tools that need it by design (docker-in-docker for CI).")
_d("compose.host-namespace", "medium",
   "A service sharing a host namespace: network_mode, pid, ipc, uts or userns_mode set to host.",
   "Monitoring agents and network tools that need host visibility by design.")
_d("compose.docker-socket-mounted", "medium",
   "A volume that mounts the Docker/containerd/podman control socket into a service.",
   "Reverse proxies and CI agents that need it by design; a socket proxy in front of the "
   "socket. A ':ro' mount does not restrict the API.")
_d("compose.sensitive-host-path", "medium",
   "A bind mount of a sensitive host path (/, /etc, /root, /proc, /sys, /dev, home credential "
   "directories, container runtime state).",
   "Read-only mounts of single harmless files; host-level agents that need the path by design.")
_d("compose.port-all-interfaces", "low",
   "A database or admin tool port published without a loopback host address.",
   "Host firewalls, private networks and development-only files; the port may map to an "
   "unrelated service that reuses the number.")
_d("compose.plaintext-credential", "high",
   "A literal credential in 'environment', build args or the command line of a service.",
   _FP_CRED)
_d("compose.default-credential", "medium",
   "A credential-looking variable with a well-known default value (including the default part "
   "of ${VAR:-default}).",
   _FP_DEFAULT)
_d("compose.cap-add-broad", "medium",
   "cap_add with ALL or a broad capability (SYS_ADMIN, NET_ADMIN, SYS_PTRACE, SYS_MODULE ...).",
   "VPN, tracing and network containers that need the capability by design.")
_d("compose.security-opt-unconfined", "low",
   "security_opt that disables seccomp/AppArmor/SELinux confinement or no-new-privileges.",
   "Debugging and profiling containers in development stacks.")
_d("compose.image-unpinned", "low",
   "A service image without a tag or with the tag 'latest', and without a digest; services "
   "with 'build:' are skipped.",
   "Development stacks and images pinned by a registry policy.")

_d("k8s.privileged-container", "medium",
   "A container with securityContext.privileged: true.",
   "Node agents (CNI, CSI, monitoring) that need it by design.")
_d("k8s.allow-privilege-escalation", "low",
   "allowPrivilegeEscalation explicitly set to true.",
   "Admission policy (Pod Security Admission, OPA, Kyverno) may enforce it; images without "
   "setuid binaries are unaffected.")
_d("k8s.run-as-root", "low",
   "runAsUser: 0 at pod or container level.",
   "Init containers that fix permissions; containers confined by user namespaces.")
_d("k8s.hostpath-volume", "medium",
   "A hostPath volume.",
   "Node agents that need a host directory by design; read-only log collection.")
_d("k8s.host-namespace", "medium",
   "hostNetwork, hostPID or hostIPC set to true.",
   "CNI plugins, node exporters and ingress controllers that need the host namespace by design.")
_d("k8s.capabilities-added", "medium",
   "securityContext.capabilities.add with ALL or a broad capability.",
   "Network and tracing workloads that need the capability by design.")
_d("k8s.rbac-wildcard", "medium",
   "A Role or ClusterRole rule with '*' in verbs, resources or apiGroups.",
   "Operator and administrator roles; wildcard limited by resourceNames or to a narrow API group.")
_d("k8s.cluster-admin-binding", "medium",
   "A RoleBinding or ClusterRoleBinding whose roleRef is cluster-admin.",
   "Platform administrators and bootstrap tooling.")
_d("k8s.rbac-broad-subject", "medium",
   "A binding whose subject is system:anonymous, system:unauthenticated or system:authenticated.",
   "Bindings to narrow public-info roles such as system:public-info-viewer.")
_d("k8s.secret-data-in-file", "medium",
   "A Secret manifest that carries values in 'data' (base64, not encryption) or 'stringData'. "
   "Keys are listed; values are never decoded or shown.",
   "Template placeholders and sample manifests (values are not decoded, so a placeholder in "
   "'data' cannot be told from a real value); SealedSecret/ExternalSecret kinds are not matched.")
_d("k8s.plaintext-credential", "high",
   "A literal credential in a ConfigMap, a container env value, or container command/args.",
   _FP_CRED)
_d("k8s.default-credential", "medium",
   "A credential-looking ConfigMap key or env variable with a well-known default value.",
   _FP_DEFAULT)
_d("k8s.service-admin-port-exposed", "low",
   "A Service of type LoadBalancer or NodePort exposing a database, remote shell or admin port.",
   "Internal load balancers, loadBalancerSourceRanges, network policy and private clusters.")
_d("k8s.image-unpinned", "low",
   "A container image without a tag or with the tag 'latest', and without a digest.",
   "Images rewritten at deploy time (kustomize, Helm values, admission mutation).")

_d("terraform.bucket-public-acl", "medium",
   "A storage bucket/container with a public ACL or a public IAM member (public-read, "
   "allUsers, container/blob access).",
   "Buckets that are meant to be public (static sites, downloads).")
_d("terraform.public-access-block-disabled", "low",
   "An S3 public access block with a setting set to false, or an Azure storage account that "
   "allows public blob access.",
   "Buckets meant to be public; an account-level block may still apply.")
_d("terraform.security-group-open-admin-port", "medium",
   "A security group, firewall or network security rule that allows 0.0.0.0/0 or ::/0 to a "
   "database, remote shell or admin port, or to all ports.",
   "Bastion hosts and public services on purpose; rules attached to nothing; ports given as "
   "variables are reported with low confidence.")
_d("terraform.unencrypted-storage", "low",
   "A storage or database resource with encryption at rest explicitly set to false.",
   "Account-level default encryption and modules that set the attribute elsewhere. A missing "
   "attribute is not reported.")
_d("terraform.iam-wildcard-policy", "medium",
   "An IAM policy statement (aws_iam_policy_document, JSON text or jsonencode) that allows "
   "action '*' or 'service:*' on resource '*'.",
   "Administrator roles on purpose; permission boundaries, SCPs and conditions may narrow the "
   "grant.")
_d("terraform.oidc-subject-too-wide", "medium",
   "A role trust for GitHub Actions whose 'sub' condition is missing or does not fix the owner of the repository "
   "('repo:acme*' also matches an account somebody else can register).",
   "Statements that are narrowed by another condition on the same provider, such as repository_owner_id.")
_d("terraform.plaintext-credential", "high",
   "A literal credential in an attribute, variable default, locals value, tfvars entry or "
   "embedded script text.",
   _FP_CRED)
_d("terraform.default-credential", "medium",
   "A credential-looking attribute or variable default with a well-known default value.",
   _FP_DEFAULT)
_d("terraform.database-publicly-accessible", "medium",
   "A database resource marked publicly accessible, or a database firewall rule / authorised "
   "network open to all addresses.",
   "Security groups may still restrict access; development databases.")

_d("env.plaintext-credential", "high",
   "A literal credential in a .env-style file: a known token shape, a password inside a URL, or "
   "a credential-looking variable name with a non-placeholder value.",
   _FP_CRED + " '.env.example' files usually hold placeholders.")
_d("env.default-credential", "medium",
   "A credential-looking variable with a well-known default value.",
   _FP_DEFAULT)
_d("env.debug-enabled", "low",
   "A debug switch that is on, or an environment name set to a development value.",
   "Files for local development; frameworks that ignore the variable.")


def detector_catalog() -> list[dict]:
    """Every signal kind this module can emit, with its match rule and false-positive modes."""
    return [DETECTORS[kind].to_dict() for kind in sorted(DETECTORS)]


# ---------------------------------------------------------------------------
# Signal collection and redaction
# ---------------------------------------------------------------------------

# Credential shapes. Prefixes are split so this source never contains a literal
# that resembles a real credential.
_PEM_HEAD = "-----BEGIN" + r" [A-Z0-9 ]{0,24}PRIVATE" + " KEY-----"
# (label, literal hints, pattern): the pattern is tried only when a hint occurs in the text.
_TOKEN_SHAPES: tuple = (
    ("private-key-block", ("-----BEGIN",), re.compile(_PEM_HEAD)),
    ("aws-access-key-id", ("AK" + "IA", "AS" + "IA"),
     re.compile(r"(?<![A-Z0-9])(?:" + "AK" + "IA|" + "AS" + "IA)[0-9A-Z]{16}(?![A-Z0-9])")),
    ("github-token", tuple("gh" + letter + "_" for letter in "pousr"),
     re.compile(r"(?<![A-Za-z0-9])" + "gh" + r"[pousr]_[A-Za-z0-9]{36,255}")),
    ("github-fine-grained-token", ("github" + "_pat_",),
     re.compile(r"(?<![A-Za-z0-9])" + "github" + r"_pat_[A-Za-z0-9_]{40,255}")),
    ("slack-token", ("xo" + "x",),
     re.compile(r"(?<![A-Za-z0-9])" + "xo" + r"x[abeprs]-[A-Za-z0-9\-]{10,200}")),
    ("stripe-key", ("k" + "_live_",),
     re.compile(r"(?<![A-Za-z0-9])[sr]k" + r"_live_[A-Za-z0-9]{16,128}")),
    ("google-api-key", ("AI" + "za",),
     re.compile(r"(?<![A-Za-z0-9])" + "AI" + r"za[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])")),
    ("json-web-token", ("eyJ",), re.compile(
        r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,2000}\.eyJ[A-Za-z0-9_\-]{8,4000}\.[A-Za-z0-9_\-]{8,1000}")),
)
_PEM_TAIL = re.compile(_PEM_HEAD + r".{0,8000}", re.S)
_URL_CRED = re.compile(
    r"([A-Za-z][A-Za-z0-9+.\-]{1,20}://[^\s:/@\"'<>]{0,128}:)([^\s@/\"'<>]{1,256})(@)")
# "user:password@host" without a scheme (registry and git style references). An image
# digest ("name:tag@sha256:...") and mail-style addresses are not userinfo and stay as they are.
_BARE_CRED = re.compile(
    r"(?<![A-Za-z0-9_.+\-/:@])(?!(?:mailto|sip|sips|xmpp|acct):)([A-Za-z0-9_.+\-]{1,64}:)"
    r"([^\s:@/\"'<>]{6,256})(@)(?![A-Za-z0-9]{2,12}:[0-9A-Fa-f]{8})(?=[A-Za-z0-9\[])")
_AUTH_HEADER = re.compile(
    r"(?i)((?:authorization|proxy-authorization)[\"']?\s{0,3}[:=]\s{0,3}[\"']?(?:bearer|basic|token)\s{1,3}"
    r"|(?:x-api-key|x-auth-token|private-token|x-vault-token)[\"']?\s{0,3}[:=]\s{0,3}[\"']?)"
    r"([^\s\"'$<>]{6,512})")
_AUTH_TOKEN_FILE = re.compile(r"(_authToken\s{0,2}=\s{0,2})([^\s\"'$<>]{6,512})")
# The look-behinds keep match attempts at the start of a word, so a long run of
# name characters is inspected once instead of once per character.
_NAME_VALUE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{0,400}?"
    r"(?:passw|pwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|credential)"
    r"[A-Za-z0-9_.\-]{0,48}[\"']?\s{0,3}[=:]\s{0,3})"
    r"(\"[^\"]{0,512}\"?|'[^']{0,512}'?|[^\s\"',;]{1,512})")
_FLAG_VALUE = re.compile(
    r"(?i)((?<![A-Za-z0-9\-])--?[a-z\-]{0,24}"
    r"(?:pass|pwd|secret|token|api-?key|access-?key)[a-z\-]{0,24}[=\s]\s{0,3})"
    r"(\"[^\"]{0,512}\"?|'[^']{0,512}'?|[^\s\"',;]{1,512})")
# "-u name:password" style flags (curl, wget and similar clients).
_USER_FLAG = re.compile(
    r"((?<![A-Za-z0-9\-])(?:-u|--user|--proxy-user)[=\s]\s{0,3}[\"']?[^\s:\"']{1,128}:)([^\s\"']{1,512})")
_SIMPLE_REF = re.compile(
    r"\$[A-Za-z_][A-Za-z0-9_]{0,127}$|\$\{[A-Za-z_][A-Za-z0-9_.]{0,127}\}$|\$\([^()]{1,200}\)$"
    r"|(?:var|local|data|module|each|self|path|terraform)\.[A-Za-z0-9_.\[\]\"*\-]{1,200}$")


def _already_masked(value: str) -> bool:
    return "[redacted" in value or (bool(value) and set(value) <= {"*"})


def _scrub_shapes(text: str) -> str:
    """Mask credential shapes (key blocks, known token formats, URL passwords) inside ``text``."""
    if not text:
        return text
    if "-----BEGIN" in text:
        text = _PEM_TAIL.sub("[private key block redacted]", text)
    for _label, hints, pattern in _TOKEN_SHAPES[1:]:
        if any(hint in text for hint in hints):
            text = pattern.sub(lambda m: redact(m.group(0)), text)
    if "@" not in text:
        return text

    def _userinfo(match: "re.Match") -> str:
        if _already_masked(match.group(2)) or _SIMPLE_REF.match(match.group(2)):
            return match.group(0)
        return match.group(1) + redact(match.group(2)) + match.group(3)

    if "://" in text:
        text = _URL_CRED.sub(_userinfo, text)
    return _BARE_CRED.sub(_userinfo, text)


def _scrub(text: str) -> str:
    """Second redaction layer for evidence built from raw configuration lines.

    Detectors mask the values they recognise before evidence is built; this pass
    catches credentials that sit on the same line as an unrelated observation.
    It may over-redact harmless values next to credential-looking names.
    """
    if not text:
        return text
    text = _scrub_shapes(text)

    def _pair(match: "re.Match") -> str:
        raw = match.group(2)
        inner = raw.strip("\"'")
        if not inner or inner in ("=", ":") or _already_masked(raw) or _SIMPLE_REF.match(inner):
            return match.group(0)
        return match.group(1) + redact(inner)

    text = _AUTH_HEADER.sub(_pair, text)
    text = _AUTH_TOKEN_FILE.sub(_pair, text)
    if "-u" in text or "user" in text:
        text = _USER_FLAG.sub(lambda m: m.group(0) if m.group(2).isdigit() else _pair(m), text)
    text = _NAME_VALUE.sub(_pair, text)
    text = _FLAG_VALUE.sub(_pair, text)
    return text


def _mask(text: str, secrets: Iterable[str]) -> str:
    """Replace every known secret inside ``text`` with its redacted form."""
    for secret in sorted({s for s in secrets if s and len(s) >= 4}, key=lambda s: (-len(s), s)):
        if secret in text:
            text = text.replace(secret, redact(secret))
    return text


def _name(value: Any, limit: int = 120) -> str:
    """A short printable label for names taken from the reviewed text."""
    if isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > 64:
        return "<large integer>"
    return clip(value, limit)


def _clean_detail(value: Any, depth: int = 0) -> Any:
    """Detail values with credential shapes masked (strings, and lists/dicts of strings)."""
    if isinstance(value, str):
        return _scrub_shapes(value)
    if depth < 3 and isinstance(value, (list, tuple)):
        return [_clean_detail(item, depth + 1) for item in list(value)[:MAX_ITEMS]]
    if depth < 3 and isinstance(value, dict):
        return {str(key): _clean_detail(item, depth + 1) for key, item in list(value.items())[:MAX_ITEMS]}
    return value


class _Out:
    """Collects signals with de-duplication, severity ceilings, output caps and work budgets."""

    def __init__(self) -> None:
        self.signals: list[Signal] = []
        self._seen: set = set()
        self._count: dict[str, int] = {}
        self.dropped = 0
        self.probes = MAX_PROBES
        self.command_chars = MAX_COMMAND_SCAN_CHARS
        self.limits: list[str] = []
        self.secrets: list[str] = []      # raw values, used only to mask later evidence

    def spend(self) -> bool:
        """Charge one credential classification; False once the per-text budget is used up."""
        if self.probes <= 0:
            self.limit(f"credential checks stopped after {MAX_PROBES} values")
            return False
        self.probes -= 1
        return True

    def limit(self, reason: str) -> None:
        """Record that a work ceiling was reached (reported once by ``finish``)."""
        if reason not in self.limits and len(self.limits) < 8:
            self.limits.append(reason)

    def note_secret(self, secret: str) -> None:
        if len(secret) >= 8 and len(self.secrets) < 100 and secret not in self.secrets:
            self.secrets.append(secret)

    def add(self, kind: str, title: str, severity: str, confidence: float, *, evidence: Any = "",
            location: Any = "", detail: Optional[dict] = None, refs: tuple = ()) -> None:
        doc = DETECTORS[kind]
        if _RANK[severity] > _RANK[doc.ceiling]:
            severity = doc.ceiling
        if self._count.get(kind, 0) >= MAX_PER_KIND or len(self.signals) >= MAX_SIGNALS:
            self.dropped += 1
            return
        evidence = clip(_mask(str(evidence)[:2_000], self.secrets), 400)
        location = clip(location, 200)
        key = (kind, location, evidence)
        if key in self._seen:
            return
        self._seen.add(key)
        self._count[kind] = self._count.get(kind, 0) + 1
        info: dict = {"false_positives": doc.false_positives}
        if detail:
            info.update(_clean_detail(detail))
        self.signals.append(Signal(
            analyzer=ANALYZER, kind=kind, title=clip(title, 180) + _SUFFIX, severity=severity,
            confidence=confidence, evidence=_scrub(evidence), location=_scrub_shapes(location),
            detail=info, references=refs,
        ))

    def finish(self) -> list[Signal]:
        if self.limits:
            doc = DETECTORS["iac.review-truncated"]
            self.signals.append(Signal(
                analyzer=ANALYZER, kind="iac.review-truncated",
                title="Review stopped at a work ceiling" + _SUFFIX, severity="info", confidence=1.0,
                evidence="; ".join(self.limits),
                detail={"false_positives": doc.false_positives, "limits": list(self.limits)},
            ))
        if self.dropped:
            doc = DETECTORS["iac.output-truncated"]
            self.signals.append(Signal(
                analyzer=ANALYZER, kind="iac.output-truncated",
                title="Signal output truncated" + _SUFFIX, severity="info", confidence=1.0,
                evidence=f"{self.dropped} further signals not listed",
                detail={"false_positives": doc.false_positives, "dropped": self.dropped},
            ))
        return sort_signals(self.signals)


def _prepare(text: Any, out: _Out) -> str:
    """Bound and normalise input text (size, BOM, newlines, NUL bytes)."""
    if text is None:
        text = ""
    raw = bound(text, MAX_IAC_CHARS + 1)
    if len(raw) > MAX_IAC_CHARS:
        raw = raw[:MAX_IAC_CHARS]
        out.add("iac.input-truncated", "Input truncated before review", "info", 1.0,
                evidence=f"only the first {MAX_IAC_CHARS} characters were reviewed",
                detail={"limit": MAX_IAC_CHARS})
    if raw.startswith("\ufeff"):
        raw = raw[1:]
    if "\r" in raw:
        raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    if "\x00" in raw:
        raw = raw.replace("\x00", " ")
    return raw


# ---------------------------------------------------------------------------
# Credential recognition
# ---------------------------------------------------------------------------

_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_WORD_SPLIT = re.compile(r"[^a-z0-9]+")
_SECRET_WORDS = frozenset({
    "password", "passwd", "passphrase", "pwd", "pass", "secret", "secrets", "token", "apikey",
    "credential", "credentials", "privatekey", "secretkey", "accesskey", "authtoken", "apitoken",
})
_SECRET_PAIRS = frozenset({
    ("api", "key"), ("access", "key"), ("private", "key"), ("secret", "key"), ("signing", "key"),
    ("encryption", "key"), ("master", "key"), ("auth", "key"), ("app", "key"), ("account", "key"),
    ("shared", "key"), ("ssh", "key"), ("deploy", "key"), ("session", "key"),
})
# A trailing word that turns a credential-looking name into a setting about credentials.
_NOT_SECRET_TAIL = frozenset({
    "file", "files", "path", "dir", "url", "uri", "endpoint", "host", "enabled", "enable",
    "disabled", "required", "ttl", "expiry", "expires", "expiration", "expire", "timeout",
    "length", "len", "min", "max", "header", "name", "names", "field", "param", "type",
    "algorithm", "algo", "policy", "prompt", "hint", "regex", "pattern", "rounds", "iterations",
    "lifetime", "age", "count", "size", "version", "ref", "minutes", "seconds", "hours", "days",
    "issuer", "audience", "location", "mount", "prefix", "suffix", "format", "encoding", "arn",
})
_DEFAULT_VALUES = frozenset({
    "admin", "administrator", "password", "passw0rd", "p@ssw0rd", "p@ssword", "password1",
    "password123", "admin123", "changeme", "change_me", "change-me", "changeit", "secret",
    "secret123", "root", "toor", "test", "testing", "test123", "guest", "default", "pass",
    "pass123", "user", "demo", "dev", "docker", "vagrant", "welcome", "welcome1", "abc123",
    "123", "1234", "12345", "123456", "1234567", "12345678", "123456789", "qwerty", "letmein",
    "postgres", "mysql", "mariadb", "mongo", "redis", "rabbitmq", "elastic", "minioadmin",
    "minio123", "supersecret", "mysecretpassword", "my-secret-pw", "s3cret", "insecure",
    "devpassword", "dbpassword", "rootpassword", "testpassword", "notsecret", "hunter2",
})
_BOOLISH = frozenset({"true", "false", "yes", "no", "on", "off", "0", "1", "enabled", "disabled",
                      "none", "null", "nil", "undefined"})
_PLACEHOLDER = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|-+|_+|todo|tbd|fixme|n/?a|empty|redacted|removed|hidden|masked"
    r"|example|sample|dummy|fake|placeholder|secret_?here|none)$"
    r"|your[_\- ]|replace|placeholder|<[^<>]{1,80}>|insert[_\- ]|[_\-]here$|example\.(?:com|org|net)"
    r"|xxxx|\.\.\.$")
_INTERPOLATED = re.compile(r"\$\{|\$\(|\{\{|%\{|<%")
_DEFAULT_IN_REF = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]{0,127}:?[-=]([^{}]{0,512})\}$")
_FILE_VALUE = re.compile(r"(?i)^(?:/run/secrets/|/var/run/secrets/|file:|/etc/|/opt/|/mnt/|\./|~/)")


def _credential_name(name: Any) -> bool:
    """True when a variable/attribute name reads like it holds a credential."""
    if not isinstance(name, str) or not name:
        return False
    words = [w for w in _WORD_SPLIT.split(_CAMEL.sub(r"\1_\2", name[:128]).lower()) if w]
    if not words or words[-1] in _NOT_SECRET_TAIL:
        return False
    if any(word in _SECRET_WORDS for word in words):
        return True
    return any(pair in _SECRET_PAIRS for pair in zip(words, words[1:]))


def _unquoted(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _literal_value(raw: str) -> Optional[str]:
    """The literal part of a configuration value, or None for references and templates."""
    value = _unquoted(raw[:MAX_SECRET_PROBE])
    if not value:
        return None
    default = _DEFAULT_IN_REF.match(value)
    if default:
        value = _unquoted(default.group(1))
        if not value:
            return None
    if _SIMPLE_REF.match(value) or _INTERPOLATED.search(value):
        return None
    return value


def _shannon(value: str) -> float:
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in counts.values()) if total else 0.0


def _looks_generated(value: str) -> bool:
    """Long, mixed values that read like machine-generated secrets rather than words."""
    if len(value) < 16 or " " in value:
        return False
    sample = value[:256]
    classes = sum((any(c.islower() for c in sample), any(c.isupper() for c in sample),
                   any(c.isdigit() for c in sample), any(not c.isalnum() for c in sample)))
    return classes >= 3 or (len(value) >= 20 and _shannon(sample) >= 3.5)


@dataclass(frozen=True)
class _Cred:
    cls: str      # shape | generated | named | url | default
    label: str
    secret: str   # raw value; used only for masking, never placed in output


def _token_shape(value: str) -> Optional[_Cred]:
    for label, hints, pattern in _TOKEN_SHAPES:
        match = pattern.search(value) if any(hint in value for hint in hints) else None
        if match:
            # A key block is redacted as a whole value, not just its header line.
            return _Cred("shape", label, value if label == "private-key-block" else match.group(0))
    return None


def _classify_credential(name: Any, raw: Any) -> Optional[_Cred]:
    """Decide whether ``name = raw`` is a literal credential worth a signal."""
    if raw is None or isinstance(raw, (bool, float, dict, list)):
        return None
    if isinstance(raw, int):
        if raw.bit_length() > 64:
            return None
        raw = str(raw)
    value = _literal_value(str(raw))
    if value is None:
        return None
    shaped = _token_shape(value)
    if shaped:
        return shaped
    url = _URL_CRED.search(value) if "://" in value else None
    if url:
        password = url.group(2)
        if _literal_value(password) is not None and not _PLACEHOLDER.search(password):
            cls = "default" if password.lower() in _DEFAULT_VALUES else "url"
            return _Cred(cls, "url-password", password)
        return None
    if not _credential_name(name):
        return None
    low = value.lower()
    if low in _DEFAULT_VALUES or low == str(name).lower() or len(value) < 3:
        return None if low in _BOOLISH else _Cred("default", "well-known-value", value)
    if low in _BOOLISH or _PLACEHOLDER.search(value) or _FILE_VALUE.match(value):
        return None
    return _Cred("generated" if _looks_generated(value) else "named", "credential-name", value)


_CRED_GRADE = {
    "shape": ("high", 0.85),
    "generated": ("high", 0.7),
    "url": ("medium", 0.65),
    "named": ("medium", 0.6),
    "default": ("medium", 0.5),
}


_HOT_NAME = re.compile(r"(?i)pass|pwd|secret|token|key|cred|auth")


def _probe(out: _Out, name: Any, raw: Any) -> Optional[_Cred]:
    """Budgeted ``_classify_credential`` with a cheap pre-filter for values that cannot match."""
    if raw is None or isinstance(raw, (bool, float, dict, list)):
        return None
    text = raw if isinstance(raw, str) else ""
    if len(text) < 16 and "://" not in text and not (
            isinstance(name, str) and _HOT_NAME.search(name[:128])):
        return None
    if not out.spend():
        return None
    return _classify_credential(name, raw)


def _emit_credential(out: _Out, prefix: str, name: Any, cred: _Cred, location: str,
                     where: str) -> None:
    """One credential signal with a constructed, redacted evidence string."""
    shown = _name(name, 80) or "(value)"
    severity, confidence = _CRED_GRADE[cred.cls]
    detail = {"name": shown, "where": where, "class": cred.cls, "shape": cred.label,
              "length": len(cred.secret),
              "handling": "Do not use the value; note where it is and report it."}
    evidence = f"{shown} = {redact(cred.secret)}"
    if cred.cls == "default":
        out.add(prefix + ".default-credential", f"Default-looking credential value in {where}",
                severity, confidence, evidence=evidence, location=location, detail=detail,
                refs=(_REF_SECRETS,))
        return
    # Registered after the default branch on purpose: well-known words ("postgres",
    # "admin") must not be masked wherever else they appear in later evidence.
    out.note_secret(cred.secret)
    out.add(prefix + ".plaintext-credential", f"Plaintext credential in {where}",
            severity, confidence, evidence=evidence, location=location, detail=detail,
            refs=(_REF_SECRETS,))


_ASSIGN_LINE = re.compile(
    r"\s{0,64}(?:export\s{1,4}|-\s{1,4}|set\s{1,4})?[\"']?([A-Za-z_][A-Za-z0-9_.\-]{0,127})[\"']?"
    r"\s{0,4}[=:]\s{0,4}(.{0,1024})")


_CONDITION_KEY_LINE = re.compile(r"\s{0,64}\"[A-Za-z0-9.\-]{1,128}:[A-Za-z][A-Za-z0-9_/\-]{0,127}\"\s{0,4}[=:]")


def _drop_trailing_comment(value: str) -> str:
    """Cut an unquoted value at the first whitespace-then-# (plain string search, no regex)."""
    cut = min((index for index in (value.find(" #"), value.find("\t#")) if index >= 0), default=-1)
    return value[:cut].rstrip() if cut >= 0 else value


def _scan_text_credentials(out: _Out, prefix: str, text: str, location: str, where: str) -> None:
    """Line-based credential scan of free text (scripts, embedded config, unparsable files)."""
    lines = text.split("\n", MAX_TEXT_SCAN_LINES)
    if len(lines) > MAX_TEXT_SCAN_LINES:
        out.limit(f"credential scan of {where} stopped after {MAX_TEXT_SCAN_LINES} lines")
        del lines[MAX_TEXT_SCAN_LINES:]
    for number, line in enumerate(lines, 1):
        if len(line) > MAX_LINE_CHARS:
            line = line[:MAX_LINE_CHARS]
        stripped = line.strip()
        if len(stripped) < 6 or stripped[0] in "#;/":
            continue
        where_line = f"{location} line {number}" if location else f"line {number}"
        # "token.actions.githubusercontent.com:sub": "repo:..." names an IAM condition key, not a token
        match = None if _CONDITION_KEY_LINE.match(line) else _ASSIGN_LINE.match(line)
        cred = None
        if match:
            value = match.group(2).strip().rstrip(",;")
            if value[:1] not in ("\"", "'"):
                value = _drop_trailing_comment(value)
            cred = _probe(out, match.group(1), value)
            if cred:
                _emit_credential(out, prefix, match.group(1), cred, where_line, where)
        if cred is None and len(stripped) >= 16:
            if not out.spend():
                return
            cred = _token_shape(stripped) or _header_credential(stripped)
            if cred:
                _emit_credential(out, prefix, "", cred, where_line, where)


def _header_credential(text: str) -> Optional[_Cred]:
    if ":" not in text and "=" not in text:
        return None
    for pattern in (_AUTH_HEADER, _AUTH_TOKEN_FILE):
        match = pattern.search(text)
        if match:
            value = _literal_value(match.group(2))
            if value and not _PLACEHOLDER.search(value) and value.lower() not in _BOOLISH:
                return _Cred("generated" if _looks_generated(value) else "named", "auth-header", value)
    return None


_FLAG_CRED = re.compile(
    r"(?i)(?<![A-Za-z0-9\-])(--?[a-z\-]{0,24}(?:password|passwd|pass|pwd|secret|token|api-?key"
    r"|access-?key|requirepass|masterauth)[a-z\-]{0,24})(?:=|\s{1,4})"
    r"(\"[^\"\n]{0,512}\"|'[^'\n]{0,512}'|[^\s\"';|&]{1,512})")
_USER_PASS_FLAG = re.compile(
    r"(?:(?<=\s)-u|--user|--http-user|--proxy-user)[=\s]\s{0,3}[\"']?([^\s:\"'$]{1,64}):([^\s\"']{1,256})")
_INLINE_ASSIGN = re.compile(
    r"(?<![\w.\-/$])([A-Za-z_][A-Za-z0-9_]{0,63})=(\"[^\"\n]{0,512}\"|'[^'\n]{0,512}'|[^\s\"';|&]{1,512})")


def _command_credentials(out: _Out, text: str) -> list[tuple[str, _Cred]]:
    """Credentials inside shell-like command text: shapes, URLs, flags, headers, assignments."""
    found: list[tuple[str, _Cred]] = []
    seen: set[str] = set()

    def keep(name: str, cred: Optional[_Cred]) -> None:
        if cred and cred.secret not in seen and len(found) < MAX_ITEMS:
            seen.add(cred.secret)
            found.append((name, cred))

    text = text[:MAX_INSTRUCTION_CHARS]
    if len(text) < 8 or not out.spend():
        return found
    if out.command_chars <= 0:
        out.limit(f"credential checks of command text stopped after {MAX_COMMAND_SCAN_CHARS} characters")
        return found
    out.command_chars -= len(text)
    for label, hints, pattern in _TOKEN_SHAPES:
        if not any(hint in text for hint in hints):
            continue
        for match in pattern.finditer(text):
            if len(found) >= MAX_ITEMS:
                break
            if label == "private-key-block":
                keep("", _Cred("shape", label, text[match.start():match.start() + MAX_SECRET_PROBE]))
                break
            keep("", _Cred("shape", label, match.group(0)))
    # Cheap substring gates keep the patterns off text that cannot match them.
    low = text.lower()
    hot = any(word in low for word in ("pass", "pwd", "secret", "token", "key", "auth"))
    # (pattern, name group, value group, name used for classification)
    plans = []
    if "://" in text:
        plans.append((_URL_CRED, 0, 0, ""))
    if "=" in text:
        plans.append((_INLINE_ASSIGN, 1, 2, None))
    if hot:
        plans.append((_FLAG_CRED, 1, 2, "password"))
    if "-u" in text:
        plans.append((_USER_PASS_FLAG, 0, 2, "password"))
    for pattern, name_group, value_group, fixed in plans:
        for index, match in enumerate(pattern.finditer(text)):
            if index >= MAX_COMMANDS or len(found) >= MAX_ITEMS:
                break
            shown = match.group(name_group) if name_group else ("url" if fixed == "" else "--user")
            keep(shown, _probe(out, match.group(1) if fixed is None else fixed, match.group(value_group)))
    headers = []
    if "authorization" in low or "-token" in low or "x-api-key" in low:
        headers.append(_AUTH_HEADER)
    if "_authToken" in text:
        headers.append(_AUTH_TOKEN_FILE)
    for pattern in headers:
        for index, match in enumerate(pattern.finditer(text)):
            if index >= MAX_COMMANDS or len(found) >= MAX_ITEMS:
                break
            keep("header", _header_credential(match.group(0)))
    return found


# ---------------------------------------------------------------------------
# Shared tables and small helpers
# ---------------------------------------------------------------------------

# Ports of databases, remote shells and admin interfaces. Generic web ports
# (80, 443, 3000, 5000, 8000, 8080) are left out on purpose: too many
# unrelated services use them.
_ADMIN_PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 111: "rpcbind", 161: "snmp", 389: "ldap", 445: "smb",
    636: "ldaps", 873: "rsync", 1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs",
    2181: "zookeeper", 2222: "ssh-alt", 2375: "docker-api", 2376: "docker-api-tls", 2379: "etcd",
    2380: "etcd-peer", 3306: "mysql", 3389: "rdp", 4444: "selenium-grid", 5005: "jdwp",
    5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5984: "couchdb",
    5985: "winrm", 5986: "winrm-tls", 6379: "redis", 6443: "kubernetes-api", 7001: "weblogic",
    7474: "neo4j", 7687: "neo4j-bolt", 8086: "influxdb", 8161: "activemq-console", 8200: "vault",
    8500: "consul", 8888: "jupyter", 8983: "solr", 9042: "cassandra", 9090: "prometheus",
    9092: "kafka", 9093: "alertmanager", 9100: "node-exporter", 9200: "elasticsearch",
    9229: "node-inspector", 9300: "elasticsearch-transport", 9443: "portainer", 10000: "webmin",
    10250: "kubelet", 11211: "memcached", 15672: "rabbitmq-management", 27017: "mongodb",
    27018: "mongodb", 50000: "jenkins-agent", 50070: "hdfs-namenode", 61616: "activemq",
}
_ADMIN_IMAGES = (
    "adminer", "cassandra", "clickhouse", "consul", "couchdb", "elasticsearch", "etcd", "grafana",
    "influxdb", "jenkins", "jupyter", "kafka", "kibana", "mariadb", "memcached", "minio",
    "mongo", "mongo-express", "mssql", "mysql", "neo4j", "opensearch", "percona", "pgadmin",
    "phpmyadmin", "portainer", "postgres", "postgresql", "prometheus", "rabbitmq", "redis",
    "redis-commander", "selenium", "solr", "sonarqube", "vault", "zookeeper",
)
_BROAD_CAPS = frozenset({
    "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "SYS_BOOT",
    "SYS_TIME", "SYS_CHROOT", "DAC_READ_SEARCH", "DAC_OVERRIDE", "NET_RAW", "BPF", "PERFMON",
    "MKNOD", "SETUID", "SETGID", "SYS_RESOURCE", "LINUX_IMMUTABLE", "AUDIT_CONTROL",
    "MAC_ADMIN", "MAC_OVERRIDE", "SETFCAP", "SYSLOG",
})
_TOP_CAPS = frozenset({"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH"})
_RUNTIME_SOCKETS = (
    "/var/run/docker.sock", "/run/docker.sock", "/var/run/containerd/containerd.sock",
    "/run/containerd/containerd.sock", "/run/podman/podman.sock", "/var/run/crio/crio.sock",
    "/run/crio/crio.sock", "/var/run/cri-dockerd.sock", "/run/k3s/containerd/containerd.sock",
)
# (path, severity). A mount matches when it equals the path or lies below it.
_SENSITIVE_PATHS = (
    ("/etc/shadow", "medium"), ("/etc/sudoers", "medium"), ("/etc/ssh", "medium"),
    ("/etc/kubernetes", "medium"), ("/etc", "medium"), ("/root", "medium"), ("/proc", "medium"),
    ("/sys", "medium"), ("/dev", "medium"), ("/boot", "medium"), ("/var/lib/docker", "medium"),
    ("/var/lib/kubelet", "medium"), ("/var/lib/containerd", "medium"), ("/var/lib/etcd", "medium"),
    ("/var/run", "low"), ("/run", "low"), ("/var/log", "low"), ("/home", "low"),
    ("/usr", "low"), ("/lib/modules", "low"), ("/var/lib", "low"), ("/opt", "low"),
)
_HARMLESS_PATHS = frozenset({
    "/etc/localtime", "/etc/timezone", "/etc/ssl/certs", "/etc/hostname", "/etc/machine-id",
    "/etc/os-release", "/usr/share/zoneinfo", "/etc/resolv.conf",
})
_HOME_SECRET_DIRS = ("/.ssh", "/.aws", "/.kube", "/.docker", "/.gnupg", "/.config/gcloud", "/.azure")

_TRUE_WORDS = frozenset({"true", "yes", "on", "1"})
_FALSE_WORDS = frozenset({"false", "no", "off", "0"})


def _truthy(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() in _TRUE_WORDS)


def _falsy(value: Any) -> bool:
    return value is False or (isinstance(value, str) and value.strip().lower() in _FALSE_WORDS)


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list:
    if isinstance(value, list):
        return value
    return [] if value is None else [value]


def _dig(value: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _to_port(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 < value <= 65535 else None
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit() and len(text) <= 5 and text.isascii():
            number = int(text)
            return number if 0 < number <= 65535 else None
    return None


def _admin_ports_in(low: int, high: int) -> list[int]:
    if high < low:
        low, high = high, low
    return [port for port in sorted(_ADMIN_PORTS) if low <= port <= high]


def _port_labels(ports: Iterable[int]) -> list[str]:
    return [f"{port}/{_ADMIN_PORTS.get(port, 'unknown')}" for port in list(ports)[:MAX_ITEMS]]


def _port_span(text: Any) -> Optional[tuple[int, int]]:
    """``(low, high)`` for ``"5432"`` or ``"9200-9300"``; None when it is not a port or range."""
    if not isinstance(text, str):
        port = _to_port(text)
        return None if port is None else (port, port)
    low, _dash, high = text.strip().partition("-")
    first = _to_port(low)
    second = _to_port(high) if high else first
    if first is None or second is None:
        return None
    return (first, second) if first <= second else (second, first)


def _image_pin(image: Any) -> str:
    """Classify an image reference: digest | tag | latest | untagged | templated | empty."""
    if not isinstance(image, str) or not image.strip():
        return "empty"
    ref = image.strip()[:512]
    if "$" in ref or "{{" in ref or "<" in ref:
        return "templated"
    if "@sha256:" in ref or "@sha512:" in ref:
        return "digest"
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        return "latest" if last.rsplit(":", 1)[1].lower() == "latest" else "tag"
    return "untagged"


def _image_repo(image: str) -> str:
    """Last path component of an image name, lower-case, without tag or digest."""
    return image.strip().split("@", 1)[0].rsplit("/", 1)[-1].split(":", 1)[0].lower()


def _admin_image(image: Any) -> str:
    if not isinstance(image, str):
        return ""
    repo = _image_repo(image[:512])
    for name in _ADMIN_IMAGES:
        if repo == name or repo.startswith(name + "-") or repo.endswith("-" + name):
            return name
    return ""


def _sensitive_host_path(path: Any) -> Optional[tuple[str, str]]:
    """(description, severity) for a host path worth a note, else None. Sockets are separate."""
    if not isinstance(path, str):
        return None
    raw = path.strip()[:512]
    if not raw:
        return None
    home = raw.startswith("~") or raw.startswith("$HOME") or raw.startswith("${HOME}")
    norm = re.sub(r"/{2,}", "/", raw)
    if len(norm) > 1:
        norm = norm.rstrip("/")
    low = norm.lower()
    if low in _HARMLESS_PATHS:
        return None
    if any(secret_dir in low for secret_dir in _HOME_SECRET_DIRS):
        return "credential directory of a host user", "medium"
    if home:
        return ("home directory of the host user", "low") if low in ("~", "$home", "${home}") else None
    if not low.startswith("/"):
        return None
    if low == "/":
        return "host root filesystem", "medium"
    for prefix, severity in _SENSITIVE_PATHS:
        if low == prefix or low.startswith(prefix + "/"):
            return f"host path under {prefix}", severity
    return None


def _runtime_socket(path: Any) -> bool:
    if not isinstance(path, str):
        return False
    low = re.sub(r"/{2,}", "/", path.strip()[:512].lower())
    return any(low == sock or low.endswith(sock) for sock in _RUNTIME_SOCKETS)


# ---------------------------------------------------------------------------
# YAML reading
# ---------------------------------------------------------------------------

class _YamlError(Exception):
    """Internal: a YAML document could not be read within the configured bounds."""


_DOC_START = re.compile(r"---(?:[ \t]+(.*))?$")
_DOC_END = re.compile(r"\.\.\.[ \t]*$")
_TEMPLATE_LINE = re.compile(r"\s*(?:\{\{-?\s*(?:if|else|end|range|with|define|template|block|include)\b.{0,2000}\}\}"
                            r"|\{%.{0,2000}%\}|\{\{/\*.{0,2000}\*/\}\})\s*$")
_YAML_ALIAS = re.compile(r"(?:^|[\s\[,:{\-])\*[A-Za-z0-9_]", re.M)
_YAML_DEEP_INDENT = re.compile(r"^ {193,}\S", re.M)
_YAML_DASH_RUN = re.compile(r"^[ \t]{0,192}(?:-[ \t]{1,8}){24}", re.M)
_YAML_COMMENT = re.compile(r"(?:^|[ \t])#")
_YAML_INT = re.compile(r"[-+]?(?:0|[1-9][0-9]{0,17})$")
_YAML_FLOAT = re.compile(r"[-+]?[0-9]{1,18}\.[0-9]{0,18}(?:[eE][-+]?[0-9]{1,4})?$")
_YAML_BOOL = {
    "true": True, "True": True, "TRUE": True, "yes": True, "Yes": True, "YES": True,
    "on": True, "On": True, "ON": True,
    "false": False, "False": False, "FALSE": False, "no": False, "No": False, "NO": False,
    "off": False, "Off": False, "OFF": False,
}
_YAML_NULL = frozenset({"", "~", "null", "Null", "NULL"})
_DQ_END = re.compile(r'(?:[^"\\]|\\.)*"', re.S)
_SQ_END = re.compile(r"(?:[^']|'')*'")
_DQ_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))", re.S)
_DQ_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "e": "\x1b", "\n": ""}
_YAML_PROPS = re.compile(r"(?:[&!]\S{0,128}(?:\s{1,64}|$)){1,3}")
_YAML_MERGE_KEY = re.compile(r"(?m)^[ \t\-]{0,200}[\"']?<<[\"']?[ \t]{0,8}:")
_FLOW_PLAIN = re.compile(r"[^,\[\]{}]*")
_FLOW_KEY = re.compile(r"[^:,\[\]{}]*")


def _closing_quote(text: str, start: int) -> int:
    """Index of the quote that closes the one at ``start``, or -1."""
    pattern = _DQ_END if text[start] == '"' else _SQ_END
    match = pattern.match(text, start + 1)
    return match.end() - 1 if match else -1


def _unquote_yaml(text: str) -> str:
    """Value of a quoted YAML scalar that starts at the first character of ``text``."""
    end = _closing_quote(text, 0)
    inner = text[1:end] if end > 0 else text[1:]
    if text[0] == "'":
        return inner.replace("''", "'")
    if "\\" not in inner:
        return inner

    def _escape(match: "re.Match") -> str:
        if match.group(1) or match.group(2):
            return chr(int(match.group(1) or match.group(2), 16))
        return _DQ_SIMPLE.get(match.group(3), match.group(3))

    return _DQ_ESCAPE.sub(_escape, inner)


def _yaml_scalar(text: str) -> Any:
    text = text.strip()
    if text[:1] in ("\"", "'"):
        return _unquote_yaml(text)
    if text in _YAML_NULL:
        return None
    if text in _YAML_BOOL:
        return _YAML_BOOL[text]
    if _YAML_INT.match(text):
        return int(text)
    if _YAML_FLOAT.match(text):
        return float(text)
    return text[:MAX_SCALAR_CHARS]


def _strip_yaml_comment(line: str) -> str:
    if "#" not in line:
        return line.rstrip()
    if '"' not in line and "'" not in line:
        match = _YAML_COMMENT.search(line)
        return line[:match.start()].rstrip() if match else line.rstrip()
    quote = ""
    previous = " "
    skip = False
    for index, char in enumerate(line):
        if skip:
            skip = False
        elif quote:
            if char == "\\" and quote == '"':
                skip = True
            elif char == quote:
                quote = ""
        elif char in "\"'" and previous in " \t:[{,-":
            quote = char
        elif char == "#" and previous in " \t":
            return line[:index].rstrip()
        previous = char
    return line.rstrip()


def _split_yaml_key(content: str) -> Optional[tuple[str, str]]:
    """Split ``key: rest`` at mapping-key position; None when the line is not a key line."""
    if not content:
        return None
    first = content[0]
    if first in "[{|>*!#%@`?,":
        return None
    if first in "\"'":
        end = _closing_quote(content, 0)
        if end < 0:
            return None
        after = content[end + 1:].lstrip()
        if not after.startswith(":") or (len(after) > 1 and after[1] not in " \t"):
            return None
        return _unquote_yaml(content[:end + 1])[:1024], after[1:].strip()
    index = content.find(": ")
    tab = content.find(":\t")
    if tab >= 0 and (index < 0 or tab < index):
        index = tab
    if index < 0:
        if content.endswith(":"):
            return content[:-1].strip()[:1024], ""
        return None
    return content[:index].strip()[:1024], content[index + 2:].strip()


class _Flow:
    """Reader for single-line flow collections: ``[a, b]`` and ``{a: b}``."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.nodes = 0

    def parse(self) -> Any:
        return self._value(0)

    def _space(self) -> str:
        text = self.text
        while self.pos < len(text) and text[self.pos] in " \t\n":
            self.pos += 1
        return text[self.pos] if self.pos < len(text) else ""

    def _value(self, depth: int) -> Any:
        self.nodes += 1
        if depth > MAX_YAML_DEPTH or self.nodes > MAX_YAML_NODES:
            raise _YamlError("flow collection too deep or too large")
        char = self._space()
        if char == "[":
            return self._sequence(depth)
        if char == "{":
            return self._mapping(depth)
        if char in ("\"", "'"):
            return self._quoted()
        match = _FLOW_PLAIN.match(self.text, self.pos)
        self.pos = match.end()
        return _yaml_scalar(match.group(0))

    def _quoted(self) -> str:
        end = _closing_quote(self.text, self.pos)
        if end < 0:
            raise _YamlError("unterminated quoted scalar")
        value = _unquote_yaml(self.text[self.pos:end + 1])
        self.pos = end + 1
        return value

    def _sequence(self, depth: int) -> list:
        self.pos += 1
        items: list = []
        while True:
            char = self._space()
            if char == "]":
                self.pos += 1
                return items
            if not char:
                raise _YamlError("unterminated flow sequence")
            if char == ",":
                self.pos += 1
                continue
            before = self.pos
            items.append(self._value(depth + 1))
            if self.pos == before:
                raise _YamlError("unexpected character in flow sequence")

    def _mapping(self, depth: int) -> dict:
        self.pos += 1
        result: dict = {}
        while True:
            char = self._space()
            if char == "}":
                self.pos += 1
                return result
            if not char:
                raise _YamlError("unterminated flow mapping")
            if char == ",":
                self.pos += 1
                continue
            if char in ("\"", "'"):
                key = self._quoted()
            else:
                match = _FLOW_KEY.match(self.text, self.pos)
                key = match.group(0).strip()
                if not key:
                    raise _YamlError("unexpected character in flow mapping")
                self.pos = match.end()
            self.nodes += 1
            if self._space() == ":":
                self.pos += 1
                result[str(key)[:1024]] = self._value(depth + 1)
            else:
                result[str(key)[:1024]] = None


class _MiniYaml:
    """Built-in reader for the YAML subset deployment files use.

    Supported: block mappings and sequences, compact ``- key: value`` items,
    plain/quoted scalars, single-line (and short multi-line) flow collections,
    literal and folded block scalars, comments. Not supported: anchors, aliases
    and merge keys (kept as plain text), complex keys, tags (ignored). Lines
    that hold only a template action (``{{- if ... }}``) are skipped so that
    unrendered Helm templates still yield their literal parts.
    """

    def __init__(self, text: str) -> None:
        self.lines = text.split("\n")
        self.count = len(self.lines)
        self.pos = 0
        self.nodes = 0
        self._content: dict[int, str] = {}

    def parse(self) -> Any:
        if not self._skip():
            return None
        return self._block(self._indent(self.pos), 0)

    # -- line helpers -------------------------------------------------------

    def _indent(self, index: int) -> int:
        line = self.lines[index]
        return len(line) - len(line.lstrip(" "))

    def _text(self, index: int) -> str:
        cached = self._content.get(index)
        if cached is None:
            cached = _strip_yaml_comment(self.lines[index]).strip()
            self._content[index] = cached
        return cached

    def _skip(self) -> bool:
        """Advance to the next line that carries content; False at end of text."""
        while self.pos < self.count:
            line = self.lines[self.pos]
            if line and not line.isspace():
                stripped = line.lstrip()
                if stripped[0] != "#" and self._text(self.pos) and not (
                        stripped[0] == "{" and _TEMPLATE_LINE.match(line)):
                    return True
            self.pos += 1
        return False

    def _tick(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_YAML_NODES:
            raise _YamlError("document too large")

    @staticmethod
    def _is_item(content: str) -> bool:
        return content == "-" or content.startswith("- ") or content.startswith("-\t")

    # -- structure ----------------------------------------------------------

    def _block(self, indent: int, depth: int) -> Any:
        if depth > MAX_YAML_DEPTH:
            raise _YamlError("nesting too deep")
        content = self._text(self.pos)
        if self._is_item(content):
            return self._sequence(indent, depth)
        if _split_yaml_key(content) is not None:
            return self._mapping(indent, depth)
        self.pos += 1
        self._tick()
        return self._value(content, indent - 1, depth)

    def _sequence(self, indent: int, depth: int) -> list:
        items: list = []
        while self._skip():
            if self._indent(self.pos) != indent:
                break
            content = self._text(self.pos)
            if not self._is_item(content):
                break
            self._tick()
            rest = content[1:].lstrip(" \t")
            if not rest:
                self.pos += 1
                items.append(self._nested(indent, depth, False))
            elif self._is_item(rest) or _split_yaml_key(rest) is not None:
                # Re-read the remainder as a block that starts at its own column.
                offset = indent + len(content) - len(rest)
                self.lines[self.pos] = " " * offset + rest
                self._content[self.pos] = rest
                items.append(self._block(offset, depth + 1))
            else:
                self.pos += 1
                items.append(self._value(rest, indent, depth))
        return items

    def _mapping(self, indent: int, depth: int) -> dict:
        result: dict = {}
        while self._skip():
            current = self._indent(self.pos)
            if current < indent:
                break
            if current > indent:
                self.pos += 1          # stray deeper line: skip it and keep moving
                continue
            content = self._text(self.pos)
            if self._is_item(content):
                break
            pair = _split_yaml_key(content)
            self.pos += 1
            if pair is None:
                continue
            self._tick()
            key, rest = pair
            result[key] = self._value(rest, indent, depth) if rest else self._nested(indent, depth, True)
        return result

    def _nested(self, parent_indent: int, depth: int, sequence_at_parent: bool) -> Any:
        if not self._skip():
            return None
        indent = self._indent(self.pos)
        if indent > parent_indent:
            return self._block(indent, depth + 1)
        if sequence_at_parent and indent == parent_indent and self._is_item(self._text(self.pos)):
            if depth + 1 > MAX_YAML_DEPTH:
                raise _YamlError("nesting too deep")
            return self._sequence(indent, depth + 1)
        return None

    # -- scalars ------------------------------------------------------------

    def _value(self, rest: str, indent: int, depth: int) -> Any:
        """Value that starts on the current key/item line; ``self.pos`` is already past it."""
        if rest[:1] in "&!":
            props = _YAML_PROPS.match(rest)
            rest = rest[props.end():].strip() if props else rest
            if not rest:
                return self._nested(indent, depth, True)
        first = rest[0]
        if first in "|>":
            return self._block_scalar(first, indent)
        if first in "[{":
            return self._flow(rest)
        if first in "\"'":
            # Each continuation line is searched once: the scan resumes where the
            # previous one ran out instead of starting again at the opening quote.
            pattern = _DQ_END if first == '"' else _SQ_END
            closed = pattern.match(rest, 1)
            joined = 0
            while closed is None and self.pos < self.count and joined < MAX_YAML_JOIN \
                    and len(rest) < MAX_SCALAR_CHARS:
                resume = len(rest)
                rest += " " + self.lines[self.pos].strip()
                self.pos += 1
                joined += 1
                closed = pattern.match(rest, resume)
            return _unquote_yaml(rest)[:MAX_SCALAR_CHARS]
        # Plain scalar: more-indented lines that follow continue it.
        parts = [rest]
        while len(parts) <= MAX_YAML_JOIN and self._skip() and self._indent(self.pos) > indent:
            parts.append(self._text(self.pos))
            self.pos += 1
        return _yaml_scalar(rest) if len(parts) == 1 else " ".join(parts)[:MAX_SCALAR_CHARS]

    def _flow(self, rest: str) -> Any:
        if len(rest) > MAX_SCALAR_CHARS:
            return rest[:MAX_SCALAR_CHARS]      # oversized one-line collection: kept as text
        parts = [rest]
        size = len(rest)
        balance = rest.count("[") + rest.count("{") - rest.count("]") - rest.count("}")
        while balance > 0 and self.pos < self.count and len(parts) <= MAX_YAML_JOIN \
                and size < MAX_SCALAR_CHARS:
            piece = self._text(self.pos)
            self.pos += 1
            balance += piece.count("[") + piece.count("{") - piece.count("]") - piece.count("}")
            parts.append(piece)
            size += len(piece) + 1
        rest = " ".join(parts)[:MAX_SCALAR_CHARS]
        try:
            reader = _Flow(rest)
            value = reader.parse()
        except _YamlError:
            return rest[:MAX_SCALAR_CHARS]      # template braces and the like: keep the text
        self.nodes += reader.nodes
        if self.nodes > MAX_YAML_NODES:
            raise _YamlError("document too large")
        return value

    def _block_scalar(self, style: str, indent: int) -> str:
        parts: list[str] = []
        size = 0
        body_indent = -1
        while self.pos < self.count:
            line = self.lines[self.pos]
            if line and not line.isspace():
                current = len(line) - len(line.lstrip(" "))
                if current <= indent:
                    break
                if body_indent < 0:
                    body_indent = current
                line = line[min(body_indent, current):]
            else:
                line = ""
            self.pos += 1
            if size < MAX_SCALAR_CHARS:
                parts.append(line)
                size += len(line) + 1
        while parts and not parts[-1]:
            parts.pop()
        return ("\n" if style == "|" else " ").join(parts)[:MAX_SCALAR_CHARS]


def _split_yaml_documents(text: str) -> list[str]:
    documents: list[str] = []
    current: list[str] = []
    for line in text.split("\n", MAX_LINES)[:MAX_LINES]:
        if line[:3] == "---":
            match = _DOC_START.match(line)
            if match:
                documents.append("\n".join(current))
                current = []
                rest = match.group(1) or ""
                if rest and rest[0] not in "#|>":
                    current.append(rest)
                continue
        elif line[:3] == "..." and _DOC_END.match(line):
            documents.append("\n".join(current))
            current = []
            continue
        current.append(line)
    documents.append("\n".join(current))
    return [doc for doc in documents if doc.strip()][:MAX_YAML_DOCS]


def _pyyaml_precheck(chunk: str) -> bool:
    """Cheap refusal of text that would make PyYAML slow or recurse deeply."""
    aliases = len(_YAML_ALIAS.findall(chunk))
    if aliases > MAX_YAML_ALIASES:
        return False
    # Nested merges multiply mapping size (a merge of two aliases doubles it at
    # every level), so text with merge keys is accepted only with a few aliases.
    if aliases > MAX_YAML_MERGE_ALIASES and _YAML_MERGE_KEY.search(chunk):
        return False
    if _YAML_DEEP_INDENT.search(chunk) or _YAML_DASH_RUN.search(chunk):
        return False
    depth = 0
    for char in re.findall(r"[\[\]{}]", chunk):
        if char in "[{":
            depth += 1
            if depth > MAX_YAML_DEPTH // 2:
                return False
        elif depth:
            depth -= 1
    return True


def _plain(value: Any, budget: list, depth: int = 0) -> Any:
    """Copy a loaded YAML value into plain dict/list/scalar form within a node budget."""
    budget[0] -= 1
    if budget[0] < 0 or depth > MAX_YAML_DEPTH:
        raise _YamlError("document too large or too deep")
    if isinstance(value, dict):
        result: dict = {}
        for key, item in value.items():
            result[_name(key, 1024) if not isinstance(key, str) else key[:1024]] = _plain(item, budget, depth + 1)
        return result
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(item, budget, depth + 1) for item in value]
    if value is None or isinstance(value, (bool, float)):
        return value
    if isinstance(value, int):
        return value if value.bit_length() <= 64 else "<large integer>"
    if isinstance(value, str):
        return value[:MAX_SCALAR_CHARS]
    if isinstance(value, (bytes, bytearray)):
        return "<binary>"
    return str(value)[:200]


def _load_yaml(text: str) -> tuple[list, int]:
    """Read every document in ``text``. Returns ``(documents, unreadable_count)``.

    PyYAML's pure-Python ``safe_load`` is used when it is installed and the
    document passes the pre-check and fits the PyYAML character budget; its C
    loader is avoided because it can exhaust the C stack on deep nesting. Any
    failure falls through to the built-in reader.
    """
    documents: list = []
    errors = 0
    budget = [MAX_YAML_NODES]
    pyyaml_chars = PYYAML_MAX_CHARS
    for chunk in _split_yaml_documents(text):
        loaded: Any = None
        done = False
        if _yaml is not None and len(chunk) <= pyyaml_chars and _pyyaml_precheck(chunk):
            pyyaml_chars -= len(chunk)
            try:
                loaded = _yaml.safe_load(chunk)
                done = True
            except Exception:  # noqa: BLE001 - third-party parser on hostile text; fall back
                done = False
        try:
            if not done:
                loaded = _MiniYaml(chunk).parse()
            documents.append(_plain(loaded, budget))
        except (_YamlError, RecursionError):
            errors += 1
    return documents, errors


_SEXAGESIMAL = re.compile(r"(?<![\w.:/\-])([0-9]{1,5}(?::[0-5]?[0-9]){1,2})(?![\w.:/\-])")
_DECIMAL_TOKEN = re.compile(r"(?<![\w.:])[0-9]{1,12}(?![\w.:])")


def _sexagesimal_map(text: str) -> dict[int, str]:
    """Map base-60 integers back to the ``host:container`` text they were read from.

    YAML 1.1 (PyYAML) reads an unquoted ``2222:22`` as the integer 133342; the
    compose tools read it as a port mapping. The original text is recovered
    only when the decimal form of the integer does not itself occur in the text.
    """
    found: dict[int, str] = {}
    if ":" not in text:
        return found
    for index, match in enumerate(_SEXAGESIMAL.finditer(text)):
        if index >= 20_000 or len(found) >= 2_000:
            break
        token = match.group(1)
        value = 0
        for part in token.split(":"):
            value = value * 60 + int(part)
        found.setdefault(value, token)
    if not found:
        return found
    written = set(_DECIMAL_TOKEN.findall(text))
    return {value: token for value, token in found.items() if str(value) not in written}


def _yaml_review_start(text: Any, out: _Out, prefix: str) -> tuple[str, list]:
    """Shared front end of the YAML reviewers: bound, load, report unreadable documents."""
    raw = _prepare(text, out)
    if raw.count("\n") >= MAX_LINES:
        out.limit(f"only the first {MAX_LINES} lines were read")
    documents, errors = _load_yaml(raw)
    if errors:
        out.add("iac.parse-error", "YAML could not be read structurally", "info", 0.9,
                evidence=f"{errors} document(s) skipped by the structural checks",
                detail={"documents_unreadable": errors, "documents_read": len(documents)})
        _scan_text_credentials(out, prefix, raw, "", "unparsed text")
    return raw, documents


# ---------------------------------------------------------------------------
# Dockerfile
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DockerInstruction:
    """One Dockerfile instruction. ``arguments`` is redacted and length-bounded."""

    line: int
    keyword: str
    arguments: str
    flags: tuple = ()
    stage: int = -1          # index of the stage it belongs to, -1 before the first FROM
    onbuild: bool = False

    def to_dict(self) -> dict:
        return {"line": self.line, "keyword": self.keyword, "arguments": self.arguments,
                "flags": list(self.flags), "stage": self.stage, "onbuild": self.onbuild}


@dataclass(frozen=True)
class DockerStage:
    """One build stage (a ``FROM`` instruction)."""

    index: int
    line: int
    image: str               # after one pass of ARG default substitution
    name: str = ""           # ``AS`` alias, lower-case
    parent: int = -1         # index of the earlier stage this one is built FROM, else -1
    pin: str = ""            # digest | tag | latest | untagged | templated | scratch | stage | empty

    def to_dict(self) -> dict:
        return {"index": self.index, "line": self.line, "image": self.image, "name": self.name,
                "parent": self.parent, "pin": self.pin}


@dataclass(frozen=True)
class Dockerfile:
    """Redacted model of a Dockerfile: instructions in file order and build stages."""

    instructions: tuple = ()
    stages: tuple = ()
    escape: str = "\\"
    truncated: bool = False  # line or model ceilings were reached
    unknown_lines: int = 0   # logical lines that do not start with a Dockerfile keyword

    @property
    def final_stage(self) -> Optional[DockerStage]:
        return self.stages[-1] if self.stages else None

    def to_dict(self) -> dict:
        return {"instructions": [item.to_dict() for item in self.instructions],
                "stages": [stage.to_dict() for stage in self.stages], "escape": self.escape,
                "truncated": self.truncated, "unknown_lines": self.unknown_lines}


@dataclass
class _Ins:
    """Internal instruction with unredacted arguments; never leaves this module."""

    line: int
    keyword: str
    args: str
    flags: tuple = ()
    stage: int = -1
    onbuild: bool = False


_DOCKER_KEYWORDS = frozenset({
    "ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "HEALTHCHECK", "LABEL",
    "MAINTAINER", "RUN", "SHELL", "STOPSIGNAL", "USER", "VOLUME", "WORKDIR",
})
_DOCKER_FLAGGED = frozenset({"ADD", "COPY", "FROM", "HEALTHCHECK", "RUN"})
_DOCKER_COMMANDS = frozenset({"RUN", "CMD", "ENTRYPOINT", "HEALTHCHECK"})
_DOCKER_ESCAPE = re.compile(r"(?i)#\s{0,8}escape\s{0,8}=\s{0,8}([\\`])\s{0,8}$")
_DOCKER_DIRECTIVE = re.compile(r"#\s{0,8}[A-Za-z]{1,16}\s{0,8}=\s{0,8}\S{1,64}\s{0,8}$")
_DOCKER_HEREDOC = re.compile(r"(?<![^\s])<<(-?)[\"']?([A-Za-z_][A-Za-z0-9_.]{0,63})[\"']?")
_DOCKER_PAIR = re.compile(
    r"(?<![A-Za-z0-9_.\-\"'])[\"']?([A-Za-z_][A-Za-z0-9_.\-]{0,127})[\"']?="
    r"(\"(?:[^\"\\]|\\.){0,2000}\"|'[^']{0,2000}'|(?:[^\s\\]|\\.){0,2000})")
_DOCKER_VAR = re.compile(
    r"\$(?:\{([A-Za-z_][A-Za-z0-9_]{0,127})(?::?-([^{}$]{0,256}))?\}|([A-Za-z_][A-Za-z0-9_]{0,127}))")
_SHELL_SPLIT = re.compile(r"[;\n]|&&|\|\|")
_DOWNLOAD = re.compile(r"(?<![A-Za-z0-9_\-.])(?:curl|wget)(?![A-Za-z0-9_\-])")
_SHELL_HEAD = re.compile(
    r"\s{0,4}(?:sudo\s{1,4}(?:-[A-Za-z]{1,4}\s{1,4}){0,3})?(?:/(?:usr/)?(?:local/)?bin/)?(?:env\s{1,4})?"
    r"((?:ba|z|da|k|a)?sh|python[0-9.]{0,4}|perl|ruby|node)(?![A-Za-z0-9_\-])")
_SHELL_SUBST = re.compile(
    r"(?<![A-Za-z0-9_\-.])((?:ba|z|da|k|a)?sh|source|eval)\s[^|\n]{0,120}?(?:\$\(|<\(|`)\s{0,4}"
    r"(?:curl|wget)(?![A-Za-z0-9_\-])")
_TLS_OFF = re.compile(
    r"(?i)(?<![A-Za-z0-9_\-])(--no-check-certificate|--insecure(?![A-Za-z\-])|--trusted-host"
    r"|--allow-unauthenticated|--allow-insecure-repositories|--allow-untrusted|--nogpgcheck"
    r"|--no-gpg-check|--force-yes"
    r"|GIT_SSL_NO_VERIFY[=\s]{1,3}[\"']?(?:1|true)|NODE_TLS_REJECT_UNAUTHORIZED[=\s]{1,3}[\"']?0"
    r"|PYTHONHTTPSVERIFY[=\s]{1,3}[\"']?0|strict-ssl[=\s]{1,3}false|sslverify[=\s]{1,3}(?:false|0)"
    r"|check-certificate[=\s]{1,3}off)")
_CONTEXT_SOURCES = frozenset({".", "./", "*", "./*"})
_SSH_KEY_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"})
_SSH_PUBLIC_NAMES = frozenset({"known_hosts", "config", "authorized_keys"})
_SECRET_FILE_NAMES = frozenset({
    ".npmrc", ".netrc", ".pypirc", ".git-credentials", ".htpasswd", ".dockercfg", ".pgpass",
    "kubeconfig", "credentials.json", "terraform.tfstate", "terraform.tfvars", "secrets.yml",
    "secrets.yaml", "secrets.json",
})
_SECRET_FILE_TAILS = (".aws/credentials", ".docker/config.json", ".kube/config")
_SECRET_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")
_SAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults", ".tpl")
_REMOTE_PREFIXES = ("http://", "https://", "ftp://", "git://", "ssh://", "git@")


def _docker_subst(text: str, values: dict) -> str:
    """One pass of ``$VAR`` / ``${VAR}`` / ``${VAR:-default}``; unknown names stay as written."""
    if "$" not in text:
        return text

    def _value(match: "re.Match") -> str:
        name = match.group(1) or match.group(3)
        if name in values:
            return values[name]
        return match.group(2) if match.group(2) is not None else match.group(0)

    return _DOCKER_VAR.sub(_value, text[:2_048])


def _docker_pairs(args: str, limit: int = 200) -> list:
    """``key=value`` pairs of an ENV/ARG/LABEL instruction (values unquoted)."""
    pairs: list = []
    for match in _DOCKER_PAIR.finditer(args):
        if len(pairs) >= limit:
            break
        pairs.append((match.group(1), _unquoted(match.group(2))))
    return pairs


def _docker_named_values(ins: _Ins) -> list:
    """(name, value) pairs of ENV/ARG/LABEL; value is None for an ARG without a default."""
    first = ins.args.split(None, 1)
    if not first:
        return []
    if ins.keyword == "ENV" and "=" not in first[0]:      # legacy ``ENV NAME value``
        return [(first[0][:128], _unquoted(first[1]) if len(first) > 1 else "")]
    pairs = _docker_pairs(ins.args)
    if ins.keyword == "ARG":
        named = {key for key, _value in pairs}
        for token in ins.args.split(None, 50)[:50]:
            if "=" not in token and token not in named and token.isidentifier() and len(token) <= 128:
                pairs.append((token, None))
    return pairs


def _read_dockerfile(raw: str) -> tuple[list, str, bool, int]:
    """Logical instructions of a Dockerfile: ``(instructions, escape, truncated, unknown_lines)``."""
    lines = raw.split("\n", MAX_LINES)
    truncated = len(lines) > MAX_LINES
    del lines[MAX_LINES:]
    escape = "\\"
    for line in lines[:8]:                 # parser directives sit on the first lines only
        head = line.strip()[:200]
        directive = _DOCKER_ESCAPE.match(head)
        if directive:
            escape = directive.group(1)
        if not _DOCKER_DIRECTIVE.match(head):
            break
    instructions: list = []
    unknown = 0
    index = 0
    count = len(lines)
    while index < count:
        current: Optional[str] = lines[index].strip()
        index += 1
        if not current or current[0] == "#":
            continue
        line_no = index
        parts: list[str] = []
        size = 0
        while current is not None:
            more = current.endswith(escape)
            if more:
                current = current[:-1].rstrip()
            if size < MAX_INSTRUCTION_CHARS:
                parts.append(current[:MAX_INSTRUCTION_CHARS - size])
                size += len(current) + 1
            if not more:
                break
            current = None
            while index < count:           # comments and blank lines inside a continuation are dropped
                candidate = lines[index].strip()
                index += 1
                if candidate and candidate[0] != "#":
                    current = candidate
                    break
        head_rest = " ".join(parts).split(None, 1)
        if not head_rest:
            continue
        keyword = head_rest[0].upper() if len(head_rest[0]) <= 16 else ""
        rest = head_rest[1] if len(head_rest) > 1 else ""
        onbuild = keyword == "ONBUILD"
        if onbuild:
            inner = rest.split(None, 1)
            keyword = inner[0].upper() if inner and len(inner[0]) <= 16 else ""
            rest = inner[1] if len(inner) > 1 else ""
        if keyword not in _DOCKER_KEYWORDS:
            unknown += 1
            continue
        flags: list[str] = []
        if keyword in _DOCKER_FLAGGED:
            while rest.startswith("--") and len(flags) < 8:
                cut = rest.split(None, 1)
                flags.append(cut[0][:200])
                rest = cut[1] if len(cut) > 1 else ""
        if "<<" in rest and keyword in ("RUN", "COPY", "ADD"):
            for marker in _DOCKER_HEREDOC.findall(rest[:2_048])[:4]:
                strip_tabs, delimiter = marker
                body: list[str] = []
                body_size = 0
                while index < count:
                    candidate = lines[index]
                    index += 1
                    if (candidate.strip() if strip_tabs else candidate.rstrip()) == delimiter:
                        break
                    if body_size < MAX_INSTRUCTION_CHARS:
                        body.append(candidate[:MAX_LINE_CHARS])
                        body_size += min(len(candidate), MAX_LINE_CHARS) + 1
                rest = (rest + "\n" + "\n".join(body))[:MAX_INSTRUCTION_CHARS]
        instructions.append(_Ins(line_no, keyword, rest, tuple(flags), -1, onbuild))
        if len(instructions) >= MAX_INSTRUCTIONS:
            truncated = truncated or index < count
            break
    return instructions, escape, truncated, unknown


def _docker_stages(instructions: list) -> list:
    """Assign each instruction to its stage and describe the stages."""
    stages: list = []
    by_name: dict[str, int] = {}
    global_args: dict[str, str] = {}
    for ins in instructions:
        if ins.keyword != "FROM" or ins.onbuild:
            ins.stage = len(stages) - 1
            if not stages and ins.keyword == "ARG":
                for key, value in _docker_pairs(ins.args, 20):
                    if len(global_args) < 200:
                        global_args[key] = value[:512]
            continue
        tokens = ins.args.split(None, 3)
        image = _docker_subst(tokens[0], global_args) if tokens else ""
        alias = tokens[2].lower()[:64] if len(tokens) >= 3 and tokens[1].lower() == "as" else ""
        index = len(stages)
        low = image.lower()
        parent = by_name.get(low, -1)
        if parent < 0 and low.isascii() and low.isdigit() and len(low) <= 5 and int(low) < index:
            parent = int(low)
        if parent >= 0:
            pin = "stage"
        elif low == "scratch":
            pin = "scratch"
        else:
            pin = _image_pin(image)
        stages.append(DockerStage(index, ins.line, _scrub_shapes(_name(image, 300)), alias, parent, pin))
        if alias:
            by_name[alias] = index
        ins.stage = index
    return stages


def _docker_credentials(out: _Out, ins: _Ins) -> tuple[list, list, list]:
    """Credentials in one instruction: ``(found, weak, pairs)``.

    ``found`` holds ``(name, _Cred)``; ``weak`` holds credential-looking ARG/ENV
    names that carry no literal value in the file; ``pairs`` holds the
    ``(name, value)`` pairs of an ENV/ARG/LABEL instruction.
    """
    found: list = []
    weak: list = []
    pairs: list = []
    if ins.keyword in ("ENV", "ARG", "LABEL"):
        pairs = _docker_named_values(ins)
        for key, value in pairs:
            cred = _probe(out, key, value) if value else None
            if cred:
                found.append((key, cred))
            elif ins.keyword != "LABEL" and _HOT_NAME.search(key) and _credential_name(key) and (
                    (ins.keyword == "ARG" and not value) or (value and _literal_value(value) is None)):
                weak.append(key)
    elif ins.keyword in _DOCKER_COMMANDS:
        text = ins.args
        if text.startswith("["):                  # exec form: read the array as one command line
            try:
                loaded = json.loads(text[:MAX_INSTRUCTION_CHARS])
            except (ValueError, RecursionError):
                loaded = None
            text = _command_text(loaded) or text
        found.extend(_command_credentials(out, text))
    return found, weak, pairs


def _docker_public_arguments(ins: _Ins, found: list) -> str:
    """Instruction arguments for the public model: known secrets masked, then pattern-scrubbed."""
    text = ins.args
    if found and ins.keyword == "ENV":
        first = text.split(None, 1)
        if first and "=" not in first[0]:             # legacy form has no '=' for the scrubber
            return clip(f"{first[0]} {redact(found[0][1].secret)}", 400)
    for _key, cred in found:
        if len(cred.secret) < 4:                      # too short for substring masking
            text = text.replace("=" + cred.secret, "=" + redact(cred.secret))
    return _scrub(clip(_mask(text, [cred.secret for _key, cred in found]), 400))


def parse_dockerfile(text: Any) -> Dockerfile:
    """Read Dockerfile text into a redacted instruction/stage model.

    Never raises for malformed text: lines that do not start with a Dockerfile
    keyword are counted in ``unknown_lines`` and skipped. At most
    ``MAX_MODEL_ITEMS`` instructions and stages are kept (``truncated`` is set
    when more exist or when the line ceiling was reached).
    """
    out = _Out()
    raw = _prepare(text, out)
    instructions, escape, truncated, unknown = _read_dockerfile(raw)
    stages = _docker_stages(instructions)
    public = []
    for ins in instructions[:MAX_MODEL_ITEMS]:
        found, _weak, _pairs = _docker_credentials(out, ins)
        public.append(DockerInstruction(
            ins.line, ins.keyword, _docker_public_arguments(ins, found),
            tuple(_scrub(clip(flag, 200)) for flag in ins.flags), ins.stage, ins.onbuild))
    truncated = truncated or len(raw) >= MAX_IAC_CHARS or len(instructions) > MAX_MODEL_ITEMS \
        or len(stages) > MAX_MODEL_ITEMS
    return Dockerfile(tuple(public), tuple(stages[:MAX_MODEL_ITEMS]), escape, truncated, unknown)


def _secret_file(source: str) -> Optional[tuple[str, str]]:
    """(description, severity) when a COPY/ADD source name suggests key or credential material."""
    path = source.strip().replace("\\", "/").lower()[:512]
    base = path.rstrip("/").rsplit("/", 1)[-1]
    if not base or base.endswith(_SAMPLE_SUFFIXES):
        return None
    if base in _SSH_KEY_NAMES or base == ".ssh" or (
            "/.ssh/" in "/" + path and not base.endswith(".pub") and base not in _SSH_PUBLIC_NAMES):
        return "SSH identity file or directory", "medium"
    if base == ".env" or base.startswith(".env."):
        return "environment file", "low"
    if base in _SECRET_FILE_NAMES or path.endswith(_SECRET_FILE_TAILS):
        return "credential or state file", "low"
    if base.endswith(_SECRET_FILE_SUFFIXES):
        return "key or certificate container", "low"
    return None


def _docker_sources(args: str) -> list[str]:
    """Source operands of COPY/ADD (shell or JSON-array form), without the destination."""
    text = args.split("\n", 1)[0].strip()
    tokens: list[str] = []
    if text.startswith("["):
        try:
            loaded = json.loads(text[:4_096])
        except (ValueError, RecursionError):
            loaded = None
        if isinstance(loaded, list):
            tokens = [item for item in loaded[:50] if isinstance(item, str)]
    if not tokens:
        tokens = [token.strip("\"'") for token in text.split(None, 50)[:50]]
    tokens = [token for token in tokens if token and not token.startswith("<<")]
    return tokens[:-1] if len(tokens) > 1 else tokens


def _docker_run_checks(out: _Out, ins: _Ins, where: str) -> None:
    text = ins.args
    piped = ""
    lax: list[str] = []
    if "curl" in text or "wget" in text:
        segments = _SHELL_SPLIT.split(text, MAX_COMMANDS)
        if len(segments) > MAX_COMMANDS:
            del segments[MAX_COMMANDS:]
        for segment in segments:
            if "curl" not in segment and "wget" not in segment:
                continue
            if not piped and "|" in segment:
                downloading = False
                for part in segment.split("|", 16):
                    if downloading and _SHELL_HEAD.match(part):
                        piped = segment
                        break
                    downloading = downloading or bool(_DOWNLOAD.search(part))
            if not piped and ("$(" in segment or "<(" in segment or "`" in segment) \
                    and _SHELL_SUBST.search(segment):
                piped = segment
            if "curl" in segment and "curl -k" not in lax:
                for token in segment.split(None, 200)[:200]:
                    if token[:1] == "-" and token[:2] != "--" and "k" in token and token[1:].isalpha():
                        lax.append("curl -k")
                        break
    if piped:
        out.add("dockerfile.pipe-to-shell", "Download piped into a shell or interpreter in RUN",
                "medium", 0.8 if "http://" in piped else 0.7, evidence=clip(piped.strip(), 300),
                location=where, detail={"plain_http": "http://" in piped},
                refs=(_REF_DOCKER, _REF_DOCKER_SEC))
    _docker_tls_check(out, text, where, lax)


def _docker_tls_check(out: _Out, text: str, where: str, lax: Optional[list] = None) -> None:
    flags = list(lax or [])
    low = text.lower()
    if not flags and "--" not in low and "ssl" not in low and "verify" not in low \
            and "certificate" not in low and "tls" not in low:
        return
    for index, match in enumerate(_TLS_OFF.finditer(text)):
        if index >= 50:
            break
        flag = " ".join(match.group(1).lower().split())
        if flag not in flags:
            flags.append(flag)
    if flags:
        flags.sort()
        out.add("dockerfile.tls-verification-disabled",
                "Certificate or signature verification turned off", "low", 0.6,
                evidence="settings: " + ", ".join(flags[:MAX_ITEMS]), location=where,
                detail={"settings": flags[:MAX_ITEMS]}, refs=(_REF_DOCKER_SEC,))


def _docker_copy_checks(out: _Out, ins: _Ins, where: str, in_final: bool) -> None:
    flags = [flag.lower() for flag in ins.flags]
    sources = _docker_sources(ins.args)
    if ins.keyword == "ADD" and not any(flag.startswith("--checksum=") for flag in flags):
        for source in sources:
            if source.lower().startswith(_REMOTE_PREFIXES):
                out.add("dockerfile.add-remote-url", "ADD fetches a remote source", "low",
                        0.7 if source.lower().startswith(("http://", "ftp://")) else 0.6,
                        evidence=f"ADD {clip(source, 200)}", location=where,
                        detail={"source": clip(source, 200)}, refs=(_REF_DOCKER,))
                break
    if any(flag.startswith("--from=") for flag in flags):
        return                                   # copied from another stage or image, not the context
    if in_final and any(source in _CONTEXT_SOURCES for source in sources):
        out.add("dockerfile.copy-build-context", "Whole build context copied into the final stage",
                "low", 0.4, evidence=f"{ins.keyword} {clip(ins.args, 120)}", location=where,
                refs=(_REF_DOCKER,))
    for source in sources:
        hit = _secret_file(source)
        if hit:
            out.add("dockerfile.secret-file-copied", "File that may hold credentials or keys is copied",
                    hit[1], 0.6 if hit[1] == "medium" else 0.5,
                    evidence=f"{ins.keyword} {clip(source, 200)} ({hit[0]})", location=where,
                    detail={"source": clip(source, 200), "what": hit[0], "final_stage_chain": in_final},
                    refs=(_REF_DOCKER_SECRETS,))


def _check_dockerfile(out: _Out, instructions: list, stages: list) -> None:
    if not instructions:
        return
    if not stages:
        out.add("dockerfile.no-from", "Dockerfile instructions without a FROM instruction", "info", 0.6,
                evidence=f"{len(instructions)} instruction(s), first is {instructions[0].keyword}",
                location=f"line {instructions[0].line}", refs=(_REF_DOCKER,))
    final = len(stages) - 1
    chain: set[int] = set()
    cursor = final
    while cursor >= 0:                 # a parent always has a lower index, so this ends
        chain.add(cursor)
        cursor = stages[cursor].parent

    # Pass 1: credentials first, so later evidence can mask them wherever they recur.
    variables: dict[str, str] = {}
    last_user: dict[int, _Ins] = {}
    for ins in instructions:
        where = f"line {ins.line}"
        found, weak, pairs = _docker_credentials(out, ins)
        for key, cred in found:
            _emit_credential(out, "dockerfile", key, cred, where, f"{ins.keyword} instruction")
        for key in weak:
            out.add("dockerfile.credential-build-arg",
                    "Credential-looking build argument or environment variable", "low", 0.5,
                    evidence=f"{ins.keyword} {_name(key, 80)}", location=where,
                    detail={"name": _name(key, 80), "instruction": ins.keyword},
                    refs=(_REF_DOCKER_SECRETS,))
        if ins.keyword in ("ENV", "ARG"):
            for key, value in pairs:
                if value is not None and len(variables) < 500:
                    variables[key] = value[:512]
        elif ins.keyword == "USER" and not ins.onbuild:
            last_user[ins.stage] = ins

    # Pass 2: structure.
    for stage in stages:
        in_final = stage.index in chain
        detail = {"image": stage.image, "pin": stage.pin, "final_stage_chain": in_final}
        if stage.pin in ("latest", "untagged"):
            out.add("dockerfile.base-image-unpinned", "Base image without a fixed tag or digest", "low",
                    0.7 if in_final else 0.5, evidence=f"FROM {stage.image}",
                    location=f"line {stage.line}", detail=detail, refs=(_REF_DOCKER,))
        elif stage.pin == "templated":
            out.add("dockerfile.base-image-unresolved", "Base image is set by a build variable", "info",
                    0.5, evidence=f"FROM {stage.image}", location=f"line {stage.line}", detail=detail,
                    refs=(_REF_DOCKER,))
    if stages:
        user_ins = None
        cursor = final
        while cursor >= 0 and user_ins is None:
            user_ins = last_user.get(cursor)
            cursor = stages[cursor].parent
        if user_ins is None:
            out.add("dockerfile.no-user", "No USER instruction for the final image", "low", 0.4,
                    evidence=f"FROM {stages[final].image}", location=f"line {stages[final].line}",
                    detail={"base_image": stages[final].image}, refs=(_REF_DOCKER, _REF_DOCKER_SEC))
        else:
            user = _docker_subst(user_ins.args, variables).split(":", 1)[0].strip().strip("\"'").lower()
            if user in ("root", "0"):
                out.add("dockerfile.root-user", "Final image runs as root by its USER instruction",
                        "low", 0.6, evidence=f"USER {clip(user_ins.args, 80)}",
                        location=f"line {user_ins.line}", refs=(_REF_DOCKER, _REF_DOCKER_SEC))
    for ins in instructions:
        where = f"line {ins.line}"
        if ins.keyword == "RUN":
            _docker_run_checks(out, ins, where)
        elif ins.keyword == "ENV":
            _docker_tls_check(out, ins.args, where)
        elif ins.keyword in ("ADD", "COPY"):
            _docker_copy_checks(out, ins, where, ins.stage in chain or not stages)
        elif ins.keyword == "EXPOSE":
            ports: set[int] = set()
            for token in _docker_subst(ins.args, variables).split(None, 64)[:64]:
                span = _port_span(token.split("/", 1)[0])
                if span:
                    ports.update(_admin_ports_in(*span))
            if ports:
                labels = _port_labels(sorted(ports))
                out.add("dockerfile.management-port-exposed",
                        "EXPOSE lists a database, remote shell or admin port", "info", 0.4,
                        evidence="EXPOSE " + ", ".join(labels), location=where,
                        detail={"ports": labels}, refs=(_REF_DOCKER,))


def review_dockerfile(text: Any) -> list[Signal]:
    """Review signals for the text of one Dockerfile, highest review priority first."""
    out = _Out()
    raw = _prepare(text, out)
    instructions, _escape, truncated, _unknown = _read_dockerfile(raw)
    if truncated:
        out.limit(f"only the first {MAX_LINES} lines or {MAX_INSTRUCTIONS} instructions were read")
    _check_dockerfile(out, instructions, _docker_stages(instructions))
    return out.finish()


# ---------------------------------------------------------------------------
# Environment files
# ---------------------------------------------------------------------------

_ENV_LINE = re.compile(
    r"\s{0,64}(?:export\s{1,4})?([A-Za-z_][A-Za-z0-9_.\-]{0,127})\s{0,4}=\s{0,4}(.{0,256})")
_DEBUG_NAMES = frozenset({"debug", "app_debug", "flask_debug", "django_debug", "wp_debug",
                          "symfony_debug", "laravel_debug", "debug_mode"})
_ENV_NAMES = frozenset({"app_env", "node_env", "rails_env", "flask_env", "environment",
                        "symfony_env", "aspnetcore_environment", "django_env"})
_DEV_VALUES = frozenset({"dev", "develop", "development", "local", "debug", "test", "testing"})


def review_env_file(text: Any) -> list[Signal]:
    """Review signals for the text of one ``.env``-style file (``NAME=value`` lines)."""
    out = _Out()
    raw = _prepare(text, out)
    _scan_text_credentials(out, "env", raw, "", "environment file")
    for number, line in enumerate(raw.split("\n", MAX_TEXT_SCAN_LINES)[:MAX_TEXT_SCAN_LINES], 1):
        if "=" not in line:
            continue
        match = _ENV_LINE.match(line[:512])
        if not match:
            continue
        name = match.group(1).lower()
        value = _unquoted(_drop_trailing_comment(match.group(2).strip())).strip().lower()
        if (name in _DEBUG_NAMES or name.endswith("_debug")) and value in _TRUE_WORDS:
            out.add("env.debug-enabled", "Debug switch is on", "low", 0.5,
                    evidence=f"{match.group(1)}={value}", location=f"line {number}",
                    detail={"name": match.group(1)}, refs=(_REF_IAC,))
        elif name in _ENV_NAMES and value in _DEV_VALUES:
            out.add("env.debug-enabled", "Environment name is a development value", "low", 0.4,
                    evidence=f"{match.group(1)}={value}", location=f"line {number}",
                    detail={"name": match.group(1)}, refs=(_REF_IAC,))
    return out.finish()


# ---------------------------------------------------------------------------
# Shared helpers of the YAML reviewers
# ---------------------------------------------------------------------------

def _bounded(out: _Out, value: Any, what: str) -> list:
    """``value`` as a list of at most ``MAX_LIST_ITEMS`` entries; a longer list is noted."""
    items = _as_list(value)
    if len(items) > MAX_LIST_ITEMS:
        out.limit(f"only the first {MAX_LIST_ITEMS} entries of a {what} list were read")
        return items[:MAX_LIST_ITEMS]
    return items


def _env_pairs(out: _Out, value: Any) -> list:
    """(name, value) pairs of an ``environment``-style mapping or ``NAME=value`` list."""
    pairs: list = []
    if isinstance(value, dict):
        if len(value) > MAX_LIST_ITEMS:
            out.limit(f"only the first {MAX_LIST_ITEMS} entries of an environment mapping were read")
        for key, item in list(value.items())[:MAX_LIST_ITEMS]:
            pairs.append((str(key)[:256], item))
    else:
        for item in _bounded(out, value, "environment"):
            if isinstance(item, str) and "=" in item:
                key, _sep, rest = item.partition("=")
                pairs.append((key.strip()[:256], rest))
            elif isinstance(item, dict):
                pairs.extend((str(key)[:256], inner) for key, inner in list(item.items())[:8])
    return pairs


def _command_text(value: Any) -> str:
    """A command given as a string or list, as one bounded line of text."""
    if isinstance(value, str):
        return value[:MAX_INSTRUCTION_CHARS]
    if isinstance(value, list):
        return " ".join(str(item)[:2_048] for item in value[:200]
                        if isinstance(item, (str, int, float)))[:MAX_INSTRUCTION_CHARS]
    return ""


def _broad_capabilities(value: Any) -> list[str]:
    names = set()
    for item in _as_list(value)[:64]:
        if isinstance(item, str):
            name = item.strip().upper()[:40]
            names.add(name[4:] if name.startswith("CAP_") else name)
    return sorted(names & _BROAD_CAPS)


def _is_zero(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    return value == 0 if isinstance(value, int) else isinstance(value, str) and value.strip() == "0"


# ---------------------------------------------------------------------------
# docker-compose
# ---------------------------------------------------------------------------

_HOST_NAMESPACE_KEYS = ("network_mode", "pid", "ipc", "uts", "userns_mode")
_UNCONFINED_OPTS = frozenset({
    "seccomp:unconfined", "seccomp=unconfined", "apparmor:unconfined", "apparmor=unconfined",
    "no-new-privileges:false", "no-new-privileges=false", "label:disable", "label=disable",
    "systempaths=unconfined", "systempaths:unconfined",
})


def _compose_volume(volume: Any) -> tuple[str, bool]:
    """(host path, read-only) of a bind mount; an empty path for named volumes and the rest."""
    if isinstance(volume, dict):
        source = volume.get("source")
        kind = volume.get("type")
        if isinstance(source, str) and (kind == "bind" or (kind is None and source[:1] in "/~$")):
            return source[:512], _truthy(volume.get("read_only"))
        return "", False
    if not isinstance(volume, str):
        return "", False
    parts = volume.strip()[:1_024].split(":")
    if len(parts) < 2 or parts[0][:1] not in ("/", "~", "$"):
        return "", False
    source = parts[0]
    if source.startswith("${") and "}" not in source and len(parts) > 2:
        source = ":".join(parts[:2])                 # ${VAR:-default} was split at its colon
    return source[:512], "ro" in parts[-1].split(",") and len(parts) > 2


def _compose_port(entry: Any, base60: dict) -> Optional[tuple]:
    """``(host_ip, published span or None, target span, text)`` of one ``ports`` entry."""
    if isinstance(entry, dict):
        target = _port_span(entry.get("target") if not isinstance(entry.get("target"), str)
                            else entry["target"])
        if target is None:
            return None
        raw_published = entry.get("published")
        published = _port_span(raw_published) if raw_published is not None else None
        host_ip = str(entry.get("host_ip") or "")[:64]
        shown = f"{host_ip}:{_name(raw_published, 16)}:{_name(entry.get('target'), 16)}"
        return host_ip, published, target, shown.lstrip(":")
    if isinstance(entry, int) and not isinstance(entry, bool):
        entry = base60.get(entry, str(entry)) if entry.bit_length() <= 64 else ""
    if not isinstance(entry, str):
        return None
    text = entry.strip()[:200]
    if not text or "$" in text:
        return None
    spec = text.split("/", 1)[0]
    host_ip = ""
    if spec.startswith("["):                         # bracketed IPv6 host address
        end = spec.find("]")
        if end < 0:
            return None
        host_ip = spec[1:end]
        parts = spec[end + 1:].lstrip(":").split(":")
    else:
        parts = spec.split(":")
        if len(parts) > 2:
            host_ip = ":".join(parts[:-2])
            parts = parts[-2:]
    if len(parts) == 1:
        published = None
    elif len(parts) == 2:
        published = _port_span(parts[0]) if parts[0] else None
    else:
        return None
    target = _port_span(parts[-1])
    if target is None:
        return None
    return host_ip, published, target, text


def _check_compose_service(out: _Out, name: Any, service: dict, base60: dict) -> None:
    where = f"services.{_name(name, 80)}"
    if _truthy(service.get("privileged")):
        out.add("compose.privileged", "Service runs privileged", "medium", 0.85,
                evidence="privileged: true", location=where, refs=(_REF_COMPOSE, _REF_DOCKER_SEC))
    for key in _HOST_NAMESPACE_KEYS:
        value = service.get(key)
        if isinstance(value, str) and value.strip().lower() == "host":
            out.add("compose.host-namespace", "Service shares a host namespace", "medium", 0.8,
                    evidence=f"{key}: host", location=f"{where}.{key}", detail={"setting": key},
                    refs=(_REF_COMPOSE, _REF_DOCKER_SEC))
    image = service.get("image")
    for index, volume in enumerate(_bounded(out, service.get("volumes"), "volumes")):
        source, read_only = _compose_volume(volume)
        if not source:
            continue
        spot = f"{where}.volumes[{index}]"
        if _runtime_socket(source):
            out.add("compose.docker-socket-mounted", "Container runtime socket is mounted into the service",
                    "medium", 0.8, evidence=clip(source, 200), location=spot,
                    detail={"source": clip(source, 200), "read_only": read_only},
                    refs=(_REF_COMPOSE, _REF_DOCKER_SEC))
            continue
        sensitive = _sensitive_host_path(source)
        if sensitive:
            out.add("compose.sensitive-host-path", "Sensitive host path is bind-mounted",
                    sensitive[1], 0.5 if read_only else 0.7,
                    evidence=f"{clip(source, 200)} ({sensitive[0]})", location=spot,
                    detail={"source": clip(source, 200), "what": sensitive[0], "read_only": read_only},
                    refs=(_REF_COMPOSE, _REF_DOCKER_SEC))
    tool = _admin_image(image)
    for index, entry in enumerate(_bounded(out, service.get("ports"), "ports")):
        port = _compose_port(entry, base60)
        if port is None:
            continue
        host_ip, published, target, shown = port
        if host_ip == "localhost" or host_ip == "::1" or host_ip.startswith("127."):
            continue
        named = set(_admin_ports_in(*target))
        if published:
            named.update(_admin_ports_in(*published))
        if not named and not tool:
            continue
        labels = _port_labels(sorted(named))
        out.add("compose.port-all-interfaces",
                "Database or admin port published without a loopback host address", "low",
                0.6 if named and published else 0.45,
                evidence=f"ports: {shown}" + (f" ({', '.join(labels[:4])})" if labels else f" (image {tool})"),
                location=f"{where}.ports[{index}]",
                detail={"ports": labels, "image_hint": tool, "host_ip": host_ip or "(all interfaces)",
                        "host_port": "fixed" if published else "assigned at start"},
                refs=(_REF_COMPOSE,))
    for key, value in _env_pairs(out, service.get("environment")):
        cred = _probe(out, key, value)
        if cred:
            _emit_credential(out, "compose", key, cred, f"{where}.environment", "service environment")
    for key, value in _env_pairs(out, _dig(service, "build", "args")):
        cred = _probe(out, key, value)
        if cred:
            _emit_credential(out, "compose", key, cred, f"{where}.build.args", "build args")
    for field_name in ("command", "entrypoint"):
        for key, cred in _command_credentials(out, _command_text(service.get(field_name))):
            _emit_credential(out, "compose", key, cred, f"{where}.{field_name}", f"service {field_name}")
    broad = _broad_capabilities(service.get("cap_add"))
    if broad:
        out.add("compose.cap-add-broad", "Broad Linux capability added", 
                "medium" if _TOP_CAPS.intersection(broad) else "low", 0.7,
                evidence="cap_add: " + ", ".join(broad), location=f"{where}.cap_add",
                detail={"capabilities": broad}, refs=(_REF_COMPOSE, _REF_DOCKER_SEC))
    lax = sorted({"".join(item.lower().split()) for item in _as_list(service.get("security_opt"))[:32]
                  if isinstance(item, str)} & _UNCONFINED_OPTS)
    if lax:
        out.add("compose.security-opt-unconfined", "Confinement switched off by security_opt", "low", 0.7,
                evidence="security_opt: " + ", ".join(lax), location=f"{where}.security_opt",
                detail={"options": lax}, refs=(_REF_COMPOSE, _REF_DOCKER_SEC))
    if service.get("build") is None and _image_pin(image) in ("latest", "untagged"):
        out.add("compose.image-unpinned", "Service image without a fixed tag or digest", "low", 0.5,
                evidence=f"image: {clip(image, 200)}", location=f"{where}.image",
                detail={"pin": _image_pin(image)}, refs=(_REF_COMPOSE,))


def review_compose(text: Any) -> list[Signal]:
    """Review signals for the text of one compose file (``services:`` at top level)."""
    out = _Out()
    raw, documents = _yaml_review_start(text, out, "compose")
    base60: Optional[dict] = None
    seen = 0
    for document in documents:
        services = _as_dict(_as_dict(document).get("services"))
        for name, service in services.items():
            if not isinstance(service, dict):
                continue
            seen += 1
            if seen > MAX_OBJECTS:
                out.limit(f"only the first {MAX_OBJECTS} services were reviewed")
                return out.finish()
            if base60 is None:        # only PyYAML reads ``2222:22`` as a base-60 integer
                base60 = _sexagesimal_map(raw) if _yaml is not None else {}
            _check_compose_service(out, name, service, base60)
    return out.finish()


# ---------------------------------------------------------------------------
# Kubernetes manifests
# ---------------------------------------------------------------------------

_K8S_POD_PATHS = {
    "Pod": ("spec",),
    "Deployment": ("spec", "template", "spec"),
    "StatefulSet": ("spec", "template", "spec"),
    "DaemonSet": ("spec", "template", "spec"),
    "ReplicaSet": ("spec", "template", "spec"),
    "ReplicationController": ("spec", "template", "spec"),
    "Job": ("spec", "template", "spec"),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
    "PodTemplate": ("template", "spec"),
}
_BROAD_SUBJECTS = {"system:anonymous": 0.8, "system:unauthenticated": 0.8, "system:authenticated": 0.6}


def _k8s_container(out: _Out, container: dict, where: str) -> None:
    context = _as_dict(container.get("securityContext"))
    if _truthy(context.get("privileged")):
        out.add("k8s.privileged-container", "Container runs privileged", "medium", 0.85,
                evidence="securityContext.privileged: true", location=where, refs=(_REF_K8S_PSS,))
    if _truthy(context.get("allowPrivilegeEscalation")):
        out.add("k8s.allow-privilege-escalation", "allowPrivilegeEscalation is set to true", "low", 0.6,
                evidence="securityContext.allowPrivilegeEscalation: true", location=where,
                refs=(_REF_K8S_PSS,))
    if _is_zero(context.get("runAsUser")):
        out.add("k8s.run-as-root", "Container is set to run as UID 0", "low", 0.6,
                evidence="securityContext.runAsUser: 0", location=where, refs=(_REF_K8S_PSS,))
    broad = _broad_capabilities(_dig(context, "capabilities", "add"))
    if broad:
        out.add("k8s.capabilities-added", "Broad Linux capability added",
                "medium" if _TOP_CAPS.intersection(broad) else "low", 0.7,
                evidence="capabilities.add: " + ", ".join(broad), location=where,
                detail={"capabilities": broad}, refs=(_REF_K8S_PSS,))
    image = container.get("image")
    if _image_pin(image) in ("latest", "untagged"):
        out.add("k8s.image-unpinned", "Container image without a fixed tag or digest", "low", 0.6,
                evidence=f"image: {clip(image, 200)}", location=where,
                detail={"pin": _image_pin(image)}, refs=(_REF_K8S_SEC,))
    for entry in _bounded(out, container.get("env"), "env"):
        if isinstance(entry, dict) and "value" in entry:
            cred = _probe(out, entry.get("name"), entry.get("value"))
            if cred:
                _emit_credential(out, "k8s", entry.get("name"), cred, f"{where} env", "container env")
    text = (_command_text(container.get("command")) + " " + _command_text(container.get("args")))
    for key, cred in _command_credentials(out, text.strip()):
        _emit_credential(out, "k8s", key, cred, f"{where} command", "container command")


def _k8s_pod(out: _Out, spec: dict, where: str) -> None:
    for flag in ("hostNetwork", "hostPID", "hostIPC"):
        if _truthy(spec.get(flag)):
            out.add("k8s.host-namespace", "Pod shares a host namespace", "medium", 0.8,
                    evidence=f"{flag}: true", location=where, detail={"setting": flag},
                    refs=(_REF_K8S_PSS,))
    if _is_zero(_dig(spec, "securityContext", "runAsUser")):
        out.add("k8s.run-as-root", "Pod is set to run as UID 0", "low", 0.6,
                evidence="securityContext.runAsUser: 0", location=where, refs=(_REF_K8S_PSS,))
    for volume in _bounded(out, spec.get("volumes"), "volumes"):
        host_path = _dig(volume, "hostPath")
        if host_path is None:
            continue
        path = host_path.get("path") if isinstance(host_path, dict) else host_path
        path = path if isinstance(path, str) else ""
        sensitive = _sensitive_host_path(path)
        if _runtime_socket(path):
            what, severity, confidence = "container runtime socket", "medium", 0.8
        elif sensitive:
            what, severity, confidence = sensitive[0], sensitive[1], 0.7
        else:
            what, severity, confidence = "host path", "low", 0.5
        out.add("k8s.hostpath-volume", "hostPath volume in a pod", severity, confidence,
                evidence=f"hostPath: {clip(path, 200)} ({what})",
                location=f"{where} volume {_name(_dig(volume, 'name'), 60)}",
                detail={"path": clip(path, 200), "what": what}, refs=(_REF_K8S_PSS,))
    for group in ("initContainers", "containers", "ephemeralContainers"):
        for container in _bounded(out, spec.get(group), group):
            if isinstance(container, dict):
                _k8s_container(out, container, f"{where} container {_name(container.get('name'), 60)}")


def _k8s_rbac(out: _Out, kind: str, obj: dict, where: str) -> None:
    if kind in ("Role", "ClusterRole"):
        for index, rule in enumerate(_bounded(out, obj.get("rules"), "rules")):
            if not isinstance(rule, dict):
                continue
            wild = [key for key in ("verbs", "resources", "apiGroups")
                    if "*" in [item for item in _as_list(rule.get(key))[:64] if isinstance(item, str)]]
            if not wild:
                continue
            both = "verbs" in wild and "resources" in wild
            out.add("k8s.rbac-wildcard", "RBAC rule uses a wildcard", "medium" if both else "low",
                    0.8 if both else 0.6, evidence="wildcard in: " + ", ".join(wild),
                    location=f"{where} rules[{index}]",
                    detail={"wildcard_fields": wild, "cluster_wide": kind == "ClusterRole",
                            "resource_names": bool(rule.get("resourceNames"))},
                    refs=(_REF_K8S_RBAC,))
        return
    subjects = [subject for subject in _bounded(out, obj.get("subjects"), "subjects")
                if isinstance(subject, dict)]
    shown = [f"{_name(subject.get('kind'), 30)}/{_name(subject.get('name'), 60)}"
             for subject in subjects[:MAX_ITEMS]]
    role = _dig(obj, "roleRef", "name")
    if role == "cluster-admin":
        out.add("k8s.cluster-admin-binding", "Binding grants cluster-admin", "medium", 0.8,
                evidence="roleRef: cluster-admin; subjects: " + ", ".join(shown), location=where,
                detail={"subjects": shown, "cluster_wide": kind == "ClusterRoleBinding"},
                refs=(_REF_K8S_RBAC,))
    for subject in subjects:
        confidence = _BROAD_SUBJECTS.get(str(subject.get("name")))
        if confidence:
            out.add("k8s.rbac-broad-subject", "Binding names a built-in catch-all group or user",
                    "medium", confidence,
                    evidence=f"subject {subject.get('name')} -> role {_name(role, 80)}", location=where,
                    detail={"subject": str(subject.get("name")), "role": _name(role, 80)},
                    refs=(_REF_K8S_RBAC,))


def _k8s_secret(out: _Out, obj: dict, where: str) -> None:
    data = _as_dict(obj.get("data"))
    plain = _as_dict(obj.get("stringData"))
    keys = [key for key, value in list(data.items())[:MAX_LIST_ITEMS]
            if isinstance(value, str) and value.strip() and not _INTERPOLATED.search(value[:256])]
    for key, value in list(plain.items())[:MAX_LIST_ITEMS]:
        literal = _literal_value(value) if isinstance(value, str) else None
        if literal and not _PLACEHOLDER.search(literal):
            keys.append(key)
    if not keys:
        return
    names = sorted({_name(key, 60) for key in keys})[:MAX_ITEMS]
    out.add("k8s.secret-data-in-file", "Secret manifest carries values in the file", "medium", 0.6,
            evidence="keys: " + ", ".join(names), location=where,
            detail={"keys": names, "key_count": len(keys), "type": _name(obj.get("type") or "Opaque", 60),
                    "handling": "Values were not decoded. Do not use them; report the file."},
            refs=(_REF_K8S_SECRET,))


def _check_k8s_object(out: _Out, obj: dict) -> None:
    kind = obj.get("kind")
    if not isinstance(kind, str):
        return
    where = f"{_name(kind, 40)}/{_name(_dig(obj, 'metadata', 'name'), 80)}"
    path = _K8S_POD_PATHS.get(kind)
    if path:
        spec = _dig(obj, *path)
        if isinstance(spec, dict):
            _k8s_pod(out, spec, where)
    elif kind in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
        _k8s_rbac(out, kind, obj, where)
    elif kind == "Secret":
        _k8s_secret(out, obj, where)
    elif kind == "ConfigMap":
        data = _as_dict(obj.get("data"))
        for key, value in list(data.items())[:MAX_LIST_ITEMS]:
            if isinstance(value, str) and "\n" in value:
                _scan_text_credentials(out, "k8s", value, f"{where} key {_name(key, 60)}", "ConfigMap data")
                continue
            cred = _probe(out, key, value)
            if cred:
                _emit_credential(out, "k8s", key, cred, where, "ConfigMap data")
    elif kind == "Service":
        service_type = _dig(obj, "spec", "type")
        if service_type in ("LoadBalancer", "NodePort"):
            ports: set[int] = set()
            for entry in _bounded(out, _dig(obj, "spec", "ports"), "ports"):
                for key in ("port", "targetPort"):
                    number = _to_port(_dig(entry, key))
                    if number in _ADMIN_PORTS:
                        ports.add(number)
            if ports:
                labels = _port_labels(sorted(ports))
                out.add("k8s.service-admin-port-exposed",
                        "Service exposes a database, remote shell or admin port outside the cluster",
                        "low", 0.6 if service_type == "LoadBalancer" else 0.5,
                        evidence=f"type: {service_type}; ports: " + ", ".join(labels), location=where,
                        detail={"ports": labels, "type": service_type}, refs=(_REF_K8S_SEC,))


def review_kubernetes(text: Any) -> list[Signal]:
    """Review signals for Kubernetes manifest text (one or more YAML documents)."""
    out = _Out()
    _raw, documents = _yaml_review_start(text, out, "k8s")
    seen = 0
    for document in documents:
        items = [document]
        if isinstance(document, dict) and isinstance(document.get("items"), list) \
                and str(document.get("kind", "")).endswith("List"):
            items = document["items"]
        for obj in items:
            if not isinstance(obj, dict):
                continue
            seen += 1
            if seen > MAX_OBJECTS:
                out.limit(f"only the first {MAX_OBJECTS} manifests were reviewed")
                return out.finish()
            _check_k8s_object(out, obj)
    return out.finish()


# ---------------------------------------------------------------------------
# Terraform (HCL native syntax)
# ---------------------------------------------------------------------------

class _HclError(Exception):
    """Internal: Terraform text could not be read within the configured bounds."""


@dataclass(frozen=True)
class _Expr:
    """An expression the reader does not evaluate (reference, call, operator, template ...)."""

    text: str


@dataclass
class _Block:
    kind: str
    labels: tuple
    line: int
    attrs: list = field(default_factory=list)     # (name, value, line)
    blocks: list = field(default_factory=list)


_HCL_TOKEN = re.compile(
    r"(?P<nl>\n)"
    r"|(?P<ws>[ \t\r\f\v]{1,4096})"
    r"|(?P<comment>(?:#|//)[^\n]{0,65536})"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_\-]{0,255})"
    r"|(?P<number>[0-9][0-9A-Za-z_.]{0,63})")
# One linear pass per heredoc: the back-reference finds the terminator line.
_HCL_HEREDOC = re.compile(
    r"<<-?([A-Za-z_][A-Za-z0-9_]{0,63})[ \t\r]{0,64}\n(.*?)^[ \t]{0,256}\1[ \t\r]{0,64}$", re.S | re.M)
_HCL_HEREDOC_OPEN = re.compile(r"<<-?[A-Za-z_][A-Za-z0-9_]{0,63}[ \t\r]{0,64}\n")
_HCL_STR_PLAIN = re.compile(r'(?:[^"\\$%\n]|\\.|[$%](?!\{))*')
_HCL_TPL_PLAIN = re.compile(r'[^{}"]*')
_HCL_ESCAPE = re.compile(r'\\(.)', re.S)
_HCL_ESCAPES = {"n": "\n", "t": "\t", "r": "\r"}


def _hcl_string_end(text: str, start: int) -> int:
    """Index just past the string literal that opens at ``start``.

    A string ends at its closing quote or, when unterminated, at the end of the
    line. ``${ ... }`` and ``%{ ... }`` sequences may hold nested quotes and
    braces; they are followed to a small depth and never evaluated.
    """
    pos = start + 1
    limit = min(len(text), start + MAX_SCALAR_CHARS)
    modes = ["s"]                                   # "s" inside quotes, "t" inside a template sequence
    while pos < limit:
        if modes[-1] == "s":
            pos = _HCL_STR_PLAIN.match(text, pos).end()
            if pos >= limit:
                break
            char = text[pos]
            if char == '"':
                modes.pop()
                pos += 1
                if not modes:
                    return pos
            elif char == "\n":
                if len(modes) == 1:
                    return pos                      # unterminated: the string stops at the line end
                pos += 1
            elif char == "\\":
                pos += 1                            # lone backslash at the end of the text
            else:                                   # "${" or "%{"
                modes.append("t")
                pos += 2
        else:
            pos = _HCL_TPL_PLAIN.match(text, pos).end()
            if pos >= limit:
                break
            char = text[pos]
            pos += 1
            if char == "}":
                modes.pop()
            else:
                modes.append("t" if char == "{" else "s")
        if len(modes) > 16:
            raise _HclError("template nesting too deep")
    if pos >= len(text) and len(modes) == 1:
        return len(text)
    raise _HclError("string or template sequence too long")


def _hcl_unescape(raw: str) -> str:
    if "\\" not in raw:
        return raw
    return _HCL_ESCAPE.sub(lambda m: _HCL_ESCAPES.get(m.group(1), m.group(1)), raw)


def _hcl_tokens(text: str) -> list:
    """Tokens as ``(kind, value, line)``; kinds: nl, ident, number, str, heredoc, punct."""
    tokens: list = []
    pos = 0
    line = 1
    size = len(text)
    match_token = _HCL_TOKEN.match
    while pos < size:
        if len(tokens) > MAX_HCL_TOKENS:
            raise _HclError("too many tokens")
        char = text[pos]
        if char == '"':
            end = _hcl_string_end(text, pos)
            closed = end - 1 > pos and text[end - 1] == '"'
            tokens.append(("str", text[pos + 1:end - 1 if closed else end], line))
            line += text.count("\n", pos, end)
            pos = end
            continue
        if char == "/" and text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            end = size if end < 0 else end + 2
            line += text.count("\n", pos, end)
            pos = end
            continue
        if char == "<" and text.startswith("<<", pos):
            heredoc = _HCL_HEREDOC.match(text, pos)
            if heredoc:
                tokens.append(("heredoc", heredoc.group(2)[:MAX_SCALAR_CHARS], line))
                line += text.count("\n", pos, heredoc.end())
                pos = heredoc.end()
                continue
            opener = _HCL_HEREDOC_OPEN.match(text, pos)
            if opener:
                # No terminator line: the rest of the text is the body. Stopping here keeps
                # the failed search above from being repeated for every later opener.
                tokens.append(("heredoc", text[opener.end():opener.end() + MAX_SCALAR_CHARS], line))
                break
        found = match_token(text, pos)
        if found is None:
            tokens.append(("punct", char, line))
            pos += 1
            continue
        kind = found.lastgroup
        if kind == "nl":
            tokens.append(("nl", "\n", line))
            line += 1
        elif kind in ("ident", "number"):
            tokens.append((kind, found.group(), line))
        pos = found.end()
    return tokens


class _Hcl:
    """Reader for the block/attribute structure of Terraform text.

    Literal values (strings, numbers, booleans, null, lists, objects, heredocs
    and ``jsonencode`` of those) become Python values; every other expression
    becomes an ``_Expr`` holding a short excerpt of its text.
    """

    _OPAQUE = object()

    def __init__(self, tokens: list) -> None:
        self.tokens = tokens
        self.count = len(tokens)
        self.pos = 0

    def parse(self) -> _Block:
        root = _Block("", (), 0)
        self._body(root, 0, True)
        return root

    def _peek(self) -> tuple:
        return self.tokens[self.pos] if self.pos < self.count else ("eof", "", 0)

    def _body(self, block: _Block, depth: int, top: bool) -> None:
        if depth > MAX_HCL_DEPTH:
            raise _HclError("nesting too deep")
        while self.pos < self.count:
            kind, value, line = self.tokens[self.pos]
            self.pos += 1
            if kind == "punct" and value == "}" and not top:
                return
            if kind not in ("ident", "str"):
                continue                               # newline, stray punctuation
            following = self._peek()
            if following[0] == "punct" and following[1] == "=":
                self.pos += 1
                block.attrs.append((value[:256], self._expr(depth + 1), line))
                continue
            labels: list[str] = []
            while self._peek()[0] in ("ident", "str") and len(labels) < 8:
                labels.append(self._peek()[1][:256])
                self.pos += 1
            if self._peek()[:2] == ("punct", "{"):
                self.pos += 1
                child = _Block(value[:256], tuple(labels), line)
                self._body(child, depth + 1, False)
                block.blocks.append(child)

    def _expr(self, depth: int) -> Any:
        if depth > MAX_HCL_DEPTH:
            raise _HclError("nesting too deep")
        start = self.pos
        value = self._primary(depth)
        if value is not self._OPAQUE:
            kind, text, _line = self._peek()
            if kind in ("nl", "eof") or (kind == "punct" and text in ",}])"):
                return value
        self.pos = start
        return self._opaque()

    def _primary(self, depth: int) -> Any:
        kind, value, _line = self._peek()
        if kind == "str":
            self.pos += 1
            return _hcl_unescape(value)
        if kind == "heredoc":
            self.pos += 1
            return value
        if kind == "number":
            self.pos += 1
            try:
                return int(value) if value.isdigit() and len(value) <= 18 else float(value)
            except ValueError:
                return _Expr(value[:64])
        if kind == "ident":
            if value in ("true", "false", "null"):
                self.pos += 1
                return {"true": True, "false": False, "null": None}[value]
            if value == "jsonencode" and self.pos + 1 < self.count \
                    and self.tokens[self.pos + 1][:2] == ("punct", "("):
                self.pos += 2
                inner = self._expr(depth + 1)
                self._skip_newlines()
                if self._peek()[:2] == ("punct", ")"):
                    self.pos += 1
                    return inner
            return self._OPAQUE
        if kind == "punct" and value == "[":
            self.pos += 1
            return self._list(depth)
        if kind == "punct" and value == "{":
            self.pos += 1
            return self._object(depth)
        return self._OPAQUE

    def _skip_newlines(self) -> None:
        while self.pos < self.count and self.tokens[self.pos][0] == "nl":
            self.pos += 1

    def _list(self, depth: int) -> Any:
        items: list = []
        while True:
            self._skip_newlines()
            kind, value, _line = self._peek()
            if kind == "eof":
                raise _HclError("unterminated list")
            if kind == "punct" and value == "]":
                self.pos += 1
                return items
            if kind == "punct" and value == ",":
                self.pos += 1
                continue
            before = self.pos
            item = self._expr(depth + 1)
            if self.pos == before:
                self.pos += 1                          # unexpected closer: step over it
            elif len(items) < MAX_LIST_ITEMS:
                items.append(item)

    def _object(self, depth: int) -> Any:
        result: dict = {}
        while True:
            self._skip_newlines()
            kind, value, _line = self._peek()
            if kind == "eof":
                raise _HclError("unterminated object")
            self.pos += 1
            if kind == "punct" and value == "}":
                return result
            if kind == "punct" and value == ",":
                continue
            if kind in ("ident", "str", "number") and self._peek()[0] == "punct" \
                    and self._peek()[1] in "=:":
                self.pos += 1
                if self._peek()[:2] == ("punct", ">"):        # "=>" of a for expression
                    self.pos -= 1
                else:
                    item = self._expr(depth + 1)
                    if len(result) < MAX_LIST_ITEMS:
                        result[value[:256]] = item
                    continue
            # Not a plain key: a for expression, a computed key ... skip to the closing brace.
            self.pos -= 1
            excerpt = self._opaque(stop_at_comma=False)
            if self._peek()[:2] == ("punct", "}"):
                self.pos += 1
            return excerpt

    def _opaque(self, stop_at_comma: bool = True) -> _Expr:
        """Skip one expression (to a newline, comma or closer outside brackets) without reading it."""
        open_stack: list[str] = []
        excerpt: list[str] = []
        while self.pos < self.count:
            kind, value, _line = self.tokens[self.pos]
            if kind == "punct":
                if value in "([{":
                    open_stack.append(value)
                    if len(open_stack) > MAX_HCL_DEPTH * 4:
                        raise _HclError("nesting too deep")
                elif value in ")]}":
                    if not open_stack:
                        break
                    open_stack.pop()
                elif value == "," and not open_stack and stop_at_comma:
                    break
            elif kind == "nl" and not open_stack and stop_at_comma:
                break
            if len(excerpt) < 24 and kind != "nl":
                excerpt.append(value[:40] if kind != "str" else '"..."')
            self.pos += 1
        return _Expr(" ".join(excerpt)[:200])


def _hcl_plain(block: _Block, depth: int = 0) -> dict:
    """A block as a dict: attributes by name, child blocks as lists of dicts under their type.

    ``dynamic "x" { content { ... } }`` is read as a block of type ``x``.
    """
    result: dict = {}
    for name, value, _line in block.attrs:
        result[name] = value
    if depth >= MAX_HCL_DEPTH:
        return result
    for child in block.blocks:
        kind = child.kind
        bodies = [child]
        if kind == "dynamic" and child.labels:
            kind = child.labels[0]
            bodies = [inner for inner in child.blocks if inner.kind == "content"]
        for body in bodies:
            existing = result.get(kind)
            if not isinstance(existing, list):
                existing = result[kind] = []
            if len(existing) < MAX_LIST_ITEMS:
                existing.append(_hcl_plain(body, depth + 1))
    return result


_PUBLIC_ACLS = frozenset({"public-read", "public-read-write"})
_PUBLIC_MEMBERS = frozenset({"allusers", "allauthenticatedusers"})
_OPEN_SOURCES = frozenset({"0.0.0.0/0", "::/0"})
_OPEN_AZURE_SOURCES = frozenset({"0.0.0.0/0", "::/0", "*", "internet", "any"})
_PUBLIC_BLOCK_SETTINGS = ("block_public_acls", "block_public_policy", "ignore_public_acls",
                          "restrict_public_buckets")
_ENCRYPTION_ATTRS = ("encrypted", "storage_encrypted", "at_rest_encryption_enabled", "kms_encrypted")
_ENCRYPTION_BLOCKS = ("encrypt_at_rest", "server_side_encryption", "encryption_at_rest")


def _strings(value: Any) -> list[str]:
    """Literal strings of a string-or-list value, lower-case; opaque expressions are left out."""
    return [item.strip().lower()[:256] for item in _as_list(value)[:MAX_LIST_ITEMS]
            if isinstance(item, str)]


def _dicts(value: Any) -> list[dict]:
    return [item for item in _as_list(value)[:MAX_LIST_ITEMS] if isinstance(item, dict)]


def _tf_number(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit() and len(value.strip()) <= 6:
        return int(value.strip())
    return None


def _tf_ports(out: _Out, where: str, source: str, spans: list, unknown: bool, what: str) -> None:
    """Emit the open-ingress signal for port spans; ``None`` in ``spans`` means all ports."""
    if not spans and not unknown:
        return
    everything = any(span is None for span in spans)
    ports: set[int] = set()
    for span in spans:
        if span is not None:
            ports.update(_admin_ports_in(*span))
    if everything:
        shown, confidence, severity = "all ports", 0.8, "medium"
    elif ports:
        shown, confidence, severity = ", ".join(_port_labels(sorted(ports))), 0.7, "medium"
    elif unknown:
        shown, confidence, severity = "ports set by an expression", 0.3, "low"
    else:
        return
    out.add("terraform.security-group-open-admin-port",
            "Ingress from any address to a database, remote shell or admin port", severity, confidence,
            evidence=f"{what}: {source} -> {shown}", location=where,
            detail={"source": source, "ports": _port_labels(sorted(ports)), "all_ports": everything},
            refs=(_REF_IAC,))


def _tf_aws_rule(out: _Out, where: str, rule: dict, what: str) -> None:
    sources = _strings(rule.get("cidr_blocks")) + _strings(rule.get("ipv6_cidr_blocks")) \
        + _strings(rule.get("cidr_ipv4")) + _strings(rule.get("cidr_ipv6"))
    opened = sorted(set(sources) & _OPEN_SOURCES)
    if not opened:
        return
    protocol = rule.get("protocol", rule.get("ip_protocol"))
    low, high = _tf_number(rule.get("from_port")), _tf_number(rule.get("to_port"))
    if str(protocol).strip().lower() in ("-1", "all") or (low == 0 and high in (0, 65535)):
        _tf_ports(out, where, opened[0], [None], False, what)
    elif low is None or high is None:
        _tf_ports(out, where, opened[0], [], True, what)
    elif 0 <= low <= 65535 and 0 <= high <= 65535:
        _tf_ports(out, where, opened[0], [(max(low, 1), max(high, 1))], False, what)


def _tf_port_specs(values: list) -> list:
    """Port spans of GCP/Azure style specs (``"22"``, ``"1000-2000"``, ``"*"``); None is all ports."""
    spans: list = []
    for text in values:
        if text in ("*", "0-65535", "1-65535"):
            spans.append(None)
        else:
            span = _port_span(text)
            if span:
                spans.append(span)
    return spans


def _tf_network_checks(out: _Out, kind: str, body: dict, where: str) -> None:
    if kind == "aws_security_group":
        for rule in _dicts(body.get("ingress")):
            _tf_aws_rule(out, where, rule, "ingress")
    elif kind == "aws_security_group_rule":
        if _strings(body.get("type")) == ["ingress"]:
            _tf_aws_rule(out, where, body, "ingress")
    elif kind == "aws_vpc_security_group_ingress_rule":
        _tf_aws_rule(out, where, body, "ingress")
    elif kind == "google_compute_firewall":
        opened = sorted(set(_strings(body.get("source_ranges"))) & _OPEN_SOURCES)
        if not opened or _strings(body.get("direction")) == ["egress"]:
            return
        for allow in _dicts(body.get("allow")):
            specs = _strings(allow.get("ports"))
            if not specs and not isinstance(allow.get("ports"), _Expr):
                if set(_strings(allow.get("protocol"))) & {"tcp", "udp", "all"}:
                    _tf_ports(out, where, opened[0], [None], False, "allow")
                continue
            _tf_ports(out, where, opened[0], _tf_port_specs(specs),
                      isinstance(allow.get("ports"), _Expr), "allow")
    elif kind in ("azurerm_network_security_rule", "azurerm_network_security_group"):
        rules = [body] if kind == "azurerm_network_security_rule" else _dicts(body.get("security_rule"))
        for rule in rules:
            if _strings(rule.get("direction")) != ["inbound"] or _strings(rule.get("access")) != ["allow"]:
                continue
            sources = set(_strings(rule.get("source_address_prefix"))
                          + _strings(rule.get("source_address_prefixes")))
            opened = sorted(sources & _OPEN_AZURE_SOURCES)
            if not opened:
                continue
            specs = _strings(rule.get("destination_port_range")) \
                + _strings(rule.get("destination_port_ranges"))
            _tf_ports(out, where, opened[0], _tf_port_specs(specs), not specs, "security_rule")


def _tf_storage_checks(out: _Out, kind: str, body: dict, where: str) -> None:
    if kind in ("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl = _strings(body.get("acl"))
        if acl and acl[0] in _PUBLIC_ACLS:
            out.add("terraform.bucket-public-acl", "Bucket ACL grants public access", "medium", 0.75,
                    evidence=f"acl = {acl[0]}", location=where, detail={"acl": acl[0]}, refs=(_REF_IAC,))
    elif kind.startswith("google_storage_") and ("iam" in kind or "access_control" in kind):
        members = _strings(body.get("member")) + _strings(body.get("members")) + _strings(body.get("entity"))
        public = sorted(set(members) & _PUBLIC_MEMBERS)
        if public:
            out.add("terraform.bucket-public-acl", "Bucket access is granted to all users", "medium", 0.75,
                    evidence=f"member = {public[0]}", location=where, detail={"members": public},
                    refs=(_REF_IAC,))
    elif kind == "azurerm_storage_container":
        access = _strings(body.get("container_access_type"))
        if access and access[0] in ("blob", "container"):
            out.add("terraform.bucket-public-acl", "Storage container allows anonymous read access",
                    "medium", 0.75, evidence=f"container_access_type = {access[0]}", location=where,
                    detail={"access": access[0]}, refs=(_REF_IAC,))
    elif kind == "aws_s3_bucket_public_access_block":
        off = [name for name in _PUBLIC_BLOCK_SETTINGS if _falsy(body.get(name))]
        if off:
            out.add("terraform.public-access-block-disabled", "Public access block setting is off",
                    "low", 0.6, evidence=", ".join(f"{name} = false" for name in off), location=where,
                    detail={"settings": off}, refs=(_REF_IAC,))
    elif kind == "azurerm_storage_account":
        on = [name for name in ("allow_blob_public_access", "allow_nested_items_to_be_public")
              if _truthy(body.get(name))]
        if on:
            out.add("terraform.public-access-block-disabled", "Storage account allows public blob access",
                    "low", 0.6, evidence=", ".join(f"{name} = true" for name in on), location=where,
                    detail={"settings": on}, refs=(_REF_IAC,))


def _tf_encryption_check(out: _Out, body: dict, where: str) -> None:
    off: list[str] = []
    for name in _ENCRYPTION_ATTRS:
        if _falsy(body.get(name)):
            off.append(name)
    for block_name in ("root_block_device", "ebs_block_device") + _ENCRYPTION_BLOCKS:
        for inner in _dicts(body.get(block_name)):
            key = "enabled" if block_name in _ENCRYPTION_BLOCKS else "encrypted"
            if _falsy(inner.get(key)):
                off.append(f"{block_name}.{key}")
    if off:
        out.add("terraform.unencrypted-storage", "Encryption at rest is set to false", "low", 0.6,
                evidence=", ".join(f"{name} = false" for name in off[:8]), location=where,
                detail={"settings": off[:MAX_ITEMS]}, refs=(_REF_IAC,))


def _tf_database_check(out: _Out, kind: str, body: dict, where: str) -> None:
    if _truthy(body.get("publicly_accessible")):
        out.add("terraform.database-publicly-accessible", "Database is marked publicly accessible",
                "medium", 0.7, evidence="publicly_accessible = true", location=where, refs=(_REF_IAC,))
    if kind == "google_sql_database_instance":
        for settings in _dicts(body.get("settings")):
            for config in _dicts(settings.get("ip_configuration")):
                for network in _dicts(config.get("authorized_networks")):
                    if set(_strings(network.get("value"))) & _OPEN_SOURCES:
                        out.add("terraform.database-publicly-accessible",
                                "Database authorised network covers every address", "medium", 0.7,
                                evidence="authorized_networks value = 0.0.0.0/0", location=where,
                                refs=(_REF_IAC,))
    elif kind.startswith("azurerm_") and kind.endswith("_firewall_rule"):
        if _strings(body.get("start_ip_address")) == ["0.0.0.0"] \
                and _strings(body.get("end_ip_address")) == ["255.255.255.255"]:
            out.add("terraform.database-publicly-accessible",
                    "Database firewall rule covers every address", "medium", 0.7,
                    evidence="start_ip_address = 0.0.0.0, end_ip_address = 255.255.255.255",
                    location=where, refs=(_REF_IAC,))


def _policy_statements(value: Any) -> list[dict]:
    """Statements of an IAM policy given as JSON text or as a ``jsonencode`` object."""
    if isinstance(value, str):
        text = value.strip()
        if not text.startswith("{") or len(text) > MAX_SCALAR_CHARS:
            return []
        try:
            value = json.loads(text)
        except (ValueError, RecursionError):
            return []
    if not isinstance(value, dict):
        return []
    statements = value.get("Statement", value.get("statement"))
    return _dicts(statements)


def _tf_policy_check(out: _Out, where: str, statements: list, native: bool) -> None:
    for index, statement in enumerate(statements[:MAX_LIST_ITEMS]):
        lowered = {str(key).lower(): item for key, item in list(statement.items())[:32]}
        if _strings(lowered.get("effect")) == ["deny"]:
            continue
        actions = _strings(lowered.get("actions" if native else "action"))
        resources = _strings(lowered.get("resources" if native else "resource"))
        if "*" not in resources:
            continue
        full = "*" in actions
        service = sorted(action for action in actions if action.endswith(":*"))
        if not full and not service:
            continue
        conditional = "condition" in lowered
        out.add("terraform.iam-wildcard-policy", "IAM statement allows a wildcard action on every resource",
                "medium" if full else "low", (0.75 if full else 0.5) - (0.15 if conditional else 0.0),
                evidence=f"Action {'*' if full else ', '.join(service[:4])} on Resource *",
                location=f"{where} statement[{index}]",
                detail={"actions": ["*"] if full else service[:MAX_ITEMS], "has_condition": conditional},
                refs=(_REF_IAC,))


_GITHUB_OIDC = "token.actions.githubusercontent.com:"


def _trust_conditions(statement: dict) -> list:
    """``(operator, context key, values)`` of a statement, from ``Condition`` maps and ``condition`` blocks."""
    out: list = []
    for key, value in list(statement.items())[:32]:
        if str(key).lower() != "condition":
            continue
        for row in _dicts(value):
            if "variable" in row:
                out += [(op, name, _strings(row.get("values"))) for op in _strings(row.get("test"))
                        for name in _strings(row["variable"])]
            else:
                out += [(str(op).lower(), str(name).lower(), _strings(item)) for op, names in list(row.items())[:32]
                        if isinstance(names, dict) for name, item in list(names.items())[:64]]
    return out


def _tf_trust_check(out: _Out, where: str, statements: list) -> None:
    """GitHub Actions trust: the owner in ``sub`` has to be a fixed name."""
    for index, statement in enumerate(statements[:MAX_LIST_ITEMS]):
        lowered = {str(key).lower(): item for key, item in list(statement.items())[:32]}
        actions = _strings(lowered.get("actions", lowered.get("action")))
        if _strings(lowered.get("effect")) == ["deny"] or "sts:assumerolewithwebidentity" not in actions:
            continue
        rows = [row for row in _trust_conditions(statement) if row[1].startswith(_GITHUB_OIDC)]
        if not rows or any("owner" in name or name.endswith(":repository") for _op, name, _values in rows):
            continue
        subjects = [(op, value) for op, name, values in rows if name == _GITHUB_OIDC + "sub" for value in values]
        named = any(name == _GITHUB_OIDC + "sub" for _op, name, _values in rows)
        if named and not subjects:
            continue                            # a variable or another expression: not known
        wide = sorted({value for op, value in subjects if "like" in op and re.search(r"[*?]", value.split("/", 1)[0])})
        if wide or not named:
            out.add("terraform.oidc-subject-too-wide",
                    "GitHub Actions trust does not fix the owner of the repository" if named
                    else "GitHub Actions trust has no condition on the repository", "medium", 0.8,
                    evidence=f"{_GITHUB_OIDC}sub " + (f"like {', '.join(wide[:3])}" if named else "is not checked"),
                    location=f"{where} statement[{index}]",
                    detail={"subjects": wide[:MAX_ITEMS],
                            "note": "Workflows of any repository that matches can take the role. Confirm the pattern; "
                                    "do not register an account to prove it."},
                    refs=(_REF_IAC,))


def _tf_credentials(out: _Out, name: Any, value: Any, where: str, context: str, depth: int = 0,
                    condition: bool = False) -> None:
    """Probe literal values of an attribute (and of nested lists/objects/blocks) for credentials.

    Inside an IAM ``condition`` a name such as ``token.actions.githubusercontent.com:sub`` is a context key and says
    nothing about its value, which then counts only when it has the shape of a known token."""
    if condition and isinstance(name, str) and ":" in name:
        name = ""
    if isinstance(value, str):
        if "\n" in value:
            _scan_text_credentials(out, "terraform", value, f"{where} {_name(name, 60)}", "embedded text")
            return
        cred = _probe(out, name, value)
        if cred:
            _emit_credential(out, "terraform", name, cred, where, context)
    elif isinstance(value, int) and not isinstance(value, bool):
        cred = _probe(out, name, value)
        if cred:
            _emit_credential(out, "terraform", name, cred, where, context)
    elif depth < 8 and isinstance(value, dict):
        for key, item in list(value.items())[:MAX_LIST_ITEMS]:
            _tf_credentials(out, key, item, where, context, depth + 1,
                            condition or isinstance(key, str) and key.lower() == "condition")
    elif depth < 8 and isinstance(value, list):
        for item in value[:MAX_LIST_ITEMS]:
            _tf_credentials(out, name, item, where, context, depth + 1, condition)


def _check_terraform(out: _Out, root: _Block) -> None:
    for name, value, line in root.attrs[:MAX_OBJECTS]:          # *.tfvars style assignments
        _tf_credentials(out, name, value, f"line {line}", "top-level assignment")
    if len(root.blocks) > MAX_OBJECTS:
        out.limit(f"only the first {MAX_OBJECTS} blocks were reviewed")
    for block in root.blocks[:MAX_OBJECTS]:
        body = _hcl_plain(block)
        labels = [_name(label, 80) for label in block.labels[:2]]
        where = f"{block.kind} {'.'.join(labels)} line {block.line}".replace("  ", " ")
        if block.kind == "variable":
            if "default" in body:
                _tf_credentials(out, block.labels[0] if block.labels else "default", body["default"],
                                where, "variable default")
            continue
        _tf_credentials(out, "", body, where, f"{block.kind} block")
        kind = block.labels[0].lower() if block.labels else ""
        if block.kind == "data" and kind == "aws_iam_policy_document":
            _tf_policy_check(out, where, _dicts(body.get("statement")), True)
            _tf_trust_check(out, where, _dicts(body.get("statement")))
        if block.kind != "resource":
            continue
        _tf_network_checks(out, kind, body, where)
        _tf_storage_checks(out, kind, body, where)
        _tf_encryption_check(out, body, where)
        _tf_database_check(out, kind, body, where)
        policies = [body.get("policy")] + [inner.get("policy") for inner in _dicts(body.get("inline_policy"))]
        for policy in policies:
            _tf_policy_check(out, where, _policy_statements(policy), False)
        _tf_trust_check(out, where, _policy_statements(body.get("assume_role_policy")))


def review_terraform(text: Any) -> list[Signal]:
    """Review signals for Terraform text in HCL native syntax (``*.tf``, ``*.tfvars``)."""
    out = _Out()
    raw = _prepare(text, out)
    try:
        root = _Hcl(_hcl_tokens(raw)).parse()
    except (_HclError, RecursionError) as error:
        out.add("iac.parse-error", "Terraform text could not be read structurally", "info", 0.9,
                evidence=clip(str(error) or "nesting too deep", 120),
                detail={"reader": "terraform"})
        _scan_text_credentials(out, "terraform", raw, "", "unparsed text")
        return out.finish()
    _check_terraform(out, root)
    return out.finish()


# ---------------------------------------------------------------------------
# Kind detection, dispatch and summary
# ---------------------------------------------------------------------------

_SNIFF_CHARS = 20_000
_SNIFF_DOCKER = re.compile(r"(?im)^[ \t]{0,8}FROM[ \t]{1,8}\S{1,300}")
_SNIFF_TERRAFORM = re.compile(
    r"(?m)^(?:resource|data|variable|provider|module|output|locals|terraform)\b[^\n{]{0,200}\{")
_SNIFF_K8S_API = re.compile(r"(?m)^apiVersion:[ \t]{0,8}\S")
_SNIFF_K8S_KIND = re.compile(r"(?m)^kind:[ \t]{0,8}\S")
_SNIFF_COMPOSE = re.compile(r"(?m)^services:[ \t]{0,8}(?:#[^\n]{0,200})?$")
_SNIFF_ENV = re.compile(r"(?:export[ \t]{1,4})?[A-Za-z_][A-Za-z0-9_]{0,127}=")

_REVIEWERS = {
    "dockerfile": review_dockerfile,
    "compose": review_compose,
    "kubernetes": review_kubernetes,
    "terraform": review_terraform,
    "env": review_env_file,
}
_EXPOSURE_GRADE = {"env": "medium", "terraform": "medium", "compose": "low", "kubernetes": "low",
                   "dockerfile": "info"}


def _sniff_yaml(head: str) -> str:
    if _SNIFF_K8S_API.search(head) and _SNIFF_K8S_KIND.search(head):
        return "kubernetes"
    return "compose" if _SNIFF_COMPOSE.search(head) else ""


def _sniff(head: str) -> str:
    kind = _sniff_yaml(head)
    if kind:
        return kind
    if _SNIFF_TERRAFORM.search(head):
        return "terraform"
    if _SNIFF_DOCKER.search(head):
        return "dockerfile"
    lines = [line for line in head.split("\n", 200)[:200] if line.strip() and line.lstrip()[0] != "#"]
    assignments = sum(1 for line in lines if _SNIFF_ENV.match(line))
    return "env" if assignments and assignments * 2 >= len(lines) else ""


def detect_iac_kind(filename: Any = "", text: Any = "") -> str:
    """Best guess of the file kind (one of ``IAC_KINDS``) or ``""`` when it is not recognised.

    A recognised filename decides; otherwise the first ``20 000`` characters of
    the text are sniffed. ``*.tf.json`` and other JSON files are never claimed.
    """
    name = filename if isinstance(filename, str) else ""
    base = name[-512:].replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    head = bound("" if text is None else text, _SNIFF_CHARS)
    if base in ("dockerfile", "containerfile") or base.startswith(("dockerfile.", "containerfile.")) \
            or base.endswith((".dockerfile", ".containerfile")):
        return "dockerfile"
    if base.endswith((".tf", ".tfvars")):
        return "terraform"
    if base.endswith(".json"):
        return ""
    if base == ".env" or base.startswith(".env.") or base.endswith(".env"):
        return "env"
    if base.endswith((".yml", ".yaml")):
        if base.startswith(("docker-compose", "compose.", "compose-")):
            return "compose"
        return _sniff_yaml(head)
    return _sniff(head)


@dataclass(frozen=True)
class FileReview:
    """Signals for one named text. ``kind`` is one of ``IAC_KINDS`` or ``"unknown"``."""

    name: str
    kind: str
    signals: tuple = ()

    @property
    def highest(self) -> str:
        """Highest review priority among the signals, ``""`` when there are none."""
        return max((signal.severity for signal in self.signals), key=_RANK.__getitem__, default="")

    def to_dict(self) -> dict:
        return {"name": self.name, "kind": self.kind, "highest": self.highest,
                "signal_count": len(self.signals),
                "signals": [signal.to_dict() for signal in self.signals]}


def review_file(name: Any, text: Any, kind: str = "") -> FileReview:
    """Review one named text.

    A non-empty ``kind`` overrides detection and must then be one of
    ``IAC_KINDS`` (``ValueError`` otherwise). Text of an unrecognised kind is not reviewed:
    the result has kind ``"unknown"`` and no signals.
    """
    if kind and not (isinstance(kind, str) and kind in _REVIEWERS):
        raise ValueError(f"kind must be one of {IAC_KINDS}")
    shown = _scrub_shapes(_name(name, 200))
    kind = kind or detect_iac_kind(name, text)
    if not kind:
        return FileReview(shown, "unknown", ())
    return FileReview(shown, kind, tuple(_REVIEWERS[kind](text)))


def review_many(files: Any) -> tuple[list[FileReview], dict]:
    """Review a mapping of ``name -> text``; returns ``(reviews, summary)``.

    Files are taken in name order. At most ``MAX_FILES`` files and
    ``MAX_TOTAL_CHARS`` characters are reviewed; the summary counts what was
    skipped. Raises ``TypeError`` when ``files`` is not a mapping.
    """
    if not isinstance(files, Mapping):
        raise TypeError("files must be a mapping of name -> text")
    reviews: list[FileReview] = []
    skipped = 0
    budget = MAX_TOTAL_CHARS
    for name in sorted(files, key=str):
        text = files[name]
        size = len(text) if isinstance(text, (str, bytes, bytearray)) else 0
        if len(reviews) >= MAX_FILES or min(size, MAX_IAC_CHARS) > budget:
            skipped += 1
            continue
        budget -= min(size, MAX_IAC_CHARS)
        reviews.append(review_file(name, text))
    by_kind: dict[str, int] = {}
    by_severity = {severity: 0 for severity in SEVERITIES}
    by_signal: dict[str, int] = {}
    for review in reviews:
        by_kind[review.kind] = by_kind.get(review.kind, 0) + 1
        for signal in review.signals:
            by_severity[signal.severity] += 1
            by_signal[signal.kind] = by_signal.get(signal.kind, 0) + 1
    flagged = [review for review in reviews if review.signals]
    flagged.sort(key=lambda review: (-_RANK[review.highest], -len(review.signals), review.name))
    summary = {
        "files": len(reviews),
        "files_skipped": skipped,
        "by_kind": dict(sorted(by_kind.items())),
        "by_severity": by_severity,
        "by_signal_kind": dict(sorted(by_signal.items())),
        "highest": max((review.highest for review in flagged), key=_RANK.__getitem__, default=""),
        "review_first": [review.name for review in flagged[:MAX_ITEMS]],
        "unknown": [review.name for review in reviews if review.kind == "unknown"][:MAX_ITEMS],
    }
    return reviews, summary


def exposure_signal(url: Any, kind: str) -> Signal:
    """Signal for the caller's observation that a file of ``kind`` is served at ``url``.

    Nothing is fetched here. The URL is normalised with ``raven.scope.canonical_url``
    and its query string is left out of the output, since it may carry a token.
    Raises ``ValueError`` for an unknown kind or a URL that is not a plain
    absolute HTTP(S) URL (credential-bearing URLs included).
    """
    if not (isinstance(kind, str) and kind in _EXPOSURE_GRADE):
        raise ValueError(f"kind must be one of {IAC_KINDS}")
    if not isinstance(url, str):
        raise ValueError("url must be a string")
    parts = urlsplit(canonical_url(url))
    shown = _scrub_shapes(clip(urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")), 250))
    doc = DETECTORS["iac.exposed-file"]
    return Signal(
        analyzer=ANALYZER, kind="iac.exposed-file",
        title=f"Deployment file of kind {kind} is reachable on a web server" + _SUFFIX,
        severity=_EXPOSURE_GRADE[kind], confidence=0.5, evidence=shown, location=shown,
        detail={"false_positives": doc.false_positives, "file_kind": kind,
                "query_dropped": bool(parts.query),
                "handling": "Confirm the body is the real file, use no value found in it, then report."},
        references=(_REF_IAC, _REF_SECRETS),
    )
