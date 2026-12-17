"""Static review of CI configuration text (GitHub Actions workflows, GitLab CI).

Purpose
    A program that puts a repository in scope also puts its CI configuration in
    scope for *reading*. ``parse_workflow`` turns one workflow file, given as
    text, into a small typed model (triggers and their filters, permissions,
    jobs, steps, action references and their pin status, reusable-workflow
    calls, GitLab jobs with rules/only/includes). ``analyze_workflow`` raises
    *review candidates* for patterns a reviewer should read closely, and
    ``summarize_workflows`` builds a trigger matrix, the list of workflows an
    outside contributor can start and an inventory of actions with pin status.
    Every check is described in ``CHECKS`` (what it matches, its false-positive
    modes, how a reviewer verifies it by reading).

Limits (all deliberate)
    * Offline and pure. Nothing is fetched, resolved or executed, and no
      workflow is triggered. The module contains no payloads; ``detail["verify"]``
      explains how to confirm a pattern by reading the file and the repository
      settings.
    * Static matching only. Severity never exceeds ``medium``; a signal is a
      review priority, not a verdict. Repository and organisation settings that
      decide the real exposure (default token permissions, fork approval
      policy, environment protection, protected variables, runner isolation)
      are not visible here.
    * No data-flow analysis. Taint is followed for one hop only: an untrusted
      expression used directly, or bound to an environment variable of the same
      workflow/job/step. Values passed through step outputs, ``needs`` outputs,
      reusable-workflow inputs, composite actions or files are not followed.
      ``inputs.*`` contexts are not treated as untrusted.
    * Input is hostile. Text is cut to ``MAX_WORKFLOW_CHARS``; YAML is limited
      to ``MAX_YAML_DEPTH`` nesting levels, ``MAX_YAML_NODES`` nodes and
      ``MAX_YAML_TEXT_CHARS`` characters of text (aliases are expanded against
      the same budgets) and ``MAX_YAML_LINES`` lines. Malformed or over-limit
      input never raises: ``parse_workflow`` returns a ``Workflow`` with
      ``parse_error`` set and ``analyze_workflow`` reports it as one
      ``ci.unparsed`` signal.
    * The model holds at most ``MAX_MODEL_CHARS`` characters. Inherited GitLab
      sections (``default``, ``extends``) repeat in every job; when the budget
      is spent the remaining jobs are left out and ``truncated`` is set, as it
      is when the text itself was cut.
    * YAML is read with PyYAML's safe loader classes when the package is
      installed (``compose`` only, nothing is constructed) and otherwise with a
      built-in parser for the block-YAML subset CI files use (mappings,
      sequences, plain/quoted/block scalars, flow collections, comments,
      anchors, aliases and merge keys). The subset parser is more lenient than
      YAML; files PyYAML rejects are retried with it. Only ``true``/``false``
      and ``null`` are typed, every other scalar stays a string, so ``on`` is a
      key and not a boolean. Only the first YAML document is read.
    * Secret-looking literals are masked while parsing: well-known token shapes
      anywhere, literal values of secret-named keys in ``env``/``with``/
      ``variables`` and secret-named assignments in scripts. The model, its
      ``repr`` and every signal carry the masked form only. A short secret
      under an innocent name inside a script cannot be recognised.
    * GitLab ``extends`` is resolved for jobs of the same file (ten levels);
      ``include`` targets are listed, never fetched, so configuration they add
      is not seen. ``!reference`` tags are read as plain lists.
"""
from __future__ import annotations

import bisect
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional

from .base import Signal, bound, clip, redact, sort_signals

try:  # optional dependency; the built-in subset parser is used without it
    import yaml as _yaml
except ImportError:  # pragma: no cover - the fallback path is tested by patching
    _yaml = None

__all__ = [
    "ANALYZER",
    "ActionRef",
    "CHECKS",
    "Check",
    "GITLAB_UNTRUSTED_VARIABLES",
    "Include",
    "Job",
    "MAX_MODEL_CHARS",
    "MAX_SIGNALS",
    "MAX_WORKFLOW_CHARS",
    "MAX_YAML_DEPTH",
    "MAX_YAML_NODES",
    "MAX_YAML_TEXT_CHARS",
    "OUTSIDE_TRIGGERS",
    "PRIVILEGED_TRIGGERS",
    "Permissions",
    "Rule",
    "SecretLiteral",
    "Step",
    "Trigger",
    "UNTRUSTED_CONTEXTS",
    "Workflow",
    "analyze_workflow",
    "parse_workflow",
    "summarize_workflows",
]

ANALYZER = "ci_workflow"

MAX_WORKFLOW_CHARS = 1_000_000
MAX_YAML_DEPTH = 64
MAX_YAML_NODES = 50_000
MAX_YAML_LINES = 100_000
MAX_YAML_EVENTS = MAX_YAML_NODES * 4
MAX_YAML_TEXT_CHARS = 2 * MAX_WORKFLOW_CHARS   # scalar and key characters after alias expansion
MAX_MODEL_CHARS = 2 * MAX_WORKFLOW_CHARS       # text copied into one Workflow model
PYYAML_PURE_LIMIT = 150_000      # larger texts skip PyYAML when only its pure-Python loader exists
MAX_FOLD_LINES = 200             # continuation lines of one plain/quoted/flow value
MAX_JOBS = 500
MAX_STEPS = 500
MAX_ITEMS = 200                  # entries kept from any list or mapping in the model
MAX_KEY_CHARS = 200
MAX_NAME_CHARS = 200
MAX_VALUE_CHARS = 4_000
MAX_SCRIPT_CHARS = 100_000
MAX_SCRIPT_LINES = 5_000
MAX_LINE_CHARS = 2_000
MAX_EXPRESSIONS = 500
MAX_EXPR_CHARS = 2_000
MAX_SECRET_LITERALS = 200
MAX_SIGNALS = 500
MAX_FILES = 500
MAX_SUMMARY_CHARS = 8_000_000
MAX_LISTED = 20                  # locations / names listed in one signal detail

GITHUB = "github-actions"
GITLAB = "gitlab-ci"
UNKNOWN = "unknown"

# Events whose activity a user without write access can cause.
OUTSIDE_TRIGGERS: tuple[str, ...] = (
    "discussion", "discussion_comment", "fork", "issue_comment", "issues",
    "pull_request", "pull_request_review", "pull_request_review_comment",
    "pull_request_target", "watch",
)
# Events that run in the base repository context (secrets, default token
# permissions) even when an outside user caused them. ``workflow_run`` is
# started indirectly, by the completion of another workflow.
PRIVILEGED_TRIGGERS: tuple[str, ...] = (
    "discussion", "discussion_comment", "fork", "issue_comment", "issues",
    "pull_request_target", "watch", "workflow_run",
)
_FORK_PRIVILEGED = ("issue_comment", "pull_request_target", "workflow_run")

# Expression contexts whose value is chosen by whoever opens the issue, pull
# request, comment, commit or wiki page. ``*`` stands for ``.*`` or ``[n]``.
UNTRUSTED_CONTEXTS: tuple[str, ...] = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.pages.*.page_name",
    "github.event.commits.*.message",
    "github.event.commits.*.author.email",
    "github.event.commits.*.author.name",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.event.head_commit.committer.email",
    "github.event.head_commit.committer.name",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.display_title",
    "github.event.workflow_run.head_commit.message",
    "github.event.workflow_run.head_commit.author.email",
    "github.event.workflow_run.head_commit.author.name",
    "github.event.workflow_run.pull_requests.*.head.ref",
    "github.head_ref",
)

# GitLab predefined variables whose value comes from the merge request or
# commit author. The first group is free text; the second group holds ref
# names, which are only reported next to an evaluating command.
_GITLAB_FREE_TEXT = (
    "CI_MERGE_REQUEST_TITLE", "CI_MERGE_REQUEST_DESCRIPTION", "CI_MERGE_REQUEST_LABELS",
    "CI_COMMIT_MESSAGE", "CI_COMMIT_TITLE", "CI_COMMIT_DESCRIPTION",
    "CI_COMMIT_TAG_MESSAGE", "CI_COMMIT_AUTHOR",
)
_GITLAB_REF_NAMES = (
    "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME",
    "CI_COMMIT_REF_NAME", "CI_COMMIT_BRANCH", "CI_COMMIT_TAG",
)
GITLAB_UNTRUSTED_VARIABLES: tuple[str, ...] = _GITLAB_FREE_TEXT + _GITLAB_REF_NAMES

_REF_HARDENING = "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions"
_REF_PWN = "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/"
_REF_INPUT = "https://securitylab.github.com/resources/github-actions-untrusted-input/"
_REF_TOKEN = "https://docs.github.com/en/actions/security-guides/automatic-token-authentication"
_REF_GL_INCLUDE = "https://docs.gitlab.com/ci/yaml/#include"
_REF_GL_MR = "https://docs.gitlab.com/ci/pipelines/merge_request_pipelines/"
_REF_GL_VARS = "https://docs.gitlab.com/ci/variables/"


# ----------------------------------------------------------------------------
# Check catalogue
# ----------------------------------------------------------------------------

@dataclass(frozen=True)
class Check:
    """Documentation of one review candidate: what it matches and how it misleads."""

    kind: str
    title: str
    matches: str
    false_positives: tuple[str, ...]
    verify: str
    references: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "title": self.title,
            "matches": self.matches,
            "false_positives": list(self.false_positives),
            "verify": self.verify,
            "references": list(self.references),
        }


def _check(kind: str, title: str, matches: str, false_positives: tuple[str, ...],
           verify: str, *references: str) -> Check:
    return Check(kind, "Review candidate: " + title, matches, false_positives, verify, references)


CHECKS: dict[str, Check] = {c.kind: c for c in (
    _check(
        "gha.untrusted-checkout",
        "privileged workflow checks out pull request code",
        "A workflow triggered by pull_request_target, workflow_run or issue_comment has a job "
        "whose checkout step (actions/checkout ref/repository, 'gh pr checkout' or a git fetch "
        "of refs/pull) selects the pull request head, and later steps of the same job run "
        "scripts, local actions or build tools.",
        ("The job is gated by a protected environment, a maintainer-applied label or a "
         "same-repository condition.",
         "Later steps only read data files and execute nothing from the checkout.",
         "The token is read-only, no secrets are in scope and persist-credentials is false.",
         "A ref taken from a step output may point at trusted code."),
        "Read the job top to bottom. Confirm which commit the checkout resolves to, list what "
        "later steps execute from the workspace (package scripts, Makefiles, local actions, "
        "build plugins), and note the token permissions and secrets in scope for those steps. "
        "Then read the job 'if', the environment and the repository fork-approval settings.",
        _REF_PWN, _REF_HARDENING,
    ),
    _check(
        "gha.expression-in-run",
        "untrusted context expression inside a run script",
        "A ${{ }} expression that reads an attacker-influenced context (see UNTRUSTED_CONTEXTS) "
        "is written directly inside a 'run:' script, so its value becomes part of the script "
        "text before the shell starts.",
        ("The expression evaluates to a boolean (comparison, contains(), startsWith()).",
         "The workflow only runs for events outside contributors cannot cause.",
         "The value is validated by an earlier step that fails the job."),
        "Read the script line: is the expression inside the command text or only assigned "
        "through 'env:'? Check which events start the workflow and who can set the value. "
        "The safer form passes the value through an environment variable and quotes it.",
        _REF_INPUT, _REF_HARDENING,
    ),
    _check(
        "gha.expression-in-github-script",
        "untrusted context expression inside an actions/github-script body",
        "A ${{ }} expression that reads an attacker-influenced context is written inside the "
        "'script' input of actions/github-script, so its value becomes part of the JavaScript "
        "source.",
        ("The expression evaluates to a boolean.",
         "The workflow only runs for events outside contributors cannot cause."),
        "Read the script input: the safer form reads the value from context.payload or "
        "process.env inside the script instead of interpolating it.",
        _REF_INPUT,
    ),
    _check(
        "gha.untrusted-context-via-env",
        "untrusted context passed through an environment variable (safer pattern)",
        "An 'env:' entry is bound to an attacker-influenced context. This is the recommended "
        "indirection: the value reaches the script as data, not as script text.",
        ("This is normally the correct pattern and needs no change.",),
        "Read the scripts that use the variable. It stays data unless the script evaluates it "
        "again (eval, sh -c, unquoted expansion in a generated script) or writes it to "
        "GITHUB_ENV, GITHUB_PATH or GITHUB_OUTPUT.",
        _REF_INPUT,
    ),
    _check(
        "gha.permissions-missing",
        "no explicit token permissions",
        "The workflow has no top-level 'permissions' and at least one job has none either, so "
        "the token scope comes from the repository or organisation default.",
        ("The repository default is already read-only.",
         "The job calls a reusable workflow that narrows permissions itself."),
        "Check the repository setting 'Workflow permissions' and read which API calls the job "
        "makes; compare with the least scope it needs.",
        _REF_TOKEN,
    ),
    _check(
        "gha.permissions-write-all",
        "token permissions set to write-all",
        "'permissions: write-all' is set at workflow or job level.",
        ("The job really needs most write scopes and only runs for trusted events.",),
        "Read the steps of the affected jobs and list the scopes they use; check which events "
        "start the workflow.",
        _REF_TOKEN,
    ),
    _check(
        "gha.secrets-in-fork-triggered",
        "secrets referenced in a workflow outside contributors can start",
        "A workflow triggered by pull_request_target, workflow_run or issue_comment references "
        "secrets.* in step env/with/run, in job or workflow env, or passes 'secrets: inherit' "
        "to a reusable workflow.",
        ("Only GITHUB_TOKEN is referenced and its permissions are narrow.",
         "No step that sees the secret handles attacker-influenced code or data.",
         "The job is gated by a protected environment or an author check."),
        "For each listed secret, read which steps receive it and whether those steps run code "
        "or process content that comes from the pull request, comment or artifact.",
        _REF_PWN, _REF_HARDENING,
    ),
    _check(
        "gha.action-not-pinned",
        "third-party action referenced by tag or branch",
        "A 'uses:' reference to an action or reusable workflow outside actions/* and github/* "
        "has a ref that is not a full commit SHA.",
        ("The action lives in the same organisation as the workflow (not visible here).",
         "The project accepts tag pinning and relies on a dependency bot."),
        "Read the 'uses:' line and compare the ref with the action repository's tags; a "
        "40-character commit SHA is the immutable form.",
        _REF_HARDENING,
    ),
    _check(
        "gha.first-party-action-not-pinned",
        "first-party action referenced by tag or branch",
        "A 'uses:' reference to actions/* or github/* has a ref that is not a full commit SHA.",
        ("Tag pinning of GitHub-maintained actions is a common, accepted practice.",),
        "Informational inventory entry; read it together with the project's pinning policy.",
        _REF_HARDENING,
    ),
    _check(
        "gha.self-hosted-public-trigger",
        "self-hosted runner on a workflow outside contributors can start",
        "A job's 'runs-on' includes the 'self-hosted' label (directly or through a matrix "
        "value) and the workflow is triggered by an event in OUTSIDE_TRIGGERS or workflow_run.",
        ("The repository is private or requires approval for all outside contributors.",
         "Runners are ephemeral and isolated per job.",
         "Custom labels without 'self-hosted' cannot be told apart from hosted runners."),
        "Read 'runs-on' and the trigger list, then check the repository visibility, the fork "
        "pull request approval setting and how the runner group is provisioned.",
        _REF_HARDENING,
    ),
    _check(
        "gha.env-file-untrusted-write",
        "GITHUB_ENV / GITHUB_PATH / GITHUB_OUTPUT write fed by untrusted input",
        "A run script appends to GITHUB_ENV, GITHUB_PATH or GITHUB_OUTPUT and the same script "
        "uses an attacker-influenced expression, an environment variable bound to one, or runs "
        "after pull request code or a cross-workflow artifact entered the workspace.",
        ("The written value is a constant or validated before the write.",
         "The tainted value is used elsewhere in the script, not in the write.",
         "The workflow only runs for trusted events."),
        "Read the line that writes the file and trace where the written text comes from. "
        "Check whether a newline in that text could add a second variable.",
        _REF_INPUT, _REF_HARDENING,
    ),
    _check(
        "gha.artifact-download-then-execute",
        "artifact from another workflow run is downloaded and later steps execute",
        "A job downloads an artifact produced by a different workflow run (third-party "
        "download action, actions/download-artifact with run-id, the artifacts REST API or "
        "'gh run download') and later steps run commands.",
        ("The artifact holds data only and no later step executes or sources it.",
         "The producing workflow cannot be started by outside contributors."),
        "Read which workflow produced the artifact and who can start it, where the archive is "
        "extracted, and whether later steps execute, source or trust files from it.",
        _REF_PWN,
    ),
    _check(
        "gha.issue-comment-no-association-check",
        "issue_comment workflow acts on pull requests without a visible author check",
        "An issue_comment-triggered job refers to the pull request (issue.pull_request, "
        "refs/pull, gh pr, pulls API) and no author_association, collaborator-permission or "
        "actor comparison is visible in the job or in a job it needs.",
        ("The check happens inside a called action or reusable workflow.",
         "The job only posts a reply or label and performs nothing privileged.",
         "A protected environment requires approval."),
        "Read the job 'if' and its first steps: who may post the comment that starts it, and "
        "what the job does with the pull request afterwards.",
        _REF_PWN,
    ),
    _check(
        "gha.cache-key-untrusted",
        "cache key built from untrusted input (note)",
        "An actions/cache key or restore-keys input contains an attacker-influenced context.",
        ("Caches are scoped by branch; a pull request cannot write the default branch cache.",),
        "Note only. Read which workflows restore this key and from which refs.",
        _REF_HARDENING,
    ),
    _check(
        "gha.continue-on-error-security-step",
        "continue-on-error set on a security-related step",
        "A step or job whose name, action or command mentions a security tool has "
        "'continue-on-error: true', so its failure does not fail the run.",
        ("The tool is advisory by design and results are uploaded elsewhere.",
         "The word 'security' or 'audit' in the name is unrelated to scanning."),
        "Read the step and the branch protection rules: is the scan result a required check "
        "anywhere else?",
    ),
    _check(
        "ci.plaintext-secret-value",
        "secret-looking literal value in CI configuration",
        "A well-known token shape appears in the file, or a key with a secret-like name "
        "(password, token, secret, API key) in env/with/variables or a script assignment has "
        "a literal value instead of a secret reference. The value is masked.",
        ("Test fixtures, local service passwords and documented placeholders.",
         "Public identifiers that only look like tokens."),
        "Open the file at the location and read the literal. Do not use the value; report "
        "only its presence and type.",
        _REF_HARDENING,
    ),
    _check(
        "ci.pipe-to-shell",
        "downloaded content piped to an interpreter",
        "A script line pipes curl/wget/Invoke-WebRequest output into a shell or interpreter, "
        "or evaluates a command substitution that downloads.",
        ("Vendor-recommended installers fetched over HTTPS from the vendor's own host.",
         "The download is verified by checksum on a line this check does not read."),
        "Read the URL and whether the content is pinned (commit, version, checksum).",
        _REF_HARDENING,
    ),
    _check(
        "ci.unpinned-container-image",
        "container image referenced without a digest",
        "A job container, service container, docker:// action or GitLab image has no "
        "@sha256 digest. Images without a tag or with 'latest' rank higher than tagged ones.",
        ("Images from the project's own registry.",
         "Images whose name is a variable are skipped, not assessed."),
        "Read the image reference and where it is hosted; a digest is the immutable form.",
    ),
    _check(
        "ci.unparsed",
        "CI file could not be parsed for static review",
        "The text is not YAML this module can read, or exceeds its size and nesting limits.",
        ("Templated files that are rendered before use.",),
        "Open the file by hand; nothing was assessed.",
    ),
    _check(
        "gitlab.mr-pipeline-secret-variables",
        "merge request pipeline job references secret-looking variables",
        "A job that runs in merge request pipelines (rules with merge_request_event, "
        "only: merge_requests, or workflow rules that allow them) uses variables with "
        "secret-like names, a 'secrets:' block or id_tokens.",
        ("Fork merge request pipelines run in the fork with the fork's variables unless a "
         "project member runs them in the parent project.",
         "Protected variables are only injected on protected refs.",
         "The variable is not actually a secret."),
        "Read the job rules, then the project settings: are the variables protected, and can "
        "pipelines for fork merge requests run in the parent project?",
        _REF_GL_MR, _REF_GL_VARS,
    ),
    _check(
        "gitlab.include-remote",
        "pipeline configuration included from a remote URL",
        "An 'include' entry is a URL ('remote:' or a plain http(s) string).",
        ("The URL is under the project's own control or carries an integrity hash.",),
        "Read the URL: who controls the host, is the path immutable, is 'integrity' set?",
        _REF_GL_INCLUDE,
    ),
    _check(
        "gitlab.include-project-unpinned",
        "pipeline configuration included from another project without a commit ref",
        "An 'include: project' entry has no 'ref' or a ref that is not a full commit SHA.",
        ("The other project belongs to the same group and has protected branches.",),
        "Read which project and ref are included and who can push to that ref.",
        _REF_GL_INCLUDE,
    ),
    _check(
        "gitlab.mr-variable-in-script",
        "merge request or commit text variable used in a script",
        "A script line expands a variable from GITLAB_UNTRUSTED_VARIABLES. Free-text "
        "variables are always listed; ref-name variables only next to an evaluating command "
        "(eval, sh -c, interpreter -c/-e, envsubst, xargs, source).",
        ("The shell expands the variable as data when it is quoted and not re-evaluated.",
         "The job does not run for merge requests from outside contributors."),
        "Read the line: is the variable quoted, and is the resulting string evaluated again "
        "by a shell, an interpreter or a template step?",
        _REF_GL_VARS,
    ),
)}


# ----------------------------------------------------------------------------
# Model
# ----------------------------------------------------------------------------

@dataclass(frozen=True)
class ActionRef:
    """A parsed ``uses:`` value."""

    raw: str
    kind: str = "unknown"      # action | reusable-workflow | local | docker | dynamic | unknown
    owner: str = ""
    repo: str = ""
    path: str = ""             # sub-path, local path or docker image
    ref: str = ""
    ref_kind: str = "none"     # sha | tag | branch | short-sha | other | digest | none
    pinned_sha: bool = False   # ref is a full commit SHA (or an image digest for docker)
    first_party: bool = False  # owner is actions or github

    @property
    def name(self) -> str:
        if not self.owner:
            return self.path or self.raw
        base = f"{self.owner}/{self.repo}"
        return f"{base}/{self.path}" if self.path else base

    def is_action(self, owner: str, repo: str) -> bool:
        return self.owner.lower() == owner and self.repo.lower() == repo

    def to_dict(self) -> dict:
        return {
            "raw": self.raw, "kind": self.kind, "owner": self.owner, "repo": self.repo,
            "path": self.path, "ref": self.ref, "ref_kind": self.ref_kind,
            "pinned_sha": self.pinned_sha, "first_party": self.first_party,
        }


@dataclass(frozen=True)
class Trigger:
    """One event of ``on:`` with its filters (types, branches, paths, workflows, cron ...)."""

    name: str
    filters: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"name": self.name, "filters": {k: list(v) for k, v in self.filters.items()}}


@dataclass(frozen=True)
class Permissions:
    """A ``permissions`` block. ``mode`` is unset, none, read-all, write-all, map or invalid."""

    declared: bool = False
    mode: str = "unset"
    scopes: dict = field(default_factory=dict)

    @property
    def write_scopes(self) -> tuple[str, ...]:
        return tuple(sorted(k for k, v in self.scopes.items() if v == "write"))

    def to_dict(self) -> dict:
        return {"declared": self.declared, "mode": self.mode, "scopes": dict(self.scopes)}


@dataclass(frozen=True)
class Step:
    """One step. GitLab script sections are mapped to steps named after the section."""

    index: int
    id: str = ""
    name: str = ""
    uses: Optional[ActionRef] = None
    run: str = ""
    shell: str = ""
    with_args: dict = field(default_factory=dict)
    env: dict = field(default_factory=dict)
    condition: str = ""
    continue_on_error: bool = False
    line: int = 0

    def to_dict(self) -> dict:
        return {
            "index": self.index, "id": self.id, "name": self.name,
            "uses": self.uses.to_dict() if self.uses else None,
            "run": self.run, "shell": self.shell, "with": dict(self.with_args),
            "env": dict(self.env), "if": self.condition,
            "continue_on_error": self.continue_on_error, "line": self.line,
        }


@dataclass(frozen=True)
class Rule:
    """One GitLab ``rules`` entry."""

    condition: str = ""
    when: str = ""

    def to_dict(self) -> dict:
        return {"if": self.condition, "when": self.when}


@dataclass(frozen=True)
class Include:
    """One GitLab ``include`` entry. ``kind`` is local, remote, project, template or component."""

    kind: str
    target: str = ""
    ref: str = ""
    integrity: bool = False

    def to_dict(self) -> dict:
        return {"kind": self.kind, "target": self.target, "ref": self.ref,
                "integrity": self.integrity}


@dataclass(frozen=True)
class SecretLiteral:
    """A secret-looking literal that was masked while parsing. Never holds the raw value."""

    location: str
    name: str
    reason: str      # known-token-shape | secret-like-name | secret-like-assignment
    strength: str    # strong | weak
    redacted: str
    length: int

    def to_dict(self) -> dict:
        return {"location": self.location, "name": self.name, "reason": self.reason,
                "strength": self.strength, "redacted": self.redacted, "length": self.length}


@dataclass(frozen=True)
class Job:
    """One job. The fields after ``line`` are only filled for GitLab CI."""

    id: str
    name: str = ""
    runs_on: tuple = ()            # runner labels (GitLab: tags)
    condition: str = ""
    environment: str = ""
    needs: tuple = ()
    permissions: Permissions = field(default_factory=Permissions)
    steps: tuple = ()
    uses: Optional[ActionRef] = None   # reusable-workflow call
    secrets_inherit: bool = False
    secrets: dict = field(default_factory=dict)
    with_args: dict = field(default_factory=dict)
    env: dict = field(default_factory=dict)
    container_image: str = ""
    services: dict = field(default_factory=dict)
    matrix: str = ""
    continue_on_error: bool = False
    line: int = 0
    stage: str = ""
    extends: tuple = ()
    rules: tuple = ()
    only: tuple = ()
    except_refs: tuple = ()
    hidden: bool = False

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "runs_on": list(self.runs_on),
            "if": self.condition, "environment": self.environment, "needs": list(self.needs),
            "permissions": self.permissions.to_dict(),
            "steps": [s.to_dict() for s in self.steps],
            "uses": self.uses.to_dict() if self.uses else None,
            "secrets_inherit": self.secrets_inherit, "secrets": dict(self.secrets),
            "with": dict(self.with_args), "env": dict(self.env),
            "container_image": self.container_image, "services": dict(self.services),
            "matrix": self.matrix, "continue_on_error": self.continue_on_error,
            "line": self.line, "stage": self.stage, "extends": list(self.extends),
            "rules": [r.to_dict() for r in self.rules], "only": list(self.only),
            "except": list(self.except_refs), "hidden": self.hidden,
        }


@dataclass(frozen=True)
class Workflow:
    """Parsed CI file. ``format`` is github-actions, gitlab-ci or unknown."""

    format: str = UNKNOWN
    filename: str = ""
    name: str = ""
    triggers: tuple = ()
    permissions: Permissions = field(default_factory=Permissions)
    env: dict = field(default_factory=dict)
    jobs: tuple = ()
    includes: tuple = ()          # GitLab
    rules: tuple = ()             # GitLab workflow:rules
    image: str = ""               # GitLab default image
    secret_literals: tuple = ()
    parser: str = ""              # pyyaml | fallback
    parse_error: str = ""
    truncated: bool = False

    @property
    def trigger_names(self) -> tuple[str, ...]:
        return tuple(t.name for t in self.triggers)

    def to_dict(self) -> dict:
        return {
            "format": self.format, "filename": self.filename, "name": self.name,
            "triggers": [t.to_dict() for t in self.triggers],
            "permissions": self.permissions.to_dict(), "env": dict(self.env),
            "jobs": [j.to_dict() for j in self.jobs],
            "includes": [i.to_dict() for i in self.includes],
            "rules": [r.to_dict() for r in self.rules], "image": self.image,
            "secret_literals": [s.to_dict() for s in self.secret_literals],
            "parser": self.parser, "parse_error": self.parse_error,
            "truncated": self.truncated,
        }


# ----------------------------------------------------------------------------
# YAML reading
# ----------------------------------------------------------------------------

class _YamlError(ValueError):
    """The text is not YAML this module reads."""


class _YamlTooComplex(_YamlError):
    """A size, nesting or node budget was exceeded."""


class _Map(dict):
    """Mapping that remembers the 1-based line of its first key."""

    __slots__ = ("line",)

    def __init__(self, line: int = 0):
        super().__init__()
        self.line = line


_TRUE = frozenset({"true", "True", "TRUE"})
_FALSE = frozenset({"false", "False", "FALSE"})
_NULL = frozenset({"", "~", "null", "Null", "NULL"})


def _scalar(text: str, plain: bool) -> Any:
    if not plain:
        return text
    if text in _NULL:
        return None
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    return text


def _apply_merges(target: dict, merges: list) -> None:
    for merged in merges:
        for source in (merged if isinstance(merged, list) else [merged]):
            if isinstance(source, dict):
                for key, value in source.items():
                    target.setdefault(key, value)


def _c_loader() -> Any:
    return getattr(_yaml, "CSafeLoader", None)


def _load_pyyaml(text: str) -> Any:
    loader = _c_loader() or _yaml.SafeLoader
    opening = (_yaml.SequenceStartEvent, _yaml.MappingStartEvent)
    closing = (_yaml.SequenceEndEvent, _yaml.MappingEndEvent)
    try:
        # Event pre-scan: the composer recurses per nesting level, so depth and
        # size are checked on the flat event stream of the first document first.
        depth = events = 0
        for event in _yaml.parse(text, Loader=loader):
            events += 1
            if events > MAX_YAML_EVENTS:
                raise _YamlTooComplex("YAML document has too many nodes")
            if isinstance(event, opening):
                depth += 1
                if depth > MAX_YAML_DEPTH:
                    raise _YamlTooComplex("YAML nesting is too deep")
            elif isinstance(event, closing):
                depth -= 1
            elif isinstance(event, _yaml.DocumentEndEvent):
                break
        root = None
        for root in _yaml.compose_all(text, Loader=loader):
            break
    except _YamlError:
        raise
    except (_yaml.YAMLError, ValueError, RecursionError, OverflowError) as exc:
        raise _YamlError(clip(f"YAML error: {exc}", 200)) from None
    if root is None:
        return None
    return _from_node(root, [0, 0], 0)


def _spend_text(counter: list, size: int) -> None:
    # Aliases share one scalar between many places; the expanded size is what
    # every later pass has to read, so it is budgeted like the node count.
    counter[1] += size
    if counter[1] > MAX_YAML_TEXT_CHARS:
        raise _YamlTooComplex("YAML document has too much text after alias expansion")


def _from_node(node: Any, counter: list, depth: int) -> Any:
    counter[0] += 1
    if counter[0] > MAX_YAML_NODES:
        raise _YamlTooComplex("YAML document has too many nodes")
    if depth > MAX_YAML_DEPTH:
        raise _YamlTooComplex("YAML nesting is too deep")
    if isinstance(node, _yaml.ScalarNode):
        value = str(node.value)
        _spend_text(counter, len(value))
        return _scalar(value, node.style in (None, ""))
    if isinstance(node, _yaml.SequenceNode):
        return [_from_node(child, counter, depth + 1) for child in node.value]
    if isinstance(node, _yaml.MappingNode):
        mark = getattr(node, "start_mark", None)
        out = _Map(mark.line + 1 if mark is not None else 0)
        merges: list = []
        for key_node, value_node in node.value:
            if not isinstance(key_node, _yaml.ScalarNode):
                counter[0] += 1
                continue
            value = _from_node(value_node, counter, depth + 1)
            if key_node.tag == "tag:yaml.org,2002:merge":
                merges.append(value)
            else:
                key = str(key_node.value)[:MAX_KEY_CHARS]
                _spend_text(counter, len(key))
                out[key] = value
        _apply_merges(out, merges)
        return out
    return None


_DQ_SPECIAL = re.compile(r'["\\]')
_FLOW_SPECIAL = re.compile(r"[\[\]{}\"'#]")
_FLOW_PLAIN_END = re.compile(r"[,\[\]{}:]")
_WS = re.compile(r"[ \t]{0,%d}" % MAX_WORKFLOW_CHARS)
_DQ_ESCAPES = {
    "n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "f": "\f",
    "v": "\v", "e": "\x1b", "N": "\x85", "_": "\xa0",
}


def _scan_quoted(text: str, start: int, quote: str, parts: list) -> int:
    """Consume a quoted scalar body from ``start``; return the index after the
    closing quote, or -1 when the text ends first (everything is in ``parts``)."""
    i = start
    if quote == "'":
        while True:
            j = text.find("'", i)
            if j < 0:
                parts.append(text[i:])
                return -1
            parts.append(text[i:j])
            if text[j + 1:j + 2] == "'":
                parts.append("'")
                i = j + 2
                continue
            return j + 1
    while True:
        match = _DQ_SPECIAL.search(text, i)
        if match is None:
            parts.append(text[i:])
            return -1
        j = match.start()
        parts.append(text[i:j])
        if text[j] == '"':
            return j + 1
        escape = text[j + 1:j + 2]
        if escape in ("x", "u", "U"):
            width = {"x": 2, "u": 4, "U": 8}[escape]
            digits = text[j + 2:j + 2 + width]
            try:
                parts.append(chr(int(digits, 16)))
            except (ValueError, OverflowError):
                parts.append(digits)
            i = j + 2 + width
        elif escape == "":
            i = j + 1          # trailing backslash: line continuation
        else:
            parts.append(_DQ_ESCAPES.get(escape, escape))
            i = j + 2


def _strip_comment(text: str) -> str:
    if text[:1] == "#":
        return ""
    cut = text.find(" #")
    tab = text.find("\t#")
    if tab >= 0 and (cut < 0 or tab < cut):
        cut = tab
    return text[:cut].rstrip() if cut >= 0 else text.rstrip()


def _split_key(text: str) -> Optional[tuple[str, str]]:
    """Split ``key: rest`` at the first key separator, or return None."""
    first = text[:1]
    if first in ('"', "'"):
        parts: list = []
        end = _scan_quoted(text, 1, first, parts)
        if end < 0:
            return None
        tail = text[end:].lstrip(" ")
        if tail[:1] != ":" or (len(tail) > 1 and tail[1] not in " \t"):
            return None
        return "".join(parts)[:MAX_KEY_CHARS], tail[1:].strip()
    if first == "" or first in "[{&*!|>%@`#,]}":
        return None
    start = 0
    while True:
        j = text.find(":", start)
        if j <= 0:
            return None
        if j + 1 == len(text) or text[j + 1] in " \t":
            key = text[:j]
            if " #" in key:
                return None
            return key.rstrip()[:MAX_KEY_CHARS], text[j + 1:].strip()
        start = j + 1


def _fold(lines: list) -> str:
    out: list = []
    blanks = 0
    previous = ""
    for line in lines:
        if line == "":
            blanks += 1
            continue
        kind = "more" if line[0] in " \t" else "text"
        if previous:
            keep = kind == "more" or previous == "more"
            if blanks:
                out.append("\n" * (blanks + (1 if keep else 0)))
            else:
                out.append("\n" if keep else " ")
        else:
            out.append("\n" * blanks)
        out.append(line)
        previous = kind
        blanks = 0
    return "".join(out)


def _materialise(value: Any, counter: list, depth: int) -> Any:
    """Copy a tree that may share alias targets into a plain bounded tree."""
    counter[0] += 1
    if counter[0] > MAX_YAML_NODES:
        raise _YamlTooComplex("YAML document has too many nodes after alias expansion")
    if depth > MAX_YAML_DEPTH:
        raise _YamlTooComplex("YAML nesting is too deep after alias expansion")
    if isinstance(value, dict):
        out = _Map(getattr(value, "line", 0))
        for key, item in value.items():
            _spend_text(counter, len(key))
            out[key] = _materialise(item, counter, depth + 1)
        return out
    if isinstance(value, list):
        return [_materialise(item, counter, depth + 1) for item in value]
    if isinstance(value, str):
        _spend_text(counter, len(value))
    return value


class _MiniYaml:
    """Line-oriented reader for the block-YAML subset CI files use.

    Works on the list of significant lines (not blank, not comment-only). Block
    scalars read the raw lines and re-enter the significant list by bisection,
    so every line is visited a bounded number of times.
    """

    def __init__(self, text: str):
        lines = text.split("\n")
        if len(lines) > MAX_YAML_LINES:
            raise _YamlTooComplex("YAML document has too many lines")
        self.lines = lines
        self.sig: list = []      # raw line numbers of significant lines
        self.ind: list = []      # indentation (spaces) per significant line
        self.txt: list = []      # content without indentation per significant line
        self.anchors: dict = {}
        self.count = 0
        self.shared = False
        for number, line in enumerate(lines):
            body = line.strip()
            if not body or body[0] == "#":
                continue
            if line[0] not in " \t":
                if body == "---":
                    if self.sig:
                        break
                    continue
                if body.startswith("--- "):
                    raise _YamlError(f"line {number + 1}: content after '---' is not supported")
                if body == "...":
                    break
                if body[0] == "%" and not self.sig:
                    continue
            stripped = line.lstrip(" ")
            self.sig.append(number)
            self.ind.append(len(line) - len(stripped))
            self.txt.append(stripped.rstrip())

    def load(self) -> Any:
        if not self.sig:
            return None
        value, pos = self._block(0, 0)
        if pos < len(self.sig):
            raise _YamlError(f"line {self.sig[pos] + 1}: unexpected content")
        if self.shared:
            value = _materialise(value, [0, 0], 0)
        return value

    def _tick(self) -> None:
        self.count += 1
        if self.count > MAX_YAML_NODES:
            raise _YamlTooComplex("YAML document has too many nodes")

    def _where(self, pos: int) -> str:
        return f"line {self.sig[min(pos, len(self.sig) - 1)] + 1}"

    def _block(self, pos: int, depth: int) -> tuple[Any, int]:
        if depth > MAX_YAML_DEPTH:
            raise _YamlTooComplex("YAML nesting is too deep")
        text = self.txt[pos]
        if text[:1] == "\t":
            raise _YamlError(f"{self._where(pos)}: tab used for indentation")
        if text == "-" or text.startswith("- "):
            return self._seq(pos, self.ind[pos], depth)
        if _split_key(text) is not None:
            return self._map(pos, self.ind[pos], depth)
        return self._value(pos, text, self.ind[pos] - 1, depth, False)

    def _seq(self, pos: int, indent: int, depth: int) -> tuple[Any, int]:
        out: list = []
        total = len(self.sig)
        while pos < total and self.ind[pos] == indent:
            text = self.txt[pos]
            if not (text == "-" or text.startswith("- ")):
                break
            self._tick()
            rest = text[1:].lstrip(" ")
            if rest == "-" or rest.startswith("- ") or _split_key(rest) is not None:
                # Compact nested block: treat the rest as a line of its own,
                # indented to the column where it starts.
                self.ind[pos] = indent + len(text) - len(rest)
                self.txt[pos] = rest
                value, pos = self._block(pos, depth + 1)
            else:
                value, pos = self._value(pos, rest, indent, depth, False)
            out.append(value)
        if pos < total and self.ind[pos] > indent:
            raise _YamlError(f"{self._where(pos)}: unexpected indentation")
        return out, pos

    def _map(self, pos: int, indent: int, depth: int) -> tuple[Any, int]:
        out = _Map(self.sig[pos] + 1)
        merges: list = []
        total = len(self.sig)
        while pos < total and self.ind[pos] == indent:
            split = _split_key(self.txt[pos])
            if split is None:
                raise _YamlError(f"{self._where(pos)}: expected 'key: value'")
            self._tick()
            key, rest = split
            value, pos = self._value(pos, rest, indent, depth, True)
            if key == "<<":
                merges.append(value)
            else:
                out[key] = value
        if pos < total and self.ind[pos] > indent:
            raise _YamlError(f"{self._where(pos)}: unexpected indentation")
        _apply_merges(out, merges)
        return out, pos

    def _value(self, pos: int, rest: str, indent: int, depth: int,
               same_indent_seq: bool) -> tuple[Any, int]:
        """Value that starts at ``rest`` on line ``pos``; ``indent`` is the owner's."""
        self._tick()
        anchor = ""
        for _ in range(2):
            if rest[:1] == "&":
                name, _, rest = rest[1:].partition(" ")
                anchor = name[:MAX_KEY_CHARS]
                rest = rest.lstrip(" ")
            elif rest[:1] == "!":
                _, _, rest = rest.partition(" ")
                rest = rest.lstrip(" ")
            else:
                break
        first = rest[:1]
        total = len(self.sig)
        if first == "" or first == "#":
            nxt = pos + 1
            value: Any = None
            if nxt < total:
                deeper = self.ind[nxt] > indent
                if not deeper and same_indent_seq and self.ind[nxt] == indent:
                    text = self.txt[nxt]
                    deeper = text == "-" or text.startswith("- ")
                if deeper:
                    value, nxt = self._block(nxt, depth + 1)
        elif first in "|>":
            value, nxt = self._block_scalar(pos, rest, indent)
        elif first == "*":
            name = _strip_comment(rest[1:]).strip()[:MAX_KEY_CHARS]
            if name not in self.anchors:
                raise _YamlError(f"{self._where(pos)}: unknown alias")
            self.shared = True
            value, nxt = self.anchors[name], pos + 1
        elif first in "[{":
            value, nxt = self._flow(pos, rest, depth)
        elif first in "\"'":
            value, nxt = self._quoted(pos, rest)
        else:
            value, nxt = self._plain(pos, rest, indent)
        if anchor:
            self.anchors[anchor] = value
        return value, nxt

    def _plain(self, pos: int, rest: str, indent: int) -> tuple[Any, int]:
        parts = [_strip_comment(rest)]
        pos += 1
        folded = 0
        total = len(self.sig)
        while pos < total and self.ind[pos] > indent and folded < MAX_FOLD_LINES:
            parts.append(_strip_comment(self.txt[pos]))
            pos += 1
            folded += 1
        return _scalar(" ".join(p for p in parts if p), True), pos

    def _quoted(self, pos: int, rest: str) -> tuple[Any, int]:
        quote = rest[0]
        parts: list = []
        segment = rest
        start = 1
        extra = 0
        while True:
            end = _scan_quoted(segment, start, quote, parts)
            if end >= 0:
                break
            pos += 1
            extra += 1
            if pos >= len(self.sig) or extra > MAX_FOLD_LINES:
                raise _YamlError(f"{self._where(pos)}: unterminated quoted scalar")
            parts.append(" ")
            segment = self.txt[pos]
            start = 0
        tail = segment[end:].strip()
        if tail and tail[0] != "#":
            raise _YamlError(f"{self._where(pos)}: unexpected text after quoted scalar")
        return "".join(parts), pos + 1

    def _block_scalar(self, pos: int, rest: str, indent: int) -> tuple[Any, int]:
        style = rest[0]
        header = _strip_comment(rest[1:]).strip()
        chomp = ""
        explicit = 0
        if len(header) > 2:
            raise _YamlError(f"{self._where(pos)}: malformed block scalar header")
        for char in header:
            if char in "+-":
                chomp = char
            elif char in "123456789":
                explicit = int(char)
            else:
                raise _YamlError(f"{self._where(pos)}: malformed block scalar header")
        lines = self.lines
        row = self.sig[pos] + 1
        total = len(lines)
        block = max(indent, 0) + explicit if explicit else -1
        out: list = []
        while row < total:
            line = lines[row]
            if not line.strip():
                out.append("")
                row += 1
                continue
            current = len(line) - len(line.lstrip(" "))
            if current <= indent:
                break
            if block < 0:
                block = current
            out.append(line[min(current, block):].rstrip("\r"))
            row += 1
        trailing = 0
        while out and out[-1] == "":
            out.pop()
            trailing += 1
        text = "\n".join(out) if style == "|" else _fold(out)
        if chomp == "+":
            text += "\n" * (trailing + 1 if out else trailing)
        elif chomp != "-" and out:
            text += "\n"
        return text, bisect.bisect_left(self.sig, row)

    def _flow(self, pos: int, rest: str, depth: int) -> tuple[Any, int]:
        pieces: list = []
        level = 0
        quote = ""
        line = rest
        first_line = self.sig[pos] + 1
        extra = 0
        while True:
            i = 0
            end = -1
            size = len(line)
            while i < size:
                if quote == "'":
                    j = line.find("'", i)
                    if j < 0:
                        break
                    if line[j + 1:j + 2] == "'":
                        i = j + 2
                        continue
                    quote = ""
                    i = j + 1
                    continue
                if quote:
                    match = _DQ_SPECIAL.search(line, i)
                    if match is None:
                        break
                    if match.group() == "\\":
                        i = match.end() + 1
                        continue
                    quote = ""
                    i = match.end()
                    continue
                match = _FLOW_SPECIAL.search(line, i)
                if match is None:
                    break
                char = match.group()
                at = match.start()
                i = match.end()
                if char in "[{":
                    level += 1
                    if level + depth > MAX_YAML_DEPTH:
                        raise _YamlTooComplex("YAML nesting is too deep")
                elif char in "]}":
                    level -= 1
                    if level <= 0:
                        end = i
                        break
                elif char == "#":
                    if at == 0 or line[at - 1] in " \t":
                        line = line[:at]
                        break
                elif at == 0 or line[at - 1] in " \t[{,:":
                    quote = char
            if end >= 0:
                pieces.append(line[:end])
                tail = line[end:].strip()
                if tail and tail[0] != "#":
                    raise _YamlError(f"{self._where(pos)}: unexpected text after flow collection")
                break
            pieces.append(line)
            pos += 1
            extra += 1
            if pos >= len(self.sig) or extra > MAX_FOLD_LINES:
                raise _YamlError(f"line {first_line}: unterminated flow collection")
            line = self.txt[pos]
        value, _ = self._flow_value(" ".join(pieces), 0, depth, first_line)
        return value, pos + 1

    def _flow_value(self, text: str, i: int, depth: int, line: int) -> tuple[Any, int]:
        if depth > MAX_YAML_DEPTH:
            raise _YamlTooComplex("YAML nesting is too deep")
        self._tick()
        anchor = ""
        # At most one anchor and one tag, as in ``_value``; a longer run of
        # ``&``/``!`` tokens is read as a plain scalar, never by recursion.
        for _ in range(2):
            i = _WS.match(text, i).end()
            char = text[i:i + 1]
            if char == "&":
                name, i = self._flow_token(text, i + 1)
                anchor = name[:MAX_KEY_CHARS]
            elif char == "!":
                _, i = self._flow_token(text, i + 1)
            else:
                break
        value, i = self._flow_node(text, i, depth, line)
        if anchor:
            self.anchors[anchor] = value
        return value, i

    def _flow_node(self, text: str, i: int, depth: int, line: int) -> tuple[Any, int]:
        i = _WS.match(text, i).end()
        char = text[i:i + 1]
        if char == "[":
            items: list = []
            i += 1
            while True:
                i = _WS.match(text, i).end()
                char = text[i:i + 1]
                if char == "]":
                    return items, i + 1
                if char == "":
                    raise _YamlError(f"line {line}: unterminated flow sequence")
                value, i = self._flow_value(text, i, depth + 1, line)
                i = _WS.match(text, i).end()
                if text[i:i + 1] == ":":
                    pair = _Map(line)
                    inner, i = self._flow_value(text, i + 1, depth + 1, line)
                    pair[str(value)[:MAX_KEY_CHARS]] = inner
                    value = pair
                    i = _WS.match(text, i).end()
                items.append(value)
                char = text[i:i + 1]
                if char == ",":
                    i += 1
                elif char != "]":
                    raise _YamlError(f"line {line}: malformed flow sequence")
        if char == "{":
            out = _Map(line)
            merges: list = []
            i += 1
            while True:
                i = _WS.match(text, i).end()
                char = text[i:i + 1]
                if char == "}":
                    _apply_merges(out, merges)
                    return out, i + 1
                if char == "":
                    raise _YamlError(f"line {line}: unterminated flow mapping")
                self._tick()
                key, i = self._flow_scalar(text, i, True)
                i = _WS.match(text, i).end()
                value = None
                if text[i:i + 1] == ":":
                    i = _WS.match(text, i + 1).end()
                    if text[i:i + 1] not in (",", "}", ""):
                        value, i = self._flow_value(text, i, depth + 1, line)
                if key == "<<":
                    merges.append(value)
                else:
                    out[str(key)[:MAX_KEY_CHARS]] = value
                i = _WS.match(text, i).end()
                char = text[i:i + 1]
                if char == ",":
                    i += 1
                elif char != "}":
                    raise _YamlError(f"line {line}: malformed flow mapping")
        if char == "*":
            name, i = self._flow_scalar(text, i + 1, True)
            if name not in self.anchors:
                raise _YamlError(f"line {line}: unknown alias")
            self.shared = True
            return self.anchors[name], i
        return self._flow_scalar(text, i, False)

    @staticmethod
    def _flow_token(text: str, i: int) -> tuple[str, int]:
        end = i
        size = len(text)
        while end < size and text[end] not in " \t,[]{}":
            end += 1
        return text[i:end], end

    @staticmethod
    def _flow_scalar(text: str, i: int, is_key: bool) -> tuple[Any, int]:
        char = text[i:i + 1]
        if char in ('"', "'") and char:
            parts: list = []
            end = _scan_quoted(text, i + 1, char, parts)
            if end < 0:
                raise _YamlError("unterminated quoted scalar in flow collection")
            return "".join(parts), end
        j = i
        size = len(text)
        if text.startswith("${{", i):
            close = text.find("}}", i, i + MAX_EXPR_CHARS)
            j = close + 2 if close >= 0 else i
        while True:
            match = _FLOW_PLAIN_END.search(text, j)
            if match is None:
                j = size
                break
            j = match.start()
            found = match.group()
            if found == ":":
                if text[j + 1:j + 2] in (" ", "\t", "", ",", "]", "}"):
                    break
                j += 1
                continue
            if found == "{" and j >= 1 and text.startswith("${{", j - 1):
                close = text.find("}}", j, j + MAX_EXPR_CHARS)
                if close >= 0:
                    j = close + 2
                    continue
            break
        raw = text[i:j].strip()
        return (raw if is_key else _scalar(raw, True)), j


def _load_yaml(text: str) -> tuple[Any, str]:
    if _yaml is not None and (_c_loader() is not None or len(text) <= PYYAML_PURE_LIMIT):
        try:
            return _load_pyyaml(text), "pyyaml"
        except _YamlTooComplex:
            raise
        except _YamlError:
            pass  # retried below: the subset reader accepts some files PyYAML rejects
    try:
        return _MiniYaml(text).load(), "fallback"
    except RecursionError:  # backstop; nesting is bounded by MAX_YAML_DEPTH
        raise _YamlTooComplex("YAML nesting is too deep") from None


# ----------------------------------------------------------------------------
# Secret masking
# ----------------------------------------------------------------------------

_TOKEN_SHAPE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"gh[pousr]_[A-Za-z0-9]{36,255}"
    r"|github_pat_[A-Za-z0-9_]{22,255}"
    r"|glpat-[A-Za-z0-9_-]{20,250}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|xox[abeoprs]-[A-Za-z0-9-]{10,250}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,250}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|npm_[A-Za-z0-9]{36}"
    r"|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"
    r"|eyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,2000}"
    r")"
)
# The value is a whole quoted string or a bare word. The bounds are far above
# real credential sizes so that the tail of a long value is masked with it.
_ASSIGNMENT = re.compile(
    r"(?<![\w$])([A-Za-z_][A-Za-z0-9_]{0,60})(\s{0,2}[=:]\s{0,2})"
    r"(?:\"([^\"\n]{8,4096})\"|'([^'\n]{8,4096})'|([^\s\"'$`{}()<>|;&]{8,4096}))"
)
_NAME_SPLIT = re.compile(r"[^A-Za-z0-9]{1,120}")
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_SECRET_WORDS = frozenset({
    "PASSWORD", "PASSWD", "SECRET", "TOKEN", "APIKEY", "CREDENTIAL", "CREDENTIALS",
    "PASSPHRASE",
})
_KEY_QUALIFIERS = frozenset({
    "API", "PRIVATE", "ACCESS", "SECRET", "SIGNING", "ENCRYPTION", "SSH", "GPG",
    "DEPLOY", "AUTH", "MASTER",
})
_NON_SECRET_SUFFIX = frozenset({
    "FILE", "PATH", "DIR", "NAME", "URL", "URI", "ID", "VERSION", "TTL", "ENDPOINT",
    "USER", "USERNAME", "TYPE", "HOST", "PORT", "REGION", "EXPIRY", "EXPIRES",
    "ENABLED", "REQUIRED", "HEADER", "LENGTH", "PREFIX", "SCOPE", "SCOPES", "KIND",
    "ALGORITHM", "POLICY", "TIMEOUT", "PERMISSIONS",
})
_PLACEHOLDERS = frozenset({
    "true", "false", "none", "null", "changeme", "change-me", "dummy", "test", "example",
    "placeholder", "redacted", "xxx", "xxxx", "todo", "secret", "password", "token",
    "yes", "no", "on", "off", "write", "read", "inherit",
})


def _secret_like_name(name: str) -> bool:
    tokens = [t for t in _NAME_SPLIT.split(_CAMEL.sub(r"\1_\2", name[:120]).upper()) if t]
    if not tokens or tokens[-1] in _NON_SECRET_SUFFIX:
        return False
    if any(t in _SECRET_WORDS for t in tokens):
        return True
    if "PWD" in tokens and len(tokens) > 1:
        return True
    return "KEY" in tokens and any(t in _KEY_QUALIFIERS for t in tokens)


def _strength(value: str) -> str:
    classes = sum((
        any(c.islower() for c in value), any(c.isupper() for c in value),
        any(c.isdigit() for c in value), any(not c.isalnum() for c in value),
    ))
    return "strong" if len(value) >= 16 and classes >= 2 and " " not in value else "weak"


def _literal_secret(name: str, value: str) -> Optional[str]:
    """Strength when ``value`` is a literal under a secret-like name, else None."""
    text = value.strip()
    if not text or not _secret_like_name(name):
        return None
    if "$" in text or text[:1] in "%/~." or "://" in text or "<" in text:
        return None          # expression, variable reference, path, URL or template slot
    if text.lower() in _PLACEHOLDERS:
        return None
    return _strength(text)


def _mask_pem(text: str) -> str:
    parts: list = []
    pos = 0
    while True:
        start = text.find("-----BEGIN ", pos)
        if start < 0:
            break
        head_end = text.find("-----", start + 11, start + 80)
        if head_end < 0 or "PRIVATE KEY" not in text[start:head_end]:
            parts.append(text[pos:start + 11])
            pos = start + 11
            continue
        body = head_end + 5
        parts.append(text[pos:body])
        parts.append("[redacted private key]")
        end = text.find("-----END ", body)
        pos = len(text) if end < 0 else end
        if end < 0:
            break
    parts.append(text[pos:])
    return "".join(parts)


def _mask_tokens(text: str) -> tuple[str, int]:
    """Mask well-known token shapes and PEM private key bodies; return (text, count)."""
    if not text:
        return text, 0
    masked, count = _TOKEN_SHAPE.subn(lambda m: redact(m.group(0)), text)
    if "PRIVATE KEY-----" in masked:
        without = _mask_pem(masked)
        if without != masked:
            masked = without
            count += 1
    return masked, count


def _scrub(text: Any) -> str:
    return _mask_tokens(str(text))[0]


def _printable(value: Any, limit: int = MAX_NAME_CHARS) -> str:
    return clip(_scrub(str(value)[: limit * 4]), limit)


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, default=str)
    return str(value)


_MASK_MARGIN = 8_192     # longer than any token shape matched by _TOKEN_SHAPE


def _script_source(value: Any) -> str:
    """Script text from a scalar or a (nested) list of lines; mappings are skipped.

    The size is bounded while collecting, so a large script shared by many jobs
    (aliases, ``extends``, ``default``) is never copied whole for each of them.
    """
    parts: list = []
    size = 0
    stack = [value]
    budget = MAX_SCRIPT_LINES * 4
    while stack and len(parts) < MAX_SCRIPT_LINES and size <= MAX_SCRIPT_CHARS and budget > 0:
        budget -= 1
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(reversed(item[:MAX_SCRIPT_LINES]))
        elif isinstance(item, dict) or item is None:
            continue
        else:
            text = _as_text(item)[:MAX_SCRIPT_CHARS]
            parts.append(text)
            size += len(text) + 1
    return "\n".join(parts)


class _Ctx:
    """Parse-time text handling: clip, mask, and note every masked literal.

    ``budget`` caps the text copied into one model. Inherited GitLab sections
    repeat the same script in every job, so the model can be far larger than
    the file; when the budget runs out ``cut`` is set and values come back empty.
    """

    def __init__(self) -> None:
        self.literals: list = []
        self.budget = MAX_MODEL_CHARS
        self.cut = False

    def _take(self, value: Any, limit: int) -> tuple[str, str, int]:
        """(text, masked text, mask count) of ``value`` cut to ``limit`` and the budget.

        Token shapes are masked on a longer slice than the one kept, so a cut
        never leaves the head of a token-shaped value unmasked.
        """
        full = _as_text(value)
        allowed = min(limit, self.budget)
        if allowed < limit and len(full) > allowed:
            self.cut = True
        if allowed <= 0:
            return "", "", 0
        text = full[:allowed]
        self.budget -= len(text)
        if len(full) <= allowed:
            masked, count = _mask_tokens(text)
        else:
            masked, count = _mask_tokens(full[:allowed + _MASK_MARGIN])
            masked = masked[:allowed]
        return text, masked, count

    def _note(self, where: str, name: str, reason: str, strength: str,
              redacted: str, length: int) -> None:
        if len(self.literals) < MAX_SECRET_LITERALS:
            self.literals.append(SecretLiteral(where, name, reason, strength, redacted, length))

    def text(self, value: Any, where: str = "", limit: int = MAX_VALUE_CHARS) -> str:
        _, masked, count = self._take(value, limit)
        if count:
            self._note(where, "", "known-token-shape", "strong", "", 0)
        return masked

    def ident(self, value: Any) -> str:
        return clip(self.text(value, limit=MAX_NAME_CHARS * 4), MAX_NAME_CHARS)

    def script(self, value: Any, where: str) -> str:
        if isinstance(value, list):
            value = _script_source(value)
        text = self.text(value, where, MAX_SCRIPT_CHARS)
        if "=" not in text and ":" not in text:
            return text

        def mask(match: Any) -> str:
            name, sep, double, single, bare = match.groups()
            quote = '"' if double is not None else ("'" if single is not None else "")
            literal = double or single or bare
            strength = _literal_secret(name, literal)
            if strength is None:
                return match.group(0)
            self._note(where, name, "secret-like-assignment", strength, redact(literal),
                       len(literal))
            return f"{name}{sep}{quote}{redact(literal)}{quote}"

        return _ASSIGNMENT.sub(mask, text)

    def mapping(self, value: Any, where: str, long_keys: tuple = ()) -> dict:
        """String map for env/with/variables with secret-named literals masked."""
        out: dict = {}
        if not isinstance(value, dict):
            return out
        for key, raw in list(value.items())[:MAX_ITEMS]:
            name = self.ident(key)
            if isinstance(raw, dict) and "value" in raw:
                raw = raw.get("value")      # GitLab: variables with a description
            limit = MAX_SCRIPT_CHARS if name in long_keys else MAX_VALUE_CHARS
            text, masked, count = self._take(raw, limit)
            target = f"{where}.{name}"
            if count:
                self._note(target, name, "known-token-shape", "strong", clip(masked, 60),
                           len(text))
            else:
                strength = _literal_secret(name, text)
                if strength is not None:
                    masked = redact(text.strip())
                    self._note(target, name, "secret-like-name", strength, masked,
                               len(text.strip()))
            out[name] = masked
        return out


# ----------------------------------------------------------------------------
# Parsing: shared helpers
# ----------------------------------------------------------------------------

def _str_list(value: Any, ctx: _Ctx, limit: int = MAX_ITEMS) -> list:
    """Flatten a scalar or (nested) list of scalars into clipped strings."""
    out: list = []
    stack = [value]
    budget = limit * 4
    while stack and len(out) < limit and budget > 0:
        budget -= 1
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(reversed(item[:limit]))
        elif isinstance(item, dict) or item is None:
            continue
        else:
            out.append(ctx.text(item, limit=MAX_NAME_CHARS * 2))
    return out


_SHA = re.compile(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?\Z")
_SHORT_SHA = re.compile(r"[0-9a-f]{7,39}\Z")
_VERSION_TAG = re.compile(r"v?\d{1,6}(?:\.\d{1,6}){0,3}(?:[-+.][\w.-]{1,40})?\Z")
_NAME_PART = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
_DIGEST = re.compile(r"@sha256:[0-9a-fA-F]{64}\Z")
_BRANCH_NAMES = frozenset({
    "main", "master", "develop", "dev", "trunk", "head", "next", "stable", "latest",
    "release", "staging", "production", "nightly", "canary", "edge",
})
_BRANCH_PREFIXES = ("release/", "releases/", "feature/", "dependabot/", "renovate/")
_FIRST_PARTY_OWNERS = frozenset({"actions", "github"})


def _ref_kind(ref: str) -> str:
    if not ref:
        return "none"
    if _SHA.match(ref):
        return "sha"
    low = ref.lower()
    if low in _BRANCH_NAMES or low.startswith(_BRANCH_PREFIXES):
        return "branch"
    if _VERSION_TAG.match(ref):
        return "tag"
    if _SHORT_SHA.match(low):
        return "short-sha"
    return "other"


def _image_pin(image: str) -> str:
    """digest | tag | floating | dynamic | none for a container image reference."""
    text = image.strip()
    if not text:
        return "none"
    if "$" in text:
        return "dynamic"
    if _DIGEST.search(text):
        return "digest"
    tag = text.rsplit("/", 1)[-1].partition("@")[0].partition(":")[2]
    return "tag" if tag and tag.lower() != "latest" else "floating"


def _parse_uses(raw: str) -> Optional[ActionRef]:
    text = raw.strip()
    if not text:
        return None
    if "${{" in text:
        return ActionRef(raw=text, kind="dynamic")
    if text.startswith(("./", "../")) or text == ".":
        return ActionRef(raw=text, kind="local", path=text)
    if text.lower().startswith("docker://"):
        image = text[9:]
        pin = _image_pin(image)
        return ActionRef(raw=text, kind="docker", path=image, ref_kind=pin,
                         pinned_sha=pin == "digest")
    name, sep, ref = text.rpartition("@")
    if not sep:
        name, ref = text, ""
    parts = name.split("/")
    if len(parts) < 2 or not all(_NAME_PART.match(p) for p in parts[:2]):
        return ActionRef(raw=text, kind="unknown", ref=ref, ref_kind=_ref_kind(ref))
    path = "/".join(parts[2:])
    kind = _ref_kind(ref)
    return ActionRef(
        raw=text,
        kind="reusable-workflow" if path.lower().endswith((".yml", ".yaml")) else "action",
        owner=parts[0], repo=parts[1], path=path, ref=ref, ref_kind=kind,
        pinned_sha=kind == "sha", first_party=parts[0].lower() in _FIRST_PARTY_OWNERS,
    )


def _image_of(value: Any, ctx: _Ctx) -> str:
    if isinstance(value, dict):
        value = value.get("image", value.get("name"))
    if isinstance(value, (dict, list)) or value is None:
        return ""
    return ctx.text(value, limit=MAX_NAME_CHARS * 2).strip()


def _truthy(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


# ----------------------------------------------------------------------------
# Parsing: GitHub Actions
# ----------------------------------------------------------------------------

_LIST_FILTERS = (
    "types", "branches", "branches-ignore", "tags", "tags-ignore", "paths",
    "paths-ignore", "workflows",
)
_NAME_FILTERS = ("inputs", "secrets", "outputs")


def _gh_triggers(on: Any, ctx: _Ctx) -> tuple:
    out: list = []
    if isinstance(on, str):
        out.append(Trigger(ctx.ident(on)))
    elif isinstance(on, list):
        out.extend(Trigger(name) for name in _str_list(on, ctx))
    elif isinstance(on, dict):
        for key, config in list(on.items())[:MAX_ITEMS]:
            name = ctx.ident(key)
            filters: dict = {}
            if name == "schedule":
                entries = config if isinstance(config, list) else [config]
                crons = [ctx.text(e.get("cron"), limit=100) for e in entries[:MAX_ITEMS]
                         if isinstance(e, dict) and e.get("cron") is not None]
                if crons:
                    filters["cron"] = tuple(crons)
            elif isinstance(config, dict):
                for fkey, fvalue in list(config.items())[:MAX_ITEMS]:
                    if fkey in _LIST_FILTERS:
                        filters[fkey] = tuple(_str_list(fvalue, ctx))
                    elif fkey in _NAME_FILTERS and isinstance(fvalue, dict):
                        filters[fkey] = tuple(sorted(ctx.ident(k) for k in list(fvalue)[:MAX_ITEMS]))
            out.append(Trigger(name, filters))
    return tuple(out)


def _permissions(container: dict, ctx: _Ctx) -> Permissions:
    if "permissions" not in container:
        return Permissions()
    value = container.get("permissions")
    if isinstance(value, str):
        mode = value.strip().lower()
        return Permissions(True, mode if mode in ("read-all", "write-all") else "invalid")
    if isinstance(value, dict):
        scopes = {ctx.ident(k): ctx.text(v, limit=40).strip().lower()
                  for k, v in list(value.items())[:MAX_ITEMS]}
        return Permissions(True, "map" if scopes else "none", scopes)
    return Permissions(True, "invalid")


def _gh_step(raw: Any, index: int, where: str, ctx: _Ctx) -> Step:
    if not isinstance(raw, dict):
        return Step(index=index)
    uses = raw.get("uses")
    return Step(
        index=index,
        id=ctx.ident(raw.get("id") or ""),
        name=ctx.ident(raw.get("name") or ""),
        uses=_parse_uses(ctx.text(uses, where, 400)) if isinstance(uses, str) else None,
        run=ctx.script(raw.get("run"), f"{where}.run") if raw.get("run") is not None else "",
        shell=ctx.ident(raw.get("shell") or ""),
        with_args=ctx.mapping(raw.get("with"), f"{where}.with", ("script",)),
        env=ctx.mapping(raw.get("env"), f"{where}.env"),
        condition=ctx.text(raw.get("if"), where),
        continue_on_error=_truthy(raw.get("continue-on-error")),
        line=getattr(raw, "line", 0),
    )


def _gh_runs_on(value: Any, ctx: _Ctx) -> tuple:
    if isinstance(value, dict):
        labels = _str_list(value.get("labels"), ctx)
        group = value.get("group")
        if isinstance(group, str) and group:
            labels.append("group:" + ctx.ident(group))
        return tuple(labels)
    return tuple(_str_list(value, ctx))


def _gh_job(job_id: str, raw: Any, ctx: _Ctx) -> Job:
    where = f"jobs.{job_id}"
    if not isinstance(raw, dict):
        return Job(id=job_id)
    steps_raw = raw.get("steps")
    steps = tuple(
        _gh_step(item, index, f"{where}.steps[{index}]", ctx)
        for index, item in enumerate((steps_raw if isinstance(steps_raw, list) else [])[:MAX_STEPS])
    )
    environment = raw.get("environment")
    if isinstance(environment, dict):
        environment = environment.get("name")
    secrets = raw.get("secrets")
    services = raw.get("services")
    strategy = raw.get("strategy")
    matrix = strategy.get("matrix") if isinstance(strategy, dict) else None
    uses = raw.get("uses")
    return Job(
        id=job_id,
        name=ctx.ident(raw.get("name") or ""),
        runs_on=_gh_runs_on(raw.get("runs-on"), ctx),
        condition=ctx.text(raw.get("if"), where),
        environment=ctx.ident(environment or "") if not isinstance(environment, (dict, list)) else "",
        needs=tuple(_str_list(raw.get("needs"), ctx)),
        permissions=_permissions(raw, ctx),
        steps=steps,
        uses=_parse_uses(ctx.text(uses, where, 400)) if isinstance(uses, str) else None,
        secrets_inherit=isinstance(secrets, str) and secrets.strip().lower() == "inherit",
        secrets=ctx.mapping(secrets, f"{where}.secrets"),
        with_args=ctx.mapping(raw.get("with"), f"{where}.with"),
        env=ctx.mapping(raw.get("env"), f"{where}.env"),
        container_image=_image_of(raw.get("container"), ctx),
        services={ctx.ident(k): _image_of(v, ctx)
                  for k, v in list(services.items())[:MAX_ITEMS]} if isinstance(services, dict) else {},
        matrix=ctx.text(matrix, where) if matrix is not None else "",
        continue_on_error=_truthy(raw.get("continue-on-error")),
        line=getattr(raw, "line", 0),
    )


def _parse_github(doc: dict, ctx: _Ctx) -> dict:
    fields = {
        "name": ctx.ident(doc.get("name") or ""),
        "triggers": _gh_triggers(doc.get("on"), ctx),
        "permissions": _permissions(doc, ctx),
        "env": ctx.mapping(doc.get("env"), "env"),
    }
    jobs_raw = doc.get("jobs")
    jobs: list = []
    for key, body in (list(jobs_raw.items())[:MAX_JOBS] if isinstance(jobs_raw, dict) else ()):
        if ctx.cut:
            break           # model budget spent: later jobs would be empty shells
        jobs.append(_gh_job(ctx.ident(key), body, ctx))
    fields["jobs"] = tuple(jobs)
    return fields


# ----------------------------------------------------------------------------
# Parsing: GitLab CI
# ----------------------------------------------------------------------------

_GITLAB_RESERVED = frozenset({
    "default", "include", "stages", "variables", "workflow", "image", "services",
    "before_script", "after_script", "cache", "spec", "types",
})
_GITLAB_INHERITED = ("image", "services", "before_script", "after_script", "tags")
_SCRIPT_SECTIONS = ("before_script", "script", "after_script")
_MAX_EXTENDS_DEPTH = 10


def _gl_effective(name: str, raw_jobs: dict, memo: dict, active: set, depth: int) -> dict:
    """Job body with same-file ``extends`` applied (parents first, child wins)."""
    if name in memo:
        return memo[name]
    body = raw_jobs.get(name)
    if not isinstance(body, dict):
        return {}
    parents = body.get("extends")
    parents = [parents] if isinstance(parents, str) else parents
    merged: dict = {}
    if isinstance(parents, list) and depth < _MAX_EXTENDS_DEPTH and name not in active:
        active.add(name)
        for parent in parents[:_MAX_EXTENDS_DEPTH]:
            if isinstance(parent, str) and parent not in active:
                for key, value in _gl_effective(parent, raw_jobs, memo, active, depth + 1).items():
                    merged[key] = value
        active.discard(name)
    for key, value in body.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            combined = dict(merged[key])
            combined.update(value)
            merged[key] = combined
        else:
            merged[key] = value
    if depth == 0 or name not in active:
        memo[name] = merged
    return merged


def _gl_rules(value: Any, ctx: _Ctx) -> tuple:
    out: list = []
    stack = [value]
    budget = MAX_ITEMS * 4
    while stack and len(out) < MAX_ITEMS and budget > 0:
        budget -= 1
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(reversed(item[:MAX_ITEMS]))
        elif isinstance(item, dict):
            out.append(Rule(ctx.text(item.get("if")), ctx.ident(item.get("when") or "")))
    return tuple(out)


def _gl_refs(value: Any, ctx: _Ctx) -> tuple:
    if isinstance(value, dict):
        refs = _str_list(value.get("refs"), ctx)
        refs.extend("variables:" + v for v in _str_list(value.get("variables"), ctx))
        return tuple(refs)
    return tuple(_str_list(value, ctx))


def _gl_services(value: Any, ctx: _Ctx) -> dict:
    out: dict = {}
    for index, item in enumerate((value if isinstance(value, list) else [])[:MAX_ITEMS]):
        image = _image_of(item, ctx)
        if image:
            alias = item.get("alias") if isinstance(item, dict) else None
            out[ctx.ident(alias) if isinstance(alias, str) and alias else f"service[{index}]"] = image
    return out


def _gl_job(name: str, body: dict, defaults: dict, ctx: _Ctx) -> Job:
    def inherited(key: str) -> Any:
        return body.get(key) if key in body else defaults.get(key)

    steps: list = []
    for section in _SCRIPT_SECTIONS:
        raw = inherited(section) if section != "script" else body.get("script")
        if raw is None:
            continue
        steps.append(Step(index=len(steps), name=section,
                          run=ctx.script(_script_source(raw), f"{name}.{section}"),
                          line=getattr(body, "line", 0)))
    environment = body.get("environment")
    if isinstance(environment, dict):
        environment = environment.get("name")
    needs: list = []
    for item in (body.get("needs") if isinstance(body.get("needs"), list) else [])[:MAX_ITEMS]:
        if isinstance(item, dict):
            item = item.get("job")
        if isinstance(item, str):
            needs.append(ctx.ident(item))
    secrets = body.get("secrets")
    declared: dict = {}
    if isinstance(secrets, dict):
        declared.update((ctx.ident(k), "secrets") for k in list(secrets)[:MAX_ITEMS])
    if isinstance(body.get("id_tokens"), dict):
        declared.update((ctx.ident(k), "id_tokens") for k in list(body["id_tokens"])[:MAX_ITEMS])
    extends = body.get("extends")
    return Job(
        id=name, name=name,
        runs_on=tuple(_str_list(inherited("tags"), ctx)),
        environment=ctx.ident(environment or "") if not isinstance(environment, (dict, list)) else "",
        needs=tuple(needs),
        steps=tuple(steps),
        secrets=declared,
        env=ctx.mapping(body.get("variables"), f"{name}.variables"),
        container_image=_image_of(inherited("image"), ctx),
        services=_gl_services(inherited("services"), ctx),
        line=getattr(body, "line", 0),
        stage=ctx.ident(body.get("stage") or ""),
        extends=tuple(_str_list(extends, ctx)),
        rules=_gl_rules(body.get("rules"), ctx),
        only=_gl_refs(body.get("only"), ctx),
        except_refs=_gl_refs(body.get("except"), ctx),
        hidden=name.startswith("."),
    )


def _gl_includes(value: Any, ctx: _Ctx) -> tuple:
    out: list = []
    entries = value if isinstance(value, list) else [value]
    for item in entries[:MAX_ITEMS]:
        if isinstance(item, str):
            target = ctx.text(item, limit=400).strip()
            out.append(Include("remote" if "://" in target else "local", target))
        elif isinstance(item, dict):
            integrity = bool(item.get("integrity"))
            for kind in ("remote", "project", "template", "component", "local"):
                if kind in item:
                    files = item.get("file") if kind == "project" else None
                    target = ctx.text(item.get(kind), limit=400).strip()
                    if files is not None:
                        target += ":" + ",".join(_str_list(files, ctx, 10))
                    out.append(Include(kind, target[:400],
                                       ctx.ident(item.get("ref") or ""), integrity))
                    break
    return tuple(out)


_GL_SOURCE = re.compile(r"CI_PIPELINE_SOURCE\s{0,4}([=!]=)\s{0,4}[\"']([a-z_]{1,40})[\"']")
_GL_ONLY_SOURCES = {
    "merge_requests": "merge_request_event", "schedules": "schedule", "web": "web",
    "api": "api", "triggers": "trigger", "pipelines": "pipeline", "pushes": "push",
    "tags": "tag", "branches": "push", "external_pull_requests": "external_pull_request_event",
}


def _parse_gitlab(doc: dict, ctx: _Ctx) -> dict:
    defaults = doc.get("default") if isinstance(doc.get("default"), dict) else {}
    inherited = {key: defaults.get(key, doc.get(key)) for key in _GITLAB_INHERITED
                 if key in defaults or key in doc}
    raw_jobs = {key: value for key, value in list(doc.items())[:MAX_JOBS * 2]
                if key not in _GITLAB_RESERVED and isinstance(value, dict)}
    workflow = doc.get("workflow") if isinstance(doc.get("workflow"), dict) else {}
    # File-level fields are read before the jobs so that they are kept when
    # inherited job sections use up the model budget.
    fields = {
        "name": ctx.ident(workflow.get("name") or ""),
        "env": ctx.mapping(doc.get("variables"), "variables"),
        "includes": _gl_includes(doc.get("include"), ctx) if "include" in doc else (),
        "rules": _gl_rules(workflow.get("rules"), ctx),
        "image": _image_of(inherited.get("image"), ctx),
    }
    memo: dict = {}
    jobs: list = []
    for key in list(raw_jobs)[:MAX_JOBS]:
        if ctx.cut:
            break           # model budget spent: later jobs would be empty shells
        effective = _gl_effective(key, raw_jobs, memo, set(), 0)
        body = _Map(getattr(raw_jobs[key], "line", 0))
        body.update(effective)
        jobs.append(_gl_job(ctx.ident(key), body, inherited, ctx))
    sources: set = set()
    for rule in fields["rules"] + tuple(r for job in jobs for r in job.rules):
        if rule.when.lower() == "never":
            continue        # a rule that excludes a source does not start pipelines for it
        sources.update(name for operator, name
                       in _GL_SOURCE.findall(rule.condition[:MAX_VALUE_CHARS]) if operator == "==")
    for job in jobs:
        sources.update(_GL_ONLY_SOURCES[ref] for ref in job.only if ref in _GL_ONLY_SOURCES)
    fields["triggers"] = tuple(Trigger(name) for name in sorted(sources))
    fields["jobs"] = tuple(jobs)
    return fields


# ----------------------------------------------------------------------------
# parse_workflow
# ----------------------------------------------------------------------------

def _format_hint(filename: str) -> str:
    lowered = "/" + filename.replace("\\", "/").lower()
    if ".gitlab-ci" in lowered or "/.gitlab/" in lowered:
        return GITLAB
    if "/.github/workflows/" in lowered:
        return GITHUB
    return ""


def _detect_format(doc: dict, filename: str) -> str:
    jobs = doc.get("jobs")
    if isinstance(jobs, dict) and ("on" in doc or any(
            isinstance(job, dict) and ("runs-on" in job or "steps" in job or "uses" in job)
            for job in list(jobs.values())[:50])):
        return GITHUB
    for key, value in list(doc.items())[:MAX_JOBS]:
        if key not in _GITLAB_RESERVED and isinstance(value, dict) and (
                "script" in value or "extends" in value or "trigger" in value or "stage" in value):
            return GITLAB
    hint = _format_hint(filename)
    if hint:
        return hint
    if "on" in doc and "jobs" in doc:
        return GITHUB
    if "stages" in doc or "include" in doc or isinstance(doc.get("workflow"), dict):
        return GITLAB
    return UNKNOWN


def parse_workflow(text: Any, *, filename: str = "") -> Workflow:
    """Parse one CI configuration file given as text.

    Never raises for malformed or oversized input: the returned ``Workflow`` then
    has ``parse_error`` set and no jobs. ``truncated`` is set when the text was
    cut or jobs were left out (see the module limits). ``filename`` is only a
    format hint and a label; it is never opened.
    """
    raw = bound("" if text is None else text, MAX_WORKFLOW_CHARS + 1)
    truncated = len(raw) > MAX_WORKFLOW_CHARS
    raw = raw[:MAX_WORKFLOW_CHARS].lstrip("\ufeff")
    label = _printable(filename) if filename else ""
    base = {"filename": label, "truncated": truncated}
    if not raw.strip():
        return Workflow(**base)
    try:
        doc, parser = _load_yaml(raw)
    except _YamlError as exc:
        return Workflow(format=_format_hint(label) or UNKNOWN,
                        parse_error=_printable(exc), **base)
    if doc is None:
        return Workflow(**base)      # comments or document markers only: same as empty text
    if not isinstance(doc, dict):
        return Workflow(format=_format_hint(label) or UNKNOWN, parser=parser,
                        parse_error="top level of the document is not a mapping", **base)
    fmt = _detect_format(doc, label)
    ctx = _Ctx()
    if fmt == GITHUB:
        fields = _parse_github(doc, ctx)
    elif fmt == GITLAB:
        fields = _parse_gitlab(doc, ctx)
    else:
        fields = {}
    if ctx.cut:
        base["truncated"] = True
    return Workflow(format=fmt, parser=parser, secret_literals=tuple(ctx.literals),
                    **fields, **base)


# ----------------------------------------------------------------------------
# Expression helpers
# ----------------------------------------------------------------------------

_BRACKET = re.compile(r"\[\s{0,8}['\"]([\w-]{1,64})['\"]\s{0,8}\]")
_INDEX = re.compile(r"\[\d{1,6}\]")
_UNTRUSTED_RE = re.compile(
    r"(?<![\w.])(?:"
    + "|".join(re.escape(c).replace(r"\.\*", r"(?:\.\*|\[\d{1,6}\])")
               for c in sorted(UNTRUSTED_CONTEXTS, key=len, reverse=True))
    + r")(?![\w-])"
)
_TOJSON_EVENT = re.compile(
    r"tojson\(\s{0,8}github(?:\.event(?:\.(?:pull_request|issue|comment|review|discussion"
    r"|head_commit|commits|workflow_run))?)?\s{0,8}\)"
)
_BOOLEAN_EXPR = re.compile(r"==|!=|(?:contains|startswith|endswith)\s{0,4}\(")
_SECRET_REF = re.compile(r"(?<![\w.])secrets\.([A-Za-z_][A-Za-z0-9_]{0,99})", re.I)
_ALL_SECRETS = re.compile(r"tojson\(\s{0,8}secrets\s{0,8}\)", re.I)


def _expressions(text: str, bare: bool = False) -> Iterator[str]:
    """Bodies of ``${{ }}`` blocks; ``bare`` also yields the whole text (``if:`` values)."""
    if bare and text:
        yield text[:MAX_EXPR_CHARS]
    pos = 0
    for _ in range(MAX_EXPRESSIONS):
        start = text.find("${{", pos)
        if start < 0:
            return
        end = text.find("}}", start + 3)
        if end < 0:
            return
        yield text[start + 3:end][:MAX_EXPR_CHARS]
        pos = end + 2


def _untrusted_hits(text: str) -> list:
    """(context, expression, boolean_like) for each untrusted context in ``${{ }}``."""
    hits: list = []
    if not text or "${{" not in text:
        return hits
    for expr in _expressions(text):
        norm = _BRACKET.sub(r".\1", expr).lower()
        if "github" not in norm:
            continue
        boolean_like = bool(_BOOLEAN_EXPR.search(norm))
        shown = " ".join(expr.split())
        for match in _UNTRUSTED_RE.finditer(norm):
            hits.append((_INDEX.sub(".*", match.group(0)), shown, boolean_like))
        if _TOJSON_EVENT.search(norm):
            hits.append(("toJSON(github.event)", shown, False))
    return hits


def _secret_names(text: str) -> set:
    names: set = set()
    if not text or "${{" not in text:
        return names
    for expr in _expressions(text):
        norm = _BRACKET.sub(r".\1", expr)
        names.update(match.upper() for match in _SECRET_REF.findall(norm))
        if _ALL_SECRETS.search(norm):
            names.add("* (toJSON(secrets))")
    return names


def _script_lines(text: str) -> list:
    return [line[:MAX_LINE_CHARS] for line in text.split("\n", MAX_SCRIPT_LINES)[:MAX_SCRIPT_LINES]]


# ----------------------------------------------------------------------------
# Signal collection
# ----------------------------------------------------------------------------

class _Emitter:
    def __init__(self, filename: str):
        self.filename = filename
        self.signals: list = []

    def add(self, kind: str, severity: str, confidence: float, evidence: Any,
            location: str, line: int = 0, **detail: Any) -> None:
        if len(self.signals) >= MAX_SIGNALS:
            return
        check = CHECKS[kind]
        info: dict = {
            "matches": check.matches,
            "false_positives": list(check.false_positives),
            "verify": check.verify,
        }
        if self.filename:
            info["file"] = self.filename
        if line:
            info["line"] = line
        info.update(detail)
        self.signals.append(Signal(
            analyzer=ANALYZER, kind=kind, title=check.title,
            severity="medium" if severity == "high" else severity,   # static matching caps at medium
            confidence=confidence, evidence=_scrub(evidence), location=_printable(location, 300),
            detail=info, references=check.references,
        ))


def _loc(wf: Workflow, job: Job, step: Optional[Step] = None) -> str:
    if wf.format == GITLAB:
        return f"{job.id}.{step.name}" if step is not None else job.id
    return f"jobs.{job.id}.steps[{step.index}]" if step is not None else f"jobs.{job.id}"


# ----------------------------------------------------------------------------
# Checks shared by both formats
# ----------------------------------------------------------------------------

_FETCH_CMD = re.compile(
    r"(?i)(?<![\w-])(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)(?![\w-])")
_SHELL_SINK = re.compile(
    r"(?i)\s{0,8}(?:sudo\s{1,4}(?:-[A-Za-z]{1,6}\s{1,4}){0,3})?(?:env\s{1,4})?"
    r"(?:(?:ba|z|da|k|a|fi)?sh|python[\d.]{0,4}|perl|ruby|node|pwsh|powershell|iex"
    r"|invoke-expression)(?![\w-])")
_SUBST_FETCH = re.compile(
    r"(?i)(?<![\w-])(?:(?:ba|z|da|k)?sh|source|eval|\.)\s{1,4}(?:-c\s{1,4})?[\"']?"
    r"(?:<\(|\$\()\s{0,4}(?:curl|wget)(?![\w-])"
    r"|(?<![\w-])(?:iex|invoke-expression)(?![\w-])[^\n]{0,80}downloadstring")


def _pipes_to_shell(line: str) -> bool:
    if "|" in line:
        segments = line.replace("||", "\x00").split("|")
        for left, right in zip(segments, segments[1:]):
            if _SHELL_SINK.match(right) and _FETCH_CMD.search(left):
                return True
    return bool(_SUBST_FETCH.search(line))


def _check_pipe_to_shell(wf: Workflow, emit: _Emitter) -> None:
    for job in wf.jobs:
        for step in job.steps:
            if not step.run or ("curl" not in step.run.lower() and "wget" not in step.run.lower()
                                and "iwr" not in step.run.lower() and "irm" not in step.run.lower()
                                and "invoke-" not in step.run.lower()
                                and "downloadstring" not in step.run.lower()):
                continue
            for line in _script_lines(step.run):
                if _pipes_to_shell(line):
                    emit.add("ci.pipe-to-shell", "low", 0.6, line.strip(), _loc(wf, job, step),
                             step.line)
                    break


def _check_images(wf: Workflow, emit: _Emitter) -> None:
    seen: dict = {}

    def note(image: str, location: str) -> None:
        pin = _image_pin(image)
        if pin in ("tag", "floating"):
            seen.setdefault((image, pin), []).append(location)

    if wf.image:
        note(wf.image, "image")
    for job in wf.jobs:
        where = _loc(wf, job)
        if job.container_image and job.container_image != wf.image:
            note(job.container_image, f"{where}.image" if wf.format == GITLAB else f"{where}.container")
        for name, image in job.services.items():
            note(image, f"{where}.services.{name}")
        for step in job.steps:
            if step.uses is not None and step.uses.kind == "docker":
                note(step.uses.path, _loc(wf, job, step))
    for (image, pin), locations in sorted(seen.items()):
        emit.add("ci.unpinned-container-image", "low" if pin == "floating" else "info", 0.9,
                 image, locations[0], image=clip(image, 200), pin=pin,
                 locations=locations[:MAX_LISTED], count=len(locations))


def _check_literals(wf: Workflow, emit: _Emitter) -> None:
    for literal in wf.secret_literals:
        if literal.reason == "known-token-shape":
            severity, confidence = "medium", 0.8
        elif literal.strength == "strong":
            severity, confidence = "low", 0.5
        else:
            severity, confidence = "info", 0.3
        shown = f"{literal.name}={literal.redacted}" if literal.name else "token-shaped value (masked)"
        emit.add("ci.plaintext-secret-value", severity, confidence, shown, literal.location,
                 name=literal.name, reason=literal.reason, strength=literal.strength,
                 value_length=literal.length)


# ----------------------------------------------------------------------------
# GitHub Actions checks
# ----------------------------------------------------------------------------

_PR_HEAD_REF = re.compile(
    r"(?i)github\.event\.pull_request\.head\.(?:sha|ref|label|repo\.full_name)"
    r"|github\.event\.pull_request\.merge_commit_sha"
    r"|github\.head_ref"
    r"|github\.event\.workflow_run\.(?:head_sha|head_branch|head_commit\.id"
    r"|head_repository\.full_name|pull_requests(?:\[\d{1,4}\]|\.\*)\.head\.(?:sha|ref))"
    r"|refs/pull/"
)
_DERIVED_REF = re.compile(
    r"(?i)(?:steps|needs)\.[\w-]{1,64}\.outputs\.[\w-]{0,40}(?:sha|ref|head|branch)")
_GH_PR_CHECKOUT = re.compile(r"(?i)(?<![\w-])gh\s{1,4}pr\s{1,4}checkout(?![\w-])")
# The number is often an expression with spaces: pull/${{ github.event.number }}/head
_PULL_REF = re.compile(r"(?<![\w-])pull/[^\n/]{1,80}/(?:head|merge)(?![\w-])")
_GIT_HEAD_MARKERS = (
    "refs/pull/", "github.event.pull_request.head.", "github.head_ref",
    "github.event.workflow_run.head_",
)
_BUILD_CMD = re.compile(
    r"(?i)(?<![\w./-])(?:npm|yarn|pnpm|npx|bun|pip\d?|pipenv|poetry|tox|pytest|python[\d.]{0,4}"
    r"|make|cmake|mvn|mvnw|gradle|gradlew|cargo|go|bundle|rake|composer|dotnet|msbuild"
    r"|docker|bazel|ant|sbt|swift|xcodebuild|sh|bash|node|ruby|php)(?![\w-])"
    r"|(?<![\w.])\./[\w.-]{1,100}")
_SAME_REPO_GATE = re.compile(r"(?i)head\.repo\.(?:full_name|fork)|head\.repo\.owner\.login")
_ASSOC_HINT = re.compile(
    r"(?i)author_association|getCollaboratorPermissionLevel|collaborators/[^\s]{1,100}/permission"
    r"|check-user-permission|check-actor-permission|team-membership|checkMembershipForUser"
    r"|github\.(?:triggering_)?actor\s{0,4}[=!]=|(?:comment\.user|sender)\.login\s{0,4}[=!]="
    r"|permission-level|is-?collaborator")
_PR_ACT_HINT = re.compile(
    r"(?i)github\.event\.issue\.pull_request|refs/pull/|(?<![\w-])gh\s{1,4}pr(?![\w-])"
    r"|/pulls/|pulls\.(?:get|merge|update|list|createReview)|pull_request")
_ENV_FILE = re.compile(r"GITHUB_(ENV|PATH|OUTPUT)(?![A-Za-z0-9_])")
_WRITE_HINT = re.compile(r"(?i)>|(?<![\w-])tee(?![\w-])|add-content|out-file|appendfile")
_VAR_REF = re.compile(r"\$\{?(?:env:)?([A-Za-z_][A-Za-z0-9_]{0,99})")
_ARTIFACT_API = re.compile(
    r"(?i)listWorkflowRunArtifacts|downloadArtifact|actions/artifacts/"
    r"|(?<![\w-])gh\s{1,4}run\s{1,4}download(?![\w-])")
_ARTIFACT_EXEC = re.compile(
    r"(?i)(?<![\w./-])(?:(?:ba|z|da|k)?sh|source|eval|node|python[\d.]{0,4}|ruby|perl|java"
    r"|dotnet|npm|yarn|pnpm|make|pip\d?)(?![\w-])|chmod\s{1,4}\+x|(?<![\w.])\./[\w.-]{1,100}")
_SECURITY_TOOL = re.compile(
    r"(?i)(?<![a-z])(?:codeql|semgrep|trivy|snyk|gitleaks|trufflehog|bandit|gosec|grype"
    r"|checkov|tfsec|zizmor|sonar[a-z]{0,10}|osv-scanner|dependency-review|pip-audit"
    r"|npm audit|yarn audit|cargo[- ]audit|cargo[- ]deny|govulncheck|brakeman|kics|scorecard"
    r"|anchore|sast|dast|secret[- ]scan[a-z]{0,8}|security|vulnerab[a-z]{0,12}|audit)(?![a-z])")
_EXEC_ACTIONS = frozenset({
    "docker/build-push-action", "gradle/gradle-build-action", "gradle/actions",
    "borales/actions-yarn", "bahmutov/npm-install", "pre-commit/action",
})
_CROSS_RUN_DOWNLOADERS = frozenset({
    "dawidd6/action-download-artifact", "aochmann/actions-download-artifact",
    "bettermarks/action-artifact-download", "blablacar/action-download-last-artifact",
})


class _GhFacts:
    """Per-workflow facts shared by the GitHub checks."""

    def __init__(self, wf: Workflow):
        names = set(wf.trigger_names)
        self.names = names
        self.outside = sorted(names & set(OUTSIDE_TRIGGERS))
        self.privileged = sorted(names & set(PRIVILEGED_TRIGGERS))
        self.fork_privileged = sorted(names & set(_FORK_PRIVILEGED))
        self.wf_env_taint = _env_taint(wf.env)
        self.checkout: dict = {}     # job id -> (step index, expression, derived)
        self.download: dict = {}     # job id -> step index


def _env_taint(env: dict) -> dict:
    out: dict = {}
    for name, value in env.items():
        contexts = sorted({hit[0] for hit in _untrusted_hits(value)})
        if contexts:
            out[name] = contexts
    return out


def _step_text(step: Step) -> str:
    parts = [step.condition, step.run, step.uses.raw if step.uses else ""]
    parts.extend(step.with_args.values())
    parts.extend(step.env.values())
    return "\n".join(p for p in parts if p)


def _job_text(job: Job) -> str:
    parts = [job.condition, job.uses.raw if job.uses else ""]
    parts.extend(job.env.values())
    parts.extend(_step_text(step) for step in job.steps)
    return "\n".join(p for p in parts if p)


def _find_untrusted_checkout(job: Job) -> Optional[tuple]:
    for step in job.steps:
        if step.uses is not None and step.uses.is_action("actions", "checkout"):
            target = "\n".join((step.with_args.get("ref", ""), step.with_args.get("repository", "")))
            norm = _BRACKET.sub(r".\1", target)
            match = _PR_HEAD_REF.search(norm)
            if match:
                return step, clip(target.strip(), 200), False
            if _DERIVED_REF.search(norm):
                return step, clip(target.strip(), 200), True
        elif step.run and ("pull" in step.run or "gh " in step.run or "head" in step.run):
            for line in _script_lines(step.run):
                low = line.lower()
                if _GH_PR_CHECKOUT.search(low) or ("git " in low and (
                        any(marker in low for marker in _GIT_HEAD_MARKERS) or _PULL_REF.search(low))):
                    return step, clip(line.strip(), 200), False
    return None


def _executes(step: Step) -> str:
    """'' or why this step executes code from the workspace."""
    if step.run:
        return "build" if _BUILD_CMD.search(step.run[:MAX_VALUE_CHARS * 4]) else "run"
    if step.uses is not None:
        if step.uses.kind == "local":
            return "local-action"
        if f"{step.uses.owner}/{step.uses.repo}".lower() in _EXEC_ACTIONS:
            return "build"
    return ""


def _gates(job: Job) -> list:
    gates: list = []
    condition = job.condition.lower()
    if job.environment:
        gates.append("environment")
    if "labels" in condition or "label.name" in condition:
        gates.append("label condition")
    if "author_association" in condition:
        gates.append("author association condition")
    if _SAME_REPO_GATE.search(condition):
        gates.append("same-repository condition")
    return gates


def _gh_untrusted_checkout(wf: Workflow, facts: _GhFacts, emit: _Emitter) -> None:
    for job in wf.jobs:
        found = _find_untrusted_checkout(job)
        if found is None:
            continue
        step, expression, derived = found
        facts.checkout[job.id] = (step.index, expression, derived)
        if not facts.fork_privileged:
            continue
        later = [(s.index, _executes(s)) for s in job.steps if s.index > step.index]
        executing = [(index, why) for index, why in later if why]
        gates = _gates(job)
        if any(why in ("build", "local-action") for _, why in executing):
            severity, confidence = "medium", 0.7
        elif executing:
            severity, confidence = "medium", 0.55
        else:
            severity, confidence = "low", 0.4
        if derived:
            confidence -= 0.15
        if "same-repository condition" in gates:
            severity, confidence = "low", min(confidence, 0.3)
        elif gates:
            confidence -= 0.1
        emit.add(
            "gha.untrusted-checkout", severity, confidence, expression, _loc(wf, job, step),
            step.line, triggers=facts.fork_privileged, checkout_step=step.index,
            ref_from_step_output=derived,
            persist_credentials=step.with_args.get("persist-credentials", "default (true)"),
            executing_steps=[index for index, _ in executing][:MAX_LISTED],
            build_like=any(why == "build" for _, why in executing),
            job_permissions=job.permissions.mode if job.permissions.declared else wf.permissions.mode,
            gates_observed=gates,
        )


def _gh_injection(wf: Workflow, facts: _GhFacts, emit: _Emitter) -> None:
    base_severity = "medium" if facts.privileged else "low"

    def report(kind: str, text: str, job: Job, step: Step) -> bool:
        hits = _untrusted_hits(text)
        if not hits:
            return False
        only_boolean = all(hit[2] for hit in hits)
        emit.add(
            kind, "low" if only_boolean else base_severity,
            0.3 if only_boolean else (0.7 if facts.outside or facts.privileged else 0.5),
            "${{ " + hits[0][1] + " }}", _loc(wf, job, step), step.line,
            contexts=sorted({hit[0] for hit in hits})[:MAX_LISTED],
            boolean_like_only=only_boolean,
            triggers=sorted(facts.names)[:MAX_LISTED],
            outside_startable=bool(facts.outside or "workflow_run" in facts.names),
        )
        return True

    def report_env(env: dict, location: str, line: int = 0) -> None:
        tainted = _env_taint(env)
        if tainted:
            name = sorted(tainted)[0]
            emit.add("gha.untrusted-context-via-env", "info", 0.8,
                     f"{name}: {env[name]}", location, line,
                     variables={k: v[:MAX_LISTED] for k, v in sorted(tainted.items())[:MAX_LISTED]})

    report_env(wf.env, "env")
    for job in wf.jobs:
        report_env(job.env, f"{_loc(wf, job)}.env", job.line)
        for step in job.steps:
            if step.run:
                report("gha.expression-in-run", step.run, job, step)
            if step.uses is not None and step.uses.is_action("actions", "github-script"):
                report("gha.expression-in-github-script", step.with_args.get("script", ""), job, step)
            report_env(step.env, f"{_loc(wf, job, step)}.env", step.line)


def _gh_permissions(wf: Workflow, facts: _GhFacts, emit: _Emitter) -> None:
    exposed = bool(facts.privileged)
    if wf.permissions.mode == "write-all":
        emit.add("gha.permissions-write-all", "medium" if exposed else "low", 0.9,
                 "permissions: write-all", "permissions", triggers=sorted(facts.names)[:MAX_LISTED])
    missing: list = []
    for job in wf.jobs:
        if job.permissions.mode == "write-all":
            emit.add("gha.permissions-write-all", "medium" if exposed else "low", 0.9,
                     "permissions: write-all", f"{_loc(wf, job)}.permissions", job.line,
                     triggers=sorted(facts.names)[:MAX_LISTED])
        if not job.permissions.declared:
            missing.append(job.id)
    if not wf.permissions.declared and missing:
        emit.add("gha.permissions-missing", "low" if exposed else "info", 0.9,
                 "no 'permissions' key at workflow level", "permissions",
                 jobs_without_permissions=missing[:MAX_LISTED], job_count=len(wf.jobs),
                 privileged_triggers=facts.privileged)


def _gh_secrets(wf: Workflow, facts: _GhFacts, emit: _Emitter) -> None:
    if not facts.fork_privileged:
        return
    wf_level = set()
    for value in wf.env.values():
        wf_level |= _secret_names(value)
    for job in wf.jobs:
        names = set(wf_level)
        steps_with: list = []
        first_step = -1
        for value in list(job.env.values()) + list(job.with_args.values()) + list(job.secrets.values()):
            names |= _secret_names(value)
        job_level = bool(names)
        if job.secrets_inherit:
            names.add("* (secrets: inherit)")
            job_level = True
        for step in job.steps:
            found = _secret_names(step.run) | _secret_names(step.condition)
            for value in list(step.with_args.values()) + list(step.env.values()):
                found |= _secret_names(value)
            if found:
                names |= found
                steps_with.append(step.index)
                first_step = step.index if first_step < 0 else first_step
        if not names:
            continue
        checkout = facts.checkout.get(job.id)
        after_checkout = checkout is not None and (
            job_level or any(index >= checkout[0] for index in steps_with))
        only_default = names <= {"GITHUB_TOKEN"}
        if after_checkout and not only_default:
            severity, confidence = "medium", 0.6
        elif only_default:
            severity, confidence = "info", 0.6
        else:
            severity, confidence = "low", 0.5
        ordered = sorted(names)
        emit.add("gha.secrets-in-fork-triggered", severity, confidence,
                 "secrets: " + ", ".join(ordered[:8]), _loc(wf, job), job.line,
                 secret_names=ordered[:MAX_LISTED], steps=steps_with[:MAX_LISTED],
                 job_or_workflow_level=job_level, secrets_inherit=job.secrets_inherit,
                 untrusted_checkout_in_job=checkout is not None,
                 triggers=facts.fork_privileged, gates_observed=_gates(job))


def _gh_pins(wf: Workflow, emit: _Emitter) -> None:
    seen: dict = {}
    for job in wf.jobs:
        refs = [(job.uses, _loc(wf, job))] if job.uses is not None else []
        refs.extend((step.uses, _loc(wf, job, step)) for step in job.steps if step.uses is not None)
        for ref, location in refs:
            if ref.kind in ("action", "reusable-workflow") and not ref.pinned_sha:
                seen.setdefault((ref.first_party, ref.name, ref.ref), (ref, []))[1].append(location)
    for (first_party, name, ref_text), (ref, locations) in sorted(seen.items()):
        emit.add(
            "gha.first-party-action-not-pinned" if first_party else "gha.action-not-pinned",
            "info" if first_party else "low", 0.9, ref.raw, locations[0],
            action=clip(name, 200), ref=clip(ref_text, 100), ref_kind=ref.ref_kind,
            uses_kind=ref.kind, first_party=first_party,
            locations=locations[:MAX_LISTED], count=len(locations),
        )


def _gh_self_hosted(wf: Workflow, facts: _GhFacts, emit: _Emitter) -> None:
    triggers = sorted(set(facts.outside) | (facts.names & {"workflow_run"}))
    if not triggers:
        return
    for job in wf.jobs:
        labels = [label.lower() for label in job.runs_on]
        direct = any(label == "self-hosted" for label in labels)
        via_matrix = (not direct and any("${{" in label for label in labels)
                      and "self-hosted" in job.matrix.lower())
        if not (direct or via_matrix):
            continue
        fork_code = bool(facts.names & {"pull_request", "pull_request_target"})
        emit.add("gha.self-hosted-public-trigger", "medium" if fork_code else "low",
                 0.5 if direct else 0.35, "runs-on: " + ", ".join(job.runs_on[:8]),
                 f"{_loc(wf, job)}.runs-on", job.line, triggers=triggers,
                 labels=list(job.runs_on[:MAX_LISTED]), from_matrix=via_matrix,
                 gates_observed=_gates(job))


def _gh_env_files(wf: Workflow, facts: _GhFacts, emit: _Emitter) -> None:
    for job in wf.jobs:
        job_taint = dict(facts.wf_env_taint)
        job_taint.update(_env_taint(job.env))
        checkout = facts.checkout.get(job.id)
        download = facts.download.get(job.id)
        for step in job.steps:
            if not step.run or "GITHUB_" not in step.run:
                continue
            taint = dict(job_taint)
            taint.update(_env_taint(step.env))
            direct_script = bool(_untrusted_hits(step.run))
            best: Optional[tuple] = None
            for line in _script_lines(step.run):
                match = _ENV_FILE.search(line)
                if match is None or not _WRITE_HINT.search(line[:match.start()]):
                    continue
                target = "GITHUB_" + match.group(1)
                names = [n for n in _VAR_REF.findall(line) if n in taint]
                if _untrusted_hits(line):
                    rank, source = 3, "expression on the same line"
                elif names:
                    rank, source = 3, "environment variable bound to an untrusted context: " + names[0]
                elif direct_script or any(n in taint for n in _VAR_REF.findall(step.run[:MAX_VALUE_CHARS * 4])):
                    rank, source = 2, "untrusted value used elsewhere in the same script"
                elif (checkout is not None and step.index > checkout[0]) or (
                        download is not None and step.index > download):
                    rank, source = 1, "workspace holds pull request code or a cross-run artifact"
                else:
                    continue
                if best is None or rank > best[0]:
                    best = (rank, source, target, line.strip())
            if best is None:
                continue
            rank, source, target, line = best
            weak = target == "GITHUB_OUTPUT" or rank == 1 or not (facts.privileged or facts.outside)
            emit.add("gha.env-file-untrusted-write", "low" if weak else "medium",
                     {3: 0.7, 2: 0.5, 1: 0.35}[rank], line, _loc(wf, job, step), step.line,
                     target=target, taint_source=source,
                     triggers=sorted(facts.names)[:MAX_LISTED])


def _downloads_other_run(step: Step) -> str:
    if step.uses is not None:
        name = f"{step.uses.owner}/{step.uses.repo}".lower()
        if name in _CROSS_RUN_DOWNLOADERS:
            return step.uses.raw
        if name == "actions/download-artifact" and any(
                key in step.with_args for key in ("run-id", "github-token", "repository")):
            return step.uses.raw + " (run-id / github-token)"
        if name == "actions/github-script" and _ARTIFACT_API.search(step.with_args.get("script", "")):
            return "actions/github-script artifact API call"
    if step.run and _ARTIFACT_API.search(step.run):
        return "artifact API or gh run download in a run script"
    return ""


def _gh_artifacts(wf: Workflow, facts: _GhFacts, emit: _Emitter) -> None:
    for job in wf.jobs:
        for step in job.steps:
            how = _downloads_other_run(step)
            if not how:
                continue
            facts.download[job.id] = step.index
            later = [s for s in job.steps if s.index > step.index and (s.run or s.uses is not None)]
            if not later:
                break
            executing = [s.index for s in later if s.run and _ARTIFACT_EXEC.search(s.run)]
            via_run = "workflow_run" in facts.names
            if executing and via_run:
                severity, confidence = "medium", 0.55
            elif executing:
                severity, confidence = "low", 0.45
            else:
                severity, confidence = "low", 0.3
            emit.add("gha.artifact-download-then-execute", severity, confidence, how,
                     _loc(wf, job, step), step.line, download_step=step.index,
                     executing_steps=executing[:MAX_LISTED],
                     later_steps=[s.index for s in later][:MAX_LISTED],
                     workflow_run_trigger=via_run)
            break


def _gh_issue_comment(wf: Workflow, facts: _GhFacts, emit: _Emitter) -> None:
    if "issue_comment" not in facts.names:
        return
    texts = {job.id: _job_text(job) for job in wf.jobs}
    checked = {job_id for job_id, text in texts.items() if _ASSOC_HINT.search(text)}
    for job in wf.jobs:
        text = texts[job.id]
        if job.id in checked or any(need in checked for need in job.needs):
            continue
        if not (job.steps or job.uses is not None) or not _PR_ACT_HINT.search(text):
            continue
        checkout = job.id in facts.checkout or any(
            s.uses is not None and s.uses.is_action("actions", "checkout") for s in job.steps)
        uses_secrets = bool(_secret_names(text)) or job.secrets_inherit
        strong = checkout or uses_secrets
        emit.add("gha.issue-comment-no-association-check", "medium" if strong else "low",
                 0.5 if not checked else 0.35,
                 job.condition or "no job-level 'if'", _loc(wf, job), job.line,
                 checks_out_code=checkout, references_secrets=uses_secrets,
                 check_seen_in_other_jobs=sorted(checked)[:MAX_LISTED],
                 gates_observed=_gates(job))


def _gh_cache_and_soft_fail(wf: Workflow, emit: _Emitter) -> None:
    for job in wf.jobs:
        if job.continue_on_error and _SECURITY_TOOL.search(f"{job.id} {job.name}"):
            emit.add("gha.continue-on-error-security-step", "info", 0.5,
                     f"job {job.id}: continue-on-error: true", _loc(wf, job), job.line,
                     level="job")
        for step in job.steps:
            if step.uses is not None and step.uses.is_action("actions", "cache"):
                keys = "\n".join((step.with_args.get("key", ""), step.with_args.get("restore-keys", "")))
                hits = _untrusted_hits(keys)
                if hits:
                    emit.add("gha.cache-key-untrusted", "info", 0.7, clip(keys.strip(), 200),
                             _loc(wf, job, step), step.line,
                             contexts=sorted({hit[0] for hit in hits})[:MAX_LISTED])
            if step.continue_on_error:
                label = " ".join((step.name, step.uses.raw if step.uses else "", step.run[:2000]))
                match = _SECURITY_TOOL.search(label)
                if match:
                    emit.add("gha.continue-on-error-security-step", "info", 0.6,
                             step.name or (step.uses.raw if step.uses else clip(step.run, 120)),
                             _loc(wf, job, step), step.line, level="step",
                             matched=match.group(0).lower())


def _analyze_github(wf: Workflow, emit: _Emitter) -> None:
    facts = _GhFacts(wf)
    _gh_untrusted_checkout(wf, facts, emit)
    _gh_artifacts(wf, facts, emit)
    _gh_injection(wf, facts, emit)
    _gh_permissions(wf, facts, emit)
    _gh_secrets(wf, facts, emit)
    _gh_pins(wf, emit)
    _gh_self_hosted(wf, facts, emit)
    _gh_env_files(wf, facts, emit)
    _gh_issue_comment(wf, facts, emit)
    _gh_cache_and_soft_fail(wf, emit)


# ----------------------------------------------------------------------------
# GitLab CI checks
# ----------------------------------------------------------------------------

_MR_SOURCE = re.compile(r"(?i)merge_request_event|external_pull_request_event|CI_MERGE_REQUEST_")
_MR_SOURCE_NEGATED = re.compile(
    r"(?i)CI_PIPELINE_SOURCE\s{0,4}!=\s{0,4}[\"'](?:merge_request_event|external_pull_request_event)[\"']")
_FORK_GUARD = re.compile(
    r"(?i)CI_MERGE_REQUEST_SOURCE_PROJECT_(?:PATH|ID|URL)|CI_MERGE_REQUEST_PROJECT_(?:PATH|ID)"
    r"|CI_PROJECT_(?:PATH|NAMESPACE|ID)\s{0,4}[=!]=|CI_COMMIT_REF_PROTECTED")
_EVAL_CONTEXT = re.compile(
    r"(?i)(?<![\w-])(?:eval|(?:ba|z|da|k)?sh\s{1,4}-[a-z]{0,4}c|python[\d.]{0,4}\s{1,4}-c"
    r"|node\s{1,4}-e|perl\s{1,4}-e|ruby\s{1,4}-e|php\s{1,4}-r|envsubst|xargs|source)(?![\w-])")
_GL_HARMLESS = frozenset({
    "CI_JOB_TOKEN", "CI_REGISTRY_PASSWORD", "CI_DEPENDENCY_PROXY_PASSWORD",
    "CI_DEPLOY_PASSWORD", "CI_JOB_JWT",
})
_GL_FREE = frozenset(_GITLAB_FREE_TEXT)
_GL_REFS = frozenset(_GITLAB_REF_NAMES)


def _rules_mr(rules: tuple) -> str:
    """yes | no | open: do these rules select merge request pipelines?"""
    open_rule = False
    others_excluded = False
    for rule in rules:
        never = rule.when.lower() == "never"
        if rule.condition and _MR_SOURCE.search(rule.condition):
            if _MR_SOURCE_NEGATED.search(rule.condition):
                # Matches every other source; merge requests fall through.
                others_excluded = others_excluded or never
                continue
            return "no" if never else "yes"      # the first matching rule decides
        elif not rule.condition and not never:
            if others_excluded:
                return "yes"
            open_rule = True
    return "open" if open_rule else "no"


def _gl_mr_exposure(wf: Workflow, job: Job, wf_mode: str) -> tuple:
    """(runs in merge request pipelines, confidence, reason)."""
    if any(ref == "merge_requests" for ref in job.except_refs):
        return False, 0.0, ""
    if job.rules:
        mode = _rules_mr(job.rules)
        if mode == "yes" and wf_mode != "no":
            return True, 0.45, "job rules select merge request pipelines"
        if mode == "open" and wf_mode == "yes":
            return True, 0.35, "job has a rule without 'if' and workflow rules allow merge requests"
        return False, 0.0, ""
    if job.only:
        if any(ref in ("merge_requests", "external_pull_requests") for ref in job.only):
            return True, 0.45, "only: merge_requests"
        return False, 0.0, ""
    if wf_mode == "yes":
        return True, 0.3, "no job rules and workflow rules allow merge request pipelines"
    return False, 0.0, ""


def _gl_workflow_mode(wf: Workflow) -> str:
    return _rules_mr(wf.rules) if wf.rules else "unset"


def _analyze_gitlab(wf: Workflow, emit: _Emitter) -> None:
    for index, include in enumerate(wf.includes):
        location = f"include[{index}]"
        if include.kind == "remote":
            plain = include.target.lower().startswith("http://")
            severity = "info" if include.integrity else ("medium" if plain else "low")
            emit.add("gitlab.include-remote", severity, 0.9, include.target, location,
                     integrity=include.integrity, plain_http=plain)
        elif include.kind == "project" and _ref_kind(include.ref) != "sha":
            emit.add("gitlab.include-project-unpinned", "info", 0.8,
                     f"{include.target} @ {include.ref or '(default branch)'}", location,
                     ref=include.ref, ref_kind=_ref_kind(include.ref))
    wf_mode = _gl_workflow_mode(wf)
    extended = {parent for job in wf.jobs if not job.hidden for parent in job.extends}
    for job in wf.jobs:
        if job.hidden and job.id in extended:
            continue        # assessed through the jobs that extend it
        exposed, exposure_confidence, reason = _gl_mr_exposure(wf, job, wf_mode)
        rule_text = "\n".join(rule.condition for rule in job.rules + wf.rules)
        guard = bool(_FORK_GUARD.search(rule_text))
        referenced: set = set()
        for step in job.steps:
            eval_hits: list = []
            text_hits: list = []
            evidence = ""
            if "$" in step.run:
                for line in _script_lines(step.run):
                    names = set(_VAR_REF.findall(line)) if "$" in line else set()
                    if not names:
                        continue
                    referenced |= {n for n in names if _secret_like_name(n) and n not in _GL_HARMLESS}
                    untrusted = names & (_GL_FREE | _GL_REFS)
                    if not untrusted:
                        continue
                    if _EVAL_CONTEXT.search(line):
                        eval_hits.extend(sorted(untrusted))
                        evidence = evidence or line.strip()
                    elif untrusted & _GL_FREE:
                        text_hits.extend(sorted(untrusted & _GL_FREE))
                        evidence = evidence or line.strip()
            if eval_hits or text_hits:
                strong = bool(eval_hits)
                emit.add("gitlab.mr-variable-in-script",
                         "medium" if strong and exposed else "low",
                         0.6 if strong else 0.4, evidence, _loc(wf, job, step), step.line,
                         variables=sorted(set(eval_hits + text_hits))[:MAX_LISTED],
                         evaluating_command_on_line=strong,
                         runs_in_merge_request_pipelines=exposed, template_job=job.hidden)
        if exposed and (referenced or job.secrets):
            names = sorted(referenced) + sorted(f"{kind}:{name}" for name, kind in job.secrets.items())
            emit.add("gitlab.mr-pipeline-secret-variables", "info" if guard else "low",
                     exposure_confidence, "variables: " + ", ".join(names[:8]), _loc(wf, job),
                     job.line, variables=names[:MAX_LISTED], exposure=reason,
                     fork_guard_observed=guard, environment=job.environment,
                     template_job=job.hidden)


# ----------------------------------------------------------------------------
# Public API
# ----------------------------------------------------------------------------

def analyze_workflow(wf_or_text: Any, *, filename: str = "") -> list[Signal]:
    """Review candidates for one CI file (a ``Workflow`` or its text).

    Returns signals sorted by review priority. Severity is at most ``medium``.
    A file that cannot be parsed yields a single ``ci.unparsed`` signal; empty
    text and unrecognised formats yield an empty list.
    """
    if isinstance(wf_or_text, Workflow):
        wf = wf_or_text
    else:
        wf = parse_workflow(wf_or_text, filename=filename)
    emit = _Emitter(_printable(filename) if filename else wf.filename)
    if wf.parse_error:
        emit.add("ci.unparsed", "info", 1.0, wf.parse_error, "document",
                 truncated=wf.truncated)
        return emit.signals
    if wf.format == GITHUB:
        _analyze_github(wf, emit)
    elif wf.format == GITLAB:
        _analyze_gitlab(wf, emit)
    else:
        return []
    _check_literals(wf, emit)
    _check_pipe_to_shell(wf, emit)
    _check_images(wf, emit)
    return sort_signals(emit.signals)


def _outside_start(wf: Workflow) -> tuple:
    """(mode, triggers): direct | indirect | none for one workflow on its own."""
    names = wf.trigger_names
    if wf.format == GITLAB:
        wf_mode = _gl_workflow_mode(wf)
        jobs = [job.id for job in wf.jobs if not job.hidden and _gl_mr_exposure(wf, job, wf_mode)[0]]
        return ("direct", ["merge_request_event"]) if jobs else ("none", [])
    direct = sorted(set(names) & set(OUTSIDE_TRIGGERS))
    return ("direct", direct) if direct else ("none", [])


def summarize_workflows(files: dict) -> dict:
    """Cross-file overview: trigger matrix, outside-startable workflows, actions inventory.

    ``files`` maps a file name to its text. At most ``MAX_FILES`` files and
    ``MAX_SUMMARY_CHARS`` characters are read (sorted by name); the rest is listed
    under ``skipped``. ``workflow_run`` and local reusable-workflow calls are
    resolved between the given files to mark indirectly startable workflows.
    """
    if not isinstance(files, dict):
        raise TypeError("files must be a mapping of file name to text")
    ordered = sorted(((_printable(name), text) for name, text in files.items()),
                     key=lambda item: item[0])
    parsed: list = []
    skipped: list = []
    budget = MAX_SUMMARY_CHARS
    for name, text in ordered:
        size = min(len(text), MAX_WORKFLOW_CHARS) if isinstance(text, (str, bytes, bytearray)) else 0
        if len(parsed) >= MAX_FILES or size > budget:
            if len(skipped) < MAX_FILES:
                skipped.append(name)
            continue
        budget -= size
        parsed.append((name, parse_workflow(text, filename=name)))

    modes: dict = {}
    via: dict = {}
    by_title: dict = {}
    for name, wf in parsed:
        mode, triggers = _outside_start(wf)
        modes[name] = (mode, triggers)
        via[name] = []
        if wf.name:
            by_title.setdefault(wf.name, []).append(name)
    # Propagate startability through workflow_run and local reusable calls.
    # The edges are built once and followed breadth-first, so the work stays
    # linear in files, jobs and edges however long the chain of workflows is.
    callers: dict = {}
    for name, wf in parsed:
        for job in wf.jobs:
            if job.uses is not None and job.uses.kind == "local":
                callers.setdefault(job.uses.path.rsplit("/", 1)[-1], set()).add(name)
    upstream: dict = {}
    downstream: dict = {}
    for name, wf in parsed:
        sources: set = set()
        if wf.format == GITHUB:
            for trigger in wf.triggers:
                if trigger.name == "workflow_run":
                    for title in set(trigger.filters.get("workflows", ())):
                        sources.update(by_title.get(title, ()))
            if "workflow_call" in wf.trigger_names:
                sources.update(callers.get(name.replace("\\", "/").rsplit("/", 1)[-1], ()))
        sources.discard(name)
        upstream[name] = sources
        for source in sorted(sources):
            downstream.setdefault(source, []).append(name)
    queue = [name for name, _ in parsed if modes[name][0] != "none"]
    while queue:
        for name in downstream.get(queue.pop(), ()):
            if modes[name][0] == "none":
                modes[name] = ("indirect", [])
                queue.append(name)
    for name, _ in parsed:
        if modes[name][0] == "indirect":
            via[name] = sorted(u for u in upstream[name] if modes[u][0] != "none")[:MAX_LISTED]

    all_triggers = sorted({t for _, wf in parsed for t in wf.trigger_names})
    workflows: list = []
    outside: list = []
    actions: dict = {}
    by_kind: dict = {}
    by_severity = {"info": 0, "low": 0, "medium": 0}
    total = 0
    for name, wf in parsed:
        mode, triggers = modes[name]
        privileged = sorted(set(wf.trigger_names) & set(PRIVILEGED_TRIGGERS))
        signals = analyze_workflow(wf, filename=name)
        total += len(signals)
        for signal in signals:
            by_kind[signal.kind] = by_kind.get(signal.kind, 0) + 1
            by_severity[signal.severity] = by_severity.get(signal.severity, 0) + 1
        workflows.append({
            "file": name, "format": wf.format, "name": wf.name,
            "triggers": list(wf.trigger_names), "jobs": len(wf.jobs),
            "permissions": wf.permissions.mode, "outside_start": mode,
            "self_hosted": any("self-hosted" in (label.lower() for label in job.runs_on)
                               for job in wf.jobs),
            "signals": len(signals), "parse_error": wf.parse_error, "truncated": wf.truncated,
        })
        if mode != "none":
            outside.append({"file": name, "mode": mode, "triggers": triggers,
                            "privileged_triggers": privileged, "via": via[name]})
        for job in wf.jobs:
            refs = [job.uses] if job.uses is not None else []
            refs.extend(step.uses for step in job.steps if step.uses is not None)
            for ref in refs:
                if ref.kind in ("local", "dynamic", "unknown"):
                    continue
                entry = actions.setdefault((ref.name, ref.ref), {
                    "action": clip(ref.name, 200), "ref": clip(ref.ref, 100), "kind": ref.kind,
                    "pin": ref.ref_kind, "pinned": ref.pinned_sha,
                    "first_party": ref.first_party, "count": 0, "files": [],
                })
                entry["count"] += 1
                if name not in entry["files"] and len(entry["files"]) < MAX_LISTED:
                    entry["files"].append(name)
    inventory = [actions[key] for key in sorted(actions)]
    return {
        "analyzer": ANALYZER,
        "files": len(ordered),
        "parsed": sum(1 for _, wf in parsed if not wf.parse_error and wf.format != UNKNOWN),
        "workflows": workflows,
        "trigger_matrix": {
            "triggers": all_triggers,
            "rows": {name: [t in wf.trigger_names for t in all_triggers] for name, wf in parsed},
        },
        "outside_startable": outside,
        "actions": inventory,
        "pin_summary": {
            "pinned": sum(1 for a in inventory if a["pinned"]),
            "unpinned_third_party": sum(1 for a in inventory if not a["pinned"] and not a["first_party"]),
            "unpinned_first_party": sum(1 for a in inventory if not a["pinned"] and a["first_party"]),
        },
        "signals": {"total": total, "by_severity": by_severity,
                    "by_kind": {kind: by_kind[kind] for kind in sorted(by_kind)}},
        "skipped": skipped,
        "truncated": bool(skipped),
    }
