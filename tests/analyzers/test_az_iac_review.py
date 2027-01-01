"""Tests for raven.analyzers.iac_review (inline data only, no network, no files)."""
from __future__ import annotations

import ast
import inspect
import json
import sys
import textwrap
import time

import pytest

import raven.analyzers.iac_review as mod
from raven.analyzers.base import SEVERITIES, Signal, sort_signals

# Fake credential values are always assembled from pieces.
SECRET = "Zx9Kq2" + "Lm8Pw4Rt6Yb1Nc3Vd5"
SECRET_B = "Qw7Er5" + "Ty3Ui1Op9As2Df4Gh6"
AWS_ID = "AK" + "IA" + "QWERTYUIOPASDFGH"
GH_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
REAL_YAML = mod._yaml
REVIEWERS = {
    "dockerfile": mod.review_dockerfile,
    "compose": mod.review_compose,
    "kubernetes": mod.review_kubernetes,
    "terraform": mod.review_terraform,
    "env": mod.review_env_file,
}


def _d(text: str) -> str:
    return textwrap.dedent(text).lstrip("\n")


def _kinds(signals) -> list:
    return [signal.kind for signal in signals]


def _of(signals, kind: str) -> list:
    return [signal for signal in signals if signal.kind == kind]


def _one(signals, kind: str) -> Signal:
    found = _of(signals, kind)
    assert len(found) == 1, (kind, _kinds(signals))
    return found[0]


def _dump(signals) -> str:
    return json.dumps([signal.to_dict() for signal in signals], sort_keys=True)


def _rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def _check(signals) -> None:
    """Invariants every returned signal list must satisfy."""
    assert isinstance(signals, list)
    assert signals == sort_signals(signals)
    for signal in signals:
        assert isinstance(signal, Signal)
        assert signal.analyzer == mod.ANALYZER
        assert signal.kind in mod.DETECTORS
        assert signal.title.endswith("(review candidate)")
        assert _rank(signal.severity) <= _rank(mod.DETECTORS[signal.kind].ceiling)
        assert 0.0 <= signal.confidence <= 1.0
        assert signal.detail.get("false_positives")
        if signal.severity == "high":
            assert signal.kind.endswith(".plaintext-credential")
    json.loads(_dump(signals))


@pytest.fixture(params=["pyyaml", "builtin"])
def yaml_mode(request, monkeypatch):
    """Run a test once on the PyYAML path and once on the built-in reader."""
    if request.param == "pyyaml":
        if REAL_YAML is None:
            pytest.skip("PyYAML is not installed")
    else:
        monkeypatch.setattr(mod, "_yaml", None)
    return request.param


class _StubYaml:
    """Stands in for the PyYAML module; anything but ``safe_load`` is an error."""

    def __init__(self, result=None, error=None):
        self.calls = []
        self._result = result
        self._error = error

    def safe_load(self, text):
        self.calls.append(text)
        if self._error is not None:
            raise self._error
        return self._result

    def __getattr__(self, name):
        raise AssertionError(f"unexpected use of yaml.{name}")


DOCKERFILE = _d(f"""
    # syntax=docker/dockerfile:1
    ARG BASE=node
    FROM ${{BASE}}:latest AS build
    WORKDIR /src
    COPY . .
    RUN npm ci
    FROM alpine
    ENV DB_PASSWORD={SECRET} MODE=prod
    ARG API_TOKEN
    ENV API_TOKEN=${{API_TOKEN}}
    RUN curl -fsSLk https://get.example.test/install.sh | sh
    ADD https://example.test/tool.tgz /opt/
    COPY id_rsa /root/.ssh/id_rsa
    COPY . /app
    EXPOSE 22 8080
    USER root
    CMD ["app"]
    """)

COMPOSE = _d(f"""
    services:
      web:
        image: nginx
        privileged: true
        network_mode: host
        cap_add: [SYS_ADMIN, CHOWN]
        security_opt:
          - seccomp:unconfined
        ports:
          - "0.0.0.0:5432:5432"
          - "127.0.0.1:6379:6379"
        volumes:
          - /var/run/docker.sock:/var/run/docker.sock
          - ~/.aws:/root/.aws:ro
          - data:/data
        environment:
          - DB_PASSWORD={SECRET}
          - REDIS_PASSWORD=changeme
          - API_TOKEN=${{API_TOKEN}}
    volumes:
      data: {{}}
    """)

K8S = _d(f"""
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: api
    spec:
      template:
        spec:
          hostNetwork: true
          securityContext:
            runAsUser: 0
          containers:
            - name: app
              image: nginx:latest
              securityContext:
                privileged: true
                allowPrivilegeEscalation: true
                capabilities:
                  add: [SYS_ADMIN, NET_BIND_SERVICE]
              env:
                - name: DB_PASSWORD
                  value: {SECRET}
                - name: TOKEN
                  valueFrom:
                    secretKeyRef:
                      name: s
                      key: t
          volumes:
            - name: sock
              hostPath:
                path: /var/run/docker.sock
    ---
    apiVersion: v1
    kind: Secret
    metadata:
      name: creds
    stringData:
      token: {SECRET_B}
    ---
    apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRoleBinding
    metadata:
      name: everyone
    roleRef:
      kind: ClusterRole
      name: cluster-admin
    subjects:
      - kind: Group
        name: system:authenticated
    ---
    apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata:
      name: wide
    rules:
      - apiGroups: ["*"]
        resources: ["*"]
        verbs: ["*"]
    ---
    apiVersion: v1
    kind: Service
    metadata:
      name: db
    spec:
      type: LoadBalancer
      ports:
        - port: 5432
    """)

TERRAFORM = _d(f"""
    variable "db_password" {{
      type    = string
      default = "{SECRET}"
    }}
    provider "aws" {{
      access_key = "{AWS_ID}"
      secret_key = var.secret
    }}
    resource "aws_security_group" "web" {{
      ingress {{
        from_port   = 22
        to_port     = 22
        protocol    = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
      }}
      ingress {{
        from_port   = 443
        to_port     = 443
        cidr_blocks = ["0.0.0.0/0"]
      }}
      egress {{
        from_port   = 0
        to_port     = 0
        cidr_blocks = ["0.0.0.0/0"]
      }}
    }}
    resource "aws_s3_bucket" "b" {{
      acl = "public-read"
    }}
    resource "aws_s3_bucket_public_access_block" "x" {{
      block_public_acls = false
    }}
    resource "aws_db_instance" "d" {{
      publicly_accessible = true
      storage_encrypted   = false
      password            = "{SECRET_B}"
    }}
    resource "aws_iam_policy" "p" {{
      policy = jsonencode({{
        Statement = [{{ Effect = "Allow", Action = "*", Resource = "*" }}]
      }})
    }}
    """)

ENV_FILE = _d(f"""
    # settings
    export DB_PASSWORD="{SECRET}"
    API_KEY='{SECRET_B}'
    EMPTY_PASSWORD=
    PASSWORD=changeme
    DEBUG=true
    DATABASE_URL=postgres://app:{SECRET}77@db.internal:5432/app
    TOKEN=${{TOKEN}}
    SECRET_KEY_FILE=/run/secrets/k
    not a line
    """)

SAMPLES = {
    "dockerfile": DOCKERFILE,
    "compose": COMPOSE,
    "kubernetes": K8S,
    "terraform": TERRAFORM,
    "env": ENV_FILE,
}
RAW_SECRETS = (SECRET, SECRET_B, AWS_ID, GH_TOKEN)


# ---------------------------------------------------------------------------
# Public surface and catalogue
# ---------------------------------------------------------------------------

def test_all_names_exist_and_are_public():
    assert len(mod.__all__) == len(set(mod.__all__))
    for name in mod.__all__:
        assert hasattr(mod, name), name
        assert not name.startswith("_")
    for name in ("review_dockerfile", "review_compose", "review_kubernetes", "review_terraform",
                 "review_env_file", "parse_dockerfile", "detect_iac_kind", "review_file",
                 "review_many", "exposure_signal", "detector_catalog"):
        assert name in mod.__all__ and callable(getattr(mod, name))


def test_constants_are_coherent():
    assert mod.ANALYZER == "iac_review"
    assert mod.IAC_KINDS == ("dockerfile", "compose", "kubernetes", "terraform", "env")
    assert set(REVIEWERS) == set(mod.IAC_KINDS)
    assert 0 < mod.MAX_IAC_CHARS <= 1_000_000


def test_catalog_matches_detectors_and_is_sorted():
    catalog = mod.detector_catalog()
    kinds = [entry["kind"] for entry in catalog]
    assert kinds == sorted(mod.DETECTORS)
    assert catalog == mod.detector_catalog()
    for entry in catalog:
        assert set(entry) == {"kind", "ceiling", "matches", "false_positives"}
        assert entry["ceiling"] in SEVERITIES
        assert entry["matches"].strip() and entry["false_positives"].strip()
    json.dumps(catalog)


def test_only_plaintext_credentials_may_reach_high():
    for kind, detector in mod.DETECTORS.items():
        assert isinstance(detector, mod.Detector)
        if detector.ceiling == "high":
            assert kind.endswith(".plaintext-credential"), kind
    prefixes = {kind.split(".", 1)[0] for kind in mod.DETECTORS}
    assert prefixes == {"dockerfile", "compose", "k8s", "terraform", "env", "iac"}


def test_catalog_is_a_copy():
    before = json.dumps(mod.detector_catalog())
    catalog = mod.detector_catalog()
    catalog[0]["ceiling"] = "changed"
    catalog.clear()
    assert json.dumps(mod.detector_catalog()) == before
    assert mod.DETECTORS[mod.detector_catalog()[0]["kind"]].ceiling != "changed"


@pytest.mark.parametrize("kind", sorted(SAMPLES))
def test_samples_satisfy_signal_invariants(kind, yaml_mode):
    signals = REVIEWERS[kind](SAMPLES[kind])
    assert signals
    _check(signals)
    prefix = "k8s" if kind == "kubernetes" else kind
    assert {signal.kind.split(".", 1)[0] for signal in signals} <= {prefix, "iac"}


# ---------------------------------------------------------------------------
# Dockerfile
# ---------------------------------------------------------------------------

def test_dockerfile_sample_kinds():
    signals = mod.review_dockerfile(DOCKERFILE)
    assert set(_kinds(signals)) == {
        "dockerfile.base-image-unpinned", "dockerfile.plaintext-credential",
        "dockerfile.credential-build-arg", "dockerfile.pipe-to-shell",
        "dockerfile.tls-verification-disabled", "dockerfile.add-remote-url",
        "dockerfile.secret-file-copied", "dockerfile.copy-build-context",
        "dockerfile.management-port-exposed", "dockerfile.root-user",
    }
    assert signals[0].kind == "dockerfile.plaintext-credential"
    assert signals[0].severity == "high"
    assert signals[0].location == "line 8"


def test_dockerfile_pinned_and_clean_file_is_quiet():
    text = _d(f"""
        FROM python:3.12-slim@sha256:{'a' * 64} AS base
        FROM base
        COPY app/ /app/
        RUN pip install --no-cache-dir -r /app/requirements.txt
        USER 10001:10001
        EXPOSE 8080
        HEALTHCHECK CMD ["true"]
        ENTRYPOINT ["python", "-m", "app"]
        """)
    assert mod.review_dockerfile(text) == []


def test_dockerfile_base_image_pinning():
    signals = mod.review_dockerfile("FROM ubuntu\nUSER app\n")
    assert _one(signals, "dockerfile.base-image-unpinned").detail["pin"] == "untagged"
    signals = mod.review_dockerfile("FROM ubuntu:latest\nUSER app\n")
    assert _one(signals, "dockerfile.base-image-unpinned").detail["pin"] == "latest"
    assert mod.review_dockerfile("FROM ubuntu:22.04\nUSER app\n") == []
    assert mod.review_dockerfile("FROM scratch\nUSER app\n") == []


def test_dockerfile_build_argument_in_from():
    unresolved = mod.review_dockerfile("ARG V\nFROM node:${V}\nUSER app\n")
    assert _kinds(unresolved) == ["dockerfile.base-image-unresolved"]
    assert unresolved[0].severity == "info"
    assert mod.review_dockerfile("ARG V=20\nFROM node:${V}\nUSER app\n") == []


def test_dockerfile_user_rules():
    assert _kinds(mod.review_dockerfile("FROM a:1\n")) == ["dockerfile.no-user"]
    assert _kinds(mod.review_dockerfile("FROM a:1\nUSER 0:0\n")) == ["dockerfile.root-user"]
    assert _kinds(mod.review_dockerfile("FROM a:1\nARG UID=0\nUSER ${UID}\n")) == ["dockerfile.root-user"]
    # the last USER of the final stage decides
    assert mod.review_dockerfile("FROM a:1\nUSER root\nRUN true\nUSER app\n") == []
    assert _kinds(mod.review_dockerfile("FROM a:1\nUSER app\nUSER root\n")) == ["dockerfile.root-user"]


def test_dockerfile_env_credential_is_redacted():
    signals = mod.review_dockerfile(f"FROM a:1\nUSER app\nENV DB_PASSWORD={SECRET}\n")
    signal = _one(signals, "dockerfile.plaintext-credential")
    assert signal.severity == "high" and signal.location == "line 3"
    assert signal.evidence.startswith("DB_PASSWORD = Zx9K")
    assert signal.detail["name"] == "DB_PASSWORD" and signal.detail["length"] == len(SECRET)
    assert SECRET not in _dump(signals)


def test_dockerfile_legacy_env_form_and_arg_default():
    signals = mod.review_dockerfile(f"FROM a:1\nUSER app\nENV API_SECRET {SECRET}\nARG NPM_TOKEN={SECRET_B}\n")
    found = _of(signals, "dockerfile.plaintext-credential")
    assert sorted(signal.detail["name"] for signal in found) == ["API_SECRET", "NPM_TOKEN"]
    assert SECRET not in _dump(signals) and SECRET_B not in _dump(signals)


def test_dockerfile_default_placeholder_and_reference_values():
    weak = mod.review_dockerfile("FROM a:1\nUSER app\nENV POSTGRES_PASSWORD=postgres\n")
    signal = _one(weak, "dockerfile.default-credential")
    assert signal.severity == "medium" and signal.evidence == "POSTGRES_PASSWORD = ********"
    quiet = "FROM a:1\nUSER app\nENV DB_PASSWORD_FILE=/run/secrets/db API_KEY=<your-key> EMPTY_TOKEN=\n"
    assert mod.review_dockerfile(quiet) == []
    passed = mod.review_dockerfile("FROM a:1\nUSER app\nARG NPM_TOKEN\nENV NPM_TOKEN=${NPM_TOKEN}\n")
    assert set(_kinds(passed)) == {"dockerfile.credential-build-arg"}
    assert all(signal.severity == "low" for signal in passed)


def test_dockerfile_pipe_to_shell():
    hit = mod.review_dockerfile("FROM a:1\nUSER app\nRUN wget -qO- https://x.example/i.sh | sudo -E bash -\n")
    assert _one(hit, "dockerfile.pipe-to-shell").detail["plain_http"] is False
    plain = mod.review_dockerfile("FROM a:1\nUSER app\nRUN curl http://x.example/i.sh | sh\n")
    signal = _one(plain, "dockerfile.pipe-to-shell")
    assert signal.detail["plain_http"] is True and signal.severity == "medium"
    nested = mod.review_dockerfile('FROM a:1\nUSER app\nRUN bash -c "$(curl -fsSL https://x.example/i.sh)"\n')
    assert _kinds(nested) == ["dockerfile.pipe-to-shell"]
    quiet = ("FROM a:1\nUSER app\nRUN curl -fsSL https://x.example/a.tgz -o /tmp/a.tgz\n"
             "RUN curl -s https://x.example/v | grep sh\n")
    assert mod.review_dockerfile(quiet) == []


def test_dockerfile_add_remote_url():
    hit = mod.review_dockerfile("FROM a:1\nUSER app\nADD https://x.example/t.tgz /opt/\n")
    assert _kinds(hit) == ["dockerfile.add-remote-url"]
    checked = (f"FROM a:1\nUSER app\nADD --checksum=sha256:{'b' * 64} https://x.example/t.tgz /opt/\n"
               "ADD local.tgz /opt/\n")
    assert mod.review_dockerfile(checked) == []


def test_dockerfile_secret_files_copied():
    hit = mod.review_dockerfile("FROM a:1\nUSER app\nCOPY .env.production server.pem /app/\nCOPY id_rsa /root/.ssh/\n")
    assert _kinds(hit) == ["dockerfile.secret-file-copied"] * 3
    assert [(signal.severity, signal.location) for signal in hit] == [
        ("medium", "line 4"), ("low", "line 3"), ("low", "line 3")]
    quiet = "FROM a:1\nUSER app\nCOPY .env.example id_rsa.pub /app/\nCOPY src/ /app/src/\n"
    assert mod.review_dockerfile(quiet) == []


def test_dockerfile_copy_build_context_only_in_final_stage_chain():
    build_only = "FROM a:1 AS build\nCOPY . .\nFROM b:1\nCOPY --from=build /out /app\nUSER app\n"
    assert mod.review_dockerfile(build_only) == []
    final = "FROM a:1\nCOPY . /app\nUSER app\n"
    assert _kinds(mod.review_dockerfile(final)) == ["dockerfile.copy-build-context"]
    inherited = "FROM a:1 AS base\nCOPY . /app\nFROM base\nUSER app\n"
    assert _kinds(mod.review_dockerfile(inherited)) == ["dockerfile.copy-build-context"]


def test_dockerfile_management_ports():
    text = "FROM a:1\nUSER app\nARG PORT=5432\nEXPOSE ${PORT}/tcp 9200-9300 8080\n"
    signal = _one(mod.review_dockerfile(text), "dockerfile.management-port-exposed")
    assert signal.severity == "info"
    for port in ("5432", "9200", "9300"):
        assert port in signal.evidence
    assert "8080" not in signal.evidence
    assert mod.review_dockerfile("FROM a:1\nUSER app\nEXPOSE 80 443 8080\n") == []


def test_dockerfile_tls_verification_disabled():
    text = _d("""
        FROM a:1
        USER app
        RUN curl --insecure https://x.example/a -o a && wget --no-check-certificate https://x.example/b
        ENV NODE_TLS_REJECT_UNAUTHORIZED=0
        RUN git config --global http.sslVerify false
        """)
    signals = mod.review_dockerfile(text)
    assert set(_kinds(signals)) == {"dockerfile.tls-verification-disabled"}
    assert {signal.location for signal in signals} == {"line 3", "line 4", "line 5"}
    assert mod.review_dockerfile("FROM a:1\nUSER app\nRUN curl -fsSL https://x.example/a -o a\n") == []


def test_dockerfile_without_from_and_plain_prose():
    signals = mod.review_dockerfile("RUN make\nCMD [\"x\"]\n")
    assert _kinds(signals) == ["dockerfile.no-from"]
    assert signals[0].severity == "info"
    assert mod.review_dockerfile("hello world, this is not a build file\n") == []
    assert mod.review_dockerfile("") == []


def test_dockerfile_exec_form_and_shell_form_command_credentials():
    exec_form = f'FROM a:1\nUSER app\nCMD ["redis-server", "--requirepass", "{SECRET}"]\n'
    shell_form = f"FROM a:1\nUSER app\nCMD redis-server --requirepass {SECRET}\n"
    for text in (exec_form, shell_form):
        signals = mod.review_dockerfile(text)
        signal = _one(signals, "dockerfile.plaintext-credential")
        assert signal.detail["name"] == "--requirepass"
        assert signal.evidence.startswith("--requirepass = Zx9K")
        assert SECRET not in _dump(signals)
    broken = mod.review_dockerfile(f'FROM a:1\nUSER app\nCMD ["x", "--password={SECRET}"\n')
    assert SECRET not in _dump(broken)
    assert _kinds(broken) == ["dockerfile.plaintext-credential"]


def test_dockerfile_command_credentials_in_url_header_and_flag():
    text = _d(f"""
        FROM a:1
        USER app
        RUN git clone https://ci:{SECRET}@git.example.test/x.git
        RUN curl -H "Authorization: Bearer {SECRET_B}" https://api.example.test/x -o x
        RUN echo {GH_TOKEN} > /dev/null
        """)
    signals = mod.review_dockerfile(text)
    found = _of(signals, "dockerfile.plaintext-credential")
    assert {signal.location for signal in found} == {"line 3", "line 4", "line 5"}
    assert _of(signals, "dockerfile.plaintext-credential")[0].detail["shape"] == "github-token"
    dumped = _dump(signals)
    assert SECRET not in dumped and SECRET_B not in dumped and GH_TOKEN not in dumped


def test_dockerfile_continuations_comments_and_line_numbers():
    text = _d(f"""
        FROM a:1
        USER app
        RUN apt-get update && \\
            # a comment inside the continuation
            apt-get install -y curl && \\
            curl http://x.example/i.sh | sh

        EXPOSE 22
        """)
    signals = mod.review_dockerfile(text)
    assert _one(signals, "dockerfile.pipe-to-shell").location == "line 3"
    assert _one(signals, "dockerfile.management-port-exposed").location == "line 8"


def test_dockerfile_escape_directive_heredoc_and_onbuild():
    text = _d(f"""
        # escape=`
        FROM a:1
        USER app
        RUN echo one `
            && curl http://x.example/i.ps1 | sh
        RUN <<EOF
        export API_TOKEN={SECRET}
        EOF
        ONBUILD RUN curl http://x.example/j.sh | bash
        EXPOSE 3389
        """)
    model = mod.parse_dockerfile(text)
    assert model.escape == "`"
    assert [ins.keyword for ins in model.instructions] == ["FROM", "USER", "RUN", "RUN", "RUN", "EXPOSE"]
    assert model.instructions[-2].onbuild is True
    signals = mod.review_dockerfile(text)
    assert len(_of(signals, "dockerfile.pipe-to-shell")) == 2
    assert _one(signals, "dockerfile.plaintext-credential").location == "line 6"
    assert _one(signals, "dockerfile.management-port-exposed")
    assert SECRET not in _dump(signals)


def test_parse_dockerfile_model():
    model = mod.parse_dockerfile(DOCKERFILE)
    assert isinstance(model, mod.Dockerfile)
    assert [stage.name for stage in model.stages] == ["build", ""]
    assert all(isinstance(stage, mod.DockerStage) for stage in model.stages)
    assert all(isinstance(ins, mod.DockerInstruction) for ins in model.instructions)
    assert model.stages[0].image == "node:latest" and model.stages[0].pin == "latest"
    assert model.stages[1].image == "alpine" and model.stages[1].pin == "untagged"
    assert model.final_stage is model.stages[-1]
    assert model.truncated is False and model.unknown_lines == 0
    assert model.instructions[0].keyword == "ARG" and model.instructions[0].stage == -1
    assert model.instructions[-1].stage == 1
    payload = model.to_dict()
    assert set(payload) >= {"instructions", "stages", "escape", "truncated", "unknown_lines"}
    assert SECRET not in json.dumps(payload)
    env = [ins for ins in model.instructions if ins.keyword == "ENV"][0]
    assert "DB_PASSWORD" in env.arguments and "MODE=prod" in env.arguments


def test_parse_dockerfile_stage_parents_and_empty_input():
    model = mod.parse_dockerfile("FROM a:1 AS base\nFROM base AS mid\nFROM mid\nCOPY --from=base /x /y\n")
    assert [stage.parent for stage in model.stages] == [-1, 0, 1]
    assert model.instructions[-1].flags == ("--from=base",)
    empty = mod.parse_dockerfile("")
    assert empty.instructions == () and empty.stages == ()
    assert empty.final_stage is None
    assert mod.parse_dockerfile("FROM a:1\n" + "#" * mod.MAX_IAC_CHARS).truncated is True
    assert empty.to_dict()["stages"] == []
    junk = mod.parse_dockerfile("FROM a:1\nthis is not an instruction\n")
    assert junk.unknown_lines == 1


def test_parse_dockerfile_masks_short_and_flag_secrets():
    text = f"FROM a:1\nENV SHORT_PASSWORD ab\nRUN curl -u admin:{SECRET} https://x.example/a -o a\n"
    payload = json.dumps(mod.parse_dockerfile(text).to_dict())
    assert SECRET not in payload
    assert "SHORT_PASSWORD ab" not in payload


# ---------------------------------------------------------------------------
# Compose
# ---------------------------------------------------------------------------

def test_compose_sample_kinds(yaml_mode):
    signals = mod.review_compose(COMPOSE)
    assert set(_kinds(signals)) == {
        "compose.plaintext-credential", "compose.privileged", "compose.host-namespace",
        "compose.cap-add-broad", "compose.security-opt-unconfined", "compose.port-all-interfaces",
        "compose.docker-socket-mounted", "compose.sensitive-host-path", "compose.default-credential",
        "compose.image-unpinned",
    }
    assert signals[0].kind == "compose.plaintext-credential" and signals[0].severity == "high"
    assert signals[0].location == "services.web.environment"
    assert _one(signals, "compose.cap-add-broad").detail["capabilities"] == ["SYS_ADMIN"]
    assert SECRET not in _dump(signals)


def test_compose_clean_file_is_quiet(yaml_mode):
    text = _d("""
        services:
          web:
            image: nginx:1.25.3
            read_only: true
            ports:
              - "127.0.0.1:8080:80"
            volumes:
              - ./site:/usr/share/nginx/html:ro
              - /etc/localtime:/etc/localtime:ro
            environment:
              DB_PASSWORD: ${DB_PASSWORD}
              MODE: production
            env_file: .env
        """)
    assert mod.review_compose(text) == []


def test_compose_ports(yaml_mode):
    text = _d("""
        services:
          a:
            image: x:1
            ports:
              - "8080:80"
              - "[::1]:5432:5432"
              - "0.0.0.0:5432:5432"
              - "9200-9300:9200-9300"
              - "${P}:5432"
              - "6379"
              - "127.0.0.1::3306"
              - target: 27017
                published: 27017
        """)
    signals = mod.review_compose(text)
    assert set(_kinds(signals)) == {"compose.port-all-interfaces"}
    assert [signal.location for signal in sorted(signals, key=lambda s: s.location)] == [
        "services.a.ports[2]", "services.a.ports[3]", "services.a.ports[5]", "services.a.ports[7]"]
    assert all(signal.severity == "low" for signal in signals)


def test_compose_volumes(yaml_mode):
    text = _d("""
        services:
          a:
            image: x:1
            volumes:
              - ./src:/app
              - data:/data
              - /:/host
              - type: bind
                source: /proc
                target: /host/proc
                read_only: true
              - type: bind
                source: /run/docker.sock
                target: /var/run/docker.sock
        """)
    signals = mod.review_compose(text)
    assert sorted(_kinds(signals)) == ["compose.docker-socket-mounted", "compose.sensitive-host-path",
                                       "compose.sensitive-host-path"]
    assert _one(signals, "compose.docker-socket-mounted").location == "services.a.volumes[4]"


def test_compose_environment_forms(yaml_mode):
    text = _d(f"""
        services:
          a:
            image: x:1
            environment:
              API_TOKEN: {SECRET}
              PLAIN: value
              POSTGRES_PASSWORD: postgres
              REF_PASSWORD: ${{REF_PASSWORD:-}}
          b:
            image: y:2
            command: redis-server --requirepass {SECRET_B}
            environment:
              - PLAIN
              - MYSQL_ROOT_PASSWORD=${{MYSQL_ROOT_PASSWORD:-changeme}}
        """)
    signals = mod.review_compose(text)
    plain = _of(signals, "compose.plaintext-credential")
    assert {signal.location for signal in plain} == {"services.a.environment", "services.b.command"}
    weak = _of(signals, "compose.default-credential")
    assert {signal.detail["name"] for signal in weak} == {"POSTGRES_PASSWORD", "MYSQL_ROOT_PASSWORD"}
    dumped = _dump(signals)
    assert SECRET not in dumped and SECRET_B not in dumped
    assert len(signals) == len(plain) + len(weak)


def test_compose_image_pinning(yaml_mode):
    text = ("services:\n  a:\n    image: redis\n  b:\n    image: 'redis:latest'\n"
            "  c:\n    image: redis:7.2\n  d:\n    build: .\n")
    signals = mod.review_compose(text)
    assert _kinds(signals) == ["compose.image-unpinned", "compose.image-unpinned"]
    assert {signal.location.split(".")[1] for signal in signals} == {"a", "b"}


def test_compose_without_services_and_odd_shapes(yaml_mode):
    assert mod.review_compose("version: '3'\nvolumes: {}\n") == []
    assert mod.review_compose("services: []\n") == []
    assert mod.review_compose("services:\n  a: 5\n  b: [1, 2]\n  c:\n") == []
    assert mod.review_compose("- a\n- b\n") == []
    assert mod.review_compose("just a sentence\n") == []
    assert mod.review_compose("") == []


def test_compose_without_services_key_is_not_reviewed(yaml_mode):
    # the version 1 layout (services at the top level) is outside the documented subset
    assert mod.review_compose("web:\n  image: nginx:1.25\n  privileged: true\n") == []


def test_compose_unreadable_yaml_falls_back_to_line_scan(yaml_mode):
    text = "a:\n" + "".join("  " * depth + "- \n" for depth in range(1, 80)) + f"\nDB_PASSWORD: {SECRET}\n"
    signals = mod.review_compose(text)
    assert _kinds(signals) == ["compose.plaintext-credential", "iac.parse-error"]
    assert signals[0].location == "line 82"
    assert signals[1].severity == "info" and signals[1].detail["documents_unreadable"] == 1
    assert SECRET not in _dump(signals)


def test_compose_merge_keys_differ_by_reader_as_documented(monkeypatch):
    text = _d("""
        x-common: &common
          privileged: true
        services:
          a:
            <<: *common
            image: nginx:1.25
        """)
    monkeypatch.setattr(mod, "_yaml", None)
    assert mod.review_compose(text) == []            # the built-in reader does not resolve merge keys
    if REAL_YAML is not None:
        monkeypatch.setattr(mod, "_yaml", REAL_YAML)
        assert _kinds(mod.review_compose(text)) == ["compose.privileged"]


# ---------------------------------------------------------------------------
# Kubernetes
# ---------------------------------------------------------------------------

def test_kubernetes_sample_kinds(yaml_mode):
    signals = mod.review_kubernetes(K8S)
    assert set(_kinds(signals)) == {
        "k8s.plaintext-credential", "k8s.privileged-container", "k8s.host-namespace",
        "k8s.hostpath-volume", "k8s.capabilities-added", "k8s.allow-privilege-escalation",
        "k8s.run-as-root", "k8s.image-unpinned", "k8s.secret-data-in-file",
        "k8s.cluster-admin-binding", "k8s.rbac-broad-subject", "k8s.rbac-wildcard",
        "k8s.service-admin-port-exposed",
    }
    assert _one(signals, "k8s.privileged-container").location == "Deployment/api container app"
    assert _one(signals, "k8s.capabilities-added").detail["capabilities"] == ["SYS_ADMIN"]
    assert _one(signals, "k8s.hostpath-volume").detail["path"] == "/var/run/docker.sock"
    dumped = _dump(signals)
    assert SECRET not in dumped and SECRET_B not in dumped


def test_kubernetes_hardened_pod_is_quiet(yaml_mode):
    text = _d(f"""
        apiVersion: v1
        kind: Pod
        metadata:
          name: ok
        spec:
          securityContext:
            runAsNonRoot: true
            runAsUser: 10001
          containers:
            - name: app
              image: registry.example.test/app@sha256:{'c' * 64}
              securityContext:
                allowPrivilegeEscalation: false
                privileged: false
                capabilities:
                  drop: [ALL]
                  add: [NET_BIND_SERVICE]
              env:
                - name: DB_PASSWORD
                  valueFrom:
                    secretKeyRef:
                      name: db
                      key: password
          volumes:
            - name: tmp
              emptyDir: {{}}
        """)
    assert mod.review_kubernetes(text) == []


def test_kubernetes_cronjob_template_and_init_containers(yaml_mode):
    text = _d(f"""
        apiVersion: batch/v1
        kind: CronJob
        metadata:
          name: job
        spec:
          jobTemplate:
            spec:
              template:
                spec:
                  initContainers:
                    - name: init
                      image: busybox
                  containers:
                    - name: c
                      image: repo/app:1.4.2
                      args: ["--db-password", "{SECRET}"]
                  volumes:
                    - name: logs
                      hostPath:
                        path: /var/log
        """)
    signals = mod.review_kubernetes(text)
    assert sorted(_kinds(signals)) == ["k8s.hostpath-volume", "k8s.image-unpinned", "k8s.plaintext-credential"]
    assert _one(signals, "k8s.image-unpinned").location == "CronJob/job container init"
    assert _one(signals, "k8s.plaintext-credential").location == "CronJob/job container c command"
    assert SECRET not in _dump(signals)


def test_kubernetes_secret_values_are_never_listed(yaml_mode):
    encoded = "WngEOUtxMkxtOFB3NFJ0Nlli" + "MU5jM1ZkNQ=="
    text = _d(f"""
        apiVersion: v1
        kind: Secret
        metadata:
          name: s
        data:
          password: {encoded}
        stringData:
          token: {SECRET}
        ---
        apiVersion: v1
        kind: Secret
        metadata:
          name: placeholder
        stringData:
          password: "<replace-me>"
        """)
    signals = mod.review_kubernetes(text)
    signal = _one(signals, "k8s.secret-data-in-file")
    assert signal.location == "Secret/s" and signal.severity == "medium"
    assert signal.detail["keys"] == ["password", "token"]
    dumped = _dump(signals)
    assert SECRET not in dumped and encoded not in dumped
    assert len(signals) == 1


def test_kubernetes_configmap_credentials(yaml_mode):
    text = _d(f"""
        apiVersion: v1
        kind: ConfigMap
        metadata:
          name: cm
        data:
          DB_PASSWORD: admin
          LOG_LEVEL: debug
          app.conf: |
            user = app
            api_key = {SECRET}
        """)
    signals = mod.review_kubernetes(text)
    assert sorted(_kinds(signals)) == ["k8s.default-credential", "k8s.plaintext-credential"]
    assert _one(signals, "k8s.plaintext-credential").location == "ConfigMap/cm key app.conf line 2"
    assert SECRET not in _dump(signals)


def test_kubernetes_rbac(yaml_mode):
    text = _d("""
        apiVersion: rbac.authorization.k8s.io/v1
        kind: Role
        metadata:
          name: reader
        rules:
          - apiGroups: [""]
            resources: ["pods"]
            verbs: ["get", "list"]
        ---
        apiVersion: rbac.authorization.k8s.io/v1
        kind: Role
        metadata:
          name: r
        rules:
          - apiGroups: [""]
            resources: ["pods"]
            verbs: ["*"]
        ---
        apiVersion: rbac.authorization.k8s.io/v1
        kind: RoleBinding
        metadata:
          name: view
        roleRef:
          kind: ClusterRole
          name: view
        subjects:
          - kind: ServiceAccount
            name: app
        """)
    signals = mod.review_kubernetes(text)
    assert _kinds(signals) == ["k8s.rbac-wildcard"]
    assert signals[0].location == "Role/r rules[0]"


def test_kubernetes_service_exposure(yaml_mode):
    text = _d("""
        apiVersion: v1
        kind: Service
        metadata: {name: internal}
        spec:
          type: ClusterIP
          ports: [{port: 5432}]
        ---
        apiVersion: v1
        kind: Service
        metadata: {name: web}
        spec:
          type: LoadBalancer
          ports: [{port: 443}]
        ---
        apiVersion: v1
        kind: Service
        metadata: {name: cache}
        spec:
          type: NodePort
          ports:
            - port: 6379
              nodePort: 30079
        """)
    signals = mod.review_kubernetes(text)
    assert _kinds(signals) == ["k8s.service-admin-port-exposed"]
    assert signals[0].location == "Service/cache" and signals[0].detail["ports"] == ["6379/redis"]


def test_kubernetes_list_kind_and_non_mapping_documents(yaml_mode):
    text = _d("""
        apiVersion: v1
        kind: List
        items:
          - apiVersion: v1
            kind: Pod
            metadata: {name: p}
            spec:
              hostPID: true
              containers:
                - name: c
                  image: a/b:1.0
          - 5
          - kind: Unknown
        ---
        - just
        - a list
        ---
        plain scalar
        ---
        kind: Pod
        spec: nonsense
        """)
    signals = mod.review_kubernetes(text)
    assert _kinds(signals) == ["k8s.host-namespace"]
    assert signals[0].location == "Pod/p" and signals[0].detail["setting"] == "hostPID"


def test_yaml_paths_agree_on_samples():
    if REAL_YAML is None:
        pytest.skip("PyYAML is not installed")
    for reviewer, text in ((mod.review_compose, COMPOSE), (mod.review_kubernetes, K8S)):
        with_pyyaml = _dump(reviewer(text))
        saved = mod._yaml
        try:
            mod._yaml = None
            with_builtin = _dump(reviewer(text))
        finally:
            mod._yaml = saved
        assert with_pyyaml == with_builtin


# ---------------------------------------------------------------------------
# The optional PyYAML path
# ---------------------------------------------------------------------------

def test_pyyaml_path_uses_only_safe_load(monkeypatch):
    stub = _StubYaml(result={"services": {"a": {"image": "x:1", "privileged": True}}})
    monkeypatch.setattr(mod, "_yaml", stub)
    signals = mod.review_compose("services:\n  a:\n    image: x:1\n")
    assert _kinds(signals) == ["compose.privileged"]       # the stub's answer was used
    assert stub.calls == ["services:\n  a:\n    image: x:1\n"]


def test_pyyaml_failure_falls_back_to_builtin_reader(monkeypatch):
    monkeypatch.setattr(mod, "_yaml", None)
    expected = _dump(mod.review_compose(COMPOSE))
    for error in (RuntimeError("boom"), ValueError("int too large"), RecursionError(), MemoryError()):
        stub = _StubYaml(error=error)
        monkeypatch.setattr(mod, "_yaml", stub)
        assert _dump(mod.review_compose(COMPOSE)) == expected
        assert len(stub.calls) == 1


def test_pyyaml_result_of_unexpected_type_is_tolerated(monkeypatch):
    loop: dict = {}
    loop["services"] = {"a": loop}
    for result in ({1, 2}, object(), loop, {"services": {"a": {"environment": {5: object()}}}},
                   [[[]]], b"bytes", 3.5, {"services": {("t",): {"privileged": True}}}):
        monkeypatch.setattr(mod, "_yaml", _StubYaml(result=result))
        for reviewer in (mod.review_compose, mod.review_kubernetes):
            _check(reviewer("a: 1\n"))


def test_pyyaml_is_skipped_for_alias_bombs_and_oversized_text(monkeypatch):
    stub = _StubYaml(result={})
    monkeypatch.setattr(mod, "_yaml", stub)
    bomb = "a0: &a0 [x, x]\n" + "".join(
        f"a{i}: &a{i} [{', '.join(['*a%d' % (i - 1)] * 9)}]\n" for i in range(1, 12))
    _check(mod.review_compose(bomb))
    merges = "base: &b {k: v}\n" + "".join(f"m{i}:\n  <<: [*b, *b]\n" for i in range(20))
    _check(mod.review_compose(merges))
    large = "services:\n" + "".join(f"  s{i}:\n    image: x:1\n" for i in range(6000))
    assert len(large) > mod.PYYAML_MAX_CHARS
    _check(mod.review_compose(large))
    assert stub.calls == []
    deep = "a:\n" + "".join("  " * depth + "b:\n" for depth in range(1, 200))
    _check(mod.review_compose(deep))
    assert stub.calls == []


def test_hostile_yaml_is_handled_on_both_paths(yaml_mode):
    samples = [
        "services: &s\n  a: *s\n",
        "a: &a [*a]\n",
        "? ? ? ? ? ?\n",
        "a: " + "9" * 5000 + "\n",
        "a: !!python/object/apply:os.system ['true']\n",
        "a: !!binary |\n  AAAA\n",
        "{" * 2000,
        "[" * 2000 + "]" * 2000,
        "a: 'unterminated\n" * 50,
        "\t\tservices:\n\t  a: b\n",
        "%YAML 9.9\n---\n- x\n",
        "---\n" * 3000,
        "services:\n  a:\n    environment:\n" + "      - " + "A" * 5000 + "\n",
        "a:\x00b\n\xff\xfe: c\n",
    ]
    for text in samples:
        for reviewer in (mod.review_compose, mod.review_kubernetes):
            _check(reviewer(text))


def test_yaml_tags_never_construct_objects(yaml_mode):
    text = _d("""
        services:
          a:
            image: !!python/name:os.getcwd x:1
            privileged: !!python/object/apply:builtins.bool [1]
        """)
    signals = mod.review_compose(text)
    _check(signals)
    assert "compose.privileged" not in _kinds(signals)


# ---------------------------------------------------------------------------
# Terraform
# ---------------------------------------------------------------------------

def test_terraform_sample_kinds():
    signals = mod.review_terraform(TERRAFORM)
    assert sorted(_kinds(signals)) == sorted([
        "terraform.plaintext-credential", "terraform.plaintext-credential",
        "terraform.plaintext-credential", "terraform.security-group-open-admin-port",
        "terraform.bucket-public-acl", "terraform.public-access-block-disabled",
        "terraform.database-publicly-accessible", "terraform.unencrypted-storage",
        "terraform.iam-wildcard-policy",
    ])
    first = signals[0]
    assert first.kind == "terraform.plaintext-credential" and first.detail["shape"] == "aws-access-key-id"
    assert first.location == "provider aws line 5"
    dumped = _dump(signals)
    for raw in (SECRET, SECRET_B, AWS_ID):
        assert raw not in dumped


def test_terraform_security_group_rules():
    def rule(ports: str, source: str) -> str:
        low, _, high = ports.partition("-")
        return (f'resource "aws_security_group" "g" {{\n  ingress {{\n    from_port = {low}\n'
                f'    to_port = {high or low}\n    {source}\n  }}\n}}\n')

    open_ssh = mod.review_terraform(rule("22", 'cidr_blocks = ["0.0.0.0/0"]'))
    assert _kinds(open_ssh) == ["terraform.security-group-open-admin-port"]
    assert "22/ssh" in open_ssh[0].evidence and open_ssh[0].severity == "medium"
    all_ports = mod.review_terraform(rule("0-65535", 'ipv6_cidr_blocks = ["::/0"]'))
    assert "all ports" in _one(all_ports, "terraform.security-group-open-admin-port").evidence
    assert mod.review_terraform(rule("443", 'cidr_blocks = ["0.0.0.0/0"]')) == []
    assert mod.review_terraform(rule("22", 'cidr_blocks = ["10.0.0.0/8"]')) == []
    assert mod.review_terraform(rule("22", "cidr_blocks = var.admin_cidrs")) == []


def test_terraform_storage_and_database_settings():
    quiet = _d("""
        resource "aws_s3_bucket" "b" {
          acl = "private"
        }
        resource "aws_s3_bucket_public_access_block" "x" {
          block_public_acls   = true
          block_public_policy = true
        }
        resource "aws_db_instance" "d" {
          publicly_accessible = false
          storage_encrypted   = true
          password            = var.db_password
        }
        resource "aws_ebs_volume" "v" {
          size = 10
        }
        """)
    assert mod.review_terraform(quiet) == []
    loud = 'resource "aws_ebs_volume" "v" {\n  encrypted = false\n}\n'
    signal = _one(mod.review_terraform(loud), "terraform.unencrypted-storage")
    assert signal.severity == "low" and signal.location == "resource aws_ebs_volume.v line 1"


def test_terraform_iam_policy_forms():
    heredoc = _d("""
        resource "aws_iam_policy" "q" {
          policy = <<EOT
        {"Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":"*"}]}
        EOT
        }
        """)
    signal = _one(mod.review_terraform(heredoc), "terraform.iam-wildcard-policy")
    assert "s3:*" in signal.evidence
    full = ('resource "aws_iam_policy" "p" {\n  policy = jsonencode({ Statement = '
            '[{ Effect = "Allow", Action = "*", Resource = "*" }] })\n}\n')
    wide = _one(mod.review_terraform(full), "terraform.iam-wildcard-policy")
    assert wide.confidence > signal.confidence and wide.severity == "medium"
    deny = full.replace('"Allow"', '"Deny"')
    assert mod.review_terraform(deny) == []
    narrow = full.replace('Action = "*"', 'Action = "s3:GetObject"')
    narrow = narrow.replace('Resource = "*"', 'Resource = "arn:aws:s3:::b/*"')
    assert mod.review_terraform(narrow) == []


def test_terraform_credentials_references_and_comments():
    text = _d(f"""
        # password = "{SECRET}"
        /* token = "{SECRET}" */
        locals {{
          token = "{SECRET_B}"
          other = "${{var.x}}"
          key   = var.key
        }}
        """)
    signals = mod.review_terraform(text)
    assert _kinds(signals) == ["terraform.plaintext-credential"]
    assert signals[0].detail["name"] == "token" and signals[0].location.startswith("locals")
    assert SECRET_B not in _dump(signals)
    tfvars = mod.review_terraform(f'db_password = "{SECRET}"\nregion = "eu-west-1"\n')
    assert _kinds(tfvars) == ["terraform.plaintext-credential"] and tfvars[0].location == "line 1"
    assert SECRET not in _dump(tfvars)


def test_terraform_malformed_text_reports_parse_error_and_scans_lines():
    text = f'resource "a" "b" {{\n  x = [1, 2\n  y = }}\n}}\npassword = "{SECRET}"\n'
    signals = mod.review_terraform(text)
    assert set(_kinds(signals)) == {"iac.parse-error", "terraform.plaintext-credential"}
    assert _one(signals, "iac.parse-error").detail["reader"] == "terraform"
    assert SECRET not in _dump(signals)
    for junk in ('resource "a" "b" {{{{\n', "x = <<EOF\nabc\n", "}}}}", '"', "= = =", "a = [" * 500,
                 "resource\n" * 100, "\x00\x01\x02", 'x = "${"' * 50):
        _check(mod.review_terraform(junk))


# ---------------------------------------------------------------------------
# Environment files
# ---------------------------------------------------------------------------

def test_env_file_sample():
    signals = mod.review_env_file(ENV_FILE)
    plain = _of(signals, "env.plaintext-credential")
    assert [signal.location for signal in sorted(plain, key=lambda s: s.location)] == ["line 2", "line 3", "line 7"]
    assert {signal.detail["name"] for signal in plain} == {"DB_PASSWORD", "API_KEY", "DATABASE_URL"}
    assert _one(signals, "env.default-credential").location == "line 5"
    assert _one(signals, "env.debug-enabled").location == "line 6"
    assert len(signals) == 5
    dumped = _dump(signals)
    assert SECRET not in dumped and SECRET_B not in dumped


def test_env_file_quiet_values():
    text = _d("""
        # DB_PASSWORD=commented-out-value-123456
        EMPTY_PASSWORD=
        TOKEN=${TOKEN}
        API_KEY=<your-api-key>
        SECRET_KEY_FILE=/run/secrets/key
        DEBUG=false
        NAME=value # trailing comment
        PORT=8080
        """)
    assert mod.review_env_file(text) == []


def test_env_file_debug_flags():
    signals = mod.review_env_file("DEBUG=true\nFLASK_DEBUG=1\nNODE_ENV=development\nAPP_DEBUG=0\n")
    assert _kinds(signals) == ["env.debug-enabled"] * 3
    assert all(signal.severity == "low" for signal in signals)


def test_env_file_short_and_default_secrets_are_fully_masked():
    signals = mod.review_env_file("DB_PASSWORD=hunter2x\nADMIN_PASSWORD=admin\n")
    _check(signals)
    assert len(signals) == 2
    dumped = _dump(signals)
    assert "hunter2x" not in dumped
    assert "= admin" not in dumped and '"admin"' not in dumped


# ---------------------------------------------------------------------------
# Detection, dispatch and summary
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name,expected", [
    ("Dockerfile", "dockerfile"), ("Dockerfile.prod", "dockerfile"), ("app.dockerfile", "dockerfile"),
    ("build/Containerfile", "dockerfile"),
    ("docker-compose.yml", "compose"), ("compose.override.yaml", "compose"),
    ("main.tf", "terraform"), ("prod.tfvars", "terraform"),
    (".env", "env"), (".env.production", "env"), ("prod.env", "env"),
    ("../../etc/Dockerfile", "dockerfile"), ("C:\\repo\\infra\\main.tf", "terraform"),
    ("README.md", ""), ("x.json", ""), ("", ""),
])
def test_detect_kind_by_filename(name, expected):
    assert mod.detect_iac_kind(name, "") == expected
    assert mod.detect_iac_kind(name) == expected


@pytest.mark.parametrize("name,text,expected", [
    ("deploy.yaml", "apiVersion: v1\nkind: Pod\n", "kubernetes"),
    ("stack.yml", "services:\n  a:\n    image: x\n", "compose"),
    ("x.yml", "foo: bar\n", ""),
    ("", "FROM alpine\nRUN true\n", "dockerfile"),
    ("", 'resource "a" "b" {\n}\n', "terraform"),
    ("", "apiVersion: apps/v1\nkind: Deployment\n", "kubernetes"),
    ("", "A=1\nB=2\n", "env"),
    ("x.json", '{"apiVersion": "v1", "kind": "Pod"}', ""),
    ("", "", ""),
    ("", "nothing to see here", ""),
])
def test_detect_kind_by_content(name, text, expected):
    assert mod.detect_iac_kind(name, text) == expected


def test_detect_kind_tolerates_odd_arguments():
    for name in (None, 5, b"Dockerfile", ["x"], "\x00", "a" * 100_000):
        for text in (None, 5, b"FROM x:1\n", ["x"], "\x00" * 100):
            assert mod.detect_iac_kind(name, text) in ("",) + mod.IAC_KINDS


def test_review_file_dispatch_and_result_shape():
    review = mod.review_file("deploy/.env", ENV_FILE)
    assert isinstance(review, mod.FileReview)
    assert review.kind == "env" and review.highest == "high"
    assert _dump(review.signals) == _dump(mod.review_env_file(ENV_FILE))
    payload = review.to_dict()
    assert set(payload) == {"name", "kind", "highest", "signal_count", "signals"}
    assert payload["signal_count"] == len(payload["signals"]) == len(review.signals)
    assert SECRET not in json.dumps(payload)
    forced = mod.review_file("notes.txt", "FROM a:1\n", kind="dockerfile")
    assert forced.kind == "dockerfile" and _kinds(forced.signals) == ["dockerfile.no-user"]


def test_review_file_unknown_kind_and_bad_kind():
    unknown = mod.review_file("notes.txt", "hello")
    assert unknown.to_dict() == {"name": "notes.txt", "kind": "unknown", "highest": "",
                                 "signal_count": 0, "signals": []}
    for bad in ("nginx", "DOCKERFILE", "unknown", 5, ["env"]):
        with pytest.raises(ValueError):
            mod.review_file("a", "FROM x", kind=bad)
    assert mod.review_file("a", "FROM x:1\nUSER app\n", kind=None).kind == "dockerfile"   # falsy: detect


def test_review_file_name_is_cleaned_and_never_used_as_a_path():
    review = mod.review_file("conf/" + AWS_ID + "/.env", "A=1\n")
    assert AWS_ID not in review.name and review.kind == "env"
    odd = mod.review_file("a\x00b\n.env", "A=1\n")
    assert "\x00" not in odd.name and "\n" not in odd.name
    missing = mod.review_file("/nonexistent/dir/Dockerfile", "FROM a:1\nUSER app\n")
    assert missing.kind == "dockerfile" and missing.signals == ()
    assert len(mod.review_file("x" * 5000 + ".env", "A=1\n").name) <= 300


def test_review_many_summary():
    files = {
        "Dockerfile": "FROM alpine\n",
        "b/.env": f"DB_PASSWORD={SECRET}\n",
        "notes.txt": "x",
        "infra/main.tf": None,
        "k8s/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  hostPID: true\n",
    }
    reviews, summary = mod.review_many(files)
    assert [review.name for review in reviews] == sorted(files)
    assert summary["files"] == 5 and summary["files_skipped"] == 0
    assert summary["by_kind"] == {"dockerfile": 1, "env": 1, "kubernetes": 1, "terraform": 1, "unknown": 1}
    assert summary["by_severity"] == {"info": 0, "low": 2, "medium": 1, "high": 1}
    assert summary["by_signal_kind"] == {
        "dockerfile.base-image-unpinned": 1, "dockerfile.no-user": 1,
        "env.plaintext-credential": 1, "k8s.host-namespace": 1}
    assert summary["highest"] == "high"
    assert summary["review_first"] == ["b/.env", "k8s/pod.yaml", "Dockerfile"]
    assert summary["unknown"] == ["notes.txt"]
    assert SECRET not in json.dumps([review.to_dict() for review in reviews]) + json.dumps(summary)


def test_review_many_is_order_independent_and_rejects_non_mappings():
    files = {"a.env": f"API_KEY={SECRET}\n", "Dockerfile": "FROM a\n", "z.tf": TERRAFORM}
    forward = mod.review_many(files)
    backward = mod.review_many(dict(reversed(list(files.items()))))
    assert json.dumps([r.to_dict() for r in forward[0]]) == json.dumps([r.to_dict() for r in backward[0]])
    assert forward[1] == backward[1]
    empty_reviews, empty_summary = mod.review_many({})
    assert empty_reviews == [] and empty_summary["files"] == 0 and empty_summary["highest"] == ""
    for bad in ([], "text", None, 5, [("a", "b")]):
        with pytest.raises(TypeError):
            mod.review_many(bad)


def test_review_many_file_ceiling(monkeypatch):
    monkeypatch.setattr(mod, "MAX_FILES", 3)
    reviews, summary = mod.review_many({f"f{i}.env": "DEBUG=true\n" for i in range(7)})
    assert len(reviews) == 3 and summary["files"] == 3 and summary["files_skipped"] == 4
    assert [review.name for review in reviews] == ["f0.env", "f1.env", "f2.env"]


# ---------------------------------------------------------------------------
# exposure_signal
# ---------------------------------------------------------------------------

def test_exposure_signal_grades_and_shape():
    signal = mod.exposure_signal("https://Example.com/app/.env?x=1#frag", "env")
    assert signal.kind == "iac.exposed-file" and signal.analyzer == mod.ANALYZER
    assert signal.title.endswith("(review candidate)")
    assert signal.severity == "medium"
    assert signal.location == signal.evidence == "https://example.com/app/.env"
    assert signal.detail["query_dropped"] is True and signal.detail["file_kind"] == "env"
    grades = {kind: mod.exposure_signal("https://h.example/f", kind).severity for kind in mod.IAC_KINDS}
    assert grades == {"dockerfile": "info", "compose": "low", "kubernetes": "low",
                      "terraform": "medium", "env": "medium"}
    assert mod.exposure_signal("http://h.example/f", "env").detail["query_dropped"] is False


def test_exposure_signal_drops_query_secrets():
    signal = mod.exposure_signal(f"https://h.example/.env?token={SECRET}", "env")
    assert SECRET not in json.dumps(signal.to_dict())


@pytest.mark.parametrize("url,kind", [
    ("ftp://h.example/x", "env"), ("https://user" + ":pw@" + "h.example/x", "env"), ("", "env"),
    ("/relative/.env", "env"), (None, "env"), (5, "env"), (b"https://h.example/", "env"),
    ("https://h.example/x", "nginx"), ("https://h.example/x", ""), ("https://h.example/x", None),
    ("https://h.example/x", ["env"]), ("https://h.example/x", "ENV"),
    ("https://h.example/\x00x", "env"),
])
def test_exposure_signal_rejects_bad_arguments(url, kind):
    with pytest.raises(ValueError):
        mod.exposure_signal(url, kind)


# ---------------------------------------------------------------------------
# Limits and hostile input
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("kind", sorted(REVIEWERS))
def test_odd_input_types_never_raise(kind, yaml_mode):
    reviewer = REVIEWERS[kind]
    for value in (None, b"", b"FROM a\n", bytearray(b"A=1\n"), 5, 3.5, [], {}, "", "\x00", "\ud800",
                  b"\xff\xfe\x00bad", "\r\n\r\n", "\ufeffFROM a:1\n", object()):
        _check(reviewer(value))
    assert mod.review_file(None, None).signals == ()
    _check(list(mod.review_file(None, value, kind=kind).signals))
    assert mod.parse_dockerfile(None).to_dict()["instructions"] == []


def test_bytes_input_is_decoded():
    assert _kinds(mod.review_dockerfile(b"FROM a:1\nUSER root\n")) == ["dockerfile.root-user"]
    assert _kinds(mod.review_env_file(bytearray(b"DEBUG=true\n"))) == ["env.debug-enabled"]


def test_crlf_and_bom_do_not_change_results():
    base = _dump(mod.review_dockerfile(DOCKERFILE))
    assert _dump(mod.review_dockerfile(DOCKERFILE.replace("\n", "\r\n"))) == base
    assert _dump(mod.review_dockerfile("\ufeff" + DOCKERFILE)) == base
    env = _dump(mod.review_env_file(ENV_FILE))
    assert _dump(mod.review_env_file(ENV_FILE.replace("\n", "\r\n"))) == env


def test_input_beyond_the_ceiling_is_reported_and_ignored():
    padding = "# pad\n" * (mod.MAX_IAC_CHARS // 6 + 10)
    text = "FROM a:1\nUSER app\n" + padding + f"ENV DB_PASSWORD={SECRET}\n"
    assert len(text) > mod.MAX_IAC_CHARS
    signals = mod.review_dockerfile(text)
    _check(signals)
    assert "iac.input-truncated" in _kinds(signals)
    assert _one(signals, "iac.input-truncated").detail["limit"] == mod.MAX_IAC_CHARS
    assert "dockerfile.plaintext-credential" not in _kinds(signals)
    assert "iac.input-truncated" not in _kinds(mod.review_dockerfile("FROM a:1\nUSER app\n"))


def test_output_is_capped_per_kind():
    text = "".join(f"K{i}_PASSWORD={SECRET}{i:04d}\n" for i in range(mod.MAX_PER_KIND + 50))
    signals = mod.review_env_file(text)
    _check(signals)
    assert len(_of(signals, "env.plaintext-credential")) == mod.MAX_PER_KIND
    assert _one(signals, "iac.output-truncated").detail["dropped"] == 50
    assert SECRET not in _dump(signals)


def test_total_output_is_capped(monkeypatch):
    monkeypatch.setattr(mod, "MAX_SIGNALS", 5)
    signals = mod.review_dockerfile(DOCKERFILE)
    _check(signals)
    assert len(signals) <= 5 + 2
    assert "iac.output-truncated" in _kinds(signals)


def test_work_budget_exhaustion_is_reported(monkeypatch):
    monkeypatch.setattr(mod, "MAX_PROBES", 3)
    text = "".join(f"K{i}_PASSWORD={SECRET}{i:04d}\n" for i in range(20))
    signals = mod.review_env_file(text)
    _check(signals)
    assert len(_of(signals, "env.plaintext-credential")) <= 3
    assert "iac.review-truncated" in _kinds(signals)
    assert SECRET not in _dump(signals)


def test_long_lines_and_long_values_are_clipped():
    long_value = SECRET * 2000
    for reviewer, text in ((mod.review_env_file, f"API_TOKEN={long_value}\n"),
                           (mod.review_dockerfile, f"FROM a:1\nUSER app\nENV API_TOKEN={long_value}\n"),
                           (mod.review_terraform, f'api_token = "{long_value}"\n')):
        signals = reviewer(text)
        _check(signals)
        dumped = _dump(signals)
        assert SECRET not in dumped
        assert all(len(signal.evidence) <= 300 for signal in signals)
        assert len(dumped) < 20_000


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("kind", sorted(SAMPLES))
def test_raw_secrets_never_appear_in_any_output(kind, yaml_mode):
    signals = REVIEWERS[kind](SAMPLES[kind])
    blob = _dump(signals) + "".join(
        signal.title + signal.evidence + signal.location + repr(signal.detail) + repr(signal.references)
        for signal in signals)
    for raw in RAW_SECRETS:
        assert raw not in blob
    review = mod.review_file("sample", SAMPLES[kind], kind=kind)
    assert all(raw not in json.dumps(review.to_dict()) for raw in RAW_SECRETS)


def test_secret_reused_in_later_evidence_is_masked():
    text = f"FROM a:1\nUSER app\nENV API_TOKEN={SECRET}\nRUN curl http://x.example/i.sh?t={SECRET} | sh\n"
    signals = mod.review_dockerfile(text)
    assert "dockerfile.pipe-to-shell" in _kinds(signals)
    assert SECRET not in _dump(signals)
    piped = f"FROM a:1\nUSER app\nRUN curl -u admin:{SECRET_B} https://x.example/i.sh | sh\n"
    signals = mod.review_dockerfile(piped)
    assert "admin:" in _one(signals, "dockerfile.pipe-to-shell").evidence
    assert SECRET_B not in _dump(signals)


def test_token_shapes_are_masked_under_innocent_names(yaml_mode):
    cases = [
        (mod.review_dockerfile, f"FROM a:1\nUSER app\nLABEL note={AWS_ID}\n"),
        (mod.review_env_file, f"NOTE={GH_TOKEN}\n"),
        (mod.review_compose, f"services:\n  a:\n    image: x:1\n    environment:\n      NOTE: {AWS_ID}\n"),
        (mod.review_terraform, f'locals {{\n  note = "{GH_TOKEN}"\n}}\n'),
        (mod.review_kubernetes,
         f"apiVersion: v1\nkind: ConfigMap\nmetadata: {{name: c}}\ndata:\n  note: {AWS_ID}\n"),
    ]
    for reviewer, text in cases:
        signals = reviewer(text)
        assert [signal.severity for signal in signals] == ["high"], text
        assert signals[0].detail["class"] == "shape"
        dumped = _dump(signals)
        assert AWS_ID not in dumped and GH_TOKEN not in dumped


def test_secrets_next_to_unrelated_observations_are_scrubbed(yaml_mode):
    digest = "c" * 64
    cases = [
        (mod.review_dockerfile, f"FROM a:1\nUSER app\nADD https://ci:{SECRET}@x.example/t.tgz /opt/\n",
         "dockerfile.add-remote-url"),
        (mod.review_dockerfile, f"FROM a:1\nUSER app\nCOPY .env.{AWS_ID} /app/\n", "dockerfile.secret-file-copied"),
        (mod.review_dockerfile, f"FROM ci:{SECRET}@registry.example/app\nUSER app\n",
         "dockerfile.base-image-unpinned"),
        (mod.review_compose, f"services:\n  a:\n    image: ci:{SECRET}@registry.example/app\n",
         "compose.image-unpinned"),
        (mod.review_compose, f"services:\n  a:\n    image: a:1\n    volumes:\n      - /etc/{AWS_ID}:/x\n",
         "compose.sensitive-host-path"),
        (mod.review_kubernetes,
         "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n    - name: c\n"
         f"      image: 'registry.example/app?token={SECRET}'\n", "k8s.image-unpinned"),
        (mod.review_kubernetes,
         "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: []\n  volumes:\n"
         f"    - name: v\n      hostPath:\n        path: /var/log/{GH_TOKEN}\n", "k8s.hostpath-volume"),
    ]
    for reviewer, text, expected in cases:
        signals = reviewer(text)
        assert expected in _kinds(signals), text
        assert "redacted" in _one(signals, expected).evidence
        dumped = _dump(signals)
        assert all(raw not in dumped for raw in RAW_SECRETS), text
    model = mod.parse_dockerfile(
        f"FROM ci:{SECRET}@registry.example/app AS x\nFROM node:20.11.1-alpine@sha256:{digest}\n")
    assert SECRET not in json.dumps(model.to_dict())
    assert model.stages[0].image.endswith("@registry.example/app")
    assert model.stages[1].image == f"node:20.11.1-alpine@sha256:{digest}"      # a digest is not userinfo
    assert model.stages[1].pin == "digest"


def test_evidence_is_scrubbed_even_when_the_credential_budget_is_spent(monkeypatch):
    monkeypatch.setattr(mod, "MAX_PROBES", 0)
    commands = [
        f'curl -H "X-Api-Key: {SECRET}" http://x.example/i.sh | sh',
        f"curl http://x.example/{GH_TOKEN}/i.sh | sh",
        f"curl 'http://x.example/i.sh?access_token={SECRET}' | sh",
        f"curl -u admin:{SECRET} --password {SECRET_B} http://x.example/i.sh | sh",
    ]
    for command in commands:
        signals = mod.review_dockerfile(f"FROM a:1\nUSER app\nRUN {command}\n")
        assert "dockerfile.pipe-to-shell" in _kinds(signals) and "iac.review-truncated" in _kinds(signals)
        assert "dockerfile.plaintext-credential" not in _kinds(signals)
        dumped = _dump(signals)
        assert all(raw not in dumped for raw in RAW_SECRETS), command
    numeric = mod.review_dockerfile("FROM a:1\nUSER app\nRUN curl -u 1000:1000 http://x.example/i.sh | sh\n")
    assert "-u 1000:1000" in _one(numeric, "dockerfile.pipe-to-shell").evidence


def test_private_key_block_is_masked():
    begin = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
    end = "-----END " + "RSA PRIVATE" + " KEY-----"
    body = "MIIEow" + "IBAAKCAQEA" + "x7" * 40
    text = f'locals {{\n  key = <<EOT\n{begin}\n{body}\n{end}\nEOT\n}}\n'
    signals = mod.review_terraform(text)
    assert _kinds(signals) == ["terraform.plaintext-credential"]
    assert body not in _dump(signals)
    env = mod.review_env_file(f'TLS_KEY="{begin}\\n{body}\\n{end}"\n')
    assert _kinds(env) == ["env.plaintext-credential"] and body not in _dump(env)


def test_secret_in_names_and_locations_is_masked(yaml_mode):
    text = f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: {AWS_ID}\nspec:\n  hostPID: true\n"
    signals = mod.review_kubernetes(text)
    assert _kinds(signals) == ["k8s.host-namespace"]
    assert AWS_ID not in _dump(signals)
    compose = f"services:\n  {GH_TOKEN}:\n    image: x:1\n    privileged: true\n"
    signals = mod.review_compose(compose)
    assert _kinds(signals) == ["compose.privileged"]
    assert GH_TOKEN not in _dump(signals)


# ---------------------------------------------------------------------------
# Determinism and purity
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("kind", sorted(SAMPLES))
def test_output_is_deterministic(kind, yaml_mode):
    reviewer = REVIEWERS[kind]
    first = _dump(reviewer(SAMPLES[kind]))
    for other in sorted(SAMPLES):
        REVIEWERS[other](SAMPLES[other])          # no state may leak between calls
    assert _dump(reviewer(SAMPLES[kind])) == first


def test_results_are_independent_objects():
    first = mod.review_env_file(ENV_FILE)
    first.clear()
    second = mod.review_env_file(ENV_FILE)
    assert len(second) == 5
    with pytest.raises(Exception):
        second[0].kind = "changed"                # Signal is frozen
    assert mod.parse_dockerfile(DOCKERFILE).to_dict() == mod.parse_dockerfile(DOCKERFILE).to_dict()


def test_module_source_is_pure_and_finished():
    source = inspect.getsource(mod)
    assert "@@" not in source
    tree = ast.parse(source)
    allowed = {"__future__", "json", "math", "re", "collections.abc", "dataclasses", "typing",
               "urllib.parse", "raven.analyzers.base", "raven.scope", "yaml"}
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"eval", "exec", "open", "compile", "__import__", "input",
                                        "breakpoint", "globals"}
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen", "load", "unsafe_load", "full_load", "load_all"}
    assert imported <= allowed, imported - allowed
    assert isinstance(tree.body[0], ast.Expr) and ast.get_docstring(tree)
    assert isinstance(tree.body[1], ast.ImportFrom) and tree.body[1].module == "__future__"


def test_no_credential_shaped_literal_in_module_or_tests():
    for source in (inspect.getsource(mod), inspect.getsource(sys.modules[__name__])):
        for label, _hints, pattern in mod._TOKEN_SHAPES:
            assert pattern.search(source) is None, label


# ---------------------------------------------------------------------------
# Performance guard
# ---------------------------------------------------------------------------

def _fastest(function, argument, limit: float) -> float:
    start = time.perf_counter()
    function(argument)
    elapsed = time.perf_counter() - start
    if elapsed < limit:
        return elapsed
    start = time.perf_counter()                   # a slow run is measured a second time
    function(argument)
    return min(elapsed, time.perf_counter() - start)


def _fill(unit: str, size: int = 1_000_000) -> str:
    return (unit * (size // len(unit) + 1))[:size]


HOSTILE = [
    ("dockerfile", "FROM a\n" + _fill("RUN curl -k -u a:b --password=x http://h/i.sh | sh \\\n")),
    ("dockerfile", _fill("ENV A_PASSWORD=" + SECRET + " B_TOKEN=" + SECRET_B + "\n")),
    ("dockerfile", "FROM a\nRUN " + _fill(" \t") + "#"),
    ("compose", "services:\n" + "".join(
        f"  s{i}:\n    privileged: true\n    environment:\n      - A_PASSWORD={SECRET}{i}\n"
        for i in range(13_000))[:999_000]),
    ("compose", _fill("a: [" * 20 + "\n")),
    ("compose", _fill("k: &a [*a, *a, *a]\n")),
    ("kubernetes", _fill("---\napiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - image: x\n")),
    ("kubernetes", "a: '" + _fill(" ''\n")),
    ("terraform", _fill('resource "a" "b" {\n  password = "' + SECRET + '"\n  x = [[[[\n')),
    ("terraform", _fill("x = <<EOF\n")),
    ("terraform", _fill('a = "${' * 3 + '\\"')),
    ("env", _fill("export A_PASSWORD='" + SECRET + "' # c\n")),
    ("env", _fill("=" * 199 + " \t") + "\n"),
]


def test_one_megabyte_of_hostile_text_stays_fast():
    limit = 2.0
    for kind, text in HOSTILE:
        assert 990_000 <= len(text) <= mod.MAX_IAC_CHARS + 16
        elapsed = _fastest(REVIEWERS[kind], text, limit)
        assert elapsed < limit, (kind, text[:40], elapsed)
    assert _fastest(mod.parse_dockerfile, HOSTILE[0][1], limit) < limit
    assert _fastest(lambda text: mod.detect_iac_kind("", text), HOSTILE[4][1], limit) < limit
    for kind, text in HOSTILE[:2] + HOSTILE[-2:]:
        signals = REVIEWERS[kind](text)
        _check(signals)
        assert SECRET not in _dump(signals) and len(signals) <= mod.MAX_SIGNALS + 3


OIDC = "token.actions.githubusercontent.com:"
TRUST = {
    "object": 'resource "aws_iam_role" "ci" {\n assume_role_policy = jsonencode({Statement=[{Effect="Allow",Principal={Federated="x"},'
              'Action="sts:AssumeRoleWithWebIdentity",Condition={%(op)s={"%(key)s"="%(value)s"}}}]})\n}',
    "heredoc": 'resource "aws_iam_role" "ci" {\n assume_role_policy = <<EOF\n{"Statement": [{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity",\n'
               '  "Condition": {\n "%(op)s": {\n   "%(key)s": "%(value)s"\n }}}]}\nEOF\n}',
    "document": 'data "aws_iam_policy_document" "ci" {\n statement {\n  actions = ["sts:AssumeRoleWithWebIdentity"]\n  condition {\n'
                '   test = "%(op)s"\n   variable = "%(key)s"\n   values = ["%(value)s"]\n  }\n }\n}',
}


@pytest.mark.parametrize("form", sorted(TRUST))
def test_github_trust_condition_is_no_credential_and_its_subject_is_read(form):
    def review(value, key=OIDC + "sub", op="StringLike"):
        return mod.review_terraform(TRUST[form] % {"op": op, "key": key, "value": value})

    for value in ("repo:acme/app:ref:refs/heads/main", "repo:acme/*", "repo:acme/app-prod-deployment:environment:production-eu-1"):
        assert review(value) == [], value
    assert review("repo:acme/app:ref:refs/heads/main", op="StringEquals") == []
    for value, key in (("repo:acme*", OIDC + "sub"), ("*", OIDC + "sub"), ("sts.amazonaws.com", OIDC + "aud")):
        signal = _one(review(value, key), "terraform.oidc-subject-too-wide")
        assert signal.severity == "medium" and _kinds(review(value, key)) == ["terraform.oidc-subject-too-wide"]
    assert review("acme", OIDC + "repository_owner", "StringEquals") == []


def test_a_real_token_inside_a_condition_is_still_found():
    token = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    for form in ("object", "heredoc"):
        found = mod.review_terraform(TRUST[form] % {"op": "StringEquals", "key": "aws:UserAgent", "value": token})
        assert "terraform.plaintext-credential" in _kinds(found) and token not in str([s.to_dict() for s in found])
    outside = mod.review_terraform('resource "x" "y" {\n tags = { "db:password" = "Vq7rTz2LmK9wXe4" }\n}')
    assert "terraform.plaintext-credential" in _kinds(outside)
