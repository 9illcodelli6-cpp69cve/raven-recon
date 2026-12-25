"""Near-duplicate clustering for a batch of candidate findings.

Purpose
    Before the researcher submits a batch of findings they captured against an
    authorised, in-scope target, this module groups the ones that are **likely
    the same issue** so they can be merged or de-conflicted by hand. The
    researcher supplies a list of candidate findings, each with fields such as a
    title, a weakness / taxonomy label, an endpoint or URL, a parameter and a
    short evidence summary. Findings that share a weakness class and the same
    endpoint / parameter family are grouped into a cluster with a suggested
    canonical title and the member indices; everything else is reported as a
    singleton.

    ``dedupe_findings`` builds the result; ``dedupe_signals`` turns it into
    bounded review signals about what the review surfaced.

Golden rule
    Signals are review priorities for a human, never verdicts. A cluster is a
    **likely** duplicate to confirm by hand -- the module never states that two
    findings ARE the same issue, and never says a finding is real.

Limits (read before relying on a result)
    * Pure text/data transform. Nothing is sent, fetched, run, compiled or
      stored, and no clock or environment is read.
    * Similarity is offline string comparison only: ``difflib.SequenceMatcher``
      ratios over normalised text, plus a token overlap and an endpoint-path
      family template. There is no ML and no network. It compares only the
      candidates the researcher supplies -- it cannot see anyone else's reports.
    * Grouping favours precision over recall: two findings are grouped only when
      their weakness labels are similar AND they share an endpoint / parameter
      family (or near-identical titles when no locus is given). Misses and
      over-groups are both possible, so every cluster is "confirm by hand".
    * Credentials are redacted with the pattern-based helper of
      ``raven.reportkit.templates`` and text is clipped before it is echoed;
      redaction is best effort, so read the output before sharing it. The
      userinfo and query of a URL are dropped when the endpoint family is built.
    * Input is treated as hostile and bounded: the number of findings and the
      characters per field are capped; anything past a cap is dropped and
      recorded with a ``finding_dedupe.input-truncated`` signal.
    * Junk input never raises: a finding that cannot be read becomes an empty
      record, and a non-list input is wrapped as a single candidate.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, bound, clip, sort_signals
from raven.reportkit.templates import redact_evidence

__all__ = [
    "SOURCE",
    "KINDS",
    "MAX_FINDINGS",
    "MAX_TITLE_CHARS",
    "MAX_LABEL_CHARS",
    "MAX_ENDPOINT_CHARS",
    "MAX_PARAM_CHARS",
    "MAX_EVIDENCE_CHARS",
    "MAX_OUTPUT_CHARS",
    "WEAKNESS_SIM",
    "ENDPOINT_SIM",
    "TITLE_STRONG",
    "FindingRecord",
    "Cluster",
    "DedupeResult",
    "dedupe_findings",
    "dedupe_signals",
]

SOURCE = "finding_dedupe"

# Every <id>.* kind this module can emit, for operation wiring.
KINDS = (
    "finding_dedupe.reviewed",
    "finding_dedupe.likely-duplicate-cluster",
    "finding_dedupe.input-truncated",
)

# --------------------------------------------------------------------------- caps
MAX_FINDINGS = 300
MAX_TITLE_CHARS = 300
MAX_LABEL_CHARS = 200
MAX_ENDPOINT_CHARS = 400
MAX_PARAM_CHARS = 200
MAX_EVIDENCE_CHARS = 2_000
MAX_OUTPUT_CHARS = 400_000
MAX_NOTES = 50
MAX_SIGNALS = 20
_MAX_SCAN_ITEMS = MAX_FINDINGS + 1
_MAX_MEMBERS_SHOWN = 40          # member rows printed per cluster in the markdown

# --------------------------------------------------------------------------- thresholds
# A pair is grouped only when the weakness is similar AND a shared locus is found.
WEAKNESS_SIM = 0.62              # min weakness-label similarity (0.0-1.0)
ENDPOINT_SIM = 0.72              # min endpoint-family similarity when both given
TITLE_STRONG = 0.90             # title similarity that stands in for a missing locus

# --------------------------------------------------------------------------- patterns
_UNSAFE_CHARS_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]"
)
_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]<>|~&])")
_NON_WORD_RE = re.compile(r"[^a-z0-9]+")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_ITEM_SPLIT_RE = re.compile(r"[\r\n]+")

# A path segment that looks like an identifier, so it is templated to "{id}".
_ID_SEG_RE = re.compile(
    r"^(?:"
    r"\d+"                                                   # pure numeric
    r"|[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}"   # uuid
    r"|[0-9a-f]{12,}"                                        # long hex
    r"|[A-Za-z0-9][A-Za-z0-9_\-]{15,}"                       # long opaque token
    r")$",
    re.IGNORECASE,
)

# Banned wording: this is advice, never a verdict.
_BANNED = ("vulnerable", "exploitable")

_STATIC_NOTES = (
    "Advice only; this tool sends, runs and stores nothing.",
    'A cluster is a "likely duplicate" to confirm by hand -- it is never a statement that two '
    "findings are the same issue.",
    "Similarity is offline string comparison over the supplied candidates only; it cannot see "
    "reports by anyone else.",
    "Quoted text is redacted (best effort) and clipped; read it before sharing.",
)


# --------------------------------------------------------------------------- text helpers

def _clean(text: str) -> str:
    return _UNSAFE_CHARS_RE.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))


def _md_escape(text: str) -> str:
    return _MD_SPECIAL_RE.sub(r"\\\1", text)


def _line(value: Any, limit: int) -> tuple:
    """Bounded, redacted, single-line text for ``value``; returns ``(text, over)``."""
    try:
        raw = bound(value, max(limit * 4, 1_024))
    except Exception:
        return "", False
    try:
        over = len(str(value)) > limit
    except Exception:
        over = False
    redacted = redact_evidence(_clean(raw))[0]
    return clip(redacted, limit), over


def _norm(text: str, limit: int = MAX_EVIDENCE_CHARS) -> str:
    """Lower-case text with every run of non-alphanumeric characters as one space."""
    return _NON_WORD_RE.sub(" ", str(text)[:limit].lower()).strip()


def _tokens(text: str) -> frozenset:
    return frozenset(_TOKEN_RE.findall(str(text)[:MAX_EVIDENCE_CHARS].lower())[:400])


def _ratio(left: str, right: str) -> float:
    """``difflib`` similarity in 0.0-1.0 for two normalised strings (never raises)."""
    if not left and not right:
        return 0.0
    if left == right:
        return 1.0
    try:
        return SequenceMatcher(None, left, right).ratio()
    except Exception:
        return 0.0


def _jaccard(left: str, right: str) -> float:
    a, b = _tokens(left), _tokens(right)
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _weakness_sim(left: str, right: str) -> float:
    """Weakness-label similarity: the higher of edit-ratio and token overlap."""
    return round(max(_ratio(left, right), _jaccard(left, right)), 3)


# --------------------------------------------------------------------------- endpoint family

def _endpoint_family(raw: str) -> str:
    """A normalised ``host/path`` template with id-like segments as ``{id}``.

    The scheme, userinfo and query are dropped (so a token in the URL is not
    carried into the output), and numeric / uuid / long-opaque path segments are
    replaced by ``{id}`` so the same resource with different ids collapses.
    """
    text = _clean(str(raw)).strip()[:MAX_ENDPOINT_CHARS]
    if not text:
        return ""
    host = ""
    path = text
    try:
        parts = urlsplit(text if "//" in text else "//" + text if _looks_hostish(text) else text)
        if parts.hostname:
            host = parts.hostname.lower()
        if parts.path:
            path = parts.path
        elif parts.hostname:
            path = ""
    except Exception:
        host, path = "", text
    segments = []
    for seg in path.split("/"):
        seg = seg.strip().lower()
        if not seg:
            continue
        segments.append("{id}" if _ID_SEG_RE.match(seg) else seg)
    family = host
    if segments:
        family = (host + "/" + "/".join(segments)) if host else "/" + "/".join(segments)
    return family[:MAX_ENDPOINT_CHARS]


def _looks_hostish(text: str) -> bool:
    head = text.split("/", 1)[0]
    return "." in head and " " not in head and not text.startswith("/")


# --------------------------------------------------------------------------- input

@dataclass(frozen=True)
class FindingRecord:
    """One candidate finding the researcher supplies for the dedupe review.

    Every field is optional and free text. ``weakness`` is the weakness class or
    taxonomy label (e.g. a CWE name). ``endpoint`` is the endpoint or URL, and
    ``parameter`` the affected parameter; together they form the locus used for
    grouping. ``evidence`` is a short evidence summary, accepted and redacted but
    not used to decide grouping.
    """

    title: Any = ""
    weakness: Any = ""
    endpoint: Any = ""
    parameter: Any = ""
    evidence: Any = ""

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "weakness": self.weakness,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "evidence": self.evidence,
        }


_FIELD_ALIASES = {
    "title": "title", "name": "title", "summary": "title",
    "weakness": "weakness", "taxonomy": "weakness", "label": "weakness",
    "cwe": "weakness", "class": "weakness", "category": "weakness", "type": "weakness",
    "endpoint": "endpoint", "url": "endpoint", "uri": "endpoint", "path": "endpoint",
    "location": "endpoint", "asset": "endpoint",
    "parameter": "parameter", "param": "parameter", "field": "parameter",
    "evidence": "evidence", "evidence_summary": "evidence", "note": "evidence",
    "notes": "evidence", "detail": "evidence",
}


def _read(item: Any) -> dict:
    """Raw fields of one finding, tolerating a record, mapping, string or junk."""
    if isinstance(item, FindingRecord):
        return item.to_dict()
    if isinstance(item, Mapping):
        out: dict = {}
        for key, value in item.items():
            if not isinstance(key, str):
                continue
            canon = _FIELD_ALIASES.get(key.strip().lower())
            if canon and canon not in out:
                out[canon] = value
        return out
    if isinstance(item, str):
        return {"title": item}
    return {}


def _as_list(findings: Any) -> tuple:
    """A bounded list of raw findings; returns ``(items, dropped)``.

    Accepts a list/tuple/set of findings, a single finding (record, mapping or
    string), or junk (wrapped as one empty candidate).
    """
    if isinstance(findings, (FindingRecord, Mapping, str, bytes, bytearray)):
        raw = [findings]
    elif isinstance(findings, (set, frozenset)):
        raw = sorted(findings, key=repr)
    elif isinstance(findings, (list, tuple)):
        raw = list(findings)
    elif findings is None:
        raw = []
    else:
        raw = [findings]
    raw = raw[:_MAX_SCAN_ITEMS]
    dropped = max(0, len(raw) - MAX_FINDINGS)
    return tuple(raw[:MAX_FINDINGS]), dropped


# --------------------------------------------------------------------------- internal view

@dataclass(frozen=True)
class _View:
    idx: int
    title_echo: str
    title_norm: str
    weakness_echo: str
    weakness_norm: str
    endpoint_echo: str          # normalised family, redacted for display
    endpoint_family: str        # normalised family, for comparison
    param_echo: str
    param_norm: str
    truncated: bool


def _view(idx: int, data: dict) -> _View:
    title_echo, t_over = _line(data.get("title", ""), MAX_TITLE_CHARS)
    weak_echo, w_over = _line(data.get("weakness", ""), MAX_LABEL_CHARS)
    param_echo, p_over = _line(data.get("parameter", ""), MAX_PARAM_CHARS)
    _ev_echo, e_over = _line(data.get("evidence", ""), MAX_EVIDENCE_CHARS)

    endpoint_raw = ""
    try:
        endpoint_raw = bound(data.get("endpoint", ""), MAX_ENDPOINT_CHARS * 2)
    except Exception:
        endpoint_raw = ""
    ep_over = False
    try:
        ep_over = len(str(data.get("endpoint", ""))) > MAX_ENDPOINT_CHARS
    except Exception:
        ep_over = False
    family = _endpoint_family(endpoint_raw)

    return _View(
        idx=idx,
        title_echo=_md_escape(title_echo),
        title_norm=_norm(title_echo),
        weakness_echo=_md_escape(weak_echo),
        weakness_norm=_norm(weak_echo),
        endpoint_echo=_md_escape(clip(redact_evidence(family)[0], MAX_ENDPOINT_CHARS)),
        endpoint_family=family,
        param_echo=_md_escape(param_echo),
        param_norm=_norm(param_echo),
        truncated=any((t_over, w_over, p_over, e_over, ep_over)),
    )


def _locus_match(a: _View, b: _View) -> tuple:
    """Whether two findings share an endpoint / parameter family; ``(ok, score)``."""
    ea, eb = a.endpoint_family, b.endpoint_family
    e_sim = _ratio(ea, eb) if (ea and eb) else 0.0
    p_ok = bool(a.param_norm) and a.param_norm == b.param_norm
    t_sim = _ratio(a.title_norm, b.title_norm)
    no_locus = not (ea or eb or a.param_norm or b.param_norm)
    ok = (
        (bool(ea) and bool(eb) and e_sim >= ENDPOINT_SIM)
        or p_ok
        or (no_locus and t_sim >= TITLE_STRONG)
    )
    score = max(e_sim, 1.0 if p_ok else 0.0, t_sim if no_locus else 0.0)
    return ok, round(score, 3)


def _pair(a: _View, b: _View) -> tuple:
    """Whether two findings are likely the same issue; ``(likely, score)``."""
    w_sim = _weakness_sim(a.weakness_norm, b.weakness_norm)
    loc_ok, loc_sim = _locus_match(a, b)
    t_sim = _ratio(a.title_norm, b.title_norm)
    likely = (w_sim >= WEAKNESS_SIM) and loc_ok
    score = round((w_sim + loc_sim + t_sim) / 3.0, 3)
    return likely, score


# --------------------------------------------------------------------------- union-find

def _components(views: tuple, edges: dict) -> list:
    """Connected components (order-independent) as sorted lists of indices."""
    parent = {v.idx: v.idx for v in views}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for (i, j) in edges:
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[min(ri, rj)] = max(ri, rj)  # deterministic merge target
            parent[max(ri, rj)] = min(ri, rj)

    groups: dict = {}
    for v in views:
        groups.setdefault(find(v.idx), []).append(v.idx)
    out = [sorted(members) for members in groups.values()]
    out.sort(key=lambda members: members[0])
    return out


# --------------------------------------------------------------------------- result types

@dataclass(frozen=True)
class Cluster:
    """One group of candidates that are likely the same issue (confirm by hand)."""

    canonical_title: str
    members: tuple = ()                 # original indices, ascending
    weakness: str = ""
    endpoint_family: str = ""
    parameter: str = ""
    similarity: float = 0.0             # mean pairwise similarity of the direct pairs

    def to_dict(self) -> dict:
        return {
            "canonical_title": self.canonical_title,
            "members": list(self.members),
            "weakness": self.weakness,
            "endpoint_family": self.endpoint_family,
            "parameter": self.parameter,
            "similarity": self.similarity,
            "confirm_by_hand": True,
        }


@dataclass(frozen=True)
class DedupeResult:
    """The dedupe review for one batch, as structured data and as Markdown.

    ``str(result)`` is the Markdown. ``clusters`` groups the likely duplicates;
    ``singletons`` are the original indices with no likely match. Nothing here is
    a verdict: each cluster is a lead to confirm by hand.
    """

    total: int = 0
    distinct: int = 0
    summary: str = ""
    clusters: tuple = ()
    singletons: tuple = ()
    notes: tuple = ()
    truncated: bool = False
    measured: dict = field(default_factory=dict)
    markdown: str = ""

    def __str__(self) -> str:
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "distinct": self.distinct,
            "summary": self.summary,
            "clusters": [c.to_dict() for c in self.clusters],
            "singletons": list(self.singletons),
            "notes": list(self.notes),
            "truncated": self.truncated,
            "measured": dict(self.measured),
            "markdown": self.markdown,
        }


def _summary(total: int, distinct: int) -> str:
    c = "candidate" if total == 1 else "candidates"
    i = "issue" if distinct == 1 else "issues"
    return f"{total} {c} \u2192 {distinct} likely-distinct {i}"


def _canonical_title(members: list, by_idx: dict) -> str:
    """The most descriptive member title, else a label derived from the locus."""
    best = ""
    best_key = (-1, 1 << 30)
    for idx in members:
        v = by_idx[idx]
        if not v.title_echo:
            continue
        key = (len(_tokens(v.title_norm)), -idx)
        if key > best_key:
            best_key = key
            best = v.title_echo
    if best:
        return best
    for idx in members:
        v = by_idx[idx]
        if v.endpoint_echo or v.weakness_echo:
            locus = v.endpoint_echo or v.weakness_echo
            return _md_escape("Review group on ") + locus
    return "Review group (no title or locus given)"


def _representative(members: list, by_idx: dict, attr: str) -> str:
    for idx in members:
        value = getattr(by_idx[idx], attr)
        if value:
            return value
    return ""


def _markdown(result: dict) -> str:
    lines = [
        "# Candidate finding dedupe review",
        '> advice only -- nothing was submitted; a cluster is a "likely duplicate" to confirm by hand',
        "",
        f"Summary: {result['summary']}",
        "",
        "## Likely-duplicate clusters",
        "",
    ]
    if result["clusters"]:
        for number, cluster in enumerate(result["clusters"], start=1):
            members = cluster["members"]
            lines.append(f"### {number}. {cluster['canonical_title'] or '(no title given)'}")
            lines.append(
                f"Likely the same issue (confirm by hand); mean similarity ~{cluster['similarity']}."
            )
            lines.append(f"- Weakness: {cluster['weakness'] or '(not given)'}")
            lines.append(f"- Endpoint/parameter family: "
                         f"{cluster['endpoint_family'] or cluster['parameter'] or '(not given)'}")
            shown = members[:_MAX_MEMBERS_SHOWN]
            lines.append("- Members (original indices): "
                         + ", ".join(f"#{idx}" for idx in shown)
                         + (f" (+{len(members) - len(shown)} more)" if len(members) > len(shown) else ""))
            for idx in shown:
                lines.append(f"    - #{idx}: {result['_title_by_idx'].get(idx) or '(no title)'}")
            lines.append("")
    else:
        lines.append("No likely duplicates were found among the candidates.")
        lines.append("")

    lines += ["## Singletons (no likely match)", ""]
    if result["singletons"]:
        for idx in result["singletons"]:
            lines.append(f"- #{idx}: {result['_title_by_idx'].get(idx) or '(no title)'}")
    else:
        lines.append("- (none)")
    lines += ["", "## Notes", ""]
    lines += [f"- {note}" for note in result["notes"]]
    lines.append("")
    return "\n".join(lines)


def _unique(items: list) -> tuple:
    seen: dict = {}
    for item in items:
        seen.setdefault(item, None)
    return tuple(list(seen)[:MAX_NOTES])


# --------------------------------------------------------------------------- public API

def dedupe_findings(findings: Any) -> DedupeResult:
    """Cluster a batch of candidate findings to spot near-duplicates.

    ``findings`` is a list of findings, each a :class:`FindingRecord`, a mapping
    with its field names (common aliases such as ``url`` or ``cwe`` are
    accepted), or a bare string (taken as the title). A single finding, or junk,
    is accepted too. This never raises.

    Returns a :class:`DedupeResult`: likely-duplicate ``clusters`` (each with a
    suggested canonical title and the member indices), ``singletons``, and a
    neutral ``summary``. A cluster is advice to confirm by hand, never a verdict
    that two findings are the same issue.
    """
    raw_items, count_dropped = _as_list(findings)
    views = tuple(_view(i, _read(item)) for i, item in enumerate(raw_items))
    by_idx = {v.idx: v for v in views}
    title_by_idx = {v.idx: v.title_echo for v in views}

    # Pairwise comparison (bounded by MAX_FINDINGS). Record edges and scores.
    edges: dict = {}
    for i in range(len(views)):
        for j in range(i + 1, len(views)):
            likely, score = _pair(views[i], views[j])
            if likely:
                edges[(views[i].idx, views[j].idx)] = score

    components = _components(views, edges)

    clusters = []
    singletons = []
    for members in components:
        if len(members) < 2:
            singletons.append(members[0])
            continue
        scores = [edges[(a, b)] for a in members for b in members
                  if a < b and (a, b) in edges]
        similarity = round(sum(scores) / len(scores), 3) if scores else 0.0
        clusters.append(Cluster(
            canonical_title=_canonical_title(members, by_idx),
            members=tuple(members),
            weakness=_representative(members, by_idx, "weakness_echo"),
            endpoint_family=_representative(members, by_idx, "endpoint_echo"),
            parameter=_representative(members, by_idx, "param_echo"),
            similarity=similarity,
        ))
    singletons.sort()

    total = len(views)
    distinct = len(clusters) + len(singletons)
    summary = _summary(total, distinct)

    truncated = bool(count_dropped) or any(v.truncated for v in views)

    notes = []
    if count_dropped:
        notes.append(f"More than {MAX_FINDINGS} candidates were given; the rest were dropped.")
    if any(v.truncated for v in views):
        notes.append("Some field text was longer than its cap and was clipped for display.")
    if total == 0:
        notes.append("No candidates were supplied.")
    notes.extend(_STATIC_NOTES)
    notes = _unique(notes)

    result_data = {
        "summary": summary,
        "clusters": [c.to_dict() for c in clusters],
        "singletons": singletons,
        "notes": list(notes),
        "_title_by_idx": title_by_idx,
    }
    markdown = _markdown(result_data)
    if len(markdown) > MAX_OUTPUT_CHARS:
        truncated = True
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"

    measured = {
        "total": total,
        "clusters": len(clusters),
        "singletons": len(singletons),
        "distinct": distinct,
        "largest_cluster": max((len(c.members) for c in clusters), default=0),
        "characters": len(markdown),
    }

    return DedupeResult(
        total=total,
        distinct=distinct,
        summary=summary,
        clusters=tuple(clusters),
        singletons=tuple(singletons),
        notes=notes,
        truncated=truncated,
        measured=measured,
        markdown=markdown,
    )


def dedupe_signals(result: Any) -> list:
    """Bounded, sorted review signals about the dedupe review.

    These describe the review (how many candidates, how many likely-duplicate
    clusters, whether input was capped), never the target, and say nothing about
    whether any finding is real. Accepts a :class:`DedupeResult` or its
    ``to_dict()`` form; raises :class:`ValueError` for any other type.
    """
    if isinstance(result, DedupeResult):
        data = result.to_dict()
    elif isinstance(result, Mapping):
        data = result
    else:
        raise ValueError("result must be a DedupeResult or its dict form")

    measured = data.get("measured") if isinstance(data.get("measured"), Mapping) else {}
    clusters = data.get("clusters") if isinstance(data.get("clusters"), (list, tuple)) else []
    total = data.get("total")
    if not isinstance(total, int):
        total = measured.get("total") if isinstance(measured.get("total"), int) else len(clusters)

    signals = [
        Signal(
            analyzer=SOURCE,
            kind="finding_dedupe.reviewed",
            title="Candidate findings reviewed for near-duplicates",
            severity="info",
            confidence=0.3,
            evidence=clip(str(data.get("summary") or ""), 160),
            location="candidates",
            detail={
                "note": "Advice only; confirm any cluster by hand before merging.",
                "total": total,
                "clusters": len(clusters),
                "distinct": data.get("distinct"),
            },
        )
    ]

    if clusters:
        sizes = []
        for cluster in clusters:
            members = cluster.get("members") if isinstance(cluster, Mapping) else None
            sizes.append(len(members) if isinstance(members, (list, tuple)) else 0)
        signals.append(Signal(
            analyzer=SOURCE,
            kind="finding_dedupe.likely-duplicate-cluster",
            title="Candidates fall into likely-duplicate clusters to confirm by hand",
            severity="low",
            confidence=0.5,
            evidence=clip(f"{len(clusters)} cluster(s), sizes {sizes[:20]}", 160),
            location="candidates",
            detail={"clusters": len(clusters), "cluster_sizes": sizes[:50]},
        ))

    if data.get("truncated") is True:
        signals.append(Signal(
            analyzer=SOURCE,
            kind="finding_dedupe.input-truncated",
            title="Input was capped; part of what was supplied is not shown in the review",
            severity="info",
            confidence=1.0,
            location="inputs",
        ))

    return sort_signals(signals)[:MAX_SIGNALS]
