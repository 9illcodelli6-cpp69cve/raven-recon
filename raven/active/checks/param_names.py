"""Cross-site scripting in the *name* of a parameter: error pages and filter lists like to repeat names.

One request per page with a harmless random name; only a page that shows it is looked at further, with the
probes and the proof of ``xss.reflected``.
"""
from __future__ import annotations

from ..model import CheckInfo, name_points
from ..registry import register
from .xss import _FIX, _REFS, _Reflection


@register
class ParameterName(_Reflection):
    info = CheckInfo(
        id="xss.param_name", title="Cross-site scripting through a parameter name", scope="request", severity="high",
        cwe="CWE-79", tags=("injection", "xss", "client"), model="Dalfox, Burp Scanner", remediation=_FIX, references=_REFS)

    def run_request(self, ctx, req, baseline):
        for point in name_points(req):
            yield from self.probe(ctx, point)
