"""RAVEN active testing engine: scope-bound, budgeted, verification-first.

The offline toolkit (``raven.analyzers`` ...) reads data you already hold. This package
is the other half: it *sends* bounded, benign probes to a target that is inside the
engagement scope and reports only behaviour it could reproduce.

Rules every module in this package follows
------------------------------------------
* **One way out.** Nothing here opens a socket to a target by itself. Every HTTP request
  goes through :class:`raven.active.http.Client`, which wraps one of RAVEN's two scoped,
  address-pinned, redirect-free senders. Out-of-scope URLs are refused, never retried.
  (DNS and out-of-band polling live in their own small modules and say so.)
* **Bounded.** Request budget, per-host rate and the stop event are enforced in the
  client, not left to the checks.
* **Benign probes.** Markers, arithmetic, short sleeps and harmless file names. No check
  reads real user data, changes state, or degrades a service. Checks that could change
  data declare ``risk="state_changing"`` and run only when the operator opts in.
* **Proof before noise.** A check reports only after a control request and a repeat agree
  (``Finding.confidence`` says how far that went). A finding is still a candidate until
  the operator confirms it.
"""
from .http import Client, Req, Resp, StopScan
from .model import Check, CheckInfo, Finding, InsertionPoint

__all__ = ["Client", "Req", "Resp", "StopScan", "Check", "CheckInfo", "Finding", "InsertionPoint"]
