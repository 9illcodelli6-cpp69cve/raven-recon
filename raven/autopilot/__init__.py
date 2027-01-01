"""The hunt run: RAVEN's recon tools, skills, live checks, proof replay and chain suggestions in one loop.

Two modes, one engine:

* **Manual** (default): every step waits for the operator's yes.
* **Auto**: the operator gives the scope and the program's rules once; RAVEN then works alone, and only
  inside what :mod:`raven.autopilot.guard` permits. Anything else is held for the operator, never done.

``rules``    what the operator and the program allow (data, no I/O)
``guard``    enforces the rules on every request and every step; audit log
``surface``  turns what recon saw into facts that select skills
``hunt``     the loop
``cli``      ``raven-active auto``
``app``      the same inside the running app (toggle, job, approvals)
"""
