"""Keep-alive for ordinary requests: idle connections of one sender, used again when that changes nothing but time.

The sender still checks scope, resolves the name and vets every address for each request; a connection is only
taken when it leads to one of the addresses just vetted. What could mix two answers or two accounts rules reuse out:

* the key holds the request's credential headers, because some logins (NTLM, Negotiate) belong to the connection:
  an anonymous request never travels on a connection that carried a session,
* a connection goes back only after an HTTP/1.1 answer that was read to its declared end with nothing behind it,
  never after HEAD, 204 or 304 (a server that sends a body there would answer the next request with it),
* only reads (GET, HEAD, OPTIONS) travel on a used connection. When the server closed it in the meantime the sender says
  so (``stale``), and the client admits and counts the second try like any request.
"""
from __future__ import annotations

import select
import threading
import time
from typing import Any, Iterable, Optional

MAX_IDLE = 8            # connections kept per key
MAX_AGE = 4.0           # seconds unused: common servers close at 5
RESENDABLE = frozenset({"GET", "HEAD", "OPTIONS"})


class Idle:
    """Idle ``http.client`` connections. Thread-safe."""

    def __init__(self, clock=time.monotonic):
        self._kept: dict = {}                   # key -> [(connection, since)]
        self._lock, self._clock = threading.Lock(), clock

    def take(self, key, ips: Iterable[str]) -> Optional[Any]:
        """A live connection for ``key`` to one of ``ips``, or None."""
        ips = set(ips)
        while True:
            with self._lock:
                rows = self._kept.get(key)
                if not rows:
                    return None
                conn, since = rows.pop()
            try:
                # Readable while nothing was asked: closed by the server, or bytes that belong to no request.
                fit = self._clock() - since <= MAX_AGE and conn.sock.getpeername()[0] in ips \
                    and not select.select([conn.sock], [], [], 0)[0]
            except (OSError, ValueError, AttributeError):
                fit = False
            if fit:
                return conn
            conn.close()

    def give(self, key, conn) -> None:
        now, old = self._clock(), []
        with self._lock:
            for other in list(self._kept):      # keys that are not asked for again must not keep their sockets
                rows = self._kept[other]
                old += [c for c, since in rows if now - since > MAX_AGE]
                rows[:] = [(c, since) for c, since in rows if now - since <= MAX_AGE]
                if not rows and other != key:
                    del self._kept[other]
            rows = self._kept.setdefault(key, [])
            if len(rows) < MAX_IDLE:
                rows.append((conn, now))
            else:
                old.append(conn)
        for c in old:
            c.close()

    def close(self) -> None:
        with self._lock:
            kept, self._kept = self._kept, {}
        for rows in kept.values():
            for conn, _ in rows:
                conn.close()


def reusable(method: str, resp) -> bool:
    """``resp`` (a ``TimedResponse`` that was read) left its connection clean."""
    return method != "HEAD" and resp.version == 11 and not resp.will_close and resp.status >= 200 \
        and resp.status not in (204, 304) and resp.isclosed() and not resp.stray
