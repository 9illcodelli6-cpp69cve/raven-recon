"""One server per workspace and per scope: two would each have their own pace and budget and double the load on a target."""
from __future__ import annotations

import errno
import os
from pathlib import Path

if os.name == "nt":
    import msvcrt
else:
    import fcntl


class Lock:
    """Held until ``release`` or the end of the process, however that comes. Raises ``ValueError`` when taken."""

    def __init__(self, path: Path, what: str):
        fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        self._file = os.fdopen(fd, "r+b", buffering=0)
        try:
            if os.name == "nt":
                self._file.seek(1000)                   # past the text, which the other process wants to read
                msvcrt.locking(self._file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(self._file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self._file.seek(0)
            owner = self._file.read(20).decode("ascii", "replace").strip()
            self._file.close()
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise
            raise ValueError(f"another RAVEN server (process {owner if owner.isdigit() else 'unknown'}) already uses {what}: "
                             "its rate and budget would count twice. Stop that one first") from None
        self._file.seek(0)
        self._file.truncate()
        self._file.write(str(os.getpid()).encode())

    def release(self) -> None:
        self._file.close()
