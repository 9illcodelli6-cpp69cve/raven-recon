"""Where RAVEN keeps the Anthropic API key (H04).

New keys are NEVER written to disk next to the key that decrypts them. Saving goes to:

1. the operating system's secret store (macOS Keychain, Windows Credential Manager,
   Secret Service on Linux) through the optional ``keyring`` package, but only when a
   real, non-plaintext backend is present AND a write can be read back; otherwise
2. process memory only, for this run. The UI is told explicitly that the key will
   not survive a restart (``storage: "memory"``).

Legacy layout (read-only, kept as it is, never migrated or deleted automatically):
    claude/secret.key   random Fernet key            0600
    claude/api_key.enc  the encrypted API key        0600
Older versions wrote these; a key already stored there is still read. The explicit
"Remove key" action removes ``api_key.enc`` as before. See docs/LOCAL_TRUST.md for the
optional, reversible move to the OS secret store.

The key is never returned by any API route (only a short hint such as
``sk-ant-…3f9a``), never logged, and is scrubbed from child-process environments.
Error messages from the secret store are reduced to their type name so a backend that
echoes its input cannot leak the key.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Optional

_KEY_RE = re.compile(r"^sk-ant-[A-Za-z0-9_\-]{20,300}$")


class KeyStoreError(ValueError):
    pass


def validate_key(key: str) -> str:
    key = (key or "").strip()
    if not _KEY_RE.match(key):
        raise KeyStoreError("That does not look like an Anthropic API key (it starts with 'sk-ant-').")
    if key.startswith("sk-ant-admin"):
        raise KeyStoreError("That is an Admin API key — RAVEN needs a regular API key.")
    return key


def hint(key: Optional[str]) -> Optional[str]:
    if not key:
        return None
    return f"{key[:7]}…{key[-4:]}"


KEYRING_SERVICE = "raven-recon"
KEYRING_USER = "anthropic-api-key"
_UNSAFE_BACKEND_MARKERS = ("fail", "null", "plaintext", "keyrings.alt")
_AUTO = object()
# Set to "1" to never touch the OS secret store (the test suite does this so it can
# never read or write the developer's real keychain).
NO_OS_STORE_ENV = "RAVEN_KEYSTORE_NO_OS_STORE"


def _backend_name(backend) -> str:
    return f"{type(backend).__module__}.{type(backend).__name__}"


def _backend_usable(backend) -> bool:
    name = _backend_name(backend).lower()
    if "chainer" in name:   # keyring's ChainerBackend: usable only via a real member
        members = list(getattr(backend, "backends", None) or [])
        return any(_backend_usable(b) for b in members)
    if any(m in name for m in _UNSAFE_BACKEND_MARKERS):
        return False
    try:
        return float(getattr(backend, "priority", 1)) > 0
    except Exception:
        return True


def _load_keyring_module():
    if os.environ.get(NO_OS_STORE_ENV) == "1":
        return None
    try:
        import keyring  # optional dependency
        return keyring
    except Exception:
        return None


class KeyStore:
    def __init__(self, data_root: Path, keyring_module=_AUTO):
        self.dir = Path(data_root) / "claude"
        self.secret = self.dir / "secret.key"   # legacy, read-only
        self.blob = self.dir / "api_key.enc"    # legacy, read-only (Remove deletes it)
        self._keyring_arg = keyring_module
        self._memory: Optional[str] = None
        self._previous_os_value: Optional[str] = None
        self.last_save: dict = {}

    # ── internals ──────────────────────────────────────────────────────────────
    def _ensure_dir(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.dir, 0o700)

    @staticmethod
    def _write_private(path: Path, data: bytes) -> None:
        """Create/replace a 0600 file without following a symlink planted at ``path``."""
        tmp = path.with_name(path.name + ".tmp")
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp, flags, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)

    @staticmethod
    def _read_private(path: Path) -> bytes:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise KeyStoreError(f"{path.name} is not a regular file")
            with os.fdopen(fd, "rb") as fh:
                fd = None
                return fh.read(1 << 16)
        finally:
            if fd is not None:
                os.close(fd)

    def _fernet(self):
        """Legacy reader only: never creates ``secret.key``."""
        from cryptography.fernet import Fernet
        if not self.secret.exists():
            return None
        return Fernet(self._read_private(self.secret).strip())

    # ── OS secret store ────────────────────────────────────────────────────────
    def _keyring(self):
        mod = _load_keyring_module() if self._keyring_arg is _AUTO else self._keyring_arg
        return mod

    def secure_store_status(self) -> dict:
        """Is a trustworthy OS secret store usable? Never raises, never reveals a key."""
        mod = self._keyring()
        if mod is None:
            return {"available": False, "backend": None,
                    "reason": "no OS secret store (the optional 'keyring' package is not installed)"}
        try:
            backend = mod.get_keyring()
            name = _backend_name(backend)
        except Exception as exc:
            return {"available": False, "backend": None,
                    "reason": f"OS secret store unavailable ({type(exc).__name__})"}
        if not _backend_usable(backend):
            return {"available": False, "backend": name,
                    "reason": "no real OS secret-store backend is usable"}
        return {"available": True, "backend": name, "reason": ""}

    def _keyring_get(self) -> Optional[str]:
        if not self.secure_store_status()["available"]:
            return None
        try:
            value = self._keyring().get_password(KEYRING_SERVICE, KEYRING_USER)
        except Exception:
            return None
        return value if isinstance(value, str) and value else None

    # ── public ─────────────────────────────────────────────────────────────────
    def save(self, key: str, persist: bool = True) -> str:
        """Keep ``key`` for this run and, when possible and asked, in the OS store.

        Never writes the key (or a key that decrypts it) to the data folder. The
        outcome is in ``self.last_save``: ``storage`` is "os_keyring" or "memory".
        """
        key = validate_key(key)
        try:   # H09: the saved key is always masked in local errors/logs
            from ..security.redaction import register_secret
            register_secret(key)
        except Exception:
            pass
        self._memory = key
        outcome = {"storage": "memory", "persistent": False,
                   "reason": "not saved to disk; the key is kept for this run only"}
        if persist:
            st = self.secure_store_status()
            if st["available"]:
                try:
                    mod = self._keyring()
                    self._previous_os_value = self._keyring_get()
                    mod.set_password(KEYRING_SERVICE, KEYRING_USER, key)
                    if mod.get_password(KEYRING_SERVICE, KEYRING_USER) == key:
                        outcome = {"storage": "os_keyring", "persistent": True,
                                   "reason": "", "backend": st["backend"]}
                    else:
                        outcome["reason"] = ("the OS secret store did not return the saved "
                                             "key; kept for this run only")
                except Exception as exc:
                    outcome["reason"] = (f"the OS secret store refused the key "
                                         f"({type(exc).__name__}); kept for this run only")
            else:
                outcome["reason"] = st["reason"] + "; kept for this run only"
        outcome["legacy_file_present"] = self.blob.exists()
        self.last_save = outcome
        return hint(key)

    def load(self) -> Optional[str]:
        if self._memory:
            return self._memory
        value = self._keyring_get()
        if value:
            return value
        return self._load_legacy()

    def _load_legacy(self) -> Optional[str]:
        if not self.blob.exists():
            return None
        try:
            f = self._fernet()
            if f is None:
                return None
            return f.decrypt(self._read_private(self.blob).strip()).decode("utf-8")
        except Exception:
            return None   # corrupt / wrong secret: treated as "not configured", never raised to UI

    def storage(self) -> Optional[str]:
        """Where the active key comes from: memory, os_keyring, legacy_file or None."""
        if self._memory:
            return "memory"
        if self._keyring_get():
            return "os_keyring"
        if self._load_legacy():
            return "legacy_file"
        return None

    def discard_last_save(self) -> None:
        """Undo only what the last save() wrote (memory and/or the OS store entry).

        Used when a freshly saved key is rejected; the legacy files are untouched."""
        storage = (self.last_save or {}).get("storage")
        self._memory = None
        if storage == "os_keyring":
            previous = getattr(self, "_previous_os_value", None)
            try:
                if previous:   # put back the key that was there before this save
                    self._keyring().set_password(KEYRING_SERVICE, KEYRING_USER, previous)
                else:
                    self._keyring().delete_password(KEYRING_SERVICE, KEYRING_USER)
            except Exception:
                pass
        self._previous_os_value = None
        self.last_save = {}

    def delete(self) -> bool:
        """Explicit "Remove key": forget it in memory, the OS store and the legacy blob."""
        existed = bool(self._memory)
        self._memory = None
        if self.secure_store_status()["available"]:
            try:
                mod = self._keyring()
                if mod.get_password(KEYRING_SERVICE, KEYRING_USER):
                    existed = True
                mod.delete_password(KEYRING_SERVICE, KEYRING_USER)
            except Exception:
                pass
        if self.blob.exists():
            existed = True
        try:
            self.blob.unlink()
        except FileNotFoundError:
            pass
        return existed

    def configured(self) -> bool:
        return self.load() is not None
