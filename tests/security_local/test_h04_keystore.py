"""H04: an API key is never written next to the key that decrypts it.

Fake values only; fake keyring modules only (the real OS keychain is never touched:
tests/conftest.py also sets RAVEN_KEYSTORE_NO_OS_STORE=1). Covers: OS store present,
absent, refusing writes, returning something else, and a plaintext backend; the key
must then stay in memory with an explicit status and never land on disk, in logs, in
exceptions or in API responses.
"""
import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from raven.claude.keystore import KEYRING_SERVICE, KEYRING_USER, KeyStore, KeyStoreError

KEY_A = "sk-ant-api03-" + "A1b2C3d4" * 6     # synthetic
KEY_B = "sk-ant-api03-" + "Z9y8X7w6" * 6     # synthetic, different


class _Backend:
    priority = 5


class MacKeychain(_Backend):   # name only; nothing real
    pass


class PlaintextKeyring(_Backend):
    pass


class FakeKeyring:
    def __init__(self, backend=None, refuse=False, echo_other=False):
        self.backend = backend or MacKeychain()
        self.refuse = refuse
        self.echo_other = echo_other
        self.data = {}

    def get_keyring(self):
        return self.backend

    def set_password(self, svc, user, value):
        if self.refuse:
            raise RuntimeError(f"locked keychain refused {value}")   # echoes input on purpose
        self.data[(svc, user)] = value

    def get_password(self, svc, user):
        if self.echo_other:
            return "something-else"
        return self.data.get((svc, user))

    def delete_password(self, svc, user):
        self.data.pop((svc, user), None)


def _all_bytes(folder: Path) -> bytes:
    out = b""
    for p in folder.rglob("*"):
        if p.is_file():
            out += p.read_bytes()
    return out


class KeyStoreBehaviour(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="raven-h04-"))

    def _assert_not_on_disk(self, *values):
        blob = _all_bytes(self.tmp)
        for v in values:
            self.assertNotIn(v.encode(), blob)
        self.assertFalse((self.tmp / "claude" / "secret.key").exists())
        self.assertFalse((self.tmp / "claude" / "api_key.enc").exists())

    def test_os_store_used_when_reliable(self):
        kr = FakeKeyring()
        ks = KeyStore(self.tmp, keyring_module=kr)
        ks.save(KEY_A)
        self.assertEqual(ks.last_save["storage"], "os_keyring")
        self.assertTrue(ks.last_save["persistent"])
        self.assertEqual(kr.data[(KEYRING_SERVICE, KEYRING_USER)], KEY_A)
        self.assertEqual(KeyStore(self.tmp, keyring_module=kr).load(), KEY_A)   # after restart
        self._assert_not_on_disk(KEY_A)

    def test_no_os_store_memory_only_with_explicit_status(self):
        ks = KeyStore(self.tmp, keyring_module=None)
        ks.save(KEY_A)
        self.assertEqual(ks.last_save["storage"], "memory")
        self.assertFalse(ks.last_save["persistent"])
        self.assertIn("this run only", ks.last_save["reason"])
        self._assert_not_on_disk(KEY_A)

    def test_refusing_store_falls_back_to_memory_and_hides_value(self):
        ks = KeyStore(self.tmp, keyring_module=FakeKeyring(refuse=True))
        ks.save(KEY_A)
        self.assertEqual(ks.last_save["storage"], "memory")
        self.assertNotIn(KEY_A, repr(ks.last_save))
        self._assert_not_on_disk(KEY_A)

    def test_store_that_returns_other_value_is_not_trusted(self):
        ks = KeyStore(self.tmp, keyring_module=FakeKeyring(echo_other=True))
        ks.save(KEY_A)
        self.assertEqual(ks.last_save["storage"], "memory")
        self.assertEqual(ks.load(), KEY_A)

    def test_plaintext_backend_is_not_a_secure_store(self):
        kr = FakeKeyring(backend=PlaintextKeyring())
        ks = KeyStore(self.tmp, keyring_module=kr)
        ks.save(KEY_A)
        self.assertEqual(ks.last_save["storage"], "memory")
        self.assertEqual(kr.data, {})

    def test_env_switch_keeps_real_keychain_out(self):
        with mock.patch.dict(os.environ, {"RAVEN_KEYSTORE_NO_OS_STORE": "1"}):
            st = KeyStore(self.tmp).secure_store_status()
        self.assertFalse(st["available"])

    def test_legacy_files_kept_not_migrated(self):
        from cryptography.fernet import Fernet
        d = self.tmp / "claude"
        d.mkdir()
        fkey = Fernet.generate_key()
        (d / "secret.key").write_bytes(fkey)
        (d / "api_key.enc").write_bytes(Fernet(fkey).encrypt(KEY_A.encode()))
        before = {p.name: p.read_bytes() for p in d.iterdir()}
        kr = FakeKeyring()
        ks = KeyStore(self.tmp, keyring_module=kr)
        self.assertEqual(ks.load(), KEY_A)
        self.assertEqual(ks.storage(), "legacy_file")
        self.assertEqual(kr.data, {})                       # no automatic migration
        self.assertEqual({p.name: p.read_bytes() for p in d.iterdir()}, before)
        ks.save(KEY_B)                                      # a new key goes elsewhere
        self.assertEqual({p.name: p.read_bytes() for p in d.iterdir()}, before)

    def test_rejected_key_restores_previous_os_value(self):
        kr = FakeKeyring()
        kr.data[(KEYRING_SERVICE, KEYRING_USER)] = KEY_A
        ks = KeyStore(self.tmp, keyring_module=kr)
        ks.save(KEY_B)
        ks.discard_last_save()
        self.assertEqual(kr.data[(KEYRING_SERVICE, KEYRING_USER)], KEY_A)

    def test_invalid_key_error_does_not_echo_value(self):
        bad = "sk-ant-admin01-" + "S" * 40
        with self.assertRaises(KeyStoreError) as cm:
            KeyStore(self.tmp, keyring_module=None).save(bad)
        self.assertNotIn(bad, str(cm.exception))


class KeySaveRoute(unittest.TestCase):
    """api_claude_key_save tells the UI where the key went; no value leaks."""

    def test_memory_only_status_reported_and_nothing_leaks(self):
        from raven.api import server
        tmp = Path(tempfile.mkdtemp(prefix="raven-h04r-"))
        ks = KeyStore(tmp, keyring_module=None)
        out = io.StringIO()
        with mock.patch.object(server, "_claude_keystore", return_value=ks), \
                mock.patch("raven.claude.client.test_connection",
                           return_value={"ok": False, "error": f"network off ({KEY_A})"}), \
                mock.patch.object(server, "_reset_ai_service", return_value=None), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            body, code = server.api_claude_key_save({"api_key": KEY_A})
            server.Handler._send_json  # noqa: B018 (exists)
        self.assertEqual(code, 200)
        self.assertEqual(body["storage"], "memory")
        self.assertIs(body["persistent"], False)
        self.assertTrue(body["storage_note"])
        self.assertNotIn(KEY_A, repr({k: v for k, v in body.items() if k != "test"}))
        self.assertNotIn(KEY_A, out.getvalue())
        self.assertNotIn(KEY_A.encode(), _all_bytes(tmp))


if __name__ == "__main__":
    unittest.main()
