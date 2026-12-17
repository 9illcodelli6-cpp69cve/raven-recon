"""H03: no code-executing model load from a user-chosen file or an editable registry.

Proven with fakes only: no real weights, no executable file, torch/joblib replaced by
recording stand-ins. The unsafe loader must never be called for a refused file.
"""
import inspect
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from raven.api import server
from raven.security.model_load_guard import (
    ModelLoadRefused, check_model_path, refuse_pickle_load, restricted_torch_load,
    torch_supports_restricted_load,
)


class FakeTorchRestricted:
    """Has load(..., weights_only=...) — records every call."""
    def __init__(self):
        self.calls = []

    def load(self, f, map_location=None, weights_only=False):
        self.calls.append({"f": f, "weights_only": weights_only})
        return {"ok": True}


class FakeTorchOld:
    """An old torch without weights_only: must never be called."""
    def __init__(self):
        self.calls = []

    def load(self, f, map_location=None):
        self.calls.append(f)
        return {"pwned": True}


class Guard(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="raven-h03-"))
        self.models = self.tmp / "models"
        self.models.mkdir()
        self.outside = self.tmp / "elsewhere"
        self.outside.mkdir()

    def _file(self, folder, name, data=b"synthetic-not-a-model"):
        p = folder / name
        p.write_bytes(data)
        return p

    def test_pickle_suffixes_refused(self):
        for name in ("m.pkl", "m.pickle", "m.joblib", "m.sav", "m.dill"):
            with self.assertRaises(ModelLoadRefused):
                check_model_path(self._file(self.models, name), [self.models])

    def test_unknown_suffix_refused(self):
        with self.assertRaises(ModelLoadRefused):
            check_model_path(self._file(self.models, "m.bin"), [self.models])

    def test_outside_allowed_dir_refused(self):
        with self.assertRaises(ModelLoadRefused):
            check_model_path(self._file(self.outside, "m.pt"), [self.models])

    def test_symlink_escaping_models_dir_refused(self):
        target = self._file(self.outside, "real.pt")
        link = self.models / "link.pt"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not available")
        with self.assertRaises(ModelLoadRefused):
            check_model_path(link, [self.models])

    def test_traversal_in_registry_path_refused(self):
        self._file(self.outside, "x.pt")
        with self.assertRaises(ModelLoadRefused):
            check_model_path(self.models / ".." / "elsewhere" / "x.pt", [self.models])

    def test_no_restricted_support_means_no_load(self):
        old = FakeTorchOld()
        self.assertFalse(torch_supports_restricted_load(old))
        with self.assertRaises(ModelLoadRefused):
            restricted_torch_load(self._file(self.models, "m.pt"), [self.models], torch_module=old)
        self.assertEqual(old.calls, [])

    def test_restricted_load_always_weights_only(self):
        t = FakeTorchRestricted()
        restricted_torch_load(self._file(self.models, "m.pt"), [self.models], torch_module=t)
        self.assertEqual(len(t.calls), 1)
        self.assertIs(t.calls[0]["weights_only"], True)

    def test_refused_file_never_reaches_loader(self):
        t = FakeTorchRestricted()
        with self.assertRaises(ModelLoadRefused):
            restricted_torch_load(self._file(self.outside, "m.pt"), [self.models], torch_module=t)
        with self.assertRaises(ModelLoadRefused):
            restricted_torch_load(self._file(self.models, "m.pkl"), [self.models], torch_module=t)
        self.assertEqual(t.calls, [])

    def test_matching_or_mismatched_hash_does_not_unlock_pickle(self):
        # A hash stored next to the file proves nothing about who wrote it.
        p = self._file(self.models, "m.joblib")
        for claimed in ("0" * 64, __import__("hashlib").sha256(p.read_bytes()).hexdigest()):
            with self.assertRaises(ModelLoadRefused):
                refuse_pickle_load(p)


class MlInferenceLoader(unittest.TestCase):
    def test_sklearn_path_never_calls_joblib(self):
        from raven.ml.inference import InferenceEngine
        fake = mock.MagicMock()
        with mock.patch.dict(sys.modules, {"joblib": fake}):
            with self.assertRaises(ModelLoadRefused):
                InferenceEngine._load_sklearn(object(), "/tmp/whatever.joblib")
        fake.load.assert_not_called()

    def test_source_has_no_unsafe_load_calls(self):
        import ast
        root = Path(server.__file__).resolve().parents[1]
        for rel in ("ml/inference.py", "native_ai/generative/trainer.py"):
            tree = ast.parse((root / rel).read_text("utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                fn = node.func
                name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
                owner = getattr(getattr(fn, "value", None), "id", "")
                self.assertFalse(owner in ("joblib", "pickle") and name in ("load", "loads"),
                                 f"{rel}:{node.lineno} unsafe {owner}.{name}")
                if owner == "torch" and name == "load":
                    kw = {k.arg: k.value for k in node.keywords}
                    wo = kw.get("weights_only")
                    self.assertTrue(isinstance(wo, ast.Constant) and wo.value is True,
                                    f"{rel}:{node.lineno} torch.load without weights_only=True")


class NativeSelectRoute(unittest.TestCase):
    """Local model selection refuses unsafe/unknown-origin files before any loader."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="raven-h03s-"))
        self.models = self.tmp / "models" / "native"
        self.models.mkdir(parents=True)
        self.saved = {n: getattr(server, n) for n in
                      ("_native_registry", "_resolve_native_checkpoint", "_native_models_dir",
                       "_NATIVE_SELECTED_MODEL_ID")}
        self.loader_calls = []

    def tearDown(self):
        for n, v in self.saved.items():
            setattr(server, n, v)

    def _point_registry_at(self, path):
        class Reg:
            def get(self, mid):
                return {"model_id": mid, "checkpoint": str(path),
                        "sha256": "f" * 64}   # synthetic metadata, wrong on purpose
        server._native_registry = lambda: Reg()
        server._resolve_native_checkpoint = lambda entry: Path(entry["checkpoint"])
        server._native_models_dir = lambda: self.models

    def test_pickle_checkpoint_refused(self):
        p = self.models / "evil.pkl"
        p.write_bytes(b"synthetic")
        self._point_registry_at(p)
        data, code = server.api_native_select({"model_id": "m"})
        self.assertEqual(code, 400)
        self.assertEqual(data["code"], "model_load_refused")
        self.assertIsNone(server._NATIVE_SELECTED_MODEL_ID)

    def test_checkpoint_outside_models_dir_refused(self):
        p = self.tmp / "elsewhere.pt"
        p.write_bytes(b"synthetic")
        self._point_registry_at(p)
        data, code = server.api_native_select({"model_id": "m"})
        self.assertEqual(code, 400)
        self.assertIsNone(server._NATIVE_SELECTED_MODEL_ID)


if __name__ == "__main__":
    unittest.main()
