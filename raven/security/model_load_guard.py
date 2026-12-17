"""Guard for loading model files (H03).

pickle-based loaders (``torch.load(..., weights_only=False)``, ``joblib.load``,
``pickle.load``) execute code embedded in the file. A model file or a registry JSON
that someone can edit must therefore never reach such a loader.

Rules enforced here, BEFORE any loader is called:

* only a regular file whose real path sits inside an allowed models directory;
* only a known tensor-checkpoint extension (``.pt``, ``.pth``, ``.ckpt``);
  pickle/joblib/unknown extensions are refused;
* torch is used only with ``weights_only=True``; if the installed torch cannot do a
  restricted load, the load is REFUSED. There is no automatic fallback to a less
  restrictive loader.

What this does NOT do: it does not trust a hash stored next to the model (whoever
can replace the file can replace the hash), and it does not make a file inside the
allowed directory "trusted" — the restricted loader still applies to it.
"""
from __future__ import annotations

import inspect
import stat
from pathlib import Path
from typing import Iterable, Optional

ALLOWED_TENSOR_SUFFIXES = frozenset({".pt", ".pth", ".ckpt"})
PICKLE_SUFFIXES = frozenset({".pkl", ".pickle", ".joblib", ".sav", ".dill"})


class ModelLoadRefused(RuntimeError):
    """Raised instead of calling an unsafe loader."""


def check_model_path(path, allowed_roots: Optional[Iterable] = None,
                     allowed_suffixes=ALLOWED_TENSOR_SUFFIXES) -> Path:
    """Validate ``path`` and return its resolved real path, or raise ModelLoadRefused."""
    if not isinstance(path, (str, Path)) or not str(path).strip():
        raise ModelLoadRefused("model path is missing or not a string")
    raw = Path(str(path))
    suffix = raw.suffix.lower()
    if suffix in PICKLE_SUFFIXES:
        raise ModelLoadRefused(f"pickle-based model format '{suffix}' is not loaded "
                               "(it can execute code)")
    if suffix not in allowed_suffixes:
        raise ModelLoadRefused(f"model format '{suffix or '(none)'}' is not on the "
                               "allow-list")
    try:
        real = raw.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ModelLoadRefused("model file does not exist") from None
    try:
        mode = real.stat().st_mode
    except OSError:
        raise ModelLoadRefused("model file cannot be inspected") from None
    if not stat.S_ISREG(mode):
        raise ModelLoadRefused("model path is not a regular file")
    if allowed_roots is not None:
        roots = []
        for r in allowed_roots:
            try:
                roots.append(Path(str(r)).resolve(strict=True))
            except (OSError, RuntimeError):
                continue
        if not any(real == r or r in real.parents for r in roots):
            raise ModelLoadRefused("model file is outside the allowed models directory")
    return real


def torch_supports_restricted_load(torch_module) -> bool:
    """True when ``torch.load`` accepts ``weights_only`` (restricted unpickler)."""
    load = getattr(torch_module, "load", None)
    if load is None:
        return False
    try:
        return "weights_only" in inspect.signature(load).parameters
    except (TypeError, ValueError):
        return False


def restricted_torch_load(path, allowed_roots: Optional[Iterable] = None,
                          torch_module=None, map_location="cpu"):
    """Load a tensor checkpoint with ``weights_only=True`` after the path checks.

    Raises ModelLoadRefused when the path fails a check, torch is missing, or the
    installed torch cannot perform a restricted load.
    """
    real = check_model_path(path, allowed_roots)
    if torch_module is None:
        try:
            import torch as torch_module  # noqa: F811
        except Exception:
            raise ModelLoadRefused("torch is not installed; model not loaded") from None
    if not torch_supports_restricted_load(torch_module):
        raise ModelLoadRefused("this torch cannot load with weights_only=True; "
                               "refusing instead of falling back to an unrestricted load")
    return torch_module.load(str(real), map_location=map_location, weights_only=True)


def refuse_pickle_load(path, what: str = "model") -> None:
    """Always raises: pickle/joblib artifacts are not loaded by RAVEN."""
    raise ModelLoadRefused(
        f"{what} at {Path(str(path)).name!r} uses a pickle-based format (joblib); "
        "RAVEN no longer loads these because they can execute code")
