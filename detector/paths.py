"""Locations of the read-only source trees and of the gitignored artefact store.

ARCH and SS are never written to. Their absolute locations are machine-specific,
so they live in ``config/paths.local.json`` (gitignored) or in the environment
variables ``DETECTOR_ARCH`` / ``DETECTOR_SS``. Manifests record paths relative to
those roots, never the absolute path.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_ROOT.parent
CONFIG_DIR = PACKAGE_ROOT / "config"
ARTIFACTS = PACKAGE_ROOT / "artifacts"


def _local_paths() -> dict[str, str]:
    local = CONFIG_DIR / "paths.local.json"
    if local.exists():
        return json.loads(local.read_text(encoding="utf-8"))
    return {}


def root(name: str) -> Path:
    """Return the ARCH or SS root. Raises if it is not configured or missing."""

    if name not in {"ARCH", "SS"}:
        raise KeyError(name)
    value = os.environ.get(f"DETECTOR_{name}") or _local_paths().get(name)
    if not value:
        raise RuntimeError(
            f"{name} root is not configured: set DETECTOR_{name} or create "
            f"{CONFIG_DIR / 'paths.local.json'} from paths.example.json"
        )
    path = Path(value)
    if not path.is_dir():
        raise RuntimeError(f"{name} root does not exist: {path}")
    return path


def source_path(spec: str) -> Path:
    """Resolve ``"ARCH:relative/path"`` or ``"SS:relative/path"``."""

    name, _, rel = spec.partition(":")
    return root(name) / rel


def artifact(*parts: str) -> Path:
    path = ARTIFACTS.joinpath(*parts)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
