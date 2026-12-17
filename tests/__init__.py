"""Test package bootstrap allowing unittest discovery directly from the standalone repo root."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

if "PaCER" not in sys.modules and importlib.util.find_spec("PaCER") is None:
    _root = Path(__file__).resolve().parent.parent
    _spec = importlib.util.spec_from_file_location(
        "PaCER",
        _root / "__init__.py",
        submodule_search_locations=[str(_root)],
    )
    if _spec and _spec.loader:
        _mod = importlib.util.module_from_spec(_spec)
        sys.modules["PaCER"] = _mod
        _spec.loader.exec_module(_mod)
