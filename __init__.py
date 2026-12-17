"""PaCER: Policy as Code Engine with Rego."""

from pathlib import Path

PACER_ROOT = Path(__file__).resolve().parent
OPA_BIN_DEFAULT = PACER_ROOT / "bin" / "opa"

__all__ = ["PACER_ROOT", "OPA_BIN_DEFAULT"]
