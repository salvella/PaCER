"""Standalone OPA CLI wrapper (`opa check`, `opa test`, `opa parse --format json`, `opa eval`)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .. import OPA_BIN_DEFAULT


class OPARunner:
    """Executes OPA CLI commands deterministically using PaCER's bundled OPA binary."""

    def __init__(self, opa_binary: Optional[str | Path] = None):
        if opa_binary and Path(opa_binary).is_file():
            self.opa_bin = str(opa_binary)
        elif OPA_BIN_DEFAULT.is_file() and os.access(OPA_BIN_DEFAULT, os.X_OK):
            self.opa_bin = str(OPA_BIN_DEFAULT)
        else:
            found = shutil.which("opa")
            if not found:
                raise FileNotFoundError(f"OPA binary not found at {OPA_BIN_DEFAULT} or on PATH")
            self.opa_bin = found

    def check(self, rego_source: str) -> Dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "policy.rego"
            p.write_text(rego_source, encoding="utf-8")
            t0 = time.perf_counter()
            res = subprocess.run([self.opa_bin, "check", str(p)], capture_output=True, text=True)
            dt = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "ok": res.returncode == 0,
                "returncode": res.returncode,
                "stdout": res.stdout.strip(),
                "stderr": res.stderr.strip(),
                "latency_ms": dt,
            }

    def test(self, rego_source: str, test_source: str) -> Dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "policy.rego").write_text(rego_source, encoding="utf-8")
            Path(tmp, "policy_test.rego").write_text(test_source, encoding="utf-8")
            t0 = time.perf_counter()
            res = subprocess.run([self.opa_bin, "test", tmp, "-v"], capture_output=True, text=True)
            dt = round((time.perf_counter() - t0) * 1000.0, 2)
            lines = [ln for ln in res.stdout.splitlines() if ": PASS" in ln or ": FAIL" in ln]
            passed = sum(1 for ln in lines if ": PASS" in ln)
            failed = sum(1 for ln in lines if ": FAIL" in ln)
            return {
                "ok": res.returncode == 0,
                "passed": passed,
                "failed": failed,
                "total": passed + failed,
                "output": res.stdout.strip(),
                "stderr": res.stderr.strip(),
                "latency_ms": dt,
            }

    def parse_ast(self, rego_source: str) -> Dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "policy.rego"
            p.write_text(rego_source, encoding="utf-8")
            res = subprocess.run(
                [self.opa_bin, "parse", "--format", "json", str(p)],
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                raise RuntimeError(f"opa parse failed: {res.stderr.strip()}")
            return json.loads(res.stdout)

    def eval(
        self,
        rego_source: str,
        input_data: Dict[str, Any],
        query: str = "data.pacer.result",
    ) -> Dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "policy.rego"
            p.write_text(rego_source, encoding="utf-8")
            t0 = time.perf_counter()
            res = subprocess.run(
                [self.opa_bin, "eval", "-d", str(p), "-I", query],
                input=json.dumps(input_data),
                capture_output=True,
                text=True,
            )
            dt = round((time.perf_counter() - t0) * 1000.0, 2)
            if res.returncode != 0:
                return {
                    "ok": False,
                    "value": None,
                    "raw": None,
                    "error": res.stderr.strip() or res.stdout.strip(),
                    "latency_ms": dt,
                }
            parsed = json.loads(res.stdout)
            val = None
            if parsed.get("result"):
                exprs = parsed["result"][0].get("expressions", [])
                if exprs:
                    val = exprs[0].get("value")
            return {
                "ok": True,
                "value": val,
                "raw": parsed,
                "error": None,
                "latency_ms": dt,
            }

    def eval_bundle(
        self,
        policy_files: Dict[str, str],
        input_data: Dict[str, Any],
        query: str = "data.router.report",
    ) -> Dict[str, Any]:
        """Evaluate multiple namespaced Rego modules + router together in a single OPA pass."""
        with tempfile.TemporaryDirectory() as tmp:
            for fname, src in policy_files.items():
                Path(tmp, fname).write_text(src, encoding="utf-8")
            t0 = time.perf_counter()
            res = subprocess.run(
                [self.opa_bin, "eval", "-d", tmp, "-I", query],
                input=json.dumps(input_data),
                capture_output=True,
                text=True,
            )
            dt = round((time.perf_counter() - t0) * 1000.0, 2)
            if res.returncode != 0:
                return {
                    "ok": False,
                    "value": None,
                    "raw": None,
                    "error": res.stderr.strip() or res.stdout.strip(),
                    "latency_ms": dt,
                }
            parsed = json.loads(res.stdout)
            val = None
            if parsed.get("result"):
                exprs = parsed["result"][0].get("expressions", [])
                if exprs:
                    val = exprs[0].get("value")
            return {
                "ok": True,
                "value": val,
                "raw": parsed,
                "error": None,
                "latency_ms": dt,
            }
