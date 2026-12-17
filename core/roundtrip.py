"""AST-Level OPA Rego -> CNL Decompiler & Bidirectional Round-Trip Verifier."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from pydantic import BaseModel, Field

from .cnl_parser import (
    ArithBinOp,
    BoolBinOp,
    CNLBranch,
    CNLRule,
    CompareOp,
    FieldRef,
    ListLiteral,
    Literal,
    NotOp,
    rules_semantically_equal,
)
from .opa_runner import OPARunner


class RuleRoundTripItem(BaseModel):
    rule_id: str
    target: str
    original_cnl: str
    decompiled_cnl: str
    ast_equivalent: bool
    mismatch_reason: Optional[str] = None


class RoundTripReport(BaseModel):
    passed: bool
    opa_check_ok: bool
    opa_check_error: str = ""
    opa_test_ok: bool
    opa_tests_passed: int = 0
    opa_tests_total: int = 0
    opa_test_output: str = ""
    ast_parity_pct: float = 0.0
    matched_rules: int = 0
    total_rules: int = 0
    rule_comparisons: List[RuleRoundTripItem] = Field(default_factory=list)
    decompiled_cnl_lines: List[str] = Field(default_factory=list)
    discrepancies: List[str] = Field(default_factory=list)


_BINARY_CMP_MAP = {
    "equal": "==",
    "neq": "!=",
    "gt": ">",
    "gte": ">=",
    "lt": "<",
    "lte": "<=",
}

_ARITH_OP_MAP = {
    "plus": "+",
    "minus": "-",
    "mul": "*",
    "div": "/",
}


def _op_ref_name(term: Dict[str, Any]) -> str:
    if term.get("type") != "ref":
        return ""
    parts = [p.get("value", "") for p in term.get("value", [])]
    return ".".join(str(x) for x in parts)


def _decode_term(term: Dict[str, Any]) -> Any:
    ttype = term.get("type")
    if ttype in {"string", "number", "boolean"}:
        return Literal(term["value"])
    if ttype == "array":
        return ListLiteral(items=tuple(_decode_term(el).value for el in term.get("value", [])))
    if ttype == "ref":
        parts = [p.get("value", "") for p in term.get("value", [])]
        if parts and parts[0] == "input" and len(parts) >= 2:
            return FieldRef(".".join(str(p) for p in parts[1:]))
        return FieldRef(".".join(str(p) for p in parts))
    if ttype == "call":
        call_terms = term.get("value", [])
        if len(call_terms) == 3:
            op_name = _op_ref_name(call_terms[0])
            if op_name in _ARITH_OP_MAP:
                return ArithBinOp(
                    op=_ARITH_OP_MAP[op_name],
                    left=_decode_term(call_terms[1]),
                    right=_decode_term(call_terms[2]),
                )
    if ttype == "var":
        return FieldRef(str(term["value"]))
    raise ValueError(f"Unsupported OPA AST term: {term!r}")


def _decode_expr(expr_ast: Dict[str, Any], helpers: Dict[str, Any]) -> Optional[Any]:
    if expr_ast.get("generated") and isinstance(expr_ast.get("terms"), dict) and expr_ast["terms"].get("value") is True:
        return None  # Synthetic unconditional true body emitted by OPA for fallback 'else'

    terms = expr_ast.get("terms")
    negated = bool(expr_ast.get("negated", False))
    node: Any = None

    if isinstance(terms, dict):
        # Single boolean ref (e.g., helper predicate cond_rule_b0 or input.mfa_verified)
        dec = _decode_term(terms)
        if isinstance(dec, FieldRef):
            if dec.name in helpers:
                node = helpers[dec.name]
            else:
                node = CompareOp("==", dec, Literal(True))
        elif isinstance(dec, Literal) and dec.value is True:
            return None
        else:
            node = dec
    elif isinstance(terms, list) and len(terms) == 3:
        op_name = _op_ref_name(terms[0])
        lhs = _decode_term(terms[1])
        rhs = _decode_term(terms[2])
        if op_name in _BINARY_CMP_MAP:
            node = CompareOp(op=_BINARY_CMP_MAP[op_name], left=lhs, right=rhs)
        elif op_name == "internal.member_2":
            node = CompareOp(op="IN", left=lhs, right=rhs)
        else:
            raise ValueError(f"Unsupported OPA comparison op '{op_name}'")
    else:
        raise ValueError(f"Unsupported OPA body expression shape: {expr_ast!r}")

    if negated and node is not None:
        return NotOp(node)
    return node


def _conjoin(nodes: List[Any]) -> Optional[Any]:
    clean = [n for n in nodes if n is not None]
    if not clean:
        return None
    cur = clean[0]
    for nxt in clean[1:]:
        cur = BoolBinOp("AND", cur, nxt)
    return cur


def _disjoin(nodes: List[Any]) -> Any:
    cur = nodes[0]
    for nxt in nodes[1:]:
        cur = BoolBinOp("OR", cur, nxt)
    return cur


class RoundTripVerifier:
    """Decompiles OPA Rego back into CNL via `opa parse --format json` and verifies equivalence."""

    SYSTEM_RULES = {"decision", "result", "fired_rules"}

    def __init__(self, opa_runner: Optional[OPARunner] = None):
        self.opa = opa_runner or OPARunner()

    def decompile_rego(self, rego_source: str) -> List[CNLRule]:
        """Parse compiled Rego through `opa parse --format json` and reconstruct CNLRule ASTs."""
        ast = self.opa.parse_ast(rego_source)
        comment_ids = re.findall(r"^#\s*CNL\s+([A-Za-z0-9_\-]+):", rego_source, flags=re.MULTILINE)

        raw_rules = ast.get("rules", [])

        # First pass: reconstruct boolean disjunction helper predicates (cond_*)
        helper_branches: Dict[str, List[Any]] = {}
        for r in raw_rules:
            if r.get("default"):
                continue
            head = r.get("head", {})
            name = head.get("name", "")
            if name.startswith("cond_") and head.get("value", {}).get("value") is True:
                body_nodes = [_decode_expr(e, {}) for e in r.get("body", [])]
                conj = _conjoin(body_nodes)
                if conj is not None:
                    helper_branches.setdefault(name, []).append(conj)

        helpers: Dict[str, Any] = {k: _disjoin(v) for k, v in helper_branches.items() if v}

        # Second pass: reconstruct policy decision rules (walking any .else chain)
        reconstructed: List[CNLRule] = []
        rule_counter = 0
        for r in raw_rules:
            if r.get("default"):
                continue
            head = r.get("head", {})
            name = head.get("name", "")
            if not name or name in self.SYSTEM_RULES or name.startswith("cond_"):
                continue

            branches: List[CNLBranch] = []
            cur: Optional[Dict[str, Any]] = r
            while cur is not None:
                c_head = cur.get("head", {})
                target = c_head.get("name", name)
                val_node = c_head.get("value", {})
                if isinstance(val_node, dict) and "type" in val_node:
                    dec_val = _decode_term(val_node)
                    val = list(dec_val.items) if isinstance(dec_val, ListLiteral) else dec_val.value
                else:
                    val = val_node.get("value", True) if isinstance(val_node, dict) else val_node
                body_exprs = [_decode_expr(e, helpers) for e in cur.get("body", [])]
                cond = _conjoin(body_exprs)
                branches.append(CNLBranch(condition=cond, target=target, value=val))
                cur = cur.get("else")

            rid = comment_ids[rule_counter] if rule_counter < len(comment_ids) else f"RT-{rule_counter + 1:02d}"
            rule_counter += 1
            reconstructed.append(CNLRule(rule_id=rid, branches=tuple(branches)))

        return reconstructed

    def verify(
        self,
        original_rules: Optional[List[CNLRule]],
        rego_source: str,
        test_source: str = "",
    ) -> RoundTripReport:
        """Run `opa check`, `opa test`, and AST-level round-trip equivalence checking."""
        chk = self.opa.check(rego_source)
        tst = self.opa.test(rego_source, test_source) if (chk["ok"] and test_source.strip()) else {
            "ok": chk["ok"],
            "passed": 0,
            "total": 0,
            "output": "(no tests provided)" if not test_source.strip() else chk["stderr"],
        }

        discrepancies: List[str] = []
        if not chk["ok"]:
            discrepancies.append(f"opa check failed: {chk['stderr']}")
            return RoundTripReport(
                passed=False,
                opa_check_ok=False,
                opa_check_error=chk["stderr"],
                opa_test_ok=False,
                discrepancies=discrepancies,
            )

        decompiled = self.decompile_rego(rego_source)
        decompiled_lines = [r.canonical_cnl() for r in decompiled]

        if not original_rules:
            return RoundTripReport(
                passed=bool(chk["ok"] and tst["ok"]),
                opa_check_ok=True,
                opa_test_ok=bool(tst["ok"]),
                opa_tests_passed=tst.get("passed", 0),
                opa_tests_total=tst.get("total", 0),
                opa_test_output=tst.get("output", ""),
                ast_parity_pct=100.0 if decompiled else 0.0,
                matched_rules=len(decompiled),
                total_rules=len(decompiled),
                decompiled_cnl_lines=decompiled_lines,
            )

        comparisons: List[RuleRoundTripItem] = []
        matched = 0
        if len(original_rules) != len(decompiled):
            discrepancies.append(
                f"Rule count mismatch: compiled {len(original_rules)} CNL rules vs decompiled {len(decompiled)} Rego rules"
            )

        for idx, orig in enumerate(original_rules):
            if idx < len(decompiled):
                dec = decompiled[idx]
                ok, reason = rules_semantically_equal(orig, dec)
                if ok:
                    matched += 1
                else:
                    discrepancies.append(f"Rule {orig.rule_id}: {reason}")
                comparisons.append(
                    RuleRoundTripItem(
                        rule_id=orig.rule_id,
                        target=orig.target,
                        original_cnl=orig.canonical_cnl(),
                        decompiled_cnl=dec.canonical_cnl(),
                        ast_equivalent=ok,
                        mismatch_reason=reason,
                    )
                )
            else:
                discrepancies.append(f"Rule {orig.rule_id}: missing in decompiled Rego AST")
                comparisons.append(
                    RuleRoundTripItem(
                        rule_id=orig.rule_id,
                        target=orig.target,
                        original_cnl=orig.canonical_cnl(),
                        decompiled_cnl="<missing>",
                        ast_equivalent=False,
                        mismatch_reason="Missing in decompiled Rego",
                    )
                )

        total = len(original_rules)
        parity = round(100.0 * matched / total, 2) if total else 100.0
        passed = bool(chk["ok"] and tst["ok"] and matched == total and len(discrepancies) == 0)
        if not tst["ok"]:
            discrepancies.append(f"opa test failures: {tst.get('output', '')}")

        return RoundTripReport(
            passed=passed,
            opa_check_ok=True,
            opa_test_ok=bool(tst["ok"]),
            opa_tests_passed=tst.get("passed", 0),
            opa_tests_total=tst.get("total", 0),
            opa_test_output=tst.get("output", ""),
            ast_parity_pct=parity,
            matched_rules=matched,
            total_rules=total,
            rule_comparisons=comparisons,
            decompiled_cnl_lines=decompiled_lines,
            discrepancies=discrepancies,
        )
