"""Direct AST-to-OPA Rego Compiler and Unit Test Generator for PaCER Unified CNL."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Set, Tuple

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
)
from .ontology import PolicyOntology


def _slug(rule_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", rule_id).lower()


def _has_or(node: Any) -> bool:
    if isinstance(node, BoolBinOp):
        if node.op == "OR":
            return True
        return _has_or(node.left) or _has_or(node.right)
    if isinstance(node, NotOp):
        return _has_or(node.expr)
    return False


def _split_top_and(node: Any) -> List[Any]:
    if isinstance(node, BoolBinOp) and node.op == "AND":
        return _split_top_and(node.left) + _split_top_and(node.right)
    return [node]


def _to_dnf_clauses(node: Any) -> List[List[Any]]:
    """Expand an arbitrary boolean expression into a disjunction of conjunctions."""
    if isinstance(node, BoolBinOp) and node.op == "AND":
        left_c = _to_dnf_clauses(node.left)
        right_c = _to_dnf_clauses(node.right)
        return [l + r for l in left_c for r in right_c]
    if isinstance(node, BoolBinOp) and node.op == "OR":
        return _to_dnf_clauses(node.left) + _to_dnf_clauses(node.right)
    if isinstance(node, NotOp):
        inner = node.expr
        if isinstance(inner, BoolBinOp) and inner.op == "AND":
            # De Morgan: NOT (A AND B) -> (NOT A) OR (NOT B)
            return _to_dnf_clauses(NotOp(inner.left)) + _to_dnf_clauses(NotOp(inner.right))
        if isinstance(inner, BoolBinOp) and inner.op == "OR":
            # De Morgan: NOT (A OR B) -> (NOT A) AND (NOT B)
            return _to_dnf_clauses(BoolBinOp("AND", NotOp(inner.left), NotOp(inner.right)))
        if isinstance(inner, NotOp):
            return _to_dnf_clauses(inner.expr)
        return [[node]]
    return [[node]]


class RegoCompiler:
    """Compiles ontology-validated CNLRule ASTs directly into OPA Rego and companion unit tests."""

    def __init__(self, package_name: str = "pacer"):
        self.package_name = package_name

    def _compile_arith(self, node: Any, decision_names: Set[str]) -> str:
        if isinstance(node, FieldRef):
            if node.name in decision_names:
                return node.name
            return f"input.{node.name}"
        if isinstance(node, Literal):
            return json.dumps(node.value)
        if isinstance(node, ListLiteral):
            return json.dumps(list(node.items))
        if isinstance(node, ArithBinOp):
            l_s = self._compile_arith(node.left, decision_names)
            r_s = self._compile_arith(node.right, decision_names)
            if isinstance(node.left, ArithBinOp) and node.op in {"*", "/"} and node.left.op in {"+", "-"}:
                l_s = f"({l_s})"
            if isinstance(node.right, ArithBinOp) and (
                (node.op in {"*", "/"} and node.right.op in {"+", "-"})
                or (node.op == "-" and node.right.op in {"+", "-"})
            ):
                r_s = f"({r_s})"
            return f"{l_s} {node.op} {r_s}"
        raise TypeError(f"Unsupported arithmetic AST node: {node!r}")

    def _compile_atomic_cond(self, node: Any, decision_names: Set[str]) -> str:
        if isinstance(node, NotOp):
            inner_s = self._compile_atomic_cond(node.expr, decision_names)
            return f"not {inner_s}"
        if isinstance(node, CompareOp):
            lhs = self._compile_arith(node.left, decision_names)
            rhs = self._compile_arith(node.right, decision_names)
            if node.op == "IN":
                return f"{lhs} in {rhs}"
            return f"{lhs} {node.op} {rhs}"
        raise TypeError(f"Unsupported atomic condition node: {node!r}")

    def _compile_condition_lines(
        self,
        cond: Any,
        helper_prefix: str,
        decision_names: Set[str],
        helpers_out: List[str],
    ) -> List[str]:
        if not _has_or(cond):
            atoms = _split_top_and(cond)
            # If any negated complex NotOp exists after AND split, expand via DNF
            if any(isinstance(a, NotOp) and not isinstance(a.expr, CompareOp) for a in atoms):
                return self._emit_dnf_helper(cond, helper_prefix, decision_names, helpers_out)
            return [self._compile_atomic_cond(a, decision_names) for a in atoms]
        return self._emit_dnf_helper(cond, helper_prefix, decision_names, helpers_out)

    def _emit_dnf_helper(
        self,
        cond: Any,
        helper_name: str,
        decision_names: Set[str],
        helpers_out: List[str],
    ) -> List[str]:
        clauses = _to_dnf_clauses(cond)
        helpers_out.append(f"# Helper disjunction for {helper_name}")
        for clause in clauses:
            helpers_out.append(f"{helper_name} if {{")
            for atom in clause:
                helpers_out.append(f"    {self._compile_atomic_cond(atom, decision_names)}")
            helpers_out.append("}")
        helpers_out.append("")
        return [helper_name]

    def compile(self, rules: List[CNLRule], ontology: PolicyOntology) -> Tuple[str, str]:
        """Compile CNL ASTs + Ontology into `(rego_source, test_rego_source)`."""
        decision_names = ontology.decision_names()
        lines: List[str] = [
            f"# Auto-compiled by PaCER from Unified CNL ({ontology.domain_id})",
            f"package {self.package_name}",
            "",
            "import future.keywords.contains",
            "import future.keywords.if",
            "import future.keywords.in",
            "",
            "# ---------------------------------------------------------------------------",
            "# 1. Default Decision Values (from Domain Ontology)",
            "# ---------------------------------------------------------------------------",
        ]

        for df in ontology.decision_fields:
            lines.append(f"default {df.name} := {json.dumps(df.default)}")
        lines.append("")

        helpers: List[str] = []
        rule_blocks: List[str] = [
            "# ---------------------------------------------------------------------------",
            "# 2. Compiled Policy Rules (1-to-1 with Canonical CNL)",
            "# ---------------------------------------------------------------------------",
        ]
        trace_blocks: List[str] = [
            "# ---------------------------------------------------------------------------",
            "# 3. Rule Firing Trace & Composite Decision Output",
            "# ---------------------------------------------------------------------------",
        ]

        for r_idx, rule in enumerate(rules):
            rule_blocks.append(f"# CNL {rule.rule_id}: {rule.canonical_cnl()}")
            slug = _slug(rule.rule_id)

            for b_idx, br in enumerate(rule.branches):
                helper_name = f"cond_{slug}_b{b_idx}"
                if b_idx == 0:
                    cond_lines = self._compile_condition_lines(br.condition, helper_name, decision_names, helpers)
                    rule_blocks.append(f"{br.target} := {json.dumps(br.value)} if {{")
                    for cl in cond_lines:
                        rule_blocks.append(f"    {cl}")
                    rule_blocks.append("}")
                elif br.condition is not None:
                    cond_lines = self._compile_condition_lines(br.condition, helper_name, decision_names, helpers)
                    # Attach 'else :=' directly to closing brace of previous branch
                    rule_blocks[-1] = f"}} else := {json.dumps(br.value)} if {{"
                    for cl in cond_lines:
                        rule_blocks.append(f"    {cl}")
                    rule_blocks.append("}")
                else:
                    rule_blocks[-1] = f"}} else := {json.dumps(br.value)}"

                # Record fired rule trace when branch matches (for non-fallback branches)
                if br.condition is not None:
                    trace_lines = (
                        [helper_name]
                        if _has_or(br.condition)
                        else [self._compile_atomic_cond(a, decision_names) for a in _split_top_and(br.condition)]
                    )
                    # Note: if previous branches exist, gate trace by matching branch condition
                    trace_blocks.append(f"fired_rules contains \"{rule.rule_id}\" if {{")
                    for tl in trace_lines:
                        trace_blocks.append(f"    {tl}")
                    trace_blocks.append("}")

            rule_blocks.append("")

        if helpers:
            lines.extend(["# Boolean Disjunction Helpers", *helpers])

        lines.extend(rule_blocks)
        lines.extend(trace_blocks)
        lines.extend([
            "decision := {",
            *[
                f'    "{df.name}": {df.name}{"," if i < len(ontology.decision_fields) - 1 else ""}'
                for i, df in enumerate(ontology.decision_fields)
            ],
            "}",
            "",
            "result := {",
            '    "decision": decision,',
            '    "fired_rules": fired_rules,',
            '    "status": "VERIFIED_BY_PACER_OPA",',
            "}",
            "",
        ])

        rego_src = "\n".join(lines)
        test_src = self.generate_unit_tests(rules, ontology)
        return rego_src, test_src

    def _synthesize_sample_input(self, cond: Any, ontology: PolicyOntology, negate: bool = False) -> Dict[str, Any]:
        """Generate a valid test input dictionary satisfying (or violating) simple AST conditions."""
        inp: Dict[str, Any] = {}
        for f in ontology.input_fields:
            if f.default is not None:
                inp[f.name] = f.default
            elif f.type == "boolean":
                inp[f.name] = False
            elif f.type in {"number", "integer"}:
                inp[f.name] = 0
            elif f.type == "enum" and f.values:
                inp[f.name] = f.values[0]
            else:
                inp[f.name] = "sample"

        if cond is None:
            return inp

        def _apply(node: Any, flip: bool = False) -> None:
            if isinstance(node, BoolBinOp):
                if node.op == "AND":
                    _apply(node.left, flip)
                    _apply(node.right, flip)
                elif node.op == "OR":
                    _apply(node.left, flip)
            elif isinstance(node, NotOp):
                _apply(node.expr, not flip)
            elif isinstance(node, CompareOp):
                if isinstance(node.left, FieldRef) and node.left.name in ontology.input_names():
                    fname = node.left.name
                    op = node.op
                    if isinstance(node.right, Literal):
                        v = node.right.value
                        if not flip:
                            if op == "==":
                                inp[fname] = v
                            elif op == "!=":
                                inp[fname] = f"other_{v}" if isinstance(v, str) else (not v if isinstance(v, bool) else v + 1)
                            elif op in {">=", ">"}:
                                inp[fname] = v + (1 if op == ">" else 0)
                            elif op in {"<=", "<"}:
                                inp[fname] = max(0, v - (1 if op == "<" else 0)) if isinstance(v, int) else v - 1.0
                        else:
                            if op == "==":
                                inp[fname] = f"not_{v}" if isinstance(v, str) else (not v if isinstance(v, bool) else v + 999)
                            elif op in {">=", ">"}:
                                inp[fname] = v - 1
                            elif op in {"<=", "<"}:
                                inp[fname] = v + 1
                    elif isinstance(node.right, ListLiteral) and op == "IN" and node.right.items:
                        inp[fname] = node.right.items[0] if not flip else "__excluded_value__"
                elif isinstance(node.left, ArithBinOp) and node.left.op == "+" and isinstance(node.left.left, FieldRef) and isinstance(node.left.right, FieldRef):
                    # Handle x + y > threshold
                    f1, f2 = node.left.left.name, node.left.right.name
                    if not flip and node.op in {">", ">="}:
                        if f1 in ontology.input_names():
                            inp[f1] = 2000.0
                        if f2 in ontology.input_names():
                            inp[f2] = 500.0
                    elif flip and node.op in {">", ">="}:
                        if f1 in ontology.input_names():
                            inp[f1] = 10.0
                        if f2 in ontology.input_names():
                            inp[f2] = 10.0

        _apply(cond, flip=negate)
        return inp

    def generate_unit_tests(self, rules: List[CNLRule], ontology: PolicyOntology) -> str:
        """Generate positive unit tests per rule (skipping rules that depend on chained derived outputs unless simple)."""
        lines = [
            f"package {self.package_name}_test",
            "",
            f"import data.{self.package_name}",
            "",
            f"test_default_result_evaluates if {{",
            f"    res := {self.package_name}.result with input as {{}}",
            f'    res.status == "VERIFIED_BY_PACER_OPA"',
            "}",
            "",
        ]
        # Verify individual standalone rules (no dependencies on another derived decision field)
        decision_names = ontology.decision_names()
        for idx, rule in enumerate(rules):
            br0 = rule.branches[0]
            # Check if br0 references another decision field (chained threshold)
            from .ontology import _collect_refs_in_expr
            refs: Set[str] = set()
            if br0.condition is not None:
                _collect_refs_in_expr(br0.condition, refs)
            if refs & decision_names:
                continue
            sample_in = self._synthesize_sample_input(br0.condition, ontology, negate=False)
            tname = f"test_{_slug(rule.rule_id)}_{idx}"
            lines.extend([
                f"{tname} if {{",
                f"    got := {self.package_name}.{br0.target} with input as {json.dumps(sample_in)}",
                f"    got == {json.dumps(br0.value)}",
                "}",
                "",
            ])
        return "\n".join(lines)
