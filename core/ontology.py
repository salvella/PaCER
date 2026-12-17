"""Typed Domain Ontology definitions and validation for PaCER."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Set, Tuple
from pydantic import BaseModel, Field

FieldType = Literal["string", "number", "integer", "boolean", "enum"]


class InputField(BaseModel):
    """Typed customer/session/environment input field read by policies."""

    name: str
    type: FieldType
    values: List[str] = Field(default_factory=list)
    default: Any = None
    unit: Optional[str] = None
    description: str = ""


class DecisionField(BaseModel):
    """Typed policy output decision field with deterministic default value."""

    name: str
    type: FieldType
    default: Any
    values: List[str] = Field(default_factory=list)
    description: str = ""


class PolicyOntology(BaseModel):
    """Typed vocabulary and state/decision schema extracted from policy prose."""

    domain_id: str
    domain_name: str
    version: str = "1.0.0"
    input_fields: List[InputField] = Field(default_factory=list)
    decision_fields: List[DecisionField] = Field(default_factory=list)
    constants: Dict[str, Any] = Field(default_factory=dict)
    source_summary: str = ""

    def input_names(self) -> Set[str]:
        return {f.name for f in self.input_fields}

    def decision_names(self) -> Set[str]:
        return {f.name for f in self.decision_fields}

    def default_for(self, target_name: str) -> Any:
        for d in self.decision_fields:
            if d.name == target_name:
                return d.default
        return None

    def default_input_map(self) -> Dict[str, Any]:
        """Return a complete input dictionary populated with each InputField's typed default."""
        out: Dict[str, Any] = {}
        for f in self.input_fields:
            if f.default is not None:
                out[f.name] = f.default
            elif f.type == "boolean":
                out[f.name] = False
            elif f.type in {"number", "integer"}:
                out[f.name] = 0
            elif f.values:
                out[f.name] = f.values[0]
            else:
                out[f.name] = ""
        return out


def _collect_refs_in_expr(expr: Any, refs: Set[str]) -> None:
    """Recursively collect FieldRef names from a CNL AST expression."""
    kind = getattr(expr, "kind", None)
    if kind == "field":
        refs.add(expr.name)
    elif kind == "bool_bin":
        _collect_refs_in_expr(expr.left, refs)
        _collect_refs_in_expr(expr.right, refs)
    elif kind == "not":
        _collect_refs_in_expr(expr.expr, refs)
    elif kind == "compare":
        _collect_refs_in_expr(expr.left, refs)
        _collect_refs_in_expr(expr.right, refs)
    elif kind == "arith":
        _collect_refs_in_expr(expr.left, refs)
        _collect_refs_in_expr(expr.right, refs)


def validate_rules_against_ontology(
    rules: List[Any], ontology: PolicyOntology
) -> Tuple[bool, List[str]]:
    """Ensure every CNL rule references only declared inputs/intermediate fields and declared decision outputs."""
    errors: List[str] = []
    valid_inputs = ontology.input_names()
    valid_decisions = ontology.decision_names()
    allowed_reads = valid_inputs | valid_decisions
    seen_targets: Dict[str, str] = {}

    for rule in rules:
        if rule.target in seen_targets:
            errors.append(
                f"Multiple rules target the same decision field '{rule.target}' "
                f"('{seen_targets[rule.target]}' and '{rule.rule_id}'); combine them into one IF/ELSE IF/ELSE chain."
            )
        else:
            seen_targets[rule.target] = rule.rule_id
        if rule.target not in valid_decisions:
            errors.append(
                f"Rule {rule.rule_id}: unknown decision target '{rule.target}' "
                f"(allowed: {sorted(valid_decisions)})"
            )
        for idx, branch in enumerate(rule.branches):
            if branch.condition is not None:
                refs: Set[str] = set()
                _collect_refs_in_expr(branch.condition, refs)
                unknown = refs - allowed_reads
                if unknown:
                    errors.append(
                        f"Rule {rule.rule_id} branch {idx}: unknown field reference(s) {sorted(unknown)}"
                    )
            if branch.target != rule.target:
                errors.append(
                    f"Rule {rule.rule_id} branch {idx}: mismatched target '{branch.target}' != '{rule.target}'"
                )

    return len(errors) == 0, errors
