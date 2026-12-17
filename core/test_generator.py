"""End-to-End 4-Layer Test Generator & Governance Auditor for PaCER.

Covers:
  Layer 1 (Prose -> CNL): Statutory threshold/exception probe scanning + Independent Prose-Only Scenario Generator vs OPA.
  Layer 2 (CNL -> Rego): Pure-Python CNL Reference Interpreter + OPA batch differential fuzzing + Rego mutation testing.
  Layer 3 (Ontology Calibration): Field reuse / singleton sprawl / overloaded constraint detection + 52-policy dormancy matrix.
  Layer 4 (E2E NL Grounding): Golden NL question -> OPA verdict -> citation & consistency verification on `nl_answer`.
"""

from __future__ import annotations

import json
import random
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Set, Tuple

from .cnl_parser import (
    ArithBinOp,
    BoolBinOp,
    CNLRule,
    CompareOp,
    FieldRef,
    ListLiteral,
    Literal,
    NotOp,
    eval_cnl_expr,
    parse_cnl_rules,
    rego_equal,
)
from .llm_pipeline import PaCEREngine
from .ontology import PolicyOntology
from .opa_runner import OPARunner
from .rego_compiler import RegoCompiler
from .roundtrip import RoundTripVerifier


# ---------------------------------------------------------------------------
# Layer 2A: Pure-Python Reference CNL Interpreter (Independent of OPA/Rego)
# ---------------------------------------------------------------------------

_rego_equal = rego_equal
eval_cnl_expr_python = eval_cnl_expr


def eval_cnl_rules_python(
    rules: List[CNLRule],
    ontology: PolicyOntology,
    input_data: Dict[str, Any],
) -> Dict[str, Any]:
    """Reference interpreter matching RegoCompiler's default/IF/ELSE-IF/ELSE + fired_rules semantics."""
    env: Dict[str, Any] = {}
    for f in ontology.input_fields:
        if f.name in input_data:
            env[f.name] = input_data[f.name]
        elif f.default is not None:
            env[f.name] = f.default
        elif f.type == "boolean":
            env[f.name] = False
        elif f.type in {"number", "integer"}:
            env[f.name] = 0
        elif f.values:
            env[f.name] = f.values[0]
        else:
            env[f.name] = ""
    for k, v in input_data.items():
        env[k] = v

    decisions: Dict[str, Any] = {df.name: df.default for df in ontology.decision_fields}
    for df in ontology.decision_fields:
        env[df.name] = df.default

    fired_rules: Set[str] = set()
    # Two-pass support if a rule reads another decision field
    for _ in range(2):
        for rule in rules:
            assigned = False
            for br in rule.branches:
                if br.condition is None:
                    if not assigned:
                        decisions[br.target] = br.value
                        env[br.target] = br.value
                        assigned = True
                else:
                    matched = eval_cnl_expr_python(br.condition, env)
                    if matched:
                        fired_rules.add(rule.rule_id)
                        if not assigned:
                            decisions[br.target] = br.value
                            env[br.target] = br.value
                            assigned = True

    return {
        "decision": decisions,
        "fired_rules": sorted(fired_rules),
    }


# ---------------------------------------------------------------------------
# Layer 2B: Boundary + Differential Fuzz Generator (CNL vs OPA Batch)
# ---------------------------------------------------------------------------

def _collect_ast_literals(node: Any, out_cmp: List[Tuple[str, str, Any]], refs: Set[str]) -> None:
    if isinstance(node, BoolBinOp):
        _collect_ast_literals(node.left, out_cmp, refs)
        _collect_ast_literals(node.right, out_cmp, refs)
    elif isinstance(node, NotOp):
        _collect_ast_literals(node.expr, out_cmp, refs)
    elif isinstance(node, CompareOp):
        if isinstance(node.left, FieldRef):
            refs.add(node.left.name)
            if isinstance(node.right, Literal):
                out_cmp.append((node.left.name, node.op, node.right.value))
            elif isinstance(node.right, ListLiteral):
                for it in node.right.items:
                    if isinstance(it, Literal):
                        out_cmp.append((node.left.name, "IN", it.value))
        if isinstance(node.right, FieldRef):
            refs.add(node.right.name)
            if isinstance(node.left, Literal):
                out_cmp.append((node.right.name, node.op, node.left.value))
    elif isinstance(node, FieldRef):
        refs.add(node.name)


def generate_cnl_boundary_cases(
    rules: List[CNLRule],
    ontology: PolicyOntology,
    max_cases: int = 28,
    seed: int = 42,
) -> Dict[str, Dict[str, Any]]:
    """Synthesize diverse boundary + fuzz inputs from the CNL AST + Ontology."""
    base: Dict[str, Any] = {}
    by_name = {f.name: f for f in ontology.input_fields}
    for f in ontology.input_fields:
        if f.default is not None:
            base[f.name] = f.default
        elif f.type == "boolean":
            base[f.name] = False
        elif f.type in {"number", "integer"}:
            base[f.name] = 0
        elif f.values:
            base[f.name] = f.values[0]
        else:
            base[f.name] = "default"

    comparisons: List[Tuple[str, str, Any]] = []
    refs: Set[str] = set()
    for r in rules:
        for br in r.branches:
            if br.condition is not None:
                _collect_ast_literals(br.condition, comparisons, refs)

    cases: Dict[str, Dict[str, Any]] = {"c_base": dict(base)}
    idx = 0

    def _add(inp: Dict[str, Any]) -> None:
        nonlocal idx
        if len(cases) < max_cases:
            cases[f"c_{idx:02d}"] = inp
            idx += 1

    # Boundary & literal probes per referenced field
    for fname, op, val in comparisons:
        if fname not in by_name:
            continue
        ftype = by_name[fname].type
        if isinstance(val, (int, float)) and not isinstance(val, bool) and op in {"<", "<=", ">", ">=", "==", "!="}:
            deltas = (-1, 0, 1) if ftype == "integer" or isinstance(val, int) else (-1.0, -0.01, 0.0, 0.01, 1.0)
            for d in deltas:
                probe = dict(base)
                cand = val + d
                probe[fname] = int(cand) if ftype == "integer" else round(float(cand), 4)
                _add(probe)
        elif isinstance(val, bool):
            probe = dict(base)
            probe[fname] = not val
            _add(probe)
        elif isinstance(val, str):
            probe = dict(base)
            probe[fname] = val
            _add(probe)

    # Toggle referenced boolean/enum fields
    for fname in sorted(refs):
        fdef = by_name.get(fname)
        if not fdef:
            continue
        if fdef.type == "boolean":
            for b in (True, False):
                p = dict(base)
                p[fname] = b
                _add(p)
        elif fdef.values:
            for v in fdef.values[:4]:
                p = dict(base)
                p[fname] = v
                _add(p)

    # Multi-field random combinations
    rng = random.Random(seed)
    ref_list = [f for f in sorted(refs) if f in by_name]
    num_lits = {fn: [v for f, _, v in comparisons if f == fn and isinstance(v, (int, float)) and not isinstance(v, bool)] for fn in ref_list}
    str_lits = {fn: [v for f, _, v in comparisons if f == fn and isinstance(v, str)] for fn in ref_list}

    while len(cases) < max_cases and ref_list:
        p = dict(base)
        for fn in ref_list:
            fdef = by_name[fn]
            if fdef.type == "boolean":
                p[fn] = rng.choice([True, False])
            elif fdef.values:
                pool = list(dict.fromkeys(fdef.values + str_lits.get(fn, [])))
                p[fn] = rng.choice(pool)
            elif fdef.type in {"number", "integer"}:
                cands = num_lits.get(fn) or [0, 3, 5, 10, 15, 25, 50, 65, 70]
                v = rng.choice(cands) + rng.choice([-1, 0, 1])
                p[fn] = int(v) if fdef.type == "integer" else float(v)
        _add(p)

    return cases


def verify_cnl_vs_rego_differential(
    policy_key: str,
    rules: List[CNLRule],
    ontology: PolicyOntology,
    opa_runner: OPARunner,
    rego_source: Optional[str] = None,
    max_cases: int = 24,
) -> Dict[str, Any]:
    """Run batch differential testing: Python CNL Reference Interpreter == OPA Rego `opa eval`."""
    if rego_source is None:
        rego_source, _ = RegoCompiler(package_name="pacer").compile(rules, ontology)

    cases = generate_cnl_boundary_cases(rules, ontology, max_cases=max_cases)
    batch_rego = "\n".join([
        "package batch",
        "import future.keywords.if",
        "results[k] := res if {",
        "    some k, inp in input",
        "    res := data.pacer.result with input as inp",
        "}",
    ])
    opa_res = opa_runner.eval_bundle(
        {"policy.rego": rego_source, "batch.rego": batch_rego},
        cases,
        query="data.batch.results",
    )
    if not opa_res["ok"] or not isinstance(opa_res.get("value"), dict):
        return {
            "policy_key": policy_key,
            "cases_tested": len(cases),
            "passed": False,
            "mismatches": [{"error": opa_res.get("error") or "Batch eval failed"}],
            "opa_ms": opa_res["latency_ms"],
        }

    opa_map = opa_res["value"]
    mismatches: List[Dict[str, Any]] = []
    for cid, inp in cases.items():
        py_out = eval_cnl_rules_python(rules, ontology, inp)
        opa_out = opa_map.get(cid, {})
        py_dec = py_out["decision"]
        opa_dec = opa_out.get("decision", {})
        diffs = {
            k: {"python": py_dec.get(k), "opa": opa_dec.get(k)}
            for k in py_dec
            if not _rego_equal(py_dec.get(k), opa_dec.get(k))
        }
        if diffs or sorted(py_out["fired_rules"]) != sorted(opa_out.get("fired_rules", [])):
            mismatches.append({
                "case_id": cid,
                "decision_diffs": diffs,
                "py_fired": py_out["fired_rules"],
                "opa_fired": sorted(opa_out.get("fired_rules", [])),
            })

    return {
        "policy_key": policy_key,
        "cases_tested": len(cases),
        "passed": len(mismatches) == 0,
        "mismatches": mismatches[:5],
        "opa_ms": opa_res["latency_ms"],
    }


def _mutate_first_code_line(rego_src: str, old: str, new: str) -> Optional[str]:
    """Replace `old` -> `new` on the first non-comment, non-default Rego rule/helper line."""
    lines = rego_src.splitlines()
    for i, ln in enumerate(lines):
        s = ln.lstrip()
        if not s or s.startswith("#") or s.startswith("default ") or s.startswith("package ") or s.startswith("import "):
            continue
        if old in ln:
            mutated = list(lines)
            mutated[i] = ln.replace(old, new, 1)
            return "\n".join(mutated) + ("\n" if rego_src.endswith("\n") else "")
    return None


def run_mutant_kill_check(
    rules: List[CNLRule],
    ontology: PolicyOntology,
    opa_runner: OPARunner,
) -> Dict[str, Any]:
    """Mutate compiled Rego (`>` <-> `>=`, `==` <-> `!=`, `true` <-> `false`) and ensure RoundTripVerifier catches 100%."""
    rego_src, test_src = RegoCompiler(package_name="pacer").compile(rules, ontology)
    verifier = RoundTripVerifier(opa_runner=opa_runner)

    candidates = [
        ("gt_to_ge", " > ", " >= "),
        ("le_to_lt", " <= ", " < "),
        ("eq_to_ne", " == ", " != "),
        ("true_to_false", ":= true", ":= false"),
        ("false_to_true", ":= false", ":= true"),
    ]
    mutants: List[Tuple[str, str]] = []
    for name, old, new in candidates:
        if name == "le_to_lt" and any(m[0] == "gt_to_ge" for m in mutants):
            continue
        if name == "false_to_true" and any(m[0] == "true_to_false" for m in mutants):
            continue
        m_src = _mutate_first_code_line(rego_src, old, new)
        if m_src:
            mutants.append((name, m_src))

    killed = 0
    survived: List[str] = []
    for name, m_rego in mutants:
        rt = verifier.verify(rules, m_rego, test_src)
        if not rt.passed:
            killed += 1
        else:
            survived.append(name)

    return {
        "total_mutants": len(mutants),
        "killed": killed,
        "survived": survived,
        "kill_rate_pct": round((killed / len(mutants) * 100.0) if mutants else 100.0, 1),
    }


# ---------------------------------------------------------------------------
# Layer 3: Ontology Calibration & Cross-Policy Diagnostics
# ---------------------------------------------------------------------------

def audit_ontology_calibration(
    bundle_items: List[Dict[str, Any]],
    ontology: PolicyOntology,
    engine: PaCEREngine,
) -> Dict[str, Any]:
    """Measure Input/Decision field reuse, singleton sprawl, overloaded directional clocks, and dormancy."""
    input_readers: Dict[str, Set[str]] = {f.name: set() for f in ontology.input_fields}
    decision_writers: Dict[str, Set[str]] = {d.name: set() for d in ontology.decision_fields}
    numeric_ops_by_field: Dict[str, Set[str]] = {}

    for item in bundle_items:
        key = item["key"]
        parsed = parse_cnl_rules(item["cnl_rules"])
        for rule in parsed:
            if rule.target in decision_writers:
                decision_writers[rule.target].add(key)
            for br in rule.branches:
                if br.condition is None:
                    continue
                cmps: List[Tuple[str, str, Any]] = []
                refs: Set[str] = set()
                _collect_ast_literals(br.condition, cmps, refs)
                for fn in refs:
                    if fn in input_readers:
                        input_readers[fn].add(key)
                for fn, op, val in cmps:
                    if fn in input_readers and op in {"<", "<=", ">", ">="}:
                        numeric_ops_by_field.setdefault(fn, set()).add(f"{op} {val} ({key})")

    unused_inputs = sorted([k for k, v in input_readers.items() if len(v) == 0])
    singleton_inputs = sorted([k for k, v in input_readers.items() if len(v) == 1])
    unused_decisions = sorted([k for k, v in decision_writers.items() if len(v) == 0])
    singleton_decisions = sorted([k for k, v in decision_writers.items() if len(v) == 1])

    # Detect clocks where policies mix upper-bound (<=) and lower-bound (>=) semantics on the same field
    overloaded_clocks: List[Dict[str, Any]] = []
    for fn, usages in sorted(numeric_ops_by_field.items()):
        has_lt = any(u.startswith("<") for u in usages)
        has_gt = any(u.startswith(">") for u in usages)
        if has_lt and has_gt:
            overloaded_clocks.append({
                "field": fn,
                "reason": "Mixed upper-bound (<= / <) and lower-bound (>= / >) constraints across policies",
                "usages": sorted(usages),
            })

    # Dormancy & cross-policy collision probe matrix across the full bundle
    dormancy_probes = [
        ("neutral_defaults", {}),
        ("appeal_without_misconduct", {
            "violation_type": "none",
            "appeal_ground": "ProceduralError",
            "appeal_or_accommodation_business_days": 8,
            "documentation_provided": True,
            "assessment_weight_pct": 65.0,
            "early_feedback_pct": 15.0,
        }),
        ("integrity_graduate_research", {
            "violation_type": "Plagiarism",
            "program_level": "graduate",
            "is_research_or_ethics_sensitive": True,
            "integrity_notice_business_days": 3,
            "requested_penalty": "DisciplinarySuspension",
            "designated_decision_maker": "Instructor",
            "prior_incidents_count": 0,
        }),
    ]
    probe_results: List[Dict[str, Any]] = []
    for probe_name, inp in dormancy_probes:
        res = engine.eval_family_bundle(ontology.domain_id, ontology, bundle_items, inp)
        probe_results.append({
            "probe": probe_name,
            "triggered_count": res.triggered_count,
            "triggered_policies": [r["key"] for r in res.policy_results if r["triggered"]],
            "conflicts": res.conflicts,
            "blocking_policies": res.verdict.get("blocking_policies", []),
        })

    return {
        "total_policies_analyzed": len(bundle_items),
        "input_fields_total": len(ontology.input_fields),
        "decision_fields_total": len(ontology.decision_fields),
        "unused_inputs": unused_inputs,
        "singleton_inputs": singleton_inputs,
        "unused_decisions": unused_decisions,
        "singleton_decisions": singleton_decisions,
        "overloaded_clocks": overloaded_clocks,
        "top_shared_inputs": sorted(
            [(fn, len(pks)) for fn, pks in input_readers.items()],
            key=lambda x: (-x[1], x[0]),
        )[:8],
        "top_shared_decisions": sorted(
            [(fn, len(pks)) for fn, pks in decision_writers.items()],
            key=lambda x: (-x[1], x[0]),
        )[:8],
        "dormancy_probes": probe_results,
    }


# ---------------------------------------------------------------------------
# Layer 1: Prose -> CNL Probes & Independent Prose-Only Scenario Audit
# ---------------------------------------------------------------------------

_SECTION_HEADING_NUM_RE = re.compile(r"(?:^|\n)\s*#{1,6}\s+[^\n]+|\b(?:Section|Procedures|Appendix|Policy)\s+\d+(?:\.\d+)*\b", re.IGNORECASE)
_BARE_SECTION_NUM_RE = re.compile(r"(?:^|\s)(\d+\.\d+(?:\.\d+)?)\s+(?=[A-Z])")
_PROSE_NUM_RE = re.compile(
    r"\b(\d+(?:\.\d+)?)\s*(%|percent\b|business\s+days?\b|calendar\s+days?\b|days?\b|months?\b|hours?\b|years?\b|assessments?\b)",
    re.IGNORECASE,
)


def extract_prose_number_probes(prose: str, rules: List[CNLRule]) -> Dict[str, Any]:
    """Compare statutory numbers/units mentioned in Prose (excluding section headings) against CNL literals."""
    scrubbed = _SECTION_HEADING_NUM_RE.sub(" ", prose)
    scrubbed = _BARE_SECTION_NUM_RE.sub(" ", scrubbed)
    prose_nums: Dict[float, Set[str]] = {}
    for m in _PROSE_NUM_RE.finditer(scrubbed):
        try:
            num = float(m.group(1))
            unit = m.group(2).lower()
            prose_nums.setdefault(num, set()).add(unit)
        except ValueError:
            pass

    cnl_nums: Set[float] = set()
    for r in rules:
        for br in r.branches:
            if br.condition is None:
                continue
            cmps: List[Tuple[str, str, Any]] = []
            _collect_ast_literals(br.condition, cmps, set())
            for _, _, v in cmps:
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    cnl_nums.add(float(v))

    captured = sorted([n for n in prose_nums if n in cnl_nums])
    missing = sorted([(n, sorted(u)) for n, u in prose_nums.items() if n not in cnl_nums])
    return {
        "prose_numeric_thresholds": sorted([(n, sorted(u)) for n, u in prose_nums.items()]),
        "cnl_numeric_literals": sorted(cnl_nums),
        "captured_in_cnl": captured,
        "missing_from_cnl": missing,
    }


PROSE_ORACLE_SCENARIO_SYSTEM = """You are an independent QA test-case generator auditing policy compliance.
Read ONLY the provided POLICY PROSE and ONTOLOGY SCHEMA (you do NOT see any CNL or Rego).
Generate 4 concrete, unambiguous test scenarios covering:
1) `compliant` — clearly satisfies a major rule in the policy
2) `violation` — clearly violates a major prohibition/limit in the policy
3) `boundary` — sits right ON an exact numeric boundary mentioned in the prose (e.g., exactly 5 days, exactly 65%, exactly 10 days)
4) `exception` — exercises a documented exception/override in the prose (e.g., graduate/MD exemption, documented medical deferral, Senate approval)

For each case, set ONLY the `expected_decisions` fields that the prose unambiguously determines (omit unrelated fields).
Populate `input` using exact field names and `values` from `ontology.input_fields`.
If `ontology.input_fields` includes `policy_topic`, ALWAYS set `policy_topic` in every scenario's `input` to the matching topic enum value for the policy under audit (e.g., `'accommodation'`, `'academic_standing'`, `'grade_appeal'`, `'course_management'`, `'academic_integrity'`, `'admissions'`, `'final_exam'`, `'src_research'`).

Return ONLY JSON:
{
  "scenarios": [
    {
      "case_id": "S1_compliant",
      "case_type": "compliant|violation|boundary|exception",
      "section_ref": "Section X.Y",
      "prose_quote": "verbatim 1-sentence quote from prose",
      "input": { ... },
      "expected_decisions": { "<decision_field>": true }
    }
  ]
}"""


def audit_prose_to_cnl_llm(
    policy_key: str,
    prose: str,
    rego_source: str,
    ontology: PolicyOntology,
    engine: PaCEREngine,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    """Independently generate Prose-grounded test cases (no CNL/Rego shown) and run them against OPA."""
    excerpt = prose[:28000] if len(prose) > 28000 else prose
    prompt = (
        f"POLICY KEY: {policy_key}\n"
        f"ONTOLOGY INPUT & DECISION SCHEMA:\n{ontology.model_dump_json(indent=2)}\n\n"
        f"OFFICIAL POLICY PROSE:\n{excerpt}"
    )
    res = engine.llm.call_json(PROSE_ORACLE_SCENARIO_SYSTEM, prompt, model_override=model, max_tokens=1800)
    scenarios = res["json"].get("scenarios", [])

    passed_cnt = 0
    findings: List[Dict[str, Any]] = []
    base_defaults = ontology.default_input_map()
    for sc in scenarios:
        inp = {**base_defaults, **(sc.get("input") or {})}
        exp = sc.get("expected_decisions", {})
        ev = engine.opa.eval(rego_source, inp, query="data.pacer.result")
        actual_dec = (ev.get("value") or {}).get("decision", {}) if ev["ok"] else {}
        diffs = {
            k: {"expected_from_prose": v, "actual_opa": actual_dec.get(k)}
            for k, v in exp.items()
            if k in actual_dec and not _rego_equal(actual_dec.get(k), v)
        }
        ok = ev["ok"] and len(diffs) == 0
        if ok:
            passed_cnt += 1
        findings.append({
            "case_id": sc.get("case_id", ""),
            "case_type": sc.get("case_type", ""),
            "section_ref": sc.get("section_ref", ""),
            "prose_quote": sc.get("prose_quote", ""),
            "passed": ok,
            "mismatches": diffs,
            "error": ev.get("error"),
        })

    return {
        "policy_key": policy_key,
        "scenarios_tested": len(scenarios),
        "scenarios_passed": passed_cnt,
        "findings": findings,
        "tokens": {"prompt": res["prompt_tokens"], "completion": res["completion_tokens"]},
    }


# ---------------------------------------------------------------------------
# Layer 4: E2E NL Grounding Auditor
# ---------------------------------------------------------------------------

_CITED_RULE_RE = re.compile(r"\b(TMU\d+-\d+|R-\d+|RULE-\d+|BK-\d+|AC-\d+|EXP-\d+)\b")


def check_nl_answer_grounding(
    nl_answer: str,
    fired_rules: List[str],
    verdict: Dict[str, Any],
) -> Dict[str, Any]:
    """Verify the LLM's natural-language answer cites only genuinely fired rules and doesn't invert OPA blocks."""
    cited = set(_CITED_RULE_RE.findall(nl_answer))
    fired_set = set(fired_rules)
    fabricated = sorted(cited - fired_set)
    low = nl_answer.lower()
    blocked = bool(verdict.get("blocking_policies"))
    inversion = blocked and ("no policies block" in low or "everything is permitted" in low)
    return {
        "cited_rules": sorted(cited),
        "fabricated_citations": fabricated,
        "verdict_inversion": inversion,
        "grounded": len(fabricated) == 0 and not inversion and bool(nl_answer.strip()),
    }


# ---------------------------------------------------------------------------
# Unified End-to-End Audit Runner (Layers 1–4)
# ---------------------------------------------------------------------------

def run_full_family_audit(
    engine: PaCEREngine,
    family_id: str,
    ontology: PolicyOntology,
    bundle_items: List[Dict[str, Any]],
    prose_by_key: Dict[str, str],
    *,
    prose_audit_keys: Optional[List[str]] = None,
    e2e_questions: Optional[List[str]] = None,
    model: Optional[str] = None,
    workers: int = 4,
) -> Dict[str, Any]:
    """Execute Layers 2 & 3 across every policy in the family, plus optional LLM Layers 1 & 4."""
    layer2_results: List[Dict[str, Any]] = []
    prose_probes: List[Dict[str, Any]] = []
    total_fuzz_cases = 0
    diff_failures: List[Dict[str, Any]] = []

    for item in bundle_items:
        key = item["key"]
        rules = parse_cnl_rules(item["cnl_rules"])
        diff = verify_cnl_vs_rego_differential(key, rules, ontology, engine.opa, max_cases=24)
        total_fuzz_cases += diff["cases_tested"]
        if not diff["passed"]:
            diff_failures.append(diff)
        layer2_results.append({
            "key": key,
            "cases_tested": diff["cases_tested"],
            "passed": diff["passed"],
            "opa_ms": diff["opa_ms"],
        })
        if key in prose_by_key:
            pr = extract_prose_number_probes(prose_by_key[key], rules)
            if pr["missing_from_cnl"]:
                prose_probes.append({"key": key, **pr})

    # Mutation check on first 3 representative policies
    mutant_reports: List[Dict[str, Any]] = []
    for item in bundle_items[:3]:
        m_rep = run_mutant_kill_check(parse_cnl_rules(item["cnl_rules"]), ontology, engine.opa)
        mutant_reports.append({"key": item["key"], **m_rep})

    layer3 = audit_ontology_calibration(bundle_items, ontology, engine)

    layer1_llm: List[Dict[str, Any]] = []
    if prose_audit_keys:
        by_key = {it["key"]: it for it in bundle_items}
        targets = [k for k in prose_audit_keys if k in by_key and k in prose_by_key]

        def _audit_one(k: str) -> Dict[str, Any]:
            local_eng = PaCEREngine(llm_client=engine.llm, opa_runner=engine.opa)
            rules = parse_cnl_rules(by_key[k]["cnl_rules"])
            rego_src, _ = RegoCompiler(package_name="pacer").compile(rules, ontology)
            return audit_prose_to_cnl_llm(k, prose_by_key[k], rego_src, ontology, local_eng, model=model)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_audit_one, k) for k in targets]
            for fut in as_completed(futs):
                layer1_llm.append(fut.result())

    layer4_e2e: List[Dict[str, Any]] = []
    if e2e_questions:
        for q in e2e_questions:
            qres = engine.query_family_policies(family_id, q, ontology, bundle_items, model=model)
            all_fired = [fid for pr in qres.policy_results for fid in pr.get("fired_rules", [])]
            gcheck = check_nl_answer_grounding(qres.nl_answer, all_fired, qres.verdict)
            layer4_e2e.append({
                "question": q,
                "triggered_count": qres.triggered_count,
                "conflicts": qres.conflicts,
                "nl_answer": qres.nl_answer,
                "grounding": gcheck,
            })

    return {
        "family_id": family_id,
        "ontology_version": ontology.version,
        "layer2_differential": {
            "policies_verified": len(layer2_results),
            "total_fuzz_cases": total_fuzz_cases,
            "all_passed": len(diff_failures) == 0,
            "failures": diff_failures,
            "mutant_kill_checks": mutant_reports,
        },
        "layer3_ontology_calibration": layer3,
        "layer1_prose_probe_gaps": prose_probes,
        "layer1_prose_oracle_llm": layer1_llm,
        "layer4_e2e_grounding": layer4_e2e,
    }
