"""Comprehensive regression test suite for PaCER parsing, boundaries, ontology, conflicts, and LLM error recovery."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List

if "PaCER" not in sys.modules and importlib.util.find_spec("PaCER") is None:
    _s = importlib.util.spec_from_file_location("_tests_bootstrap", Path(__file__).resolve().parent / "__init__.py")
    if _s and _s.loader:
        _s.loader.exec_module(importlib.util.module_from_spec(_s))

from PaCER.core.cnl_parser import (
    CNLParseError,
    parse_cnl_rules,
    rules_semantically_equal,
)
from PaCER.core.llm_pipeline import PaCEREngine
from PaCER.core.ontology import (
    DecisionField,
    InputField,
    PolicyOntology,
    validate_rules_against_ontology,
)
from PaCER.policies.presets import (
    PRESET_POLICIES,
    get_family_ontology,
    get_preset,
    resolve_family_bundle_items,
)
from PaCER.policies.tmu_library import (
    TMU_SENATE_ONTOLOGY,
    get_tmu_policy,
    list_tmu_policies,
    load_compiled_tmu_artifact,
)


class _StubLLMClient:
    """Offline stub mimicking OpenAIJSONClient responses or errors for pipeline recovery tests."""

    def __init__(self, responses: List[Any], model: str = "stub-model"):
        self.responses = list(responses)
        self.model = model
        self.api_key = "stub-key"
        self.calls: List[Dict[str, Any]] = []

    def call_json(
        self,
        system_prompt: str,
        user_prompt: str,
        model_override: str = None,
        temperature: float = 0.0,
        max_tokens: int = 2500,
    ) -> Dict[str, Any]:
        self.calls.append({"system": system_prompt, "user": user_prompt})
        if not self.responses:
            raise RuntimeError("No more stub responses")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return {
            "json": item,
            "prompt_tokens": 50,
            "completion_tokens": 25,
            "latency_ms": 1.5,
            "model": model_override or self.model,
        }


class TestPaCEREdgeCasesAndParsing(unittest.TestCase):
    def setUp(self) -> None:
        self.eng = PaCEREngine()

    def test_boundary_strictness_65_and_50_caps_and_timelines(self) -> None:
        """65.0 is permitted (<=65), 65.01 violates hard cap; 50.0 vs 50.01; 5 vs 6 days; 10 vs 11 days."""
        p166 = get_preset("tmu_policy166_course_management")
        a166 = self.eng.compile_deterministic(p166["prose"], p166["ontology"], p166["cnl"])

        base_166 = {
            "program_level": "undergraduate",
            "independent_assessments_count": 3,
            "early_feedback_pct": 25.0,
            "senate_or_body_approval": False,
            "course_notice_business_days": 5,
            "documentation_provided": False,
            "extenuating_circumstances": False,
        }

        # Exact boundaries: 50.0 -> COMPLIANT; 50.01 -> EXCEEDS_50_RECOMMENDATION; 65.0 -> permitted; 65.01 -> blocked
        cases = [
            (50.0, "COMPLIANT", True, True),
            (50.01, "EXCEEDS_50_RECOMMENDATION", True, True),
            (65.0, "EXCEEDS_50_RECOMMENDATION", True, True),
            (65.01, "VIOLATION_OVER_65_CAP", False, False),
        ]
        for weight, exp_note, exp_perm, exp_comp in cases:
            with self.subTest(assessment_weight_pct=weight):
                dec = self.eng.opa.eval(a166.rego_source, {**base_166, "assessment_weight_pct": weight})["value"]["decision"]
                self.assertEqual(dec["course_management_note"], exp_note)
                self.assertEqual(dec["exam_or_assessment_permitted"], exp_perm)
                self.assertEqual(dec["course_management_compliant"], exp_comp)

        # Documented + extenuating deferral allows >65% final exam under Policy 166
        dec_defer = self.eng.opa.eval(
            a166.rego_source,
            {**base_166, "assessment_weight_pct": 75.0, "documentation_provided": True, "extenuating_circumstances": True},
        )["value"]["decision"]
        self.assertTrue(dec_defer["exam_or_assessment_permitted"])
        self.assertTrue(dec_defer["course_management_compliant"])

        # Policy 60 exact 5-day boundary
        p60 = get_preset("tmu_policy60_academic_integrity")
        a60 = self.eng.compile_deterministic(p60["prose"], p60["ontology"], p60["cnl"])
        d_5 = self.eng.opa.eval(a60.rego_source, {"violation_type": "Plagiarism", "integrity_notice_business_days": 5})["value"]["decision"]
        d_6 = self.eng.opa.eval(a60.rego_source, {"violation_type": "Plagiarism", "integrity_notice_business_days": 6})["value"]["decision"]
        self.assertTrue(d_5["integrity_notice_timely"])
        self.assertFalse(d_6["integrity_notice_timely"])

        # Policy 168 exact 10-day filing boundary
        p168 = get_preset("tmu_policy168_grade_appeals")
        a168 = self.eng.compile_deterministic(p168["prose"], p168["ontology"], p168["cnl"])
        d_10 = self.eng.opa.eval(
            a168.rego_source,
            {"appeal_ground": "ProceduralError", "appeal_or_accommodation_business_days": 10, "documentation_provided": True},
        )["value"]["decision"]
        d_11 = self.eng.opa.eval(
            a168.rego_source,
            {"appeal_ground": "ProceduralError", "appeal_or_accommodation_business_days": 11, "documentation_provided": True},
        )["value"]["decision"]
        self.assertTrue(d_10["appeal_or_accommodation_eligible"])
        self.assertFalse(d_11["appeal_or_accommodation_eligible"])

    def test_policy60_vacuous_dormancy_when_no_misconduct(self) -> None:
        """Policy 60 must stay silent & non-blocking when violation_type == 'none', even with appeal days == 8."""
        items = resolve_family_bundle_items("tmu_senate", ["policy_60", "policy_166", "policy_168"])
        res = self.eng.eval_family_bundle(
            family_id="tmu_senate",
            ontology=get_family_ontology("tmu_senate"),
            bundle_items=items,
            input_data={
                "violation_type": "none",
                "requested_penalty": "DisciplinarySuspension",
                "designated_decision_maker": "Instructor",
                "prior_incidents_count": 0,
                "appeal_or_accommodation_business_days": 8,
                "program_level": "undergraduate",
                "assessment_weight_pct": 65.0,
                "independent_assessments_count": 3,
                "early_feedback_pct": 15.0,
                "appeal_ground": "ProceduralError",
                "appeal_level": "DepartmentChair",
                "documentation_provided": True,
            },
        )
        self.assertEqual(res.error, "")
        by_key = {r["key"]: r for r in res.policy_results}
        self.assertFalse(by_key["policy_60"]["triggered"])
        self.assertEqual(by_key["policy_60"]["fired_rules"], [])
        self.assertNotIn("policy_60", res.verdict.get("blocking_policies", []))
        self.assertNotIn("policy_60", res.verdict.get("non_compliant_policies", []))
        self.assertTrue(res.verdict["course_drop_permitted"])
        self.assertEqual(res.triggered_count, 2)

    def test_cnl_lexer_and_parser_syntax_errors(self) -> None:
        """Malformed CNL strings and legacy L4 CNL files raise CNLParseError with clear diagnostics."""
        # Optional RULE prefix shorthand parses cleanly with default_rule_id
        shorthand = parse_cnl_rules(["IF amount > 10 THEN SET allow = true."])
        self.assertEqual(shorthand[0].rule_id, "RULE-01")

        bad_cases = [
            "RULE BAD IF amount > 10 THEN SET allow = true.",  # missing colon after RULE ID
            "RULE R-01: IF THEN SET allow = true.",  # empty condition
            "RULE R-01: IF amount > 10 SET allow = true.",  # missing THEN
            "RULE R-02: IF name == 'unterminated THEN SET allow = true.",  # unclosed string literal
            "RULE R-03: IF ((amount > 10) THEN SET allow = true.",  # missing closing paren
            "RULE R-04: IF amount === 10 THEN SET allow = true.",  # bad operator
            "RULE R-05: IF amount > 10 THEN SET allow = true unexpected_token.",  # trailing junk
            "it is assumed by default that an applicant is eligible is false.\n@rule(r1).",  # legacy L4 CNL
        ]
        for text in bad_cases:
            with self.subTest(cnl=text[:40]):
                with self.assertRaises(CNLParseError):
                    parse_cnl_rules([text])

    def test_ontology_validation_and_duplicate_target_errors(self) -> None:
        """Undeclared inputs/decisions and duplicate rules writing the same target are rejected."""
        ont = PolicyOntology(
            domain_id="test_dom",
            domain_name="Test",
            input_fields=[InputField(name="score", type="number", default=0)],
            decision_fields=[DecisionField(name="passed", type="boolean", default=False)],
        )
        # Undeclared input field
        r_bad_in = parse_cnl_rules(["RULE R-1: IF unknown_var > 5 THEN SET passed = true."])
        ok, errs = validate_rules_against_ontology(r_bad_in, ont)
        self.assertFalse(ok)
        self.assertTrue(any("unknown_var" in e for e in errs))

        # Undeclared decision field
        r_bad_out = parse_cnl_rules(["RULE R-2: IF score > 5 THEN SET unknown_dec = true."])
        ok2, errs2 = validate_rules_against_ontology(r_bad_out, ont)
        self.assertFalse(ok2)
        self.assertTrue(any("unknown_dec" in e for e in errs2))

        # Multiple conflicting rules writing the same decision target
        r_dup = parse_cnl_rules([
            "RULE R-03: IF score >= 50 THEN SET passed = true.",
            "RULE R-04: IF score < 50 THEN SET passed = false.",
        ])
        ok3, errs3 = validate_rules_against_ontology(r_dup, ont)
        self.assertFalse(ok3)
        self.assertTrue(any("Multiple rules" in e or "passed" in e for e in errs3))

    def test_strict_boundary_and_ast_roundtrip_tamper_detection(self) -> None:
        """RoundTripVerifier & AST comparator catch operator drift (> vs >=) and value tampering."""
        r_gt = parse_cnl_rules(["RULE CAP: IF weight > 65.0 THEN SET flag = true ELSE SET flag = false."])
        r_ge = parse_cnl_rules(["RULE CAP: IF weight >= 65.0 THEN SET flag = true ELSE SET flag = false."])
        eq, reason = rules_semantically_equal(r_gt[0], r_ge[0])
        self.assertFalse(eq, "'>' and '>=' must NOT be treated as equivalent")
        self.assertTrue(reason)

        p166 = get_preset("tmu_policy166_course_management")
        orig_rules = parse_cnl_rules(p166["cnl"])
        a166 = self.eng.compile_deterministic(p166["prose"], p166["ontology"], p166["cnl"])
        tampered_rego = a166.rego_source.replace("EXCEEDS_50_RECOMMENDATION", "EXCEEDS_50_TAMPERED")
        rt = self.eng.verifier.verify(orig_rules, tampered_rego, a166.test_source)
        self.assertFalse(rt.passed)
        self.assertLess(rt.ast_parity_pct, 100.0)
        self.assertTrue(len(rt.discrepancies) > 0)

    def test_tmu_corpus_boilerplate_and_all_52_v2_policies_valid(self) -> None:
        """All 52 TMU policies load cleanly without nav fluff, validate against TMU v2 ontology, and pass 100% parity."""
        tmu_rows = list_tmu_policies()
        self.assertEqual(len(tmu_rows), 52)
        preset_tmu_keys = {p["tmu_key"]: p for p in PRESET_POLICIES.values() if p.get("tmu_key")}

        for row in tmu_rows:
            k = row["key"]
            with self.subTest(policy=k):
                doc_full = get_tmu_policy(k, full_text=True)
                self.assertIsNotNone(doc_full)
                self.assertFalse(doc_full["truncated"])
                self.assertNotIn("Swipe to see more", doc_full["prose"])
                self.assertNotIn("Back to top", doc_full["prose"])

                if k in preset_tmu_keys:
                    art = self.eng.compile_deterministic(
                        preset_tmu_keys[k]["prose"],
                        TMU_SENATE_ONTOLOGY,
                        preset_tmu_keys[k]["cnl"],
                    ).model_dump()
                else:
                    art = load_compiled_tmu_artifact(k)
                    self.assertIsNotNone(art, f"Missing compiled artifact for {k}")

                self.assertEqual(art["ontology"]["domain_id"], "tmu_senate")
                self.assertEqual(art["ontology"]["version"], "4.0.0")
                parsed = parse_cnl_rules(art["cnl_rules_text"])
                self.assertGreater(len(parsed), 0)
                ok, errs = validate_rules_against_ontology(parsed, TMU_SENATE_ONTOLOGY)
                self.assertTrue(ok, f"Ontology errors in {k}: {errs}")
                self.assertTrue(art["roundtrip"]["passed"], f"Roundtrip failed in {k}")
                self.assertEqual(art["roundtrip"]["ast_parity_pct"], 100.0)

        # Check excerpt truncation works cleanly on long documents when full_text=False
        doc_short = get_tmu_policy("policy_168", full_text=False, max_chars=24000)
        self.assertTrue(doc_short["truncated"])
        self.assertIn("[Truncated at", doc_short["prose"])

    def test_cross_policy_conflicts_zero_false_positives_and_true_clash(self) -> None:
        """Orthogonal policies produce [] conflicts; genuine contradiction on course_drop_permitted flags cleanly."""
        items_trio = resolve_family_bundle_items("tmu_senate", ["policy_60", "policy_166", "policy_168"])
        no_clash = self.eng.eval_family_bundle(
            family_id="tmu_senate",
            ontology=TMU_SENATE_ONTOLOGY,
            bundle_items=items_trio,
            input_data={
                "violation_type": "Plagiarism",
                "program_level": "graduate",
                "integrity_notice_business_days": 3,
                "course_notice_business_days": 5,
                "appeal_or_accommodation_business_days": 7,
                "assessment_weight_pct": 70.0,
                "documentation_provided": True,
                "appeal_ground": "Prejudice",
                "appeal_level": "Dean",
            },
        )
        self.assertEqual(no_clash.error, "")
        self.assertEqual(no_clash.conflicts, [])
        self.assertEqual(no_clash.verdict["highest_escalation"], "HRS_OR_SRC")

        # Synthetic opposing rules on the exact same shared action (`course_drop_permitted`) MUST trigger a conflict
        clashing_items = [
            {
                "key": "policy_a_hold",
                "policy_number": "A",
                "title": "Policy A: Hold Blocks Drop",
                "cnl_rules": [
                    "RULE A-01: IF violation_type == 'Plagiarism' THEN SET course_drop_permitted = false ELSE SET course_drop_permitted = true."
                ],
            },
            {
                "key": "policy_b_retro",
                "policy_number": "B",
                "title": "Policy B: Retroactive Drop Permitted",
                "cnl_rules": [
                    "RULE B-01: IF documentation_provided == true THEN SET course_drop_permitted = true ELSE SET course_drop_permitted = false."
                ],
            },
        ]
        clash = self.eng.eval_family_bundle(
            family_id="tmu_senate",
            ontology=TMU_SENATE_ONTOLOGY,
            bundle_items=clashing_items,
            input_data={"violation_type": "Plagiarism", "documentation_provided": True},
        )
        self.assertEqual(clash.error, "")
        self.assertEqual(len(clash.conflicts), 1)
        self.assertIn("course_drop_permitted", clash.conflicts[0])

    def test_llm_pipeline_reflection_repair_and_query_fallbacks(self) -> None:
        """Offline stub tests LLM self-repair recovery, query fallback, and synthesis failure handling."""
        # 1) Compile self-repair: Attempt 1 uses undeclared field -> Attempt 2 succeeds against TMU_SENATE_ONTOLOGY
        stub_compile = _StubLLMClient([
            {"cnl_rules": ["RULE BAD-01: IF non_existent_flag == true THEN SET course_drop_permitted = false."]},
            {"cnl_rules": ["RULE GOOD-01: IF violation_type == 'Plagiarism' THEN SET course_drop_permitted = false ELSE SET course_drop_permitted = true."]},
        ])
        eng_comp = PaCEREngine(llm_client=stub_compile)
        compiled = eng_comp.compile_from_prose(
            "Students under plagiarism investigation cannot drop courses.",
            fixed_ontology=TMU_SENATE_ONTOLOGY,
            max_reflections=2,
        )
        self.assertEqual(compiled.reflection_attempts, 2)
        self.assertTrue(compiled.roundtrip.passed)
        self.assertEqual(compiled.roundtrip.ast_parity_pct, 100.0)
        self.assertIn("non_existent_flag", stub_compile.calls[1]["user"])

        # Exhausting max_reflections raises RuntimeError cleanly
        eng_fail = PaCEREngine(llm_client=_StubLLMClient([
            {"cnl_rules": ["RULE X: IF bad_field == 1 THEN SET bad_out = 2."]},
            {"cnl_rules": ["RULE X: IF still_bad == 1 THEN SET bad_out = 2."]},
        ]))
        with self.assertRaises(RuntimeError):
            eng_fail.compile_from_prose("Bad rules", fixed_ontology=TMU_SENATE_ONTOLOGY, max_reflections=2)

        # 2) Query: invalid opa_query falls back to data.pacer.result, and synthesis RuntimeError degrades gracefully
        stub_query = _StubLLMClient([
            {
                "extracted_input": {"violation_type": "Plagiarism"},
                "opa_query": "data.pacer.does_not_exist",
                "explanation_hint": "Plagiarism detected.",
            },
            RuntimeError("Transient LLM synthesis error"),
        ])
        eng_q = PaCEREngine(llm_client=stub_query)
        res = eng_q.query_policy(
            "Can the student drop?",
            TMU_SENATE_ONTOLOGY,
            compiled.cnl_rules_text,
            compiled.rego_source,
        )
        self.assertEqual(res.opa_query, "data.pacer.result")
        self.assertFalse(res.opa_result["decision"]["course_drop_permitted"])
        self.assertIn("Deterministic OPA result", res.nl_answer)


if __name__ == "__main__":
    unittest.main()
