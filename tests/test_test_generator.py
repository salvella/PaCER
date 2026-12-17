"""Tests for PaCER 4-layer E2E test generator & diagnostics."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

if "PaCER" not in sys.modules and importlib.util.find_spec("PaCER") is None:
    _s = importlib.util.spec_from_file_location("_tests_bootstrap", Path(__file__).resolve().parent / "__init__.py")
    if _s and _s.loader:
        _s.loader.exec_module(importlib.util.module_from_spec(_s))

from PaCER.core.cnl_parser import parse_cnl_rules
from PaCER.core.llm_pipeline import PaCEREngine
from PaCER.core.test_generator import (
    audit_prose_to_cnl_llm,
    check_nl_answer_grounding,
    eval_cnl_rules_python,
    extract_prose_number_probes,
    run_full_family_audit,
    run_mutant_kill_check,
    verify_cnl_vs_rego_differential,
)
from PaCER.policies.presets import get_family_ontology, get_preset, resolve_family_bundle_items
from PaCER.policies.tmu_library import TMU_SENATE_ONTOLOGY, get_tmu_policy


class _StubProseOracleClient:
    def __init__(self, payload):
        self.payload = payload
        self.model = "stub"
        self.api_key = "stub"

    def call_json(self, system_prompt, user_prompt, model_override=None, temperature=0.0, max_tokens=2500):
        return {
            "json": self.payload,
            "prompt_tokens": 40,
            "completion_tokens": 20,
            "latency_ms": 1.0,
            "model": "stub",
        }


class TestTestGenerator(unittest.TestCase):
    def setUp(self) -> None:
        self.eng = PaCEREngine()

    def test_differential_python_vs_opa_across_tmu_trio_and_banking(self) -> None:
        """Pure-Python CNL interpreter matches OPA Rego 100% across boundary + fuzz inputs."""
        for pid in ("tmu_policy60_academic_integrity", "tmu_policy166_course_management", "tmu_policy168_grade_appeals", "banking77_plus"):
            with self.subTest(preset=pid):
                p = get_preset(pid)
                rules = parse_cnl_rules(p["cnl"])
                diff = verify_cnl_vs_rego_differential(pid, rules, p["ontology"], self.eng.opa, max_cases=25)
                self.assertTrue(diff["passed"], diff["mismatches"])

    def test_mutant_kill_rate_100_percent(self) -> None:
        p166 = get_preset("tmu_policy166_course_management")
        m_rep = run_mutant_kill_check(parse_cnl_rules(p166["cnl"]), p166["ontology"], self.eng.opa)
        self.assertGreater(m_rep["total_mutants"], 0)
        self.assertEqual(m_rep["kill_rate_pct"], 100.0, m_rep["survived"])

    def test_full_offline_audit_across_52_tmu_policies(self) -> None:
        """Run offline Layers 2 & 3 across all 52 TMU policies and verify 100% CNL-vs-Rego parity."""
        items = resolve_family_bundle_items("tmu_senate", None)
        self.assertEqual(len(items), 52)
        prose_by_key = {
            it["key"]: (get_tmu_policy(it["key"], full_text=True) or {}).get("prose", "")
            for it in items
        }
        report = run_full_family_audit(
            engine=self.eng,
            family_id="tmu_senate",
            ontology=TMU_SENATE_ONTOLOGY,
            bundle_items=items,
            prose_by_key=prose_by_key,
        )
        l2 = report["layer2_differential"]
        self.assertEqual(l2["policies_verified"], 52)
        self.assertTrue(l2["all_passed"], l2["failures"])
        self.assertGreaterEqual(l2["total_fuzz_cases"], 500)

        l3 = report["layer3_ontology_calibration"]
        self.assertEqual(l3["total_policies_analyzed"], 52)
        # Verify the appeal_without_misconduct probe triggers Policy 166/168 and excludes Policy 60 cleanly
        appeal_probe = [x for x in l3["dormancy_probes"] if x["probe"] == "appeal_without_misconduct"][0]
        self.assertNotIn("policy_60", appeal_probe["triggered_policies"])
        self.assertIn("policy_166", appeal_probe["triggered_policies"])
        self.assertIn("policy_168", appeal_probe["triggered_policies"])

    def test_prose_probes_oracle_stub_and_nl_grounding(self) -> None:
        p166 = get_preset("tmu_policy166_course_management")
        rules = parse_cnl_rules(p166["cnl"])
        probes = extract_prose_number_probes(p166["prose"], rules)
        self.assertIn(65.0, probes["captured_in_cnl"])
        self.assertIn(50.0, probes["captured_in_cnl"])
        self.assertIn(20.0, probes["captured_in_cnl"])
        self.assertNotIn(5.3, [n for n, _ in probes["prose_numeric_thresholds"]])

        stub = _StubProseOracleClient({
            "scenarios": [
                {
                    "case_id": "S_65_ok",
                    "case_type": "boundary",
                    "section_ref": "5.3.6",
                    "prose_quote": "in no case shall it be worth more than 65%",
                    "input": {"assessment_weight_pct": 65.0, "early_feedback_pct": 25.0},
                    "expected_decisions": {"exam_or_assessment_permitted": True},
                },
                {
                    "case_id": "S_70_fail",
                    "case_type": "violation",
                    "section_ref": "5.3.6",
                    "prose_quote": "in no case shall it be worth more than 65%",
                    "input": {"assessment_weight_pct": 70.0, "documentation_provided": False},
                    "expected_decisions": {"exam_or_assessment_permitted": False},
                },
            ]
        })
        eng_stub = PaCEREngine(llm_client=stub)
        art = self.eng.compile_deterministic(p166["prose"], p166["ontology"], p166["cnl"])
        l1 = audit_prose_to_cnl_llm("policy_166", p166["prose"], art.rego_source, TMU_SENATE_ONTOLOGY, eng_stub)
        self.assertEqual(l1["scenarios_tested"], 2)
        self.assertEqual(l1["scenarios_passed"], 2)

        good_g = check_nl_answer_grounding("Blocked by TMU166-03.", ["TMU166-03"], {"blocking_policies": ["policy_166"]})
        self.assertTrue(good_g["grounded"])
        bad_g = check_nl_answer_grounding("Permitted under TMU99-01; no policies block this.", ["TMU166-03"], {"blocking_policies": ["policy_166"]})
        self.assertFalse(bad_g["grounded"])
        self.assertEqual(bad_g["fabricated_citations"], ["TMU99-01"])
        self.assertTrue(bad_g["verdict_inversion"])

        # Sanity check eval_cnl_rules_python bool != int strictness
        py_res = eval_cnl_rules_python(rules, TMU_SENATE_ONTOLOGY, {"assessment_weight_pct": 65.0, "early_feedback_pct": 25.0})
        self.assertTrue(py_res["decision"]["exam_or_assessment_permitted"])


if __name__ == "__main__":
    unittest.main()
