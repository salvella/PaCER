"""Unit and integration tests for standalone PaCER pipeline (parser, compiler, AST round-trip, OPA execution, presets, and API)."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

if "PaCER" not in sys.modules and importlib.util.find_spec("PaCER") is None:
    _s = importlib.util.spec_from_file_location("_tests_bootstrap", Path(__file__).resolve().parent / "__init__.py")
    if _s and _s.loader:
        _s.loader.exec_module(importlib.util.module_from_spec(_s))

from fastapi.testclient import TestClient

from PaCER.core.cnl_parser import CNLParseError, parse_cnl_rules, rules_semantically_equal, rules_to_english
from PaCER.core.llm_pipeline import PaCEREngine
from PaCER.policies.presets import get_preset, list_presets
from PaCER.server import app


class TestPaCER(unittest.TestCase):
    def test_unified_cnl_parse_and_semantic_equivalence(self) -> None:
        r1 = parse_cnl_rules([
            "RULE R-01: IF account_tier IN ['premier', 'private_wealth'] AND amount > 200.0 THEN SET effective_fee = '0.00 USD' ELSE SET effective_fee = '25.00 USD'."
        ])[0]
        r2 = parse_cnl_rules([
            "RULE R-99: IF 200 < amount AND account_tier IN ['private_wealth', 'premier'] THEN SET effective_fee = '0.00 USD' ELSE SET effective_fee = '25.00 USD'."
        ])[0]
        ok, reason = rules_semantically_equal(r1, r2)
        self.assertTrue(ok, reason)

    def test_cnl_parse_error_on_malformed_rule(self) -> None:
        with self.assertRaises(CNLParseError):
            parse_cnl_rules(["IF missing_then SET x = 1"])

    def test_or_disjunction_and_negation_roundtrip(self) -> None:
        p = get_preset("enterprise_rbac")
        eng = PaCEREngine()
        art = eng.compile_deterministic(p["prose"], p["ontology"], p["cnl"])
        self.assertTrue(art.roundtrip.passed, art.roundtrip.discrepancies)
        self.assertTrue(art.roundtrip.opa_check_ok)
        self.assertTrue(art.roundtrip.opa_test_ok)
        self.assertEqual(art.roundtrip.ast_parity_pct, 100.0)

    def test_all_presets_compile_and_roundtrip_100pct(self) -> None:
        eng = PaCEREngine()
        for preset_info in list_presets():
            with self.subTest(preset=preset_info["id"]):
                p = get_preset(preset_info["id"])
                art = eng.compile_deterministic(p["prose"], p["ontology"], p["cnl"])
                self.assertTrue(art.roundtrip.opa_check_ok, art.roundtrip.opa_check_error)
                self.assertTrue(art.roundtrip.opa_test_ok, art.roundtrip.opa_test_output)
                self.assertEqual(art.roundtrip.ast_parity_pct, 100.0, art.roundtrip.discrepancies)
                self.assertTrue(art.roundtrip.passed, art.roundtrip.discrepancies)

    def test_banking77_plus_live_opa_decisions(self) -> None:
        p = get_preset("banking77_plus")
        eng = PaCEREngine()
        art = eng.compile_deterministic(p["prose"], p["ontology"], p["cnl"])

        r1 = eng.opa.eval(
            art.rego_source,
            {"domain": "atm_cash", "account_tier": "premier", "rolling_30d_atm": 900.0, "transaction_amount": 300.0},
        )
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["value"]["decision"]["atm_threshold"], 1000.0)
        self.assertEqual(r1["value"]["decision"]["effective_fee"], "2.0% fee on excess")
        self.assertIn("FEE-01", r1["value"]["fired_rules"])

        r2 = eng.opa.eval(
            art.rego_source,
            {"domain": "card", "account_tier": "standard", "is_compromised": True, "days_since_incident": 5},
        )
        self.assertTrue(r2["ok"])
        self.assertTrue(r2["value"]["decision"]["fraud_lockdown"])
        self.assertEqual(r2["value"]["decision"]["customer_liability"], "50.00 USD (REG_E_TIER_1_CAP)")

        r3 = eng.opa.eval(
            art.rego_source,
            {"domain": "transfer", "account_tier": "standard", "transaction_amount": 15000.0},
        )
        self.assertTrue(r3["ok"])
        self.assertEqual(r3["value"]["decision"]["effective_fee"], "25.00 USD")
        self.assertTrue(r3["value"]["decision"]["compliance_review"])

    def test_fastapi_endpoints_presets_recompile_and_eval(self) -> None:
        client = TestClient(app)
        r_health = client.get("/api/health")
        self.assertEqual(r_health.status_code, 200)
        self.assertTrue(r_health.json()["ok"])

        r_ui = client.get("/")
        self.assertEqual(r_ui.status_code, 200)
        self.assertIn("PaCER", r_ui.text)

        r_pre = client.get("/api/presets/expense_approval")
        self.assertEqual(r_pre.status_code, 200)
        art = r_pre.json()["artifact"]
        self.assertTrue(art["roundtrip"]["passed"])

        edited = [ln.replace("50.0", "100.0") for ln in art["cnl_rules_text"]]
        r_re = client.post(
            "/api/recompile-cnl",
            json={"prose": art["prose"], "ontology": art["ontology"], "cnl_rules": edited},
        )
        self.assertEqual(r_re.status_code, 200)
        new_art = r_re.json()["artifact"]
        self.assertTrue(new_art["roundtrip"]["passed"])

        r_ev = client.post(
            "/api/eval",
            json={
                "rego_source": new_art["rego_source"],
                "input_data": {"amount": 85.0, "has_receipt": False, "is_international": False},
            },
        )
        self.assertEqual(r_ev.status_code, 200)
        self.assertEqual(r_ev.json()["value"]["decision"]["approval_status"], "AUTO_APPROVED")

    def test_tmu_presets_domain_logic(self) -> None:
        eng = PaCEREngine()
        # Policy 60: graduate plagiarism requires FD + DEF hold; Instructor cannot suspend (Shared TMU Ontology)
        p60 = get_preset("tmu_policy60_academic_integrity")
        a60 = eng.compile_deterministic(p60["prose"], p60["ontology"], p60["cnl"])
        ev60 = eng.opa.eval(
            a60.rego_source,
            {
                "violation_type": "Plagiarism",
                "program_level": "graduate",
                "integrity_notice_business_days": 3,
                "is_research_or_ethics_sensitive": True,
                "formal_process_requested": False,
                "prior_incidents_count": 0,
                "designated_decision_maker": "Instructor",
                "requested_penalty": "DisciplinarySuspension",
            },
        )
        d60 = ev60["value"]["decision"]
        self.assertTrue(d60["integrity_notice_timely"])
        self.assertEqual(d60["discussion_or_review_mode"], "FD")
        self.assertTrue(d60["integrity_def_hold_required"])
        self.assertFalse(d60["course_drop_permitted"])
        self.assertFalse(d60["integrity_penalty_permitted"])

        # Policy 166: 70% exam without documented deferral violates >65% hard cap
        p166 = get_preset("tmu_policy166_course_management")
        a166 = eng.compile_deterministic(p166["prose"], p166["ontology"], p166["cnl"])
        ev166_bad = eng.opa.eval(
            a166.rego_source,
            {
                "program_level": "undergraduate",
                "assessment_weight_pct": 70.0,
                "independent_assessments_count": 3,
                "early_feedback_pct": 25.0,
                "senate_or_body_approval": False,
                "course_notice_business_days": 5,
                "documentation_provided": False,
                "extenuating_circumstances": False,
            },
        )
        self.assertEqual(ev166_bad["value"]["decision"]["course_management_note"], "VIOLATION_OVER_65_CAP")
        self.assertFalse(ev166_bad["value"]["decision"]["course_management_compliant"])
        self.assertFalse(ev166_bad["value"]["decision"]["exam_or_assessment_permitted"])

        # Policy 168: MD Chair/Dean appeal SLA is 14 days
        p168 = get_preset("tmu_policy168_grade_appeals")
        a168 = eng.compile_deterministic(p168["prose"], p168["ontology"], p168["cnl"])
        ev168_md = eng.opa.eval(
            a168.rego_source,
            {
                "appeal_ground": "ProceduralError",
                "program_level": "md",
                "appeal_level": "Dean",
                "appeal_or_accommodation_business_days": 9,
                "extenuating_circumstances": False,
                "documentation_provided": True,
                "is_research_or_ethics_sensitive": False,
                "response_sla_business_days": 14,
            },
        )
        self.assertTrue(ev168_md["value"]["decision"]["appeal_or_accommodation_eligible"])
        self.assertEqual(ev168_md["value"]["decision"]["appeal_decision_sla_days"], 14)
        self.assertEqual(ev168_md["value"]["decision"]["appeal_record_hold_days"], 10)
        self.assertEqual(a60.ontology.version, "4.0.0")
        self.assertEqual(a60.ontology.domain_id, a166.ontology.domain_id)
        self.assertEqual(a166.ontology.domain_id, a168.ontology.domain_id)

    def test_tmu_library_endpoints(self) -> None:
        client = TestClient(app)
        r_list = client.get("/api/tmu")
        self.assertEqual(r_list.status_code, 200)
        policies = r_list.json()["policies"]
        self.assertEqual(len(policies), 52)
        keys = [p["key"] for p in policies]
        self.assertIn("policy_60", keys)
        self.assertIn("policy_166", keys)
        self.assertIn("policy_168", keys)

        r_doc = client.get("/api/tmu/policy_60")
        self.assertEqual(r_doc.status_code, 200)
        doc = r_doc.json()
        self.assertEqual(doc["policy_number"], "60")
        self.assertNotIn("Swipe to see more", doc["prose"])
        self.assertIn("### 1. Purpose of Policy", doc["prose"])
        self.assertGreater(len(doc["prose"]), 45000)

        r_168 = client.get("/api/tmu/policy_168")
        self.assertEqual(r_168.status_code, 200)
        d168 = r_168.json()
        self.assertFalse(d168["truncated"])
        self.assertGreater(len(d168["prose"]), 65000)
        self.assertIn("11.8 Office of the Registrar", d168["prose"])

        r_p168 = client.get("/api/presets/tmu_policy168_grade_appeals")
        self.assertEqual(r_p168.status_code, 200)
        self.assertGreater(len(r_p168.json()["artifact"]["prose"]), 65000)

        r_fam = client.get("/api/families")
        self.assertEqual(r_fam.status_code, 200)
        fams = {f["id"]: f for f in r_fam.json()["families"]}
        self.assertEqual(set(fams.keys()), {"tmu_senate", "fannie_mae", "banking", "enterprise_rbac", "expense_approval"})
        self.assertEqual(len(fams["tmu_senate"]["policies"]), 52)
        self.assertTrue(all(p["verified"] and p["rule_count"] > 0 for p in fams["tmu_senate"]["policies"]))
        self.assertEqual(len(fams["banking"]["policies"]), 1)
        self.assertEqual(len(fams["enterprise_rbac"]["policies"]), 1)
        self.assertEqual(len(fams["expense_approval"]["policies"]), 1)
        self.assertEqual(fams["tmu_senate"]["ontology"]["domain_id"], "tmu_senate")

        r_p1 = client.get("/api/tmu/policy_1")
        self.assertEqual(r_p1.status_code, 200)
        ca1 = r_p1.json().get("compiled_artifact")
        self.assertIsNotNone(ca1)
        self.assertEqual(ca1["ontology"]["domain_id"], "tmu_senate")
        self.assertTrue(ca1["roundtrip"]["passed"])
        self.assertEqual(ca1["roundtrip"]["ast_parity_pct"], 100.0)

    def test_cross_policy_bundle_trio_and_all_52_tmu(self) -> None:
        client = TestClient(app)
        r_bun = client.get("/api/family-bundles/tmu_senate")
        self.assertEqual(r_bun.status_code, 200)
        b_data = r_bun.json()
        self.assertEqual(len(b_data["policies"]), 52)
        bundle_ids = {b["id"] for b in b_data["bundles"]}
        self.assertIn("core_trio", bundle_ids)
        self.assertIn("all_tmu", bundle_ids)

        shared_inp = {
            "actor_role": "Student",
            "designated_decision_maker": "Instructor",
            "program_level": "graduate",
            "violation_type": "Plagiarism",
            "requested_penalty": "DisciplinarySuspension",
            "prior_incidents_count": 0,
            "integrity_notice_business_days": 3,
            "course_notice_business_days": 5,
            "appeal_or_accommodation_business_days": 8,
            "assessment_weight_pct": 70.0,
            "independent_assessments_count": 3,
            "early_feedback_pct": 25.0,
            "senate_or_body_approval": False,
            "documentation_provided": True,
            "extenuating_circumstances": False,
            "is_research_or_ethics_sensitive": True,
            "appeal_ground": "ProceduralError",
            "appeal_level": "Dean",
            "response_sla_business_days": 10,
        }

        # 1) Core Trio evaluation (Policies 60, 166, 168 in 1 OPA pass)
        r_trio = client.post(
            "/api/eval-bundle",
            json={
                "family_id": "tmu_senate",
                "policy_keys": ["policy_60", "policy_166", "policy_168"],
                "input_data": shared_inp,
            },
        )
        self.assertEqual(r_trio.status_code, 200)
        trio = r_trio.json()["result"]
        self.assertEqual(trio["error"], "")
        self.assertEqual(trio["total_policies"], 3)
        self.assertEqual(trio["triggered_count"], 3)
        self.assertFalse(trio["verdict"]["integrity_penalty_permitted"])
        self.assertFalse(trio["verdict"]["course_drop_permitted"])
        self.assertFalse(trio["verdict"]["exam_or_assessment_permitted"])
        self.assertFalse(trio["verdict"]["course_management_compliant"])
        self.assertTrue(trio["verdict"]["appeal_or_accommodation_eligible"])
        self.assertTrue(trio["verdict"]["integrity_def_hold_required"])
        self.assertIn("policy_60", trio["verdict"]["blocking_policies"])
        self.assertIn("policy_166", trio["verdict"]["blocking_policies"])
        self.assertEqual(trio["conflicts"], [])

        # Per-rule breakdown & matched branch condition checks
        by_key = {row["key"]: row for row in trio["policy_results"]}
        rules_60 = {rd["rule_id"]: rd for rd in by_key["policy_60"]["rule_details"]}
        rules_166 = {rd["rule_id"]: rd for rd in by_key["policy_166"]["rule_details"]}
        rules_168 = {rd["rule_id"]: rd for rd in by_key["policy_168"]["rule_details"]}
        self.assertEqual(rules_60["TMU60-04"]["status"], "HOLD")
        self.assertEqual(rules_60["TMU60-05"]["status"], "BLOCKED")
        self.assertEqual(rules_60["TMU60-06"]["status"], "BLOCKED")
        self.assertTrue(rules_60["TMU60-05"]["matched_condition"])
        self.assertEqual(rules_166["TMU166-01"]["status"], "VIOLATION")
        self.assertIn("Policy violation flagged", rules_166["TMU166-01"]["status_reason"])
        self.assertEqual(rules_166["TMU166-02"]["status"], "NON-COMPLIANT")
        self.assertIn("Compliance check failed", rules_166["TMU166-02"]["status_reason"])
        self.assertIn("Action blocked", by_key["policy_166"]["status_reason"])
        self.assertIn("ELSE — failed:", rules_166["TMU166-02"]["matched_condition"])
        self.assertIn("assessment_weight_pct=70.0", rules_166["TMU166-02"]["matched_condition"])
        self.assertNotIn("course_notice_business_days", rules_166["TMU166-02"]["matched_condition"])
        self.assertEqual(rules_166["TMU166-03"]["status"], "BLOCKED")
        self.assertTrue(rules_166["TMU166-03"]["matched_condition"])
        self.assertEqual(rules_168["TMU168-01"]["status"], "PASS")
        self.assertIn("Permitted:", rules_168["TMU168-01"]["status_reason"])
        self.assertIn("passed", by_key["policy_168"]["status_reason"])
        self.assertTrue(rules_168["TMU168-01"]["matched_condition"])

        # 2) Full 52-policy TMU Senate evaluation in a single OPA pass
        r_all = client.post(
            "/api/eval-bundle",
            json={"family_id": "tmu_senate", "policy_keys": None, "input_data": shared_inp},
        )
        self.assertEqual(r_all.status_code, 200)
        res_all = r_all.json()["result"]
        self.assertEqual(res_all["error"], "")
        self.assertEqual(res_all["total_policies"], 52)
        self.assertGreaterEqual(res_all["triggered_count"], 3)

    def test_plain_english_cnl_renderer_and_api(self) -> None:
        p166 = get_preset("tmu_policy166_course_management")
        parsed = parse_cnl_rules(p166["cnl"])
        eng_lines = rules_to_english(parsed, p166["ontology"])
        joined = "\n".join(eng_lines)
        self.assertIn("Rule TMU166-03:", joined)
        self.assertIn("assessment weight (%) is at most 65.0", joined)
        self.assertIn("exam or assessment is permitted; otherwise, exam or assessment is not permitted", joined)
        self.assertIn("is one of 'graduate' or 'md'", joined)

        client = TestClient(app)
        r_pre = client.get("/api/presets/tmu_policy166_course_management")
        self.assertEqual(r_pre.status_code, 200)
        self.assertEqual(len(r_pre.json()["artifact"]["english_cnl_text"]), len(parsed))

        r_tmu = client.get("/api/tmu/policy_1")
        self.assertEqual(r_tmu.status_code, 200)
        tmu_eng = r_tmu.json()["compiled_artifact"]["english_cnl_text"]
        self.assertTrue(len(tmu_eng) >= 1)
        self.assertIn("Rule R-01:", "\n".join(tmu_eng))
        self.assertIn("admission or standing is not eligible; otherwise, admission or standing is eligible", "\n".join(tmu_eng))

        r_ui = client.get("/")
        self.assertEqual(r_ui.status_code, 200)
        self.assertIn("Plain English (Read-Only)", r_ui.text)
        self.assertIn("st-english", r_ui.text)

    def test_family_graph_endpoint_and_ui_tab(self) -> None:
        client = TestClient(app)

        r_all = client.get("/api/family-graph/tmu_senate")
        self.assertEqual(r_all.status_code, 200)
        g_all = r_all.json()
        self.assertEqual(g_all["summary"]["policy_count"], 52)
        self.assertGreater(g_all["summary"]["shared_decision_edges"], 0)
        self.assertGreater(g_all["summary"]["active_decision_count"], 5)
        self.assertGreater(len(g_all["bipartite_edges"]), 50)

        r_trio = client.get("/api/family-graph/tmu_senate?policy_keys=policy_60,policy_166,policy_168")
        self.assertEqual(r_trio.status_code, 200)
        g_trio = r_trio.json()
        self.assertEqual(g_trio["summary"]["policy_count"], 3)
        edges = {(frozenset((e["source"], e["target"]))): e for e in g_trio["coupling_edges"]}
        e_60_168 = edges[frozenset(("policy_60", "policy_168"))]
        self.assertEqual(e_60_168["kind"], "shared_input")
        self.assertIn("is_research_or_ethics_sensitive", e_60_168["shared_inputs"])
        self.assertIn("escalation_level", e_60_168["shared_decisions"])
        e_166_168 = edges[frozenset(("policy_166", "policy_168"))]
        self.assertEqual(e_166_168["kind"], "shared_input")
        self.assertIn("documentation_provided", e_166_168["shared_inputs"])
        e_60_166 = edges[frozenset(("policy_60", "policy_166"))]
        self.assertEqual(e_60_166["kind"], "routing_only")

        r_ui = client.get("/")
        self.assertEqual(r_ui.status_code, 200)
        self.assertIn("btn-tab-graph", r_ui.text)
        self.assertIn("family-graph-svg", r_ui.text)

    def test_orthogonal_enrolment_status_grad_vs_undergrad_special(self) -> None:
        client = TestClient(app)

        # Graduate + grad_special: Policy 163/170b require GPD/approval AND Policy 60 still sees program_level='graduate'
        r_grad = client.post(
            "/api/eval-bundle",
            json={
                "family_id": "tmu_senate",
                "policy_keys": ["policy_60", "policy_163", "policy_170_b", "policy_170_a"],
                "input_data": {
                    "policy_topic": "admissions",
                    "program_level": "graduate",
                    "enrolment_status": "grad_special",
                    "designated_decision_maker": "Instructor",
                    "senate_or_body_approval": False,
                    "violation_type": "Plagiarism",
                    "integrity_notice_business_days": 3,
                },
            },
        )
        self.assertEqual(r_grad.status_code, 200)
        grad_res = r_grad.json()["result"]
        by_k = {r["key"]: r for r in grad_res["policy_results"]}
        self.assertFalse(by_k["policy_163"]["decision"]["admission_or_standing_eligible"])
        self.assertTrue(by_k["policy_163"]["decision"]["senate_or_board_approval_required"])
        self.assertEqual(by_k["policy_60"]["decision"]["discussion_or_review_mode"], "FD")
        self.assertTrue(by_k["policy_170_a"]["decision"]["admission_or_standing_eligible"])

        # Undergraduate + undergrad_special activates Policy 170a/176 without touching Policy 163/170b
        r_ug = client.post(
            "/api/eval-bundle",
            json={
                "family_id": "tmu_senate",
                "policy_keys": ["policy_163", "policy_170_b", "policy_170_a", "policy_176"],
                "input_data": {
                    "policy_topic": "academic_standing",
                    "program_level": "undergraduate",
                    "enrolment_status": "undergrad_special",
                    "documentation_provided": False,
                    "formal_process_requested": True,
                    "senate_or_body_approval": False,
                    "designated_decision_maker": "Dean",
                },
            },
        )
        self.assertEqual(r_ug.status_code, 200)
        ug_by_k = {r["key"]: r for r in r_ug.json()["result"]["policy_results"]}
        self.assertTrue(ug_by_k["policy_163"]["decision"]["admission_or_standing_eligible"])
        self.assertFalse(ug_by_k["policy_170_a"]["decision"]["admission_or_standing_eligible"])
        self.assertFalse(ug_by_k["policy_176"]["decision"]["governance_procedure_compliant"])
        self.assertTrue(ug_by_k["policy_176"]["decision"]["senate_or_board_approval_required"])

    def test_fannie_mae_starter_family_endpoints_graph_and_bundle(self) -> None:
        client = TestClient(app)

        r_fam = client.get("/api/families")
        self.assertEqual(r_fam.status_code, 200)
        fams = {f["id"]: f for f in r_fam.json()["families"]}
        self.assertIn("fannie_mae", fams)
        self.assertEqual(len(fams["fannie_mae"]["policies"]), 10)
        self.assertTrue(all(p["verified"] and p["rule_count"] >= 1 for p in fams["fannie_mae"]["policies"]))

        r_doc = client.get("/api/fannie-mae/b3_6_02")
        self.assertEqual(r_doc.status_code, 200)
        doc = r_doc.json()
        self.assertEqual(doc["policy_number"], "B3-6-02")
        self.assertNotIn("## Browse the Guide", doc["prose"])
        self.assertTrue(len(doc["compiled_artifact"]["english_cnl_text"]) >= 1)
        self.assertTrue(len(doc["sample_questions"]) >= 2)

        r_occ = client.get("/api/fannie-mae/b2_1_1_01")
        self.assertEqual(r_occ.status_code, 200)
        occ_qs = r_occ.json()["sample_questions"]
        self.assertGreaterEqual(len(occ_qs), 4)
        self.assertIn("75 days", occ_qs[0])

        r_graph = client.get("/api/family-graph/fannie_mae")
        self.assertEqual(r_graph.status_code, 200)
        g = r_graph.json()
        self.assertEqual(g["summary"]["policy_count"], 10)
        self.assertGreater(g["summary"]["shared_decision_edges"], 0)
        self.assertGreater(g["summary"]["shared_input_edges"], 0)

        # Scenario 1: Manual underwriting at 92% LTV, 42% DTI, 635 credit score -> MI 30% + Manual DTI blocked
        r_eval = client.post(
            "/api/eval-bundle",
            json={
                "family_id": "fannie_mae",
                "policy_keys": None,
                "input_data": {
                    "underwriting_method": "Manual",
                    "occupancy_type": "PrincipalResidence",
                    "transaction_type": "Purchase",
                    "ltv_pct": 92.0,
                    "dti_pct": 42.0,
                    "credit_score": 635,
                    "reserves_months": 2,
                },
            },
        )
        self.assertEqual(r_eval.status_code, 200)
        res = r_eval.json()["result"]
        self.assertEqual(res["conflicts"], [])
        self.assertTrue(res["verdict"]["mortgage_insurance_required"])
        self.assertFalse(res["verdict"]["dti_eligible"])
        self.assertIn("b3_6_02", res["verdict"]["blocking_policies"])
        by_k = {r["key"]: r for r in res["policy_results"]}
        self.assertEqual(by_k["b7_1_02"]["decision"]["required_mi_coverage_pct"], 30)

        # Scenario 2: 48 months post-Foreclosure w/ extenuating circumstances at 95% LTV catches B2-1.2-01 vs B3-5.3-07 LTV conflict
        r_fc = client.post(
            "/api/eval-bundle",
            json={
                "family_id": "fannie_mae",
                "policy_keys": ["b2_1_2_01", "b3_5_3_07"],
                "input_data": {
                    "occupancy_type": "PrincipalResidence",
                    "transaction_type": "Purchase",
                    "ltv_pct": 95.0,
                    "derogatory_event": "Foreclosure",
                    "derogatory_seasoning_months": 48,
                    "extenuating_circumstances": True,
                },
            },
        )
        self.assertEqual(r_fc.status_code, 200)
        fc_res = r_fc.json()["result"]
        self.assertFalse(fc_res["verdict"]["ltv_eligible"])
        self.assertIn("b3_5_3_07", fc_res["verdict"]["blocking_policies"])
        self.assertEqual(fc_res["conflicts"], [])




if __name__ == "__main__":
    unittest.main()
