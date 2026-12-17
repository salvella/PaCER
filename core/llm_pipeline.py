"""LLM-Driven Policy Compiler (Prose -> Ontology -> CNL -> Rego + Reflection) & NL-to-Rego Query Engine."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from dotenv import load_dotenv
from pydantic import BaseModel, Field

from .. import PACER_ROOT
from .cnl_parser import (
    CNLParseError,
    CNLRule,
    matched_branch_for_rule,
    parse_cnl_rules,
    rego_equal,
    rules_to_english,
)
from .ontology import (
    DecisionField,
    InputField,
    PolicyOntology,
    _collect_refs_in_expr,
    validate_rules_against_ontology,
)
from .opa_runner import OPARunner
from .rego_compiler import RegoCompiler
from .roundtrip import RoundTripReport, RoundTripVerifier


_BLOCKING_DECISION_FIELDS = {
    "course_drop_permitted",
    "integrity_penalty_permitted",
    "exam_or_assessment_permitted",
    "appeal_or_accommodation_eligible",
    "admission_or_standing_eligible",
    "action_permitted",
    "occupancy_eligible",
    "ltv_eligible",
    "cashout_refi_eligible",
    "financed_properties_eligible",
    "reserves_sufficient",
    "credit_score_eligible",
    "derogatory_waiting_period_met",
    "dti_eligible",
    "loan_deliverable",
}
_NON_COMPLIANT_DECISION_FIELDS = {
    "course_management_compliant",
    "governance_procedure_compliant",
    "integrity_notice_timely",
    "policy_compliant",
}
_HOLD_DECISION_FIELDS = {"integrity_def_hold_required", "hold_required"}
_APPROVAL_DECISION_FIELDS = {"senate_or_board_approval_required"}
_ADVISORY_TRUE_FIELDS = {"mortgage_insurance_required"}


def _human_target(target: str) -> str:
    return target.replace("_", " ").replace("def ", "DEF ")


def _classify_rule_status(target: str, val: Any, is_active: bool) -> Tuple[str, str, str]:
    """Map an individual rule's decision output and active state to (status_label, ui_tone, status_reason)."""
    tlabel = _human_target(target)
    if not is_active:
        return "DEFAULT", "", "Inactive on these inputs; ontology default applies."
    if target in _BLOCKING_DECISION_FIELDS and val is False:
        return "BLOCKED", "err", f"Action prohibited: {tlabel} = false."
    if target in _NON_COMPLIANT_DECISION_FIELDS and val is False:
        return "NON-COMPLIANT", "err", f"Compliance check failed: {tlabel} = false."
    if target in _HOLD_DECISION_FIELDS and val is True:
        return "HOLD", "warn", f"Hold activated: {tlabel} = true."
    if target in _APPROVAL_DECISION_FIELDS and val is True:
        return "APPROVAL REQ", "warn", "Prior Senate/committee approval required before proceeding."
    if target in _ADVISORY_TRUE_FIELDS and val is True:
        return "WARNING", "warn", f"Additional requirement active: {tlabel} = true."
    if isinstance(val, str):
        upper = val.upper()
        if any(tok in upper for tok in ("VIOLATION", "PROHIBITED", "BREACH", "UNTIMELY", "TIMELY_FAILED")):
            return "VIOLATION", "err", f"Policy violation flagged: {val}."
        if any(tok in upper for tok in ("EXCEEDS", "WARNING", "HOLD", "REQUIRED")) or (
            target == "escalation_level" and upper not in {"LOCAL", "NONE", ""}
        ):
            if "EXCEEDS" in upper:
                return "WARNING", "warn", f"Advisory cap exceeded ({val}); noted for review, not blocked."
            if target == "escalation_level":
                return "WARNING", "warn", f"Elevated review authority required: {val}."
            return "WARNING", "warn", f"Review advisory triggered: {val}."
    if target in _BLOCKING_DECISION_FIELDS and val is True:
        return "PASS", "ok", f"Permitted: {tlabel} = true."
    if target in _NON_COMPLIANT_DECISION_FIELDS and val is True:
        return "PASS", "ok", f"Compliant: {tlabel} = true."
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return "PASS", "ok", f"Threshold/SLA applied: {val}."
    return "PASS", "ok", f"Rule satisfied cleanly ({tlabel} = {val})."


def _build_rule_details(
    rules: List[CNLRule],
    decision: Dict[str, Any],
    fired_ids: List[str],
    merged_input: Dict[str, Any],
    defaults: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Produce per-rule evaluation breakdown with matched branch condition and semantic status."""
    fired_set = set(fired_ids)
    rule_env = {**merged_input, **decision}
    details: List[Dict[str, Any]] = []
    for rule in rules:
        br_idx, cond_text, _, br_val = matched_branch_for_rule(rule, rule_env)
        val = decision.get(rule.target, br_val)
        fired = rule.rule_id in fired_set
        changed = rule.target in defaults and not rego_equal(val, defaults[rule.target])
        is_active = fired or changed
        status, tone, status_reason = _classify_rule_status(rule.target, val, is_active)
        details.append({
            "rule_id": rule.rule_id,
            "target": rule.target,
            "value": val,
            "fired": fired,
            "changed_from_default": changed,
            "active": is_active,
            "status": status,
            "tone": tone,
            "status_reason": status_reason,
            "matched_branch_index": br_idx,
            "matched_condition": cond_text,
            "canonical_cnl": rule.canonical_cnl(),
        })
    return details


def _summarize_policy_status(
    triggered: bool,
    blocked: bool,
    non_compliant: bool,
    hold: bool,
    rule_details: List[Dict[str, Any]],
) -> str:
    """Summarize the policy-level status pill in plain case-specific terms."""
    active = [rd for rd in rule_details if rd.get("active") or rd.get("fired")]
    blk_ids = [r["rule_id"] for r in active if r["status"] == "BLOCKED"]
    nc_ids = [r["rule_id"] for r in active if r["status"] == "NON-COMPLIANT"]
    viol_ids = [r["rule_id"] for r in active if r["status"] == "VIOLATION"]
    hold_ids = [r["rule_id"] for r in active if r["status"] == "HOLD"]
    warn_ids = [r["rule_id"] for r in active if r["status"] in {"WARNING", "APPROVAL REQ"}]
    pass_ids = [r["rule_id"] for r in active if r["status"] == "PASS"]

    if blocked:
        parts = [f"Action blocked by {', '.join(blk_ids or ['rule'])}"]
        if nc_ids:
            parts.append(f"non-compliant ({', '.join(nc_ids)})")
        if hold_ids:
            parts.append(f"hold active ({', '.join(hold_ids)})")
        return "; ".join(parts) + "."
    if non_compliant:
        msg = f"Failed compliance via {', '.join(nc_ids or viol_ids or ['rule'])}"
        if warn_ids:
            msg += f"; advisory in {', '.join(warn_ids)}"
        if pass_ids:
            msg += f" ({', '.join(pass_ids)} still permitted)"
        return msg + "."
    if hold:
        return f"No block, but hold activated via {', '.join(hold_ids or ['rule'])}."
    if triggered:
        esc_notes = [f"escalated to {r['value']} ({r['rule_id']})" for r in active if r["target"] == "escalation_level" and r["status"] == "WARNING"]
        notes = esc_notes if esc_notes else ([f"advisory in {', '.join(warn_ids)}"] if warn_ids else [])
        core = f"No block or violation; {', '.join(pass_ids) or 'rule(s)'} passed"
        return (f"{core} ({'; '.join(notes)})." if notes else core + ".")
    return "Dormant on these inputs; all outputs remain at ontology defaults."


def _load_env() -> None:
    root_env = PACER_ROOT.parent / ".env"
    local_env = PACER_ROOT / ".env"
    if root_env.is_file():
        load_dotenv(root_env, override=False)
    if local_env.is_file():
        load_dotenv(local_env, override=True)


class CompilePipelineResult(BaseModel):
    prose: str
    ontology: PolicyOntology
    cnl_rules_text: List[str]
    english_cnl_text: List[str] = Field(default_factory=list)
    rego_source: str
    test_source: str
    roundtrip: RoundTripReport
    reflection_attempts: int = 1
    llm_tokens: Dict[str, int] = Field(default_factory=dict)
    total_ms: float = 0.0
    model_used: str = ""
    mode: str = "llm"


class NLQueryResult(BaseModel):
    question: str
    extracted_input: Dict[str, Any]
    opa_query: str
    opa_result: Any
    fired_rules: List[str] = Field(default_factory=list)
    fired_cnl_explanations: List[str] = Field(default_factory=list)
    nl_answer: str
    opa_latency_ms: float
    llm_parse_ms: float
    llm_tokens: Dict[str, int] = Field(default_factory=dict)


class AdHocRegoResult(BaseModel):
    request: str
    rego_source: str
    test_cases: List[Dict[str, Any]] = Field(default_factory=list)
    opa_check_ok: bool
    opa_check_error: str = ""
    decompiled_cnl: List[str] = Field(default_factory=list)
    executions: List[Dict[str, Any]] = Field(default_factory=list)
    summary: str = ""
    repair_attempts: int = 1
    llm_tokens: Dict[str, int] = Field(default_factory=dict)
    total_ms: float = 0.0


class MultiPolicyQueryResult(BaseModel):
    family_id: str
    question: str = ""
    extracted_input: Dict[str, Any]
    total_policies: int
    triggered_count: int
    verdict: Dict[str, Any] = Field(default_factory=dict)
    conflicts: List[str] = Field(default_factory=list)
    policy_results: List[Dict[str, Any]] = Field(default_factory=list)
    nl_answer: str = ""
    router_rego: str = ""
    opa_latency_ms: float = 0.0
    llm_parse_ms: float = 0.0
    llm_tokens: Dict[str, int] = Field(default_factory=dict)
    error: str = ""


class OpenAIJSONClient:
    """Minimal zero-bloat OpenAI Chat Completions JSON client."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
    ):
        _load_env()
        self.api_key = api_key or os.getenv("OPENAI_API_KEY", "")
        self.base_url = (base_url or os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self.model = model or os.getenv("PACER_MODEL") or os.getenv("OPENAI_MODEL", "gpt-5.4-mini")

    def call_json(
        self,
        system_prompt: str,
        user_prompt: str,
        model_override: Optional[str] = None,
        max_tokens: int = 2400,
    ) -> Dict[str, Any]:
        if not self.api_key:
            raise RuntimeError("OPENAI_API_KEY is missing. Set it in .env or pass an API key.")
        use_model = model_override or self.model
        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": use_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.0,
            "max_completion_tokens": max_tokens,
            "response_format": {"type": "json_object"},
        }
        data_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        t0 = time.perf_counter()
        last_err: Optional[Exception] = None
        for attempt in range(3):
            try:
                req = urllib.request.Request(url, data=data_bytes, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=120) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                dt = round((time.perf_counter() - t0) * 1000.0, 2)
                content = body["choices"][0]["message"]["content"]
                usage = body.get("usage", {})
                return {
                    "json": json.loads(content),
                    "prompt_tokens": usage.get("prompt_tokens", 0),
                    "completion_tokens": usage.get("completion_tokens", 0),
                    "latency_ms": dt,
                    "model": use_model,
                }
            except urllib.error.HTTPError as e:
                err_body = e.read().decode("utf-8", errors="ignore")
                last_err = RuntimeError(f"OpenAI HTTP {e.code}: {err_body[:300]}")
                if e.code in (429, 500, 502, 503):
                    time.sleep(1.5 * (attempt + 1))
                else:
                    raise last_err
            except Exception as ex:
                last_err = ex
                time.sleep(1.0)
        raise RuntimeError(f"OpenAI request failed: {last_err}")


# ---------------------------------------------------------------------------
# System Prompts
# ---------------------------------------------------------------------------

PROSE_TO_ONTOLOGY_CNL_SYSTEM = """You are PaCER's formal policy compiler.
Convert raw natural-language policy text into TWO strictly aligned artifacts:
1) A typed Domain Ontology (`ontology`) declaring every input field and decision output field with sensible defaults.
2) A list of Unified PaCER CNL rules (`cnl_rules`) strictly following this EXACT grammar:

  RULE <RULE_ID>: IF <bool_expr> THEN SET <decision_field> = <literal> [ELSE IF <bool_expr> THEN SET <decision_field> = <literal>]* [ELSE SET <decision_field> = <literal>].

STRICT RULES FOR CNL:
- Operators allowed: `AND`, `OR`, `NOT`, `==`, `!=`, `>=`, `<=`, `>`, `<`, `IN [...]`, `+`, `-`, `*`, `/`.
- Strings MUST be single-quoted: 'standard', '0.00 USD', etc. Booleans: true, false. Numbers: 200.0, 2, etc.
- Every identifier read in `<bool_expr>` MUST appear in `ontology.input_fields` or `ontology.decision_fields`.
- Every identifier written in `SET <field> = <literal>` MUST appear in `ontology.decision_fields`.
- Never write multiple unconditional conflicting rules for the same `decision_field`! When a `decision_field` has tiered thresholds or priority overrides (e.g. premier waiver vs standard fee, or <= 2 days vs <= 60 days vs > 60 days), combine them cleanly into ONE `IF ... THEN SET ... ELSE IF ... ELSE SET ...` chain!
- Keep conditions deterministic and complete (no vague words like "appropriately").

Return ONLY a JSON object with schema:
{
  "ontology": {
    "domain_id": "snake_case_id",
    "domain_name": "Human Readable Policy Title",
    "input_fields": [{"name": "field", "type": "string|number|integer|boolean|enum", "values": [], "default": null, "unit": null, "description": "..."}],
    "decision_fields": [{"name": "field", "type": "string|number|integer|boolean|enum", "default": "...", "values": [], "description": "..."}],
    "source_summary": "1-sentence summary"
  },
  "cnl_rules": [
    "RULE R-01: IF ... THEN SET ... ."
  ]
}"""

PROSE_TO_CNL_FIXED_ONTOLOGY_SYSTEM = """You are PaCER's formal policy compiler.
A shared FAMILY-LEVEL ONTOLOGY is fixed and provided to you. Convert the policy text into Unified PaCER CNL rules (`cnl_rules`) using ONLY the fields and allowed values declared in that fixed Ontology!

GRAMMAR:
  RULE <RULE_ID>: IF <bool_expr> THEN SET <decision_field> = <literal> [ELSE IF <bool_expr> THEN SET <decision_field> = <literal>]* [ELSE SET <decision_field> = <literal>].

STRICT RULES FOR CNL:
- Operators allowed: `AND`, `OR`, `NOT`, `==`, `!=`, `>=`, `<=`, `>`, `<`, `IN [...]`, `+`, `-`, `*`, `/`.
- Strings MUST be single-quoted (e.g., `'OSSD'`, `'DepartmentChair'`, `'FD'`). Booleans: `true`, `false`. Numbers: `5`, `65.0`, etc.
- EVERY field referenced in `<bool_expr>` MUST come strictly from the provided `ontology.input_fields` (prefer reading `input_fields` rather than `decision_fields` inside `IF` conditions so rules evaluate independently and unit tests pass).
- EVERY field written in `SET <field> = <literal>` MUST come strictly from the provided `ontology.decision_fields`.
- ONLY emit rules for `decision_fields` that genuinely belong to THIS policy's scope (typically 2 to 5 targeted rules—e.g. Admissions writes `admission_or_standing_eligible`; Academic Integrity writes `integrity_*` / `course_drop_permitted`; Course Management/Exams write `course_management_*` / `exam_or_assessment_permitted`; Appeals/Accommodations write `appeal_*`; Governance/SRC Ethics write `governance_procedure_compliant` / `senate_or_board_approval_required`). Omit unrelated `decision_fields`!
- DORMANCY INVARIANT (CRITICAL FOR MULTI-POLICY COMPOSITION): Gate EVERY policy's rules on an explicit domain activation trigger (such as `policy_topic == 'curriculum_governance' AND ...`, `violation_type != 'none' AND ...`, `appeal_ground != 'None' AND ...`, `admission_credential != 'OSSD' OR admission_average_pct < 70`) so unrelated policies stay DORMANT on untouched family defaults (`policy_topic == 'general'`, `senate_or_body_approval == false`, `formal_process_requested == false`).
- DEFAULT-PRESERVING FALLBACK: Every rule's final `ELSE SET <field> = <val>` MUST equal that field's `default` value from `ontology.decision_fields` (e.g., `ELSE SET governance_procedure_compliant = true`, `ELSE SET appeal_or_accommodation_eligible = true`, `ELSE SET discussion_or_review_mode = 'STANDARD'`). Never trigger false violations on neutral default inputs!
- Use separate timing clocks strictly for their own domain (`integrity_notice_business_days`, `course_notice_business_days`, `appeal_or_accommodation_business_days`, `advance_notice_months`, `duration_hours`, `response_sla_business_days`).
- If `values` are listed on an `InputField`, use values from that exact list.
- Write AT MOST ONE rule per `decision_field` (combine multiple clauses for the same decision output into ONE `IF ... THEN SET ... ELSE IF ... ELSE SET ...` chain).
- Never invent undeclared field names!

Return ONLY valid JSON:
{
  "cnl_rules": [
    "RULE R-01: IF ... THEN SET ... ."
  ]
}"""

NL_QUERY_EXTRACT_SYSTEM = """You are PaCER's runtime natural-language query parser.
Given the active policy Ontology and canonical CNL rules, translate the user's natural-language question or scenario into:
1) `extracted_input`: a JSON object matching the exact field names and types in `ontology.input_fields`. Populate any explicit values or reasonable category mappings implied by the question, and use each field's default for unmentioned fields.
2) `opa_query`: usually `"data.pacer.result"`, or a more specific field query if appropriate (prefer `"data.pacer.result"` so all fired rules & decisions are returned).
3) `explanation_hint`: 1 sentence explaining how you mapped the user's words to the input fields.

Return ONLY valid JSON:
{
  "extracted_input": { ... },
  "opa_query": "data.pacer.result",
  "explanation_hint": "..."
}"""

NL_RESPONSE_SYNTHESIS_SYSTEM = """You are PaCER's plain-English policy explanation assistant.
You are given a user's question and the DETERMINISTIC OPA EVALUATION OUTPUT + FIRED CNL RULES computed by the Rego engine.
Write a clear, direct, concise plain-English response (2 to 5 short sentences) answering EVERY part of the user's question strictly according to the OPA decision output and fired rules.

RULES:
- Obey the OPA verdict strictly. Never override or contradict OPA booleans/values.
- Cite the exact policy name(s) and rule ID(s) (e.g., TMU60-02, TMU166-01) that support each conclusion.
- Do NOT dump raw JSON blobs; explain the outcome in natural English for a human reader.

Return ONLY valid JSON:
{
  "answer": "Clear plain-English answer..."
}"""

ADHOC_NL_TO_REGO_SYSTEM = """You are PaCER's ad-hoc policy synthesizer.
Given a user's natural-language rule, policy check, or "what-if" condition, generate:
1) A small typed `ontology` (`input_fields` and `decision_fields` with sensible defaults, e.g., `allow` / `block` / `reason` / `risk_score`).
2) Exact Unified PaCER `cnl_rules` following:
   RULE <ID>: IF <bool_expr> THEN SET <decision_field> = <literal> [ELSE IF ... THEN SET ...]* [ELSE SET ...].
   - Use ONLY `AND`, `OR`, `NOT`, `==`, `!=`, `>=`, `<=`, `>`, `<`, `IN [...]`, `+`, `-`, `*`, `/`.
   - Every field in `<bool_expr>` MUST be declared in `ontology.input_fields` (flat snake_case names like `amount_usd`, `account_age_days`, `kyc_verified`, `asset_type`).
   - Strings MUST be single-quoted. No multiple conflicting rules for the same decision field (use `ELSE IF` / `ELSE`).
3) `test_cases`: 2 to 3 realistic input dictionaries matching `ontology.input_fields` (at least one triggered case and one baseline case).
4) `summary`: 1-sentence plain-English explanation.

Return ONLY valid JSON:
{
  "ontology": {
    "domain_id": "adhoc_policy",
    "domain_name": "Ad-Hoc Policy",
    "input_fields": [...],
    "decision_fields": [...]
  },
  "cnl_rules": ["RULE R-01: IF ... THEN SET ... ."],
  "test_cases": [
    {"label": "Triggered case", "input": { ... }},
    {"label": "Baseline case", "input": { ... }}
  ],
  "summary": "..."
}"""


class PaCEREngine:
    """Unified engine coordinating LLM extraction, CNL parsing, Rego compilation, AST round-trip, and NL execution."""

    def __init__(
        self,
        llm_client: Optional[OpenAIJSONClient] = None,
        opa_runner: Optional[OPARunner] = None,
    ):
        self.llm = llm_client or OpenAIJSONClient()
        self.opa = opa_runner or OPARunner()
        self.compiler = RegoCompiler(package_name="pacer")
        self.verifier = RoundTripVerifier(opa_runner=self.opa)

    def compile_deterministic(
        self,
        prose: str,
        ontology: PolicyOntology,
        cnl_lines: List[str],
        mode: str = "deterministic",
    ) -> CompilePipelineResult:
        """Compile already-structured Ontology + CNL lines deterministically (zero LLM calls)."""
        t0 = time.perf_counter()
        parsed_rules = parse_cnl_rules(cnl_lines)
        ok_ont, ont_errs = validate_rules_against_ontology(parsed_rules, ontology)
        if not ok_ont:
            raise ValueError("Ontology validation failed: " + "; ".join(ont_errs))
        rego_src, test_src = self.compiler.compile(parsed_rules, ontology)
        rt = self.verifier.verify(parsed_rules, rego_src, test_src)
        dt = round((time.perf_counter() - t0) * 1000.0, 2)
        return CompilePipelineResult(
            prose=prose,
            ontology=ontology,
            cnl_rules_text=[r.canonical_cnl() for r in parsed_rules],
            english_cnl_text=rules_to_english(parsed_rules, ontology),
            rego_source=rego_src,
            test_source=test_src,
            roundtrip=rt,
            reflection_attempts=0,
            llm_tokens={"prompt": 0, "completion": 0},
            total_ms=dt,
            model_used="none",
            mode=mode,
        )

    def compile_from_prose(
        self,
        prose: str,
        model: Optional[str] = None,
        max_reflections: int = 3,
        fixed_ontology: Optional[PolicyOntology] = None,
    ) -> CompilePipelineResult:
        """Full LLM-driven Prose -> Ontology (or fixed Family Ontology) -> CNL -> Rego -> Round-Trip Verification."""
        t0 = time.perf_counter()
        tot_p = 0
        tot_c = 0
        used_model = model or self.llm.model
        feedback = ""
        last_error = ""

        sys_prompt = PROSE_TO_CNL_FIXED_ONTOLOGY_SYSTEM if fixed_ontology is not None else PROSE_TO_ONTOLOGY_CNL_SYSTEM
        ont_block = fixed_ontology.model_dump_json(indent=2) if fixed_ontology is not None else ""

        for attempt in range(1, max_reflections + 1):
            if fixed_ontology is not None:
                u_prompt = f"FIXED FAMILY ONTOLOGY (USE STRICTLY THESE INPUT & DECISION FIELDS):\n{ont_block}\n\nPOLICY TEXT:\n{prose.strip()}"
            else:
                u_prompt = f"POLICY TEXT:\n{prose.strip()}"
            if feedback:
                u_prompt += f"\n\nPREVIOUS ATTEMPT FAILED VALIDATION — FIX THESE ERRORS:\n{feedback}"
            res = self.llm.call_json(sys_prompt, u_prompt, model_override=model, max_tokens=3600)
            tot_p += res["prompt_tokens"]
            tot_c += res["completion_tokens"]
            used_model = res["model"]
            data = res["json"]

            try:
                if fixed_ontology is not None:
                    ontology = fixed_ontology
                else:
                    ont_raw = data.get("ontology", {})
                    ontology = PolicyOntology(
                        domain_id=ont_raw.get("domain_id", "custom_policy"),
                        domain_name=ont_raw.get("domain_name", "Custom Policy"),
                        input_fields=[InputField(**f) for f in ont_raw.get("input_fields", [])],
                        decision_fields=[DecisionField(**d) for d in ont_raw.get("decision_fields", [])],
                        source_summary=ont_raw.get("source_summary", ""),
                    )
                cnl_lines = [str(x) for x in data.get("cnl_rules", [])]
                if not cnl_lines:
                    raise CNLParseError("No cnl_rules produced")
                parsed_rules = parse_cnl_rules(cnl_lines)
                ok_ont, ont_errs = validate_rules_against_ontology(parsed_rules, ontology)
                if not ok_ont:
                    raise ValueError("\n".join(ont_errs))

                rego_src, test_src = self.compiler.compile(parsed_rules, ontology)
                rt = self.verifier.verify(parsed_rules, rego_src, test_src)
                if not rt.passed:
                    raise RuntimeError("; ".join(rt.discrepancies) or "Round-trip or opa test failed")

                dt = round((time.perf_counter() - t0) * 1000.0, 2)
                return CompilePipelineResult(
                    prose=prose,
                    ontology=ontology,
                    cnl_rules_text=[r.canonical_cnl() for r in parsed_rules],
                    english_cnl_text=rules_to_english(parsed_rules, ontology),
                    rego_source=rego_src,
                    test_source=test_src,
                    roundtrip=rt,
                    reflection_attempts=attempt,
                    llm_tokens={"prompt": tot_p, "completion": tot_c},
                    total_ms=dt,
                    model_used=used_model,
                    mode="llm",
                )
            except Exception as ex:
                last_error = str(ex)
                feedback = last_error

        raise RuntimeError(f"Failed to compile valid Rego after {max_reflections} attempts: {last_error}")

    def query_policy(
        self,
        question: str,
        ontology: PolicyOntology,
        cnl_rules_text: List[str],
        rego_source: str,
        model: Optional[str] = None,
    ) -> NLQueryResult:
        """Convert NL question -> structured OPA input -> execute active Rego policy deterministically."""
        sys_context = (
            f"ACTIVE ONTOLOGY:\n{ontology.model_dump_json(indent=2)}\n\n"
            f"ACTIVE CNL RULES:\n" + "\n".join(cnl_rules_text) + "\n\n"
            f"USER QUESTION:\n{question}"
        )
        res = self.llm.call_json(NL_QUERY_EXTRACT_SYSTEM, sys_context, model_override=model, max_tokens=800)
        parsed = res["json"]
        ext_input = {**ontology.default_input_map(), **(parsed.get("extracted_input") or {})}
        opa_query = parsed.get("opa_query", "data.pacer.result")

        eval_res = self.opa.eval(rego_source, ext_input, query=opa_query)
        if (not eval_res["ok"] or eval_res.get("value") is None) and opa_query != "data.pacer.result":
            opa_query = "data.pacer.result"
            eval_res = self.opa.eval(rego_source, ext_input, query=opa_query)

        val = eval_res.get("value") or {}
        fired_ids = list(val.get("fired_rules", [])) if isinstance(val, dict) else []
        cnl_by_id: Dict[str, str] = {}
        for ln in cnl_rules_text:
            try:
                r = parse_cnl_rules([ln])[0]
                cnl_by_id[r.rule_id] = ln
            except Exception:
                pass
        fired_exps = [cnl_by_id.get(fid, fid) for fid in fired_ids]

        dec = val.get("decision", val) if isinstance(val, dict) else val
        hint = parsed.get("explanation_hint", "")
        tot_p = res["prompt_tokens"]
        tot_c = res["completion_tokens"]
        tot_llm_ms = res["latency_ms"]

        if not eval_res["ok"]:
            nl_answer = f"OPA evaluation error: {eval_res['error']}"
        else:
            governed_targets = set()
            for ln in cnl_rules_text:
                for m in re.findall(r"(?:THEN|ELSE)\s+SET\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=", ln):
                    governed_targets.add(m)
            relevant_dec = (
                {k: v for k, v in dec.items() if not governed_targets or k in governed_targets}
                if isinstance(dec, dict)
                else dec
            )
            desc_map = {df.name: df.description for df in ontology.decision_fields if df.description}
            try:
                synth = self._synthesize_nl_answer(
                    question=question,
                    context_payload={
                        "policy_name": ontology.domain_name,
                        "extracted_input": ext_input,
                        "opa_decision": relevant_dec,
                        "decision_field_meanings": {k: desc_map.get(k, "") for k in (relevant_dec.keys() if isinstance(relevant_dec, dict) else [])},
                        "fired_cnl_rules": fired_exps,
                    },
                    model=model,
                )
                nl_answer = synth["answer"]
                tot_p += synth["prompt_tokens"]
                tot_c += synth["completion_tokens"]
                tot_llm_ms = round(tot_llm_ms + synth["latency_ms"], 2)
            except Exception:
                summary_bits = ", ".join(f"{k} = {v}" for k, v in dec.items()) if isinstance(dec, dict) else str(dec)
                nl_answer = f"{hint} Deterministic OPA result: {summary_bits}."

        return NLQueryResult(
            question=question,
            extracted_input=ext_input,
            opa_query=opa_query,
            opa_result=val,
            fired_rules=fired_ids,
            fired_cnl_explanations=fired_exps,
            nl_answer=nl_answer.strip(),
            opa_latency_ms=eval_res["latency_ms"],
            llm_parse_ms=tot_llm_ms,
            llm_tokens={"prompt": tot_p, "completion": tot_c},
        )

    def run_adhoc_nl_to_rego(
        self,
        nl_request: str,
        model: Optional[str] = None,
        max_repairs: int = 2,
    ) -> AdHocRegoResult:
        """Synthesize an ad-hoc Ontology + CNL + compiled Rego program from NL, round-trip verify, and execute."""
        t0 = time.perf_counter()
        tot_p = 0
        tot_c = 0
        feedback = ""
        last_err = ""
        last_rego = ""
        last_tests: List[Dict[str, Any]] = []
        last_summary = ""

        for attempt in range(1, max_repairs + 2):
            prompt = f"NATURAL LANGUAGE SPECIFICATION / QUESTION:\n{nl_request.strip()}"
            if feedback:
                prompt += f"\n\nPREVIOUS ATTEMPT FAILED VALIDATION — FIX AND RETURN VALID JSON:\n{feedback}"

            res = self.llm.call_json(ADHOC_NL_TO_REGO_SYSTEM, prompt, model_override=model, max_tokens=2000)
            tot_p += res["prompt_tokens"]
            tot_c += res["completion_tokens"]
            data = res["json"]
            last_tests = data.get("test_cases", [])
            last_summary = data.get("summary", "")

            try:
                ont_raw = data.get("ontology", {})
                ontology = PolicyOntology(
                    domain_id=ont_raw.get("domain_id", "adhoc_policy"),
                    domain_name=ont_raw.get("domain_name", "Ad-Hoc Synthesized Policy"),
                    input_fields=[InputField(**f) for f in ont_raw.get("input_fields", [])],
                    decision_fields=[DecisionField(**d) for d in ont_raw.get("decision_fields", [])],
                    source_summary=last_summary,
                )
                cnl_lines = [str(x) for x in data.get("cnl_rules", [])]
                if not cnl_lines:
                    raise CNLParseError("No cnl_rules produced")
                compiled = self.compile_deterministic(
                    prose=nl_request,
                    ontology=ontology,
                    cnl_lines=cnl_lines,
                    mode="adhoc",
                )
                last_rego = compiled.rego_source
                if not compiled.roundtrip.passed:
                    raise RuntimeError("; ".join(compiled.roundtrip.discrepancies))

                executions = []
                for tc in last_tests:
                    ev = self.opa.eval(compiled.rego_source, tc.get("input", {}), query="data.pacer.result")
                    executions.append({
                        "label": tc.get("label", "Test Case"),
                        "input": tc.get("input", {}),
                        "query": "data.pacer.result",
                        "ok": ev["ok"],
                        "output": ev["value"],
                        "error": ev["error"],
                        "latency_ms": ev["latency_ms"],
                    })

                return AdHocRegoResult(
                    request=nl_request,
                    rego_source=compiled.rego_source,
                    test_cases=last_tests,
                    opa_check_ok=compiled.roundtrip.opa_check_ok,
                    opa_check_error=compiled.roundtrip.opa_check_error,
                    decompiled_cnl=compiled.roundtrip.decompiled_cnl_lines,
                    executions=executions,
                    summary=last_summary,
                    repair_attempts=attempt,
                    llm_tokens={"prompt": tot_p, "completion": tot_c},
                    total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )
            except Exception as ex:
                last_err = str(ex)
                feedback = last_err

        return AdHocRegoResult(
            request=nl_request,
            rego_source=last_rego,
            test_cases=last_tests,
            opa_check_ok=False,
            opa_check_error=last_err,
            summary=last_summary,
            repair_attempts=max_repairs + 1,
            llm_tokens={"prompt": tot_p, "completion": tot_c},
            total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    @staticmethod
    def _safe_pkg_slug(policy_key: str) -> str:
        s = re.sub(r"[^A-Za-z0-9_]", "_", policy_key.strip()).lower()
        if not s or not (s[0].isalpha() or s[0] == "_"):
            s = f"p_{s}"
        return s

    @staticmethod
    def _build_router_rego(
        bundle_items: List[Dict[str, Any]],
        ontology: PolicyOntology,
        governed_by_key: Dict[str, List[str]],
    ) -> str:
        """Build an OPA router module that aggregates multiple namespaced policies & detects conflicts."""
        dnames = ontology.decision_names()
        lines: List[str] = [
            f"# Auto-generated Multi-Policy Aggregator & Conflict Detector ({ontology.domain_id})",
            "package router",
            "",
            "import future.keywords.contains",
            "import future.keywords.if",
            "import future.keywords.in",
            "",
            "policies := {",
        ]
        for idx, item in enumerate(bundle_items):
            key = item["key"]
            slug = PaCEREngine._safe_pkg_slug(key)
            comma = "," if idx < len(bundle_items) - 1 else ""
            lines.append(f'    {json.dumps(key)}: data.bundle.{slug}.result{comma}')
        lines.extend(["}", "", "governed_fields := {"])
        for idx, item in enumerate(bundle_items):
            key = item["key"]
            fields = governed_by_key.get(key, [])
            comma = "," if idx < len(bundle_items) - 1 else ""
            lines.append(f'    {json.dumps(key)}: {json.dumps(fields)}{comma}')
        lines.extend(["}", "", "ontology_defaults := {"])
        df_items = ontology.decision_fields
        for idx, df in enumerate(df_items):
            comma = "," if idx < len(df_items) - 1 else ""
            lines.append(f'    {json.dumps(df.name)}: {json.dumps(df.default)}{comma}')
        lines.extend([
            "}",
            "",
            "triggered_policies contains pid if {",
            "    some pid, res in policies",
            "    count(res.fired_rules) > 0",
            "}",
            "",
            "triggered_policies contains pid if {",
            "    some pid, res in policies",
            "    some field in governed_fields[pid]",
            "    res.decision[field] != ontology_defaults[field]",
            "}",
            "",
            "# Non-conflict monotonic/hierarchical/additive fields aggregate by max/any rather than contradicting",
            '_additive_or_monotonic_fields := {"escalation_level", "appeal_decision_sla_days", "appeal_record_hold_days", "course_management_note", "senate_or_board_approval_required", "integrity_def_hold_required", "required_reserve_months", "multi_property_reserve_upb_pct", "required_mi_coverage_pct"}',
            "",
            "conflicts contains msg if {",
            "    some p1 in triggered_policies",
            "    some p2 in triggered_policies",
            "    p1 < p2",
            "    some field in governed_fields[p1]",
            "    field in governed_fields[p2]",
            "    not field in _additive_or_monotonic_fields",
            "    v1 := policies[p1].decision[field]",
            "    v2 := policies[p2].decision[field]",
            "    v1 != v2",
            '    msg := sprintf("%s vs %s on %s (%v vs %v)", [p1, p2, field, v1, v2])',
            "}",
            "",
        ])

        verdict_entries: List[str] = [
            '    "triggered_count": count(triggered_policies)',
            '    "triggered_policies": triggered_policies',
        ]
        # Clean fail-closed roll-ups across TMU v2 aspect-scoped fields & generic boolean controls
        all_false_rollup_fields = [
            "course_drop_permitted",
            "integrity_penalty_permitted",
            "integrity_notice_timely",
            "course_management_compliant",
            "exam_or_assessment_permitted",
            "appeal_or_accommodation_eligible",
            "governance_procedure_compliant",
            "admission_or_standing_eligible",
            "action_permitted",
            "policy_compliant",
            "occupancy_eligible",
            "ltv_eligible",
            "cashout_refi_eligible",
            "financed_properties_eligible",
            "reserves_sufficient",
            "credit_score_eligible",
            "derogatory_waiting_period_met",
            "dti_eligible",
            "loan_deliverable",
        ]
        for fname in all_false_rollup_fields:
            if fname in dnames:
                lines.extend([
                    f"{fname}_failures contains pid if {{",
                    "    some pid in triggered_policies",
                    f'    "{fname}" in governed_fields[pid]',
                    f"    policies[pid].decision.{fname} == false",
                    "}",
                    f"{fname}_overall := false if {{ count({fname}_failures) > 0 }} else := true",
                    "",
                ])
                verdict_entries.append(f'    "{fname}": {fname}_overall')

        for fname in ["integrity_def_hold_required", "integrity_misconduct_applicable", "senate_or_board_approval_required", "hold_required", "mortgage_insurance_required"]:
            if fname in dnames:
                lines.extend([
                    f"{fname}_active contains pid if {{",
                    "    some pid in triggered_policies",
                    f'    "{fname}" in governed_fields[pid]',
                    f"    policies[pid].decision.{fname} == true",
                    "}",
                    f"{fname}_overall := true if {{ count({fname}_active) > 0 }} else := false",
                    "",
                ])
                verdict_entries.append(f'    "{fname}": {fname}_overall')

        lines.extend([
            "blocking_policies contains pid if {",
            "    some pid in triggered_policies",
            '    some bf in ["course_drop_permitted", "integrity_penalty_permitted", "exam_or_assessment_permitted", "appeal_or_accommodation_eligible", "admission_or_standing_eligible", "action_permitted", "occupancy_eligible", "ltv_eligible", "cashout_refi_eligible", "financed_properties_eligible", "reserves_sufficient", "credit_score_eligible", "derogatory_waiting_period_met", "dti_eligible", "loan_deliverable"]',
            "    bf in governed_fields[pid]",
            "    policies[pid].decision[bf] == false",
            "}",
            "non_compliant_policies contains pid if {",
            "    some pid in triggered_policies",
            "    some nf in [\"course_management_compliant\", \"governance_procedure_compliant\", \"integrity_notice_timely\", \"policy_compliant\"]",
            "    nf in governed_fields[pid]",
            "    policies[pid].decision[nf] == false",
            "}",
            "",
        ])
        verdict_entries.extend([
            '    "blocking_policies": blocking_policies',
            '    "non_compliant_policies": non_compliant_policies',
        ])

        if "escalation_level" in dnames:
            lines.extend([
                "_esc_rank := {",
                '    "LOCAL": 0,',
                '    "CHAIR_OR_DEAN": 1,',
                '    "REGISTRAR_OR_PROVOST": 2,',
                '    "SENATE_OR_SAC": 3,',
                '    "HRS_OR_SRC": 4,',
                "}",
                "highest_escalation_rank := max({rank | some pid in triggered_policies; rank := object.get(_esc_rank, policies[pid].decision.escalation_level, 0)}) if { count(triggered_policies) > 0 } else := 0",
                'highest_escalation := lvl if { some lvl, rk in _esc_rank; rk == highest_escalation_rank } else := "LOCAL"',
                "",
            ])
            verdict_entries.append('    "highest_escalation": highest_escalation')

        lines.append("report := {")
        lines.append(",\n".join(verdict_entries + [
            '    "conflicts": conflicts',
            '    "policies": policies',
        ]))
        lines.append("}")
        return "\n".join(lines)

    def eval_family_bundle(
        self,
        family_id: str,
        ontology: PolicyOntology,
        bundle_items: List[Dict[str, Any]],
        input_data: Dict[str, Any],
        question: str = "",
        llm_parse_ms: float = 0.0,
        llm_tokens: Optional[Dict[str, int]] = None,
    ) -> MultiPolicyQueryResult:
        """Deterministically compile namespaced bundle Rego + router and execute one OPA eval across all selected policies."""
        policy_files: Dict[str, str] = {}
        governed_by_key: Dict[str, List[str]] = {}
        cnl_map_by_key: Dict[str, Dict[str, str]] = {}
        parsed_by_key: Dict[str, List[CNLRule]] = {}
        meta_by_key: Dict[str, Dict[str, Any]] = {}

        for item in bundle_items:
            key = item["key"]
            meta_by_key[key] = item
            slug = self._safe_pkg_slug(key)
            parsed = parse_cnl_rules(item["cnl_rules"])
            parsed_by_key[key] = parsed
            governed = sorted({r.branches[0].target for r in parsed if r.branches})
            governed_by_key[key] = governed
            cnl_map_by_key[key] = {r.rule_id: r.canonical_cnl() for r in parsed}
            compiler = RegoCompiler(package_name=f"bundle.{slug}")
            rego_src, _ = compiler.compile(parsed, ontology)
            policy_files[f"pol_{slug}.rego"] = rego_src

        router_src = self._build_router_rego(bundle_items, ontology, governed_by_key)
        policy_files["router.rego"] = router_src

        merged_input = {**ontology.default_input_map(), **(input_data or {})}
        eval_res = self.opa.eval_bundle(policy_files, merged_input, query="data.router.report")
        if not eval_res["ok"] or not isinstance(eval_res.get("value"), dict):
            return MultiPolicyQueryResult(
                family_id=family_id,
                question=question,
                extracted_input=merged_input,
                total_policies=len(bundle_items),
                triggered_count=0,
                router_rego=router_src,
                opa_latency_ms=eval_res["latency_ms"],
                llm_parse_ms=llm_parse_ms,
                llm_tokens=llm_tokens or {"prompt": 0, "completion": 0},
                error=eval_res.get("error") or "Bundle evaluation failed",
            )

        rep = eval_res["value"]
        trig_set = set(rep.get("triggered_policies", []))
        raw_policies = rep.get("policies", {})
        defaults = {df.name: df.default for df in ontology.decision_fields}

        verdict: Dict[str, Any] = {
            k: v
            for k, v in rep.items()
            if k not in {"policies", "conflicts"}
        }

        rows: List[Dict[str, Any]] = []
        for item in bundle_items:
            key = item["key"]
            pres = raw_policies.get(key, {})
            dec = pres.get("decision", {})
            fired_ids = list(pres.get("fired_rules", []))
            fired_exps = [cnl_map_by_key[key].get(fid, fid) for fid in fired_ids]
            gov = governed_by_key.get(key, [])
            active_dec = {f: dec[f] for f in gov if f in dec}
            non_default = {f: v for f, v in active_dec.items() if defaults.get(f) != v}
            trig = key in trig_set
            block_set = set(rep.get("blocking_policies", []))
            nc_set = set(rep.get("non_compliant_policies", []))
            rule_details = _build_rule_details(
                parsed_by_key.get(key, []),
                dec,
                fired_ids,
                merged_input,
                defaults,
            )
            is_hold = (active_dec.get("integrity_def_hold_required") is True or active_dec.get("hold_required") is True) and trig
            is_blocked = key in block_set
            is_nc = key in nc_set
            status_reason = _summarize_policy_status(trig, is_blocked, is_nc, is_hold, rule_details)
            rows.append({
                "key": key,
                "policy_number": item.get("policy_number", ""),
                "title": item.get("title", key),
                "triggered": trig,
                "fired_rules": fired_ids,
                "fired_cnl_explanations": fired_exps,
                "rule_details": rule_details,
                "governed_decisions": active_dec,
                "non_default_decisions": non_default,
                "decision": dec,
                "blocked": is_blocked,
                "non_compliant": is_nc,
                "hold": is_hold,
                "status_reason": status_reason,
            })

        # Sort triggered / blocking / non-default policies first
        rows.sort(
            key=lambda x: (
                0 if x["blocked"] else (1 if x["triggered"] else 2),
                0 if x["non_compliant"] or x["hold"] else 1,
                x["title"],
            )
        )

        return MultiPolicyQueryResult(
            family_id=family_id,
            question=question,
            extracted_input=merged_input,
            total_policies=len(bundle_items),
            triggered_count=len(trig_set),
            verdict=verdict,
            conflicts=sorted(list(rep.get("conflicts", []))),
            policy_results=rows,
            router_rego=router_src,
            opa_latency_ms=eval_res["latency_ms"],
            llm_parse_ms=llm_parse_ms,
            llm_tokens=llm_tokens or {"prompt": 0, "completion": 0},
        )

    def _synthesize_nl_answer(
        self,
        question: str,
        context_payload: Dict[str, Any],
        model: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Turn deterministic OPA decisions + fired CNL trace into a concise plain-English response."""
        prompt = (
            f"USER QUESTION:\n{question.strip()}\n\n"
            f"DETERMINISTIC OPA OUTPUT & FIRED CNL RULES:\n{json.dumps(context_payload, indent=2)}"
        )
        res = self.llm.call_json(NL_RESPONSE_SYNTHESIS_SYSTEM, prompt, model_override=model, max_tokens=500)
        return {
            "answer": str(res["json"].get("answer", "")).strip(),
            "prompt_tokens": res["prompt_tokens"],
            "completion_tokens": res["completion_tokens"],
            "latency_ms": res["latency_ms"],
        }

    def query_family_policies(
        self,
        family_id: str,
        question: str,
        ontology: PolicyOntology,
        bundle_items: List[Dict[str, Any]],
        model: Optional[str] = None,
    ) -> MultiPolicyQueryResult:
        """Parse NL question once against the shared Family Ontology, evaluate across all scoped policies in OPA, then synthesize an English answer."""
        scope_preview = []
        for item in bundle_items[:20]:
            if len(bundle_items) <= 10:
                scope_preview.append(f"[{item['title']}]\n" + "\n".join(item["cnl_rules"]))
            else:
                scope_preview.append(f"- {item['title']} ({len(item['cnl_rules'])} rules)")
        if len(bundle_items) > 20:
            scope_preview.append(f"... (+{len(bundle_items) - 20} more policies in family)")

        sys_context = (
            f"SHARED FAMILY ONTOLOGY:\n{ontology.model_dump_json(indent=2)}\n\n"
            f"POLICIES IN SCOPE ({len(bundle_items)} total):\n" + "\n".join(scope_preview) + "\n\n"
            f"USER QUESTION:\n{question}\n\n"
            f"Note: Populate EVERY relevant field in extracted_input across ALL applicable policies (set 'opa_query' to 'data.pacer.result')."
        )
        res = self.llm.call_json(NL_QUERY_EXTRACT_SYSTEM, sys_context, model_override=model, max_tokens=900)
        ext_input = res["json"].get("extracted_input", {})
        out = self.eval_family_bundle(
            family_id=family_id,
            ontology=ontology,
            bundle_items=bundle_items,
            input_data=ext_input,
            question=question,
            llm_parse_ms=res["latency_ms"],
            llm_tokens={"prompt": res["prompt_tokens"], "completion": res["completion_tokens"]},
        )
        if not out.error:
            triggered_rows = [
                {
                    "title": pr["title"],
                    "blocked": pr["blocked"],
                    "non_compliant": pr["non_compliant"],
                    "hold": pr["hold"],
                    "decisions": pr["governed_decisions"],
                    "fired_cnl_rules": pr["fired_cnl_explanations"],
                }
                for pr in out.policy_results
                if pr["triggered"]
            ]
            desc_map = {df.name: df.description for df in ontology.decision_fields if df.description}
            try:
                synth = self._synthesize_nl_answer(
                    question=question,
                    context_payload={
                        "evaluated_policies": out.total_policies,
                        "triggered_count": out.triggered_count,
                        "decision_field_meanings": desc_map,
                        "composite_verdict": out.verdict,
                        "conflicts": out.conflicts,
                        "triggered_policies": triggered_rows[:12],
                    },
                    model=model,
                )
                out.nl_answer = synth["answer"]
                out.llm_parse_ms = round(out.llm_parse_ms + synth["latency_ms"], 2)
                out.llm_tokens["prompt"] = out.llm_tokens.get("prompt", 0) + synth["prompt_tokens"]
                out.llm_tokens["completion"] = out.llm_tokens.get("completion", 0) + synth["completion_tokens"]
            except Exception:
                out.nl_answer = (
                    f"{out.triggered_count} of {out.total_policies} policies triggered. "
                    f"Blocking: {out.verdict.get('blocking_policies', [])}."
                )
        return out


_UNIVERSAL_ROUTING_INPUTS = {
    "policy_topic",
    "senate_or_body_approval",
    "actor_role",
    "program_level",
    "designated_decision_maker",
}
_UNIVERSAL_ROLLUP_DECISIONS = {"escalation_level"}


def build_family_graph(
    family_id: str,
    ontology: PolicyOntology,
    bundle_items: List[Dict[str, Any]],
    category_by_key: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Build both Policy-to-Policy Coupling and Bipartite Schema (Input -> Policy -> Decision) graphs."""
    cat_map = category_by_key or {}
    valid_inputs = ontology.input_names()
    valid_decisions = ontology.decision_names()
    input_meta = {f.name: f for f in ontology.input_fields}
    decision_meta = {d.name: d for d in ontology.decision_fields}

    policy_nodes: List[Dict[str, Any]] = []
    bipartite_edges: List[Dict[str, Any]] = []
    input_writers: Dict[str, List[str]] = {}
    decision_writers: Dict[str, List[str]] = {}
    policy_io: Dict[str, Dict[str, Set[str]]] = {}

    for item in bundle_items:
        key = item["key"]
        pnum = str(item.get("policy_number", key))
        short_lbl = f"P{pnum}" if re.match(r"^\d+[a-zA-Z0-9-]*$", pnum) else key
        parsed = parse_cnl_rules(item["cnl_rules"])

        in_refs: Set[str] = set()
        dec_targets: Set[str] = set()
        for rule in parsed:
            if rule.target in valid_decisions:
                dec_targets.add(rule.target)
            for br in rule.branches:
                if br.condition is not None:
                    refs: Set[str] = set()
                    _collect_refs_in_expr(br.condition, refs)
                    in_refs.update(refs & valid_inputs)

        in_sorted = sorted(in_refs)
        dec_sorted = sorted(dec_targets)
        policy_io[key] = {"inputs": set(in_sorted), "decisions": set(dec_sorted)}

        for fn in in_sorted:
            input_writers.setdefault(fn, []).append(key)
            bipartite_edges.append({
                "id": f"bip:in:{fn}->{key}",
                "source": f"in:{fn}",
                "target": key,
                "kind": "reads",
                "field": fn,
                "routing_only": fn in _UNIVERSAL_ROUTING_INPUTS,
            })

        for dn in dec_sorted:
            decision_writers.setdefault(dn, []).append(key)
            bipartite_edges.append({
                "id": f"bip:{key}->dec:{dn}",
                "source": key,
                "target": f"dec:{dn}",
                "kind": "writes",
                "field": dn,
                "routing_only": dn in _UNIVERSAL_ROLLUP_DECISIONS,
            })

        category = cat_map.get(key) or ontology.domain_name
        policy_nodes.append({
            "id": key,
            "kind": "policy",
            "policy_key": key,
            "policy_number": pnum,
            "short_label": short_lbl,
            "title": item.get("title", key),
            "category": category,
            "rule_count": len(parsed),
            "inputs_read": in_sorted,
            "decisions_written": dec_sorted,
            "search_terms": " ".join(item.get("cnl_rules", [])),
        })

    schema_nodes: List[Dict[str, Any]] = []
    for fn, pkeys in sorted(input_writers.items()):
        fobj = input_meta.get(fn)
        schema_nodes.append({
            "id": f"in:{fn}",
            "kind": "input",
            "field": fn,
            "short_label": fn,
            "title": fn,
            "type": fobj.type if fobj else "string",
            "values": list(fobj.values) if fobj else [],
            "unit": fobj.unit if fobj else None,
            "default": fobj.default if fobj else None,
            "description": fobj.description if fobj else "",
            "routing_only": fn in _UNIVERSAL_ROUTING_INPUTS,
            "connected_policies": pkeys,
            "degree": len(pkeys),
        })
    for dn, pkeys in sorted(decision_writers.items()):
        dobj = decision_meta.get(dn)
        schema_nodes.append({
            "id": f"dec:{dn}",
            "kind": "decision",
            "field": dn,
            "short_label": dn,
            "title": dn,
            "type": dobj.type if dobj else "string",
            "values": list(dobj.values) if dobj else [],
            "default": dobj.default if dobj else None,
            "description": dobj.description if dobj else "",
            "routing_only": dn in _UNIVERSAL_ROLLUP_DECISIONS,
            "connected_policies": pkeys,
            "degree": len(pkeys),
        })

    # Policy-to-Policy projected coupling edges
    coupling_edges: List[Dict[str, Any]] = []
    connected_substantive: Set[str] = set()
    pkeys_order = [pn["id"] for pn in policy_nodes]
    for i in range(len(pkeys_order)):
        k1 = pkeys_order[i]
        io1 = policy_io[k1]
        for j in range(i + 1, len(pkeys_order)):
            k2 = pkeys_order[j]
            io2 = policy_io[k2]
            shared_dec_all = sorted(io1["decisions"] & io2["decisions"])
            shared_dec_sub = [d for d in shared_dec_all if d not in _UNIVERSAL_ROLLUP_DECISIONS]
            shared_in_all = sorted(io1["inputs"] & io2["inputs"])
            shared_in_sub = [f for f in shared_in_all if f not in _UNIVERSAL_ROUTING_INPUTS]
            shared_in_route = [f for f in shared_in_all if f in _UNIVERSAL_ROUTING_INPUTS]
            if not shared_dec_all and not shared_in_all:
                continue

            if shared_dec_sub:
                kind = "shared_decision"
                connected_substantive.update((k1, k2))
            elif shared_in_sub:
                kind = "shared_input"
                connected_substantive.update((k1, k2))
            else:
                kind = "routing_only"

            coupling_edges.append({
                "id": f"pp:{k1}--{k2}",
                "source": k1,
                "target": k2,
                "kind": kind,
                "shared_decisions": shared_dec_all,
                "substantive_decisions": shared_dec_sub,
                "shared_inputs": shared_in_sub,
                "routing_inputs": shared_in_route,
                "weight": len(shared_dec_sub) * 3 + len(shared_in_sub) + (0.2 if (shared_in_route or shared_dec_all) else 0.0),
            })

    top_decisions = sorted(
        [
            {"field": dn, "degree": len(pks), "routing_only": dn in _UNIVERSAL_ROLLUP_DECISIONS, "policies": pks}
            for dn, pks in decision_writers.items()
        ],
        key=lambda x: (x["routing_only"], -x["degree"], x["field"]),
    )[:8]
    top_inputs = sorted(
        [
            {"field": fn, "degree": len(pks), "routing_only": fn in _UNIVERSAL_ROUTING_INPUTS, "policies": pks}
            for fn, pks in input_writers.items()
        ],
        key=lambda x: (x["routing_only"], -x["degree"], x["field"]),
    )[:8]

    return {
        "family_id": family_id,
        "policy_nodes": policy_nodes,
        "schema_nodes": schema_nodes,
        "coupling_edges": coupling_edges,
        "bipartite_edges": bipartite_edges,
        "summary": {
            "policy_count": len(policy_nodes),
            "active_input_count": len(input_writers),
            "active_decision_count": len(decision_writers),
            "shared_decision_edges": sum(1 for e in coupling_edges if e["kind"] == "shared_decision"),
            "shared_input_edges": sum(1 for e in coupling_edges if e["kind"] == "shared_input"),
            "routing_edges": sum(1 for e in coupling_edges if e["kind"] == "routing_only"),
            "isolated_policies": sorted(set(pkeys_order) - connected_substantive),
            "categories": sorted({pn["category"] for pn in policy_nodes}),
            "top_decisions": top_decisions,
            "top_inputs": top_inputs,
        },
    }

