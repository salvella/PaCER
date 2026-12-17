"""Loader and shared Family Ontology for Fannie Mae Single-Family Selling Guide (Part B Starter Family)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..core.cnl_parser import parse_cnl_rules, rules_to_english
from ..core.ontology import DecisionField, InputField, PolicyOntology

FANNIE_DIR = Path(__file__).resolve().parent / "fannie_mae"
FANNIE_METADATA_PATH = FANNIE_DIR / "metadata.json"
FANNIE_TEXT_DIR = FANNIE_DIR / "text"
FANNIE_COMPILED_DIR = FANNIE_DIR / "compiled"

FANNIE_MAE_ONTOLOGY = PolicyOntology(
    domain_id="fannie_mae",
    domain_name="Fannie Mae Selling Guide — Part B Starter Family (v1.0)",
    version="1.0.0",
    input_fields=[
        InputField(
            name="underwriting_method",
            type="enum",
            values=["DU", "Manual"],
            default="DU",
            description="Loan underwriting path: Desktop Underwriter (DU) vs Manual Underwriting",
        ),
        InputField(
            name="occupancy_type",
            type="enum",
            values=["PrincipalResidence", "SecondHome", "InvestmentProperty"],
            default="PrincipalResidence",
            description="Subject property occupancy classification (B2-1.1-01)",
        ),
        InputField(
            name="transaction_type",
            type="enum",
            values=["Purchase", "LimitedCashOutRefi", "CashOutRefi"],
            default="Purchase",
            description="Mortgage loan purpose / transaction type (B2-1.3)",
        ),
        InputField(name="property_units", type="integer", default=1, description="Number of dwelling units (1 to 4)"),
        InputField(
            name="property_type",
            type="enum",
            values=["Standard", "Condo", "ManufacturedHome", "MHAdvantage"],
            default="Standard",
            description="Collateral property classification (affects LTV and MI coverage)",
        ),
        InputField(
            name="amortization_type",
            type="enum",
            values=["FixedRate", "ARM"],
            default="FixedRate",
            description="Mortgage amortization schedule type",
        ),
        InputField(name="loan_term_years", type="integer", default=30, unit="years", description="Original mortgage amortization term in years"),
        InputField(name="homeready_loan", type="boolean", default=False, description="Whether loan is originated under the HomeReady affordable lending program"),
        InputField(name="ltv_pct", type="number", default=80.0, unit="%", description="Loan-to-Value (LTV) percentage (delivered rounded up per B2-1.2-01)"),
        InputField(name="dti_pct", type="number", default=35.0, unit="%", description="Total Debt-to-Income (DTI) ratio percentage (B3-6-02)"),
        InputField(name="credit_score", type="integer", default=740, description="Representative / average median borrower credit score (B3-5.1-01)"),
        InputField(name="has_credit_score", type="boolean", default=True, description="Whether borrower has traditional credit scores (false = nontraditional credit)"),
        InputField(name="reserves_months", type="integer", default=6, unit="months", description="Verified liquid financial reserves measured in months of PITIA (B3-4.1-01)"),
        InputField(name="financed_properties_count", type="integer", default=1, description="Total financed 1-4 unit residential properties on which borrower is personally obligated (B2-2-03)"),
        InputField(name="existing_mortgage_seasoning_months", type="integer", default=24, unit="months", description="Age of existing first mortgage in months prior to cash-out refinance note date (B2-1.3-03: >= 12)"),
        InputField(name="title_ownership_months", type="integer", default=24, unit="months", description="Months at least one borrower has been on title before disbursement (B2-1.3-03: >= 6)"),
        InputField(name="occupancy_move_in_days", type="integer", default=30, unit="days", description="Days after closing before borrower occupies a principal residence (B2-1.1-01: <= 60)"),
        InputField(name="intended_occupancy_months", type="integer", default=12, unit="months", description="Intended owner-occupancy duration in months (B2-1.1-01: >= 12)"),
        InputField(name="rental_income_used_for_qualifying", type="boolean", default=False, description="Whether rental income from subject property is used for qualification (ineligible for Second Home)"),
        InputField(
            name="derogatory_event",
            type="enum",
            values=[
                "None",
                "BankruptcyCh7Or11",
                "BankruptcyCh13Discharge",
                "BankruptcyCh13Dismissal",
                "MultipleBankruptcies",
                "Foreclosure",
                "DeedInLieuOrShortSale",
            ],
            default="None",
            description="Most restrictive significant derogatory credit event on borrower record (B3-5.3-07)",
        ),
        InputField(name="derogatory_seasoning_months", type="integer", default=96, unit="months", description="Elapsed months since discharge, dismissal, or completion of derogatory event (B3-5.3-07)"),
        InputField(name="extenuating_circumstances", type="boolean", default=False, description="Whether documented extenuating circumstances apply to derogatory credit waiting period"),
        InputField(name="approved_mi_form_used", type="boolean", default=True, description="Whether primary MI policy uses a Fannie Mae-approved form and eligible insurer (B7-1-01)"),
        InputField(name="temporary_buydown", type="boolean", default=False, description="Whether loan has a temporary interest rate buydown (ineligible for CashOutRefi)"),
        InputField(name="delinquent_taxes_over_60_days_no_escrow", type="boolean", default=False, description="Cash-out refi financing >60-day delinquent real estate taxes without establishing escrow"),
    ],
    decision_fields=[
        DecisionField(name="occupancy_eligible", type="boolean", default=True, description="Whether property occupancy and unit rules are satisfied (B2-1.1-01)"),
        DecisionField(name="ltv_eligible", type="boolean", default=True, description="Whether LTV ratio meets Selling Guide & Eligibility Matrix caps (B2-1.2-01 / B3-5.3-07)"),
        DecisionField(name="cashout_refi_eligible", type="boolean", default=True, description="Whether cash-out refinance seasoning and ineligible-use rules pass (B2-1.3-03)"),
        DecisionField(name="financed_properties_eligible", type="boolean", default=True, description="Whether borrower's financed property count is within DU/manual limits (B2-2-03)"),
        DecisionField(name="reserves_sufficient", type="boolean", default=True, description="Whether verified PITIA reserve months meet transaction/occupancy requirements (B3-4.1-01)"),
        DecisionField(name="required_reserve_months", type="integer", default=0, description="Minimum PITIA reserve months required for subject property (B3-4.1-01 / B2-1.3-03)"),
        DecisionField(name="multi_property_reserve_upb_pct", type="number", default=0.0, description="Additional reserve percentage applied to aggregate UPB of other financed properties (0%, 2%, 4%, 6%)"),
        DecisionField(name="credit_score_eligible", type="boolean", default=True, description="Whether borrower credit score meets Fixed (620) / ARM (640) or DU eligibility (B3-5.1-01)"),
        DecisionField(name="derogatory_waiting_period_met", type="boolean", default=True, description="Whether mandatory waiting period after bankruptcy/foreclosure/short-sale has elapsed (B3-5.3-07)"),
        DecisionField(name="dti_eligible", type="boolean", default=True, description="Whether Debt-to-Income ratio satisfies Manual (36%/45%) or DU (50%) ceilings (B3-6-02)"),
        DecisionField(name="mortgage_insurance_required", type="boolean", default=False, description="Whether conventional primary mortgage insurance is required because LTV > 80% (B7-1-01)"),
        DecisionField(name="required_mi_coverage_pct", type="integer", default=0, description="Required standard primary MI coverage percentage from B7-1-02 matrix"),
        DecisionField(name="loan_deliverable", type="boolean", default=True, description="Whether loan satisfies general delivery & approved MI form requirements (B7-1-01 / B2-1.2-01)"),
    ],
    source_summary=(
        "Shared family ontology covering 10 core Fannie Mae Single-Family Selling Guide Part B policies "
        "(Occupancy, LTV, Cash-Out Refinance, Financed Properties, Reserves, Credit Scores, Derogatory Waiting Periods, DTI, and MI Provision/Coverage)."
    ),
)

FANNIE_SCOPE_BUNDLES: List[Dict[str, Any]] = [
    {
        "id": "core_underwriting",
        "label": "Core Underwriting Gate (Occupancy, LTV, Credit, DTI, MI)",
        "policy_keys": ["b2_1_1_01", "b2_1_2_01", "b3_5_1_01", "b3_6_02", "b7_1_01", "b7_1_02"],
    },
    {
        "id": "refi_and_investor",
        "label": "Cash-Out Refinance & Multi-Property Investor Stack",
        "policy_keys": ["b2_1_1_01", "b2_1_2_01", "b2_1_3_03", "b2_2_03", "b3_4_1_01", "b3_6_02"],
    },
    {
        "id": "credit_recovery",
        "label": "Derogatory Credit Recovery & High-LTV / MI Stack",
        "policy_keys": ["b2_1_2_01", "b3_5_1_01", "b3_5_3_07", "b7_1_01", "b7_1_02"],
    },
    {
        "id": "all_fannie_mae",
        "label": "All 10 Fannie Mae Starter Policies",
        "policy_keys": "__all__",
    },
]

FANNIE_MULTI_SAMPLE_QUESTIONS: List[str] = [
    "A borrower is purchasing a 1-unit principal residence via Manual underwriting at 92% LTV, 42% DTI, 635 credit score, and 2 months reserves — is the loan eligible, and how much MI coverage is required?",
    "A borrower with 6 financed properties is doing a Cash-Out Refinance on an investment property via DU at 75% LTV, 47% DTI, 8 months on title, 14 months on existing mortgage, and 6 months reserves — what triggers?",
    "Four years (48 months) after a Foreclosure with documented extenuating circumstances, a borrower applies via Manual underwriting to purchase a principal residence at 95% LTV, 690 credit score, 34% DTI — is it eligible?",
]

FANNIE_SAMPLE_QUESTIONS: Dict[str, List[str]] = {
    "b2_1_1_01": [
        "A borrower buying a 1-unit principal residence plans to move in 75 days after closing and live there for 18 months — is occupancy eligible under B2-1.1-01?",
        "Can a borrower purchase a 1-unit second home through DU if seasonal rental income from the home is used to qualify?",
        "Can a borrower finance a 2-unit duplex as a second home through DU with zero rental income used for qualifying?",
        "A borrower purchasing a 1-unit investment property submits the loan via Manual underwriting instead of DU — is occupancy eligible?",
        "A borrower buying a 1-unit principal residence will occupy the property 45 days after closing for 24 months — does occupancy comply?",
    ],
    "b2_1_2_01": [
        "A borrower is purchasing a 1-unit principal residence at 96.5% LTV — is the LTV eligible?",
        "Can a borrower do a Cash-Out Refinance on a principal residence at 85% LTV?",
        "Is an Investment Property purchase at 85% LTV eligible under Fannie Mae LTV ceilings?",
    ],
    "b2_1_3_03": [
        "A borrower seeks a Cash-Out Refinance on a property they have owned on title for 4 months while paying off a 14-month-old mortgage — is cash-out eligible?",
        "A DU Cash-Out Refinance has a 47% DTI and 3 months of liquid PITIA reserves — are reserves sufficient?",
        "Can a Cash-Out Refinance include a temporary interest rate buydown?",
    ],
    "b2_2_03": [
        "A borrower with 6 financed properties applies via DU to buy a second home with a 700 credit score — is this eligible?",
        "A HomeReady borrower purchasing a principal residence already owns 3 financed properties — are financed property limits satisfied?",
    ],
    "b3_4_1_01": [
        "A borrower buying a 2-unit principal residence has 4 months of PITIA reserves — are reserves sufficient?",
        "A borrower owning 6 financed properties buys an investment property via DU with 6 months reserves — what UPB reserve percentage applies?",
    ],
    "b3_5_1_01": [
        "A borrower applies for a Manual underwriting ARM loan with a 630 representative credit score — is the credit score eligible?",
        "Can a Manual underwriting fixed-rate loan with a 625 credit score qualify under B3-5.1-01?",
    ],
    "b3_5_3_07": [
        "Three years (36 months) after a Chapter 7 bankruptcy discharge with no extenuating circumstances, is the borrower eligible?",
        "Four years (48 months) after a Foreclosure with documented extenuating circumstances, can a borrower buy a principal residence at 95% LTV?",
    ],
    "b3_6_02": [
        "A Manual underwriting borrower has a 42% DTI, a 630 credit score, and 2 months reserves — is the DTI ratio eligible?",
        "A DU loan casefile has a 49% DTI ratio — does it satisfy Fannie Mae's DU DTI ceiling?",
    ],
    "b7_1_01": [
        "A conventional first-lien purchase loan at 85% LTV uses a non-approved mortgage insurance form — is the loan deliverable?",
        "Does a 78% LTV conventional purchase loan require primary mortgage insurance?",
    ],
    "b7_1_02": [
        "What standard MI coverage percentage is required on a 30-year fixed-rate 92% LTV conventional purchase loan?",
        "What standard MI coverage percentage applies to a 97% LTV HomeReady 30-year fixed mortgage?",
    ],
}

FANNIE_SAMPLE_ADHOC: Dict[str, List[str]] = {
    "b2_1_1_01": [
        "Require active-duty military service members temporarily absent on orders to qualify as PrincipalResidence owner-occupants even if move-in exceeds 60 days.",
        "Block SecondHome eligibility whenever the property is managed by a third-party rental management firm.",
    ],
}


def load_fannie_metadata() -> Dict[str, Dict[str, Any]]:
    if not FANNIE_METADATA_PATH.exists():
        return {}
    return json.loads(FANNIE_METADATA_PATH.read_text(encoding="utf-8"))


def _policy_sort_key(item: Tuple[str, Dict[str, Any]]) -> Tuple[str, str]:
    return (str(item[1].get("policy_number", item[0])), item[0])


def compiled_artifact_path(policy_key: str) -> Path:
    return FANNIE_COMPILED_DIR / f"{policy_key}.json"


def has_compiled_fannie_artifact(policy_key: str) -> Optional[int]:
    p = compiled_artifact_path(policy_key)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return len(data.get("cnl_rules_text", []))
    except Exception:
        return None


def load_compiled_fannie_artifact(policy_key: str) -> Optional[Dict[str, Any]]:
    p = compiled_artifact_path(policy_key)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and not data.get("english_cnl_text") and data.get("cnl_rules_text"):
            parsed = parse_cnl_rules(data["cnl_rules_text"])
            data["english_cnl_text"] = rules_to_english(parsed, FANNIE_MAE_ONTOLOGY)
        return data
    except Exception:
        return None


def save_compiled_fannie_artifact(policy_key: str, artifact_dict: Dict[str, Any]) -> Path:
    FANNIE_COMPILED_DIR.mkdir(parents=True, exist_ok=True)
    p = compiled_artifact_path(policy_key)
    p.write_text(json.dumps(artifact_dict, indent=2), encoding="utf-8")
    return p


def list_fannie_policies() -> List[Dict[str, Any]]:
    raw = load_fannie_metadata()
    rows: List[Dict[str, Any]] = []
    for key, meta in sorted(raw.items(), key=_policy_sort_key):
        rows.append(
            {
                "key": key,
                "policy_number": str(meta.get("policy_number", "")),
                "title": meta.get("title", key),
                "category": meta.get("category", "General"),
                "char_count": int(meta.get("char_count", 0)),
                "section_count": int(meta.get("section_count", 0)),
                "url": meta.get("url", ""),
            }
        )
    return rows


def get_fannie_policy(policy_key: str) -> Optional[Dict[str, Any]]:
    raw_meta = load_fannie_metadata()
    key = policy_key.strip()
    if key not in raw_meta:
        return None
    meta = raw_meta[key]
    md_path = FANNIE_TEXT_DIR / f"{key}.md"
    prose = md_path.read_text(encoding="utf-8")
    return {
        "key": key,
        "policy_number": str(meta.get("policy_number", "")),
        "title": meta.get("title", key),
        "category": meta.get("category", "General"),
        "url": meta.get("url", ""),
        "raw_chars": len(prose),
        "cleaned_chars": len(prose),
        "returned_chars": len(prose),
        "truncated": False,
        "prose": prose,
        "sample_questions": FANNIE_SAMPLE_QUESTIONS.get(key, []),
        "sample_adhoc": FANNIE_SAMPLE_ADHOC.get(key, []),
        "compiled_artifact": load_compiled_fannie_artifact(key),
    }
