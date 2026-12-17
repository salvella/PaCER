"""Three self-contained policy packs (Prose + Ontology + CNL + sample NL queries)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..core.ontology import DecisionField, InputField, PolicyOntology
from .tmu_library import (
    TMU_SENATE_ONTOLOGY,
    get_tmu_policy,
    has_compiled_tmu_artifact,
    list_tmu_policies,
    load_compiled_tmu_artifact,
)
from .fannie_mae_library import (
    FANNIE_MAE_ONTOLOGY,
    FANNIE_MULTI_SAMPLE_QUESTIONS,
    FANNIE_SCOPE_BUNDLES,
    has_compiled_fannie_artifact,
    list_fannie_policies,
    load_compiled_fannie_artifact,
)

BANKING77_PLUS_PROSE = """# Enterprise Retail Banking Governance & Statutory Compliance Manual

## 1. CFPB Regulation E (12 CFR § 1005.6) — Unauthorized Transfer & Lost Card Liability
- Any report of a lost/stolen or compromised payment card (`domain == 'card'` and `is_compromised == true`) triggers immediate card lockdown (`fraud_lockdown = true`).
- If the customer reports the incident within 2 business days (`days_since_incident <= 2`), customer liability is `0.00 USD (REG_E_ZERO_LIABILITY)`.
- If reported between 3 and 60 calendar days (`days_since_incident <= 60`), liability is capped at `50.00 USD (REG_E_TIER_1_CAP)`.
- After 60 calendar days (`days_since_incident > 60`), the customer bears `UNLIMITED_LIABILITY (REG_E_EXPIRED)`.

## 2. ATM Cash Withdrawals & Customer Tier Waivers
- Standard accounts receive a 30-day fee-free rolling ATM limit of 200.00 USD; Premier and Private Wealth accounts receive a 1,000.00 USD 30-day rolling ATM limit.
- When `domain == 'atm_cash'`: if `rolling_30d_atm + transaction_amount > atm_threshold`, assess `'2.0% fee on excess'`; otherwise `'0.00 USD (UNDER_ATM_THRESHOLD)'`.
- For Premier and Private Wealth tiers in `transfer`, `card`, or `account_security` domains, outbound/service fees are waived (`'0.00 USD (PREMIER_WAIVED)'`); Standard international transfers incur `'25.00 USD'`.

## 3. Bank Secrecy Act / FinCEN CTR & AML Escalations
- Any transaction of `10000.00 USD` or greater, or an account termination / source-of-funds review (`action_type IN ['terminate_account', 'verify_source_of_funds']`), triggers mandatory compliance review (`compliance_review = true`).
- Source-of-funds verification requests additionally trigger an automated AML hold (`aml_freeze = true`)."""

BANKING77_PLUS_ONTOLOGY = PolicyOntology(
    domain_id="banking77_plus",
    domain_name="Enterprise Retail Banking (Banking77+ Governance)",
    input_fields=[
        InputField(name="domain", type="enum", values=["card", "transfer", "atm_cash", "account_security", "disputes_refunds", "compliance_kyc"], default="card", description="Banking domain category"),
        InputField(name="action_type", type="string", default="general_inquiry", description="Customer action or intent subtype"),
        InputField(name="account_tier", type="enum", values=["standard", "premier", "private_wealth"], default="standard", description="Customer relationship tier"),
        InputField(name="transaction_amount", type="number", default=0.0, unit="USD", description="Transaction amount in USD"),
        InputField(name="rolling_30d_atm", type="number", default=0.0, unit="USD", description="Rolling 30-day cumulative ATM withdrawals"),
        InputField(name="days_since_incident", type="integer", default=0, unit="days", description="Days elapsed between incident and customer notice"),
        InputField(name="is_compromised", type="boolean", default=False, description="True if lost, stolen, or compromised card/device"),
    ],
    decision_fields=[
        DecisionField(name="atm_threshold", type="number", default=200.0, description="Tiered 30-day fee-free ATM cap"),
        DecisionField(name="effective_fee", type="string", default="0.00 USD", description="Assessed customer fee or waiver status"),
        DecisionField(name="fraud_lockdown", type="boolean", default=False, description="Immediate PAN freeze flag"),
        DecisionField(name="customer_liability", type="string", default="0.00 USD", description="CFPB Reg E liability tier"),
        DecisionField(name="compliance_review", type="boolean", default=False, description="FinCEN CTR / senior officer sign-off required"),
        DecisionField(name="aml_freeze", type="boolean", default=False, description="AML source-of-funds hold"),
    ],
    source_summary="Retail banking statutory rules: CFPB Reg E, FinCEN CTR ($10k), Premier waivers, and ATM surcharges.",
)

BANKING77_PLUS_CNL = [
    "RULE STAT-TIER-ATM-01: IF account_tier IN ['premier', 'private_wealth'] THEN SET atm_threshold = 1000.0 ELSE SET atm_threshold = 200.0.",
    "RULE FEE-01: IF account_tier IN ['premier', 'private_wealth'] AND domain IN ['transfer', 'card', 'account_security'] THEN SET effective_fee = '0.00 USD (PREMIER_WAIVED)' ELSE IF domain == 'atm_cash' AND rolling_30d_atm + transaction_amount > atm_threshold THEN SET effective_fee = '2.0% fee on excess' ELSE IF domain == 'atm_cash' THEN SET effective_fee = '0.00 USD (UNDER_ATM_THRESHOLD)' ELSE IF domain == 'transfer' THEN SET effective_fee = '25.00 USD' ELSE SET effective_fee = '0.00 USD'.",
    "RULE CARD-102: IF is_compromised == true AND domain == 'card' THEN SET fraud_lockdown = true.",
    "RULE REG-E-1005-6: IF is_compromised == true AND days_since_incident <= 2 THEN SET customer_liability = '0.00 USD (REG_E_ZERO_LIABILITY)' ELSE IF is_compromised == true AND days_since_incident <= 60 THEN SET customer_liability = '50.00 USD (REG_E_TIER_1_CAP)' ELSE IF is_compromised == true THEN SET customer_liability = 'UNLIMITED_LIABILITY (REG_E_EXPIRED)' ELSE SET customer_liability = '0.00 USD'.",
    "RULE BSA-CTR-01: IF transaction_amount >= 10000.0 OR action_type IN ['terminate_account', 'verify_source_of_funds'] THEN SET compliance_review = true.",
    "RULE KYC-801: IF action_type == 'verify_source_of_funds' THEN SET aml_freeze = true.",
]

ACCESS_CONTROL_PROSE = """# Zero-Trust Enterprise Data & API Access Policy

1. Suspended accounts (`suspended == true`) are strictly denied (`allow = false`, `risk_level = 'CRITICAL'`).
2. Admins (`role == 'admin'`) may perform `read`, `write`, or `delete` on `financial_records` only if multi-factor authentication is verified (`mfa_verified == true`) and clearance level is at least 3 (`clearance >= 3`).
3. Analysts (`role == 'analyst'`) may `read` `financial_records` when `mfa_verified == true` and `region == 'US'`, or when exporting anonymized summaries (`action == 'read_anonymized'`).
4. External contractors (`role == 'contractor'`) are denied direct access to `financial_records` unless `approved_ticket == true` and `action == 'read_anonymized'`."""

ACCESS_CONTROL_ONTOLOGY = PolicyOntology(
    domain_id="enterprise_rbac",
    domain_name="Zero-Trust Enterprise Data Access Control",
    input_fields=[
        InputField(name="role", type="enum", values=["admin", "analyst", "contractor", "guest"], default="guest"),
        InputField(name="action", type="enum", values=["read", "write", "delete", "read_anonymized"], default="read"),
        InputField(name="resource", type="string", default="financial_records"),
        InputField(name="mfa_verified", type="boolean", default=False),
        InputField(name="clearance", type="integer", default=1),
        InputField(name="region", type="string", default="US"),
        InputField(name="suspended", type="boolean", default=False),
        InputField(name="approved_ticket", type="boolean", default=False),
    ],
    decision_fields=[
        DecisionField(name="allow", type="boolean", default=False, description="Access verdict"),
        DecisionField(name="risk_level", type="string", default="LOW", description="Security posture alert level"),
    ],
    source_summary="Attribute-based zero-trust access control over financial records.",
)

ACCESS_CONTROL_CNL = [
    "RULE AC-01: IF suspended == true THEN SET allow = false ELSE IF role == 'admin' AND resource == 'financial_records' AND mfa_verified == true AND clearance >= 3 THEN SET allow = true ELSE IF role == 'analyst' AND resource == 'financial_records' AND ((mfa_verified == true AND region == 'US' AND action == 'read') OR action == 'read_anonymized') THEN SET allow = true ELSE IF role == 'contractor' AND resource == 'financial_records' AND approved_ticket == true AND action == 'read_anonymized' THEN SET allow = true ELSE SET allow = false.",
    "RULE AC-02: IF suspended == true THEN SET risk_level = 'CRITICAL' ELSE IF role == 'contractor' OR clearance < 2 THEN SET risk_level = 'ELEVATED' ELSE SET risk_level = 'LOW'.",
]

EXPENSE_PROSE = """# Corporate Expense & Travel Reimbursement Policy

- Expenses without a receipt (`has_receipt == false`) over 50.00 USD are rejected (`approval_status = 'REJECTED_MISSING_RECEIPT'`).
- Standard expenses with a receipt up to 250.00 USD are auto-approved (`approval_status = 'AUTO_APPROVED'`, `approver_tier = 'SYSTEM'`).
- Expenses over 250.00 USD and up to 2,500.00 USD require manager review (`approval_status = 'PENDING_APPROVAL'`, `approver_tier = 'MANAGER'`).
- Any expense exceeding 2,500.00 USD or marked as international executive travel (`is_international == true` and `amount > 1500.0`) escalates to CFO dual sign-off (`approval_status = 'PENDING_APPROVAL'`, `approver_tier = 'CFO'`)."""

EXPENSE_ONTOLOGY = PolicyOntology(
    domain_id="expense_approval",
    domain_name="Corporate Expense & Travel Approval",
    input_fields=[
        InputField(name="amount", type="number", default=0.0, unit="USD"),
        InputField(name="has_receipt", type="boolean", default=True),
        InputField(name="is_international", type="boolean", default=False),
    ],
    decision_fields=[
        DecisionField(name="approval_status", type="string", default="PENDING_APPROVAL"),
        DecisionField(name="approver_tier", type="string", default="MANAGER"),
    ],
    source_summary="Tiered expense auto-approval, missing-receipt rejection, and CFO escalation rules.",
)

EXPENSE_CNL = [
    "RULE EXP-01: IF has_receipt == false AND amount > 50.0 THEN SET approval_status = 'REJECTED_MISSING_RECEIPT' ELSE IF amount <= 250.0 THEN SET approval_status = 'AUTO_APPROVED' ELSE SET approval_status = 'PENDING_APPROVAL'.",
    "RULE EXP-02: IF has_receipt == false AND amount > 50.0 THEN SET approver_tier = 'NONE' ELSE IF amount > 2500.0 OR (is_international == true AND amount > 1500.0) THEN SET approver_tier = 'CFO' ELSE IF amount > 250.0 THEN SET approver_tier = 'MANAGER' ELSE SET approver_tier = 'SYSTEM'.",
]

_TMU60_DOC = get_tmu_policy("policy_60", full_text=True)
TMU60_PROSE = _TMU60_DOC["prose"] if _TMU60_DOC else "# Policy 60: Academic Integrity"
TMU60_ONTOLOGY = TMU_SENATE_ONTOLOGY

TMU60_CNL = [
    "RULE TMU60-01: IF violation_type IN ['Plagiarism', 'SelfPlagiarism', 'Cheating', 'ContractCheating', 'UnauthorizedAid', 'Impersonation', 'SubmissionOfFalseInformation'] THEN SET integrity_misconduct_applicable = true ELSE SET integrity_misconduct_applicable = false.",
    "RULE TMU60-02: IF violation_type != 'none' AND integrity_notice_business_days <= 5 THEN SET integrity_notice_timely = true ELSE IF violation_type != 'none' AND integrity_notice_business_days > 5 THEN SET integrity_notice_timely = false ELSE SET integrity_notice_timely = true.",
    "RULE TMU60-03: IF violation_type != 'none' AND (program_level == 'graduate' OR is_research_or_ethics_sensitive == true OR formal_process_requested == true) THEN SET discussion_or_review_mode = 'FD' ELSE IF violation_type IN ['Plagiarism', 'SelfPlagiarism', 'Cheating', 'ContractCheating', 'UnauthorizedAid', 'Impersonation', 'SubmissionOfFalseInformation'] THEN SET discussion_or_review_mode = 'NFD' ELSE SET discussion_or_review_mode = 'STANDARD'.",
    "RULE TMU60-04: IF violation_type IN ['Plagiarism', 'SelfPlagiarism', 'Cheating', 'ContractCheating', 'UnauthorizedAid', 'Impersonation', 'SubmissionOfFalseInformation'] AND integrity_notice_business_days <= 5 THEN SET integrity_def_hold_required = true ELSE SET integrity_def_hold_required = false.",
    "RULE TMU60-05: IF violation_type IN ['Plagiarism', 'SelfPlagiarism', 'Cheating', 'ContractCheating', 'UnauthorizedAid', 'Impersonation', 'SubmissionOfFalseInformation'] AND integrity_notice_business_days <= 5 THEN SET course_drop_permitted = false ELSE SET course_drop_permitted = true.",
    "RULE TMU60-06: IF violation_type != 'none' AND requested_penalty == 'DisciplinarySuspension' AND (designated_decision_maker IN ['SenateAppealsCommittee', 'Dean'] AND prior_incidents_count >= 1) THEN SET integrity_penalty_permitted = true ELSE IF violation_type != 'none' AND requested_penalty == 'Expulsion' AND (designated_decision_maker == 'SenateAppealsCommittee' AND prior_incidents_count >= 1) THEN SET integrity_penalty_permitted = true ELSE IF violation_type != 'none' AND requested_penalty IN ['EducationalRemedy', 'ZeroOnWork', 'CourseGradeF'] THEN SET integrity_penalty_permitted = true ELSE IF violation_type != 'none' THEN SET integrity_penalty_permitted = false ELSE SET integrity_penalty_permitted = true.",
    "RULE TMU60-07: IF violation_type != 'none' AND (requested_penalty == 'Expulsion' OR requested_penalty == 'RevocationOfDegree') THEN SET escalation_level = 'SENATE_OR_SAC' ELSE IF violation_type != 'none' AND requested_penalty == 'DisciplinarySuspension' THEN SET escalation_level = 'CHAIR_OR_DEAN' ELSE SET escalation_level = 'LOCAL'.",
]

_TMU166_DOC = get_tmu_policy("policy_166", full_text=True)
TMU166_PROSE = _TMU166_DOC["prose"] if _TMU166_DOC else "# Policy 166: Course Management"
TMU166_ONTOLOGY = TMU_SENATE_ONTOLOGY

TMU166_CNL = [
    "RULE TMU166-01: IF assessment_weight_pct > 65.0 AND (documentation_provided == false OR extenuating_circumstances == false) THEN SET course_management_note = 'VIOLATION_OVER_65_CAP' ELSE IF assessment_weight_pct > 50.0 THEN SET course_management_note = 'EXCEEDS_50_RECOMMENDATION' ELSE SET course_management_note = 'COMPLIANT'.",
    "RULE TMU166-02: IF (assessment_weight_pct <= 65.0 OR (documentation_provided == true AND extenuating_circumstances == true)) AND (independent_assessments_count >= 2 OR senate_or_body_approval == true) AND (program_level IN ['graduate', 'md'] OR early_feedback_pct >= 20.0) AND course_notice_business_days >= 5 THEN SET course_management_compliant = true ELSE SET course_management_compliant = false.",
    "RULE TMU166-03: IF assessment_weight_pct <= 65.0 OR (documentation_provided == true AND extenuating_circumstances == true) THEN SET exam_or_assessment_permitted = true ELSE SET exam_or_assessment_permitted = false.",
    "RULE TMU166-04: IF senate_or_body_approval == false AND independent_assessments_count < 2 THEN SET senate_or_board_approval_required = true ELSE SET senate_or_board_approval_required = false.",
]

_TMU168_DOC = get_tmu_policy("policy_168", full_text=True)
TMU168_PROSE = _TMU168_DOC["prose"] if _TMU168_DOC else "# Policy 168: Grade and Standing Appeals"
TMU168_ONTOLOGY = TMU_SENATE_ONTOLOGY

TMU168_CNL = [
    "RULE TMU168-01: IF appeal_ground IN ['CourseManagement', 'MedicalOrCompassionate', 'ProceduralError', 'Prejudice', 'AcademicConsiderationDenied'] AND (appeal_or_accommodation_business_days <= 10 OR extenuating_circumstances == true) AND documentation_provided == true THEN SET appeal_or_accommodation_eligible = true ELSE IF appeal_ground != 'None' THEN SET appeal_or_accommodation_eligible = false ELSE SET appeal_or_accommodation_eligible = true.",
    "RULE TMU168-02: IF program_level == 'md' AND appeal_level IN ['DepartmentChair', 'Dean'] THEN SET appeal_decision_sla_days = 14 ELSE SET appeal_decision_sla_days = 10.",
    "RULE TMU168-03: IF is_research_or_ethics_sensitive == true THEN SET appeal_record_hold_days = 0 ELSE IF appeal_level == 'SenateAppealsCommittee' THEN SET appeal_record_hold_days = 0 ELSE SET appeal_record_hold_days = 10.",
    "RULE TMU168-04: IF appeal_ground == 'Prejudice' OR is_research_or_ethics_sensitive == true THEN SET escalation_level = 'HRS_OR_SRC' ELSE IF appeal_ground != 'None' AND appeal_level == 'SenateAppealsCommittee' THEN SET escalation_level = 'SENATE_OR_SAC' ELSE IF appeal_ground != 'None' THEN SET escalation_level = 'CHAIR_OR_DEAN' ELSE SET escalation_level = 'LOCAL'.",
]

PRESET_POLICIES: Dict[str, Dict[str, Any]] = {
    "tmu_policy60_academic_integrity": {
        "id": "tmu_policy60_academic_integrity",
        "family_id": "tmu_senate",
        "family_name": "TMU Senate Policies",
        "tmu_key": "policy_60",
        "title": "Policy 60: Academic Integrity",
        "prose": TMU60_PROSE,
        "ontology": TMU60_ONTOLOGY,
        "cnl": TMU60_CNL,
        "sample_questions": [
            "A graduate student is suspected of plagiarism in supervised research and was notified 3 business days after discovery—is notice timely, is FD or NFD required, and does the Registrar need a DEF hold?",
            "Can an Instructor impose DisciplinarySuspension for a first-time cheating offence with zero prior misconduct findings?",
        ],
        "sample_adhoc": [
            "Block any academic penalty above ZeroOnWork unless a Facilitated Discussion was held or the student waived the discussion after 5 business days.",
        ],
    },
    "tmu_policy166_course_management": {
        "id": "tmu_policy166_course_management",
        "family_id": "tmu_senate",
        "family_name": "TMU Senate Policies",
        "tmu_key": "policy_166",
        "title": "Policy 166: Course Management",
        "prose": TMU166_PROSE,
        "ontology": TMU166_ONTOLOGY,
        "cnl": TMU166_CNL,
        "sample_questions": [
            "An undergraduate course has a 60% final exam, 3 assessments, 15% graded before the drop deadline, Week 1 syllabus, and 5-day deadline notice—is it compliant?",
            "An undergraduate student missed a 25% midterm with approved documentation so it rolled into a 75% final exam—does weight_status allow this?",
        ],
        "sample_adhoc": [
            "Require Associate Chair approval whenever a take-home final exam spans fewer than 48 hours during an official examination period.",
        ],
    },
    "tmu_policy168_grade_appeals": {
        "id": "tmu_policy168_grade_appeals",
        "family_id": "tmu_senate",
        "family_name": "TMU Senate Policies",
        "tmu_key": "policy_168",
        "title": "Policy 168: Grade and Standing Appeals",
        "prose": TMU168_PROSE,
        "ontology": TMU168_ONTOLOGY,
        "cnl": TMU168_CNL,
        "sample_questions": [
            "An MD student files a ProceduralError appeal to the Dean 9 business days after grade release with documentation—are they eligible and what is the Chair/Dean written decision SLA?",
            "A student submits a late appeal 16 business days after grade release without extenuating justification—is the appeal eligible?",
        ],
        "sample_adhoc": [
            "Grant an automatic 15-business-day appeal filing extension when the University closes for winter break between Dec 22 and Jan 3.",
        ],
    },
    "banking77_plus": {
        "id": "banking77_plus",
        "family_id": "banking",
        "family_name": "Retail Banking Governance (Banking77+)",
        "title": "Banking77+ Retail Banking Governance",
        "prose": BANKING77_PLUS_PROSE,
        "ontology": BANKING77_PLUS_ONTOLOGY,
        "cnl": BANKING77_PLUS_CNL,
        "sample_questions": [
            "I'm a Premier customer with $900 already withdrawn at ATMs this month, and I want to withdraw $300 now—what is my fee and will compliance review it?",
            "My debit card was stolen 5 days ago; I'm a Standard customer—freeze my card and tell me my liability.",
            "A Standard customer is wiring $15,000 internationally—what are the fee and compliance rules?",
        ],
        "sample_adhoc": [
            "Block any outbound crypto transfer above $2,500 if the account is under 30 days old or KYC is unverified, and return a clear denial reason.",
            "Grant a temporary 50% fee discount for loyalty_gold customers on domestic transfers under $5,000 unless the account is flagged.",
        ],
    },
    "enterprise_rbac": {
        "id": "enterprise_rbac",
        "family_id": "enterprise_rbac",
        "family_name": "Zero-Trust Financial RBAC",
        "title": "Zero-Trust Financial Data Access Control",
        "prose": ACCESS_CONTROL_PROSE,
        "ontology": ACCESS_CONTROL_ONTOLOGY,
        "cnl": ACCESS_CONTROL_CNL,
        "sample_questions": [
            "Can an MFA-verified admin with clearance 4 delete financial_records?",
            "Can a US analyst without MFA read raw financial_records?",
        ],
        "sample_adhoc": [
            "Only allow production database exports between 09:00 and 17:00 UTC if two approvers signed off and the user is not a contractor.",
        ],
    },
    "expense_approval": {
        "id": "expense_approval",
        "family_id": "expense_approval",
        "family_name": "Corporate Expense & Travel",
        "title": "Corporate Expense & Travel Approval",
        "prose": EXPENSE_PROSE,
        "ontology": EXPENSE_ONTOLOGY,
        "cnl": EXPENSE_CNL,
        "sample_questions": [
            "Can an international flight costing $1,800 with a receipt be auto-approved?",
            "What happens to an $85 dinner expense with no receipt?",
        ],
        "sample_adhoc": [
            "Require VP approval whenever hotel lodging exceeds $350 per night or total trip cost is above $4,000.",
        ],
    },
}


def list_presets() -> List[Dict[str, Any]]:
    return [
        {
            "id": p["id"],
            "family_id": p.get("family_id", "general"),
            "family_name": p.get("family_name", "General"),
            "title": p["title"],
            "summary": p["ontology"].source_summary,
            "rule_count": len(p["cnl"]),
        }
        for p in PRESET_POLICIES.values()
    ]


def get_family_ontology(family_id: Optional[str]) -> Optional[PolicyOntology]:
    """Return the shared family-level PolicyOntology for a given family_id."""
    if not family_id:
        return None
    if family_id == "tmu_senate":
        return TMU_SENATE_ONTOLOGY
    if family_id == "fannie_mae":
        return FANNIE_MAE_ONTOLOGY
    for p in PRESET_POLICIES.values():
        if p.get("family_id") == family_id:
            return p["ontology"]
    return None


def list_policy_families() -> List[Dict[str, Any]]:
    """Group all presets and bundled TMU Senate documents by domain family (with 1 shared ontology per family)."""
    tmu_preset_by_key: Dict[str, Dict[str, Any]] = {}
    other_families: Dict[str, Dict[str, Any]] = {}

    for p in PRESET_POLICIES.values():
        if p.get("family_id") == "tmu_senate" and p.get("tmu_key"):
            tmu_preset_by_key[p["tmu_key"]] = p
        else:
            fid = p.get("family_id", "general")
            fname = p.get("family_name", "General Policies")
            fam = other_families.setdefault(
                fid,
                {
                    "id": fid,
                    "name": fname,
                    "description": p["ontology"].source_summary,
                    "ontology": p["ontology"].model_dump(),
                    "policies": [],
                },
            )
            fam["policies"].append(
                {
                    "item_id": f"preset:{p['id']}",
                    "kind": "preset",
                    "preset_id": p["id"],
                    "tmu_key": None,
                    "title": p["title"],
                    "group": "Compiled & Verified",
                    "rule_count": len(p["cnl"]),
                    "verified": True,
                }
            )

    tmu_items: List[Dict[str, Any]] = []
    # 1) Curated core TMU presets first
    for tkey, p in tmu_preset_by_key.items():
        tmu_items.append(
            {
                "item_id": f"preset:{p['id']}",
                "kind": "preset",
                "preset_id": p["id"],
                "tmu_key": tkey,
                "title": p["title"],
                "group": "Core Verified Presets (Shared TMU Ontology)",
                "rule_count": len(p["cnl"]),
                "verified": True,
            }
        )
    # 2) All remaining TMU Senate policies grouped by Senate category (including cached compiled bundles!)
    for tp in list_tmu_policies():
        if tp["key"] in tmu_preset_by_key:
            continue
        cached_count = has_compiled_tmu_artifact(tp["key"])
        tmu_items.append(
            {
                "item_id": f"tmu:{tp['key']}",
                "kind": "tmu",
                "preset_id": None,
                "tmu_key": tp["key"],
                "title": f"Policy {tp['policy_number']}: {tp['title']}",
                "group": tp["category"],
                "rule_count": cached_count or 0,
                "section_count": tp["section_count"],
                "verified": cached_count is not None,
            }
        )

    fannie_items: List[Dict[str, Any]] = []
    for fp in list_fannie_policies():
        cached_count = has_compiled_fannie_artifact(fp["key"])
        fannie_items.append(
            {
                "item_id": f"fannie:{fp['key']}",
                "kind": "fannie_mae",
                "preset_id": None,
                "tmu_key": None,
                "fannie_key": fp["key"],
                "title": f"{fp['policy_number']}: {fp['title']}",
                "group": fp["category"],
                "rule_count": cached_count or 0,
                "section_count": fp["section_count"],
                "verified": cached_count is not None,
            }
        )

    families: List[Dict[str, Any]] = [
        {
            "id": "tmu_senate",
            "name": "TMU Senate Policies",
            "description": TMU_SENATE_ONTOLOGY.source_summary,
            "ontology": TMU_SENATE_ONTOLOGY.model_dump(),
            "policies": tmu_items,
        },
        {
            "id": "fannie_mae",
            "name": "Fannie Mae Selling Guide (Part B Starter)",
            "description": FANNIE_MAE_ONTOLOGY.source_summary,
            "ontology": FANNIE_MAE_ONTOLOGY.model_dump(),
            "policies": fannie_items,
        },
    ]
    families.extend(other_families.values())
    return families


def get_preset(preset_id: str) -> Dict[str, Any]:
    if preset_id not in PRESET_POLICIES:
        raise KeyError(f"Unknown preset '{preset_id}'")
    return PRESET_POLICIES[preset_id]


TMU_SCOPE_BUNDLES: List[Dict[str, Any]] = [
    {
        "id": "core_trio",
        "label": "Core Governance Trio (Policies 60, 166, 168)",
        "policy_keys": ["policy_60", "policy_166", "policy_168"],
    },
    {
        "id": "exams_and_appeals",
        "label": "Exams, Accommodations & Appeals (135, 159, 167, 168)",
        "policy_keys": ["policy_135", "policy_159", "policy_167", "policy_168"],
    },
    {
        "id": "admissions_and_standing",
        "label": "Admissions & Academic Standing (1, 170a, 170b, 170c, 170d)",
        "policy_keys": ["policy_1", "policy_170_a", "policy_170_b", "policy_170_c", "policy_170_d"],
    },
    {
        "id": "src_and_ethics",
        "label": "Research Integrity & SRC Ethics (51, 52, 56, 58, 118, 177)",
        "policy_keys": ["policy_51", "policy_52", "policy_56", "policy_58", "policy_118", "policy_177"],
    },
    {
        "id": "all_tmu",
        "label": "All 52 TMU Senate Policies",
        "policy_keys": "__all__",
    },
]


TMU_MULTI_SAMPLE_QUESTIONS: List[str] = [
    "A graduate student is suspected of plagiarism in supervised research with notice after 3 business days, and asks to appeal an assignment weighted at 70% without documentation — which TMU policies trigger, is action permitted, and does a hold apply?",
    "An undergraduate course has a 65% single final exam, 15% early feedback before drop, and a student files a ProceduralError appeal after 8 business days — what does the whole policy bundle decide?",
    "Can an Instructor impose DisciplinarySuspension with 0 prior findings while a ProceduralError grade appeal is pending before the Dean for an MD student?",
]


def resolve_family_bundle_items(
    family_id: str,
    policy_keys: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Resolve `{key, policy_number, title, cnl_rules}` items for multi-policy OPA bundle execution."""
    if family_id == "tmu_senate":
        preset_by_key = {
            p["tmu_key"]: p
            for p in PRESET_POLICIES.values()
            if p.get("family_id") == "tmu_senate" and p.get("tmu_key")
        }
        all_meta = {tp["key"]: tp for tp in list_tmu_policies()}
        selected = policy_keys if policy_keys else [tp["key"] for tp in list_tmu_policies()]
        items: List[Dict[str, Any]] = []
        for k in selected:
            if k in preset_by_key:
                p = preset_by_key[k]
                m = all_meta.get(k, {})
                items.append({
                    "key": k,
                    "policy_number": str(m.get("policy_number", k.replace("policy_", ""))),
                    "title": p["title"],
                    "cnl_rules": p["cnl"],
                })
            else:
                cached = load_compiled_tmu_artifact(k)
                if cached and cached.get("cnl_rules_text"):
                    m = all_meta.get(k, {})
                    items.append({
                        "key": k,
                        "policy_number": str(m.get("policy_number", k.replace("policy_", ""))),
                        "title": f"Policy {m.get('policy_number', k)}: {m.get('title', k)}",
                        "cnl_rules": cached["cnl_rules_text"],
                    })
        return items

    if family_id == "fannie_mae":
        all_meta = {fp["key"]: fp for fp in list_fannie_policies()}
        selected = policy_keys if policy_keys else [fp["key"] for fp in list_fannie_policies()]
        items = []
        for k in selected:
            cached = load_compiled_fannie_artifact(k)
            if cached and cached.get("cnl_rules_text"):
                m = all_meta.get(k, {})
                items.append({
                    "key": k,
                    "policy_number": str(m.get("policy_number", k)),
                    "title": f"{m.get('policy_number', k)}: {m.get('title', k)}",
                    "cnl_rules": cached["cnl_rules_text"],
                })
        return items

    items = []
    for p in PRESET_POLICIES.values():
        if p.get("family_id") == family_id:
            if not policy_keys or p["id"] in policy_keys:
                items.append({
                    "key": p["id"],
                    "policy_number": p["id"],
                    "title": p["title"],
                    "cnl_rules": p["cnl"],
                })
    return items


def list_family_bundles(family_id: str) -> Dict[str, Any]:
    """Return available scope bundles, selectable policy list, and cross-policy sample questions for Tab 3."""
    items = resolve_family_bundle_items(family_id, None)
    all_keys = [it["key"] for it in items]
    if family_id == "tmu_senate":
        bundles = []
        for b in TMU_SCOPE_BUNDLES:
            keys = all_keys if b["policy_keys"] == "__all__" else [k for k in b["policy_keys"] if k in all_keys]
            bundles.append({"id": b["id"], "label": b["label"], "policy_keys": keys})
        samples = TMU_MULTI_SAMPLE_QUESTIONS
    elif family_id == "fannie_mae":
        bundles = []
        for b in FANNIE_SCOPE_BUNDLES:
            keys = all_keys if b["policy_keys"] == "__all__" else [k for k in b["policy_keys"] if k in all_keys]
            bundles.append({"id": b["id"], "label": b["label"], "policy_keys": keys})
        samples = FANNIE_MULTI_SAMPLE_QUESTIONS
    else:
        bundles = [{"id": f"all_{family_id}", "label": f"All Policies ({len(all_keys)})", "policy_keys": all_keys}]
        samples = []
        for p in PRESET_POLICIES.values():
            if p.get("family_id") == family_id:
                samples.extend(p.get("sample_questions", [])[:2])
    return {
        "family_id": family_id,
        "bundles": bundles,
        "policies": [{"key": it["key"], "policy_number": it["policy_number"], "title": it["title"], "rule_count": len(it["cnl_rules"])} for it in items],
        "sample_questions": samples,
    }
