"""Loader for the bundled Toronto Metropolitan University (TMU) Senate policies."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..core.cnl_parser import parse_cnl_rules, rules_to_english
from ..core.ontology import DecisionField, InputField, PolicyOntology


TMU_DIR = Path(__file__).resolve().parent / "tmu_senate"
TMU_METADATA_PATH = TMU_DIR / "metadata.json"
TMU_TEXT_DIR = TMU_DIR / "text"
TMU_COMPILED_DIR = TMU_DIR / "compiled"

TMU_SENATE_ONTOLOGY = PolicyOntology(
    domain_id="tmu_senate",
    domain_name="TMU Senate Policies (Aspect-Scoped Family Ontology v4.0)",
    version="4.0.0",
    input_fields=[
        InputField(
            name="actor_role",
            type="enum",
            values=[
                "Student",
                "Instructor",
                "TeachingAssistant",
                "DepartmentChair",
                "ProgramDirector",
                "Dean",
                "AcademicIntegrityOffice",
                "SenateAppealsCommittee",
                "DesignatedDecisionMaker",
                "AcademicAccommodationSupport",
                "Registrar",
                "ViceProvostAcademic",
                "SRCIntegrityOfficer",
            ],
            default="Student",
            description="Primary role of the initiator or affected university member",
        ),
        InputField(
            name="designated_decision_maker",
            type="enum",
            values=[
                "Instructor",
                "DepartmentChair",
                "ProgramDirector",
                "Dean",
                "Registrar",
                "SenateAppealsCommittee",
                "Senate",
                "ViceProvostAcademic",
                "SRCIntegrityOfficer",
            ],
            default="Instructor",
            description="Authorized decision-maker or committee reviewing the matter",
        ),
        InputField(
            name="program_level",
            type="enum",
            values=["undergraduate", "graduate", "md", "law", "continuing_education"],
            default="undergraduate",
            description="Student academic program level at TMU (orthogonal to enrolment_status)",
        ),
        InputField(
            name="enrolment_status",
            type="enum",
            values=["degree_program", "undergrad_special", "grad_special", "non_degree", "exchange", "ovgs", "audit", "extended_probation"],
            default="degree_program",
            description="Student enrolment or non-program registration status (explicitly distinguishes undergrad_special vs grad_special while keeping program_level orthogonal)",
        ),
        InputField(
            name="policy_topic",
            type="enum",
            values=[
                "admissions",
                "academic_integrity",
                "course_management",
                "grade_appeal",
                "academic_standing",
                "final_exam",
                "accommodation",
                "curriculum_governance",
                "src_research",
                "student_records",
                "general",
            ],
            default="general",
            description="High-level TMU Senate governance topic",
        ),
        InputField(
            name="admission_credential",
            type="enum",
            values=["OSSD", "OutsideOntario", "Mature", "PriorPostSecondary", "Graduate", "Other"],
            default="OSSD",
            description="Applicant entrance credential or admission pathway",
        ),
        InputField(name="admission_average_pct", type="number", default=75.0, unit="%", description="Applicant average (%)"),
        InputField(name="qualifying_courses_count", type="integer", default=6, description="Number of qualifying 4U/M or OAC courses"),
        InputField(
            name="violation_type",
            type="enum",
            values=[
                "none",
                "Plagiarism",
                "SelfPlagiarism",
                "Cheating",
                "ContractCheating",
                "UnauthorizedAid",
                "Impersonation",
                "SubmissionOfFalseInformation",
                "AssessmentWeightExcess",
                "LateSyllabusIssuance",
                "InsufficientEarlyFeedback",
                "ExamConflict",
                "DenialOfAccommodation",
                "MissedAcademicConsiderationDeadline",
                "SRCAuthorshipBreach",
                "RetaliatoryFundingCut",
                "ProceduralBreach",
                "OutsideAllottedExamTime",
            ],
            default="none",
            description="Academic, procedural, or research breach classification",
        ),
        InputField(
            name="requested_penalty",
            type="enum",
            values=[
                "None",
                "EducationalRemedy",
                "ZeroOnWork",
                "CourseGradeF",
                "DisciplinaryNotice",
                "DisciplinarySuspension",
                "Expulsion",
                "RevocationOfDegree",
            ],
            default="EducationalRemedy",
            description="Requested disciplinary or academic sanction",
        ),
        InputField(
            name="appeal_ground",
            type="enum",
            values=[
                "None",
                "Prejudice",
                "MedicalOrCompassionate",
                "CourseManagement",
                "ProceduralError",
                "AcademicConsiderationDenied",
                "Other",
            ],
            default="None",
            description="Formal ground cited in an appeal or consideration request",
        ),
        InputField(
            name="appeal_level",
            type="enum",
            values=["Instructor", "DepartmentChair", "Dean", "SenateAppealsCommittee"],
            default="DepartmentChair",
            description="Current escalation tier of an appeal",
        ),
        InputField(name="prior_incidents_count", type="integer", default=0, description="Prior misconduct findings on record"),
        InputField(
            name="integrity_notice_business_days",
            type="number",
            default=3.0,
            unit="business_days",
            description="Elapsed business days to issue an academic or SRC integrity suspicion notice (Policy 60: <= 5)",
        ),
        InputField(
            name="course_notice_business_days",
            type="number",
            default=5.0,
            unit="business_days",
            description="Advance notice in business days for course deadline or evaluation changes (Policy 166: >= 5)",
        ),
        InputField(
            name="appeal_or_accommodation_business_days",
            type="number",
            default=7.0,
            unit="business_days",
            description="Elapsed business days to submit a grade/standing appeal, consideration, or accommodation request (Policy 168: <= 10; Policy 167: <= 3)",
        ),
        InputField(
            name="advance_notice_months",
            type="number",
            default=18.0,
            unit="months",
            description="Advance notice in months before stringent admission or program changes take effect (Policies 1, 144, 163: >= 18)",
        ),
        InputField(name="duration_hours", type="number", default=2.0, unit="hours", description="Evaluation/exam duration or minimum break/contact hours (Policies 2, 60, 135)"),
        InputField(
            name="response_sla_business_days",
            type="number",
            default=10,
            unit="business_days",
            description="Elapsed or allotted institutional SLA response window in business days",
        ),
        InputField(name="assessment_weight_pct", type="number", default=35.0, unit="%", description="Weight of single course evaluation (%)"),
        InputField(name="curriculum_component_pct", type="number", default=25.0, unit="%", description="Program credit, honours, or core curriculum share percentage (Policies 2, 110, 160, 161)"),
        InputField(name="independent_assessments_count", type="integer", default=3, description="Count of independent graded course components"),
        InputField(
            name="course_repeat_count",
            type="integer",
            default=1,
            description="Total course attempts including repeats (Policies 170a-d: max 3 attempts / 2 repeats; Policy 168 §11.8.2: > 3 requires Registrar approval)",
        ),
        InputField(name="early_feedback_pct", type="number", default=25.0, unit="%", description="Graded feedback percentage returned before final drop deadline"),
        InputField(name="documentation_provided", type="boolean", default=True, description="Whether supporting evidence/documentation was supplied"),
        InputField(name="senate_or_body_approval", type="boolean", default=False, description="Whether Senate, ASC, GPC, or Dean variation approval was granted"),
        InputField(name="formal_process_requested", type="boolean", default=False, description="Whether a formal/facilitated discussion, hearing, or deferral was requested"),
        InputField(name="extenuating_circumstances", type="boolean", default=False, description="Whether documented medical/compassionate or extenuating circumstances apply"),
        InputField(name="is_research_or_ethics_sensitive", type="boolean", default=False, description="Whether supervised research, group suspicion, REB ethics, or human-rights issues apply"),
    ],
    decision_fields=[
        DecisionField(name="admission_or_standing_eligible", type="boolean", default=True, description="Admission, readmission, or academic standing eligibility outcome (Policies 1, 170a-d)"),
        DecisionField(name="course_management_compliant", type="boolean", default=True, description="Whether syllabus, weight caps (<=65%/50%), >=2 assessments, >=20% feedback, and 5-day notices comply (Policy 166/135)"),
        DecisionField(name="exam_or_assessment_permitted", type="boolean", default=True, description="Whether proposed single assessment weighting, final exam rule, or scheduling variance is permitted"),
        DecisionField(name="course_management_note", type="string", default="COMPLIANT", description="Specific Policy 135/166 assessment or exam classification"),
        DecisionField(name="integrity_misconduct_applicable", type="boolean", default=False, description="Whether suspected conduct triggers Policy 60 / SRC integrity proceedings"),
        DecisionField(name="integrity_notice_timely", type="boolean", default=True, description="Whether suspicion notice meets the 5-business-day SLA (Policy 60)"),
        DecisionField(name="integrity_penalty_permitted", type="boolean", default=True, description="Whether requested disciplinary sanction (Suspension, Expulsion, Zero, etc.) is authorized"),
        DecisionField(name="integrity_def_hold_required", type="boolean", default=False, description="Whether Registrar must place a DEF (Deferred) course-drop hold (Policy 60)"),
        DecisionField(name="appeal_or_accommodation_eligible", type="boolean", default=True, description="Whether grade/standing appeal, accommodation, or consideration meets valid grounds & timelines (Policies 150, 159, 167, 168)"),
        DecisionField(name="appeal_decision_sla_days", type="number", default=10, description="Appeal/consideration decision SLA in business days (14 MD Chair/Dean, 10 standard)"),
        DecisionField(name="appeal_record_hold_days", type="number", default=10, description="Business days to hold academic record changes pending further appeal (10 Chair/Dean, 0 SAC)"),
        DecisionField(name="governance_procedure_compliant", type="boolean", default=True, description="Whether Senate curriculum, council quorum, privacy, or SRC research ethics procedure is satisfied"),
        DecisionField(name="senate_or_board_approval_required", type="boolean", default=False, description="Whether Senate, ASC, GPC, or REB approval is required before action"),
        DecisionField(name="course_drop_permitted", type="boolean", default=True, description="Shared student action: whether dropping/withdrawing from the course is permitted (blocked by DEF hold)"),
        DecisionField(
            name="discussion_or_review_mode",
            type="string",
            values=["NONE", "STANDARD", "NFD", "FD", "FORMAL_HEARING", "ETHICS_REVIEW"],
            default="STANDARD",
            description="Procedural discussion, panel, or review track (FD vs NFD vs Hearing)",
        ),
        DecisionField(
            name="escalation_level",
            type="string",
            values=["LOCAL", "CHAIR_OR_DEAN", "REGISTRAR_OR_PROVOST", "SENATE_OR_SAC", "HRS_OR_SRC"],
            default="LOCAL",
            description="Required governance authority level (aggregated by highest tier)",
        ),
    ],
    source_summary="Aspect-scoped family-level ontology spanning all 52 TMU Senate academic, integrity, course management, appeal, governance, and research policies.",
)


def compiled_artifact_path(policy_key: str) -> Path:
    key = policy_key.strip()
    if not key.startswith("policy_"):
        key = f"policy_{key}"
    return TMU_COMPILED_DIR / f"{key}.json"


def has_compiled_tmu_artifact(policy_key: str) -> Optional[int]:
    p = compiled_artifact_path(policy_key)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return len(data.get("cnl_rules_text", []))
    except Exception:
        return None


def load_compiled_tmu_artifact(policy_key: str) -> Optional[Dict[str, Any]]:
    p = compiled_artifact_path(policy_key)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and not data.get("english_cnl_text") and data.get("cnl_rules_text"):
            parsed = parse_cnl_rules(data["cnl_rules_text"])
            data["english_cnl_text"] = rules_to_english(parsed, TMU_SENATE_ONTOLOGY)
        return data
    except Exception:
        return None


def save_compiled_tmu_artifact(policy_key: str, artifact_dict: Dict[str, Any]) -> Path:
    TMU_COMPILED_DIR.mkdir(parents=True, exist_ok=True)
    p = compiled_artifact_path(policy_key)
    p.write_text(json.dumps(artifact_dict, indent=2), encoding="utf-8")
    return p

_META_LABEL_RE = re.compile(
    r"^(Policy Information|Details|Policy Number:|Approval Date:|Current Senate approval Date:|"
    r"Revision Dates?:|Revision effective:|Next Policy Review Date:?|Presented By:|Reviewed By:|"
    r"Responsible Office:|Contact Office:|Status:|Related Documents:?|Effective Date:|"
    r"Supersedes:|Senate Approval Date:?|Scope:|Note:)\s*$",
    re.IGNORECASE,
)


def _policy_sort_key(item: Tuple[str, Dict[str, Any]]) -> Tuple[int, str]:
    key, meta = item
    num_str = str(meta.get("policy_number", key))
    m = re.match(r"^(\d+)(.*)$", num_str.strip())
    if m:
        return (int(m.group(1)), m.group(2))
    return (999999, num_str)


def load_tmu_metadata() -> Dict[str, Dict[str, Any]]:
    if not TMU_METADATA_PATH.exists():
        return {}
    return json.loads(TMU_METADATA_PATH.read_text(encoding="utf-8"))


def list_tmu_policies() -> List[Dict[str, Any]]:
    """Return sorted summaries for all bundled TMU Senate policies."""
    raw = load_tmu_metadata()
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


def strip_tmu_boilerplate(raw_md: str) -> str:
    """Keep the policy title, metadata, and all operative policy/procedure sections; strip TOC nav links and scrape banners."""
    lines = raw_md.splitlines()
    title_line = ""
    if lines and lines[0].lstrip().startswith("# "):
        title_line = lines[0].strip()

    out: List[str] = []
    in_toc = False

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if idx == 0 and title_line:
            continue

        if re.match(r"^##+\s+Table of Contents\s*$", stripped, re.IGNORECASE):
            in_toc = True
            continue

        if stripped == "Swipe to see more":
            in_toc = False
            continue

        if in_toc:
            # Skip TOC bullet links and sub-group headings inside the TOC block before Swipe to see more
            if (
                stripped.startswith("* ")
                or stripped == ""
                or stripped in {"Glossary/Appendices", "Procedures"}
                or re.match(r"^Appendix\s+[A-Z]$", stripped)
            ):
                continue
            in_toc = False

        if stripped in {"Back to top", "Policy Information", "Details"}:
            continue

        out.append(line)

    cleaned = "\n".join(out).strip()
    if title_line:
        cleaned = f"{title_line}\n\n{cleaned}" if cleaned else title_line
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned


def extract_operative_excerpt(cleaned_md: str, max_chars: int = 24000) -> Tuple[str, bool]:
    """Trim cleanly at a paragraph/heading boundary if the policy exceeds max_chars."""
    if len(cleaned_md) <= max_chars:
        return cleaned_md, False
    cut = cleaned_md.rfind("\n### ", 0, max_chars)
    if cut < max_chars // 2:
        cut = cleaned_md.rfind("\n## ", 0, max_chars)
    if cut < max_chars // 2:
        cut = cleaned_md.rfind("\n\n", 0, max_chars)
    if cut <= 0:
        cut = max_chars
    excerpt = (
        cleaned_md[:cut].rstrip()
        + f"\n\n[Truncated at {cut:,} of {len(cleaned_md):,} cleaned chars for fast LLM compilation. Toggle 'Full Text' to load the complete policy.]"
    )
    return excerpt, True


def get_tmu_policy(
    policy_key: str,
    *,
    full_text: bool = True,
    max_chars: int = 24000,
) -> Optional[Dict[str, Any]]:
    """Load one TMU Senate policy by key (e.g. 'policy_60' or '60')."""
    raw_meta = load_tmu_metadata()
    key = policy_key.strip()
    if key not in raw_meta and f"policy_{key}" in raw_meta:
        key = f"policy_{key}"
    if key not in raw_meta:
        return None

    meta = raw_meta[key]
    md_path = TMU_TEXT_DIR / f"{key}.md"
    if not md_path.exists():
        # Fall back to basename from metadata text_file
        rel_name = Path(meta.get("text_file", f"{key}.md")).name
        md_path = TMU_TEXT_DIR / rel_name
    raw_text = md_path.read_text(encoding="utf-8")
    cleaned = strip_tmu_boilerplate(raw_text)
    if full_text:
        prose = cleaned
        truncated = False
    else:
        prose, truncated = extract_operative_excerpt(cleaned, max_chars=max_chars)

    return {
        "key": key,
        "policy_number": str(meta.get("policy_number", "")),
        "title": meta.get("title", key),
        "category": meta.get("category", "General"),
        "url": meta.get("url", ""),
        "raw_chars": len(raw_text),
        "cleaned_chars": len(cleaned),
        "returned_chars": len(prose),
        "truncated": truncated,
        "prose": prose,
        "compiled_artifact": load_compiled_tmu_artifact(key),
    }
