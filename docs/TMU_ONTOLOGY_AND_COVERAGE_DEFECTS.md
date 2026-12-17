# TMU Senate Ontology & Coverage Defect Register

This document records known modeling, coverage, and granularity defects identified across the **52 TMU Senate Policies** and `TMU_SENATE_ONTOLOGY` (`v4.0.0` in [tmu_library.py](../policies/tmu_library.py)), verified against `python3 cli.py audit-tmu`.

> **Baseline Verification Status (`audit-tmu`):**
> - **CNL ↔ Rego Compiler Parity (Layer 2):** `52 / 52` policies verified across `1,248` differential Python-vs-OPA fuzz cases (`100%` parity, `100%` mutant kill rate on sampled policies).
> - **Schema Hygiene (Layer 3):** `0` unused input fields (`29` total), `0` unused decision fields (`16` total), and `0` cross-policy conflicts on `neutral_defaults`.
> - **Where defects live:** All open defects below are **Prose → Ontology → CNL abstraction & granularity gaps**, not Rego compilation failures.

---

## Defect Summary

| ID | Category | Severity | Status | Primary Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **DEF-01** | Collapsed `program_level` vs. enrolment-status axis | High | **Fixed (`v4.0.0`)** | Orthogonal `enrolment_status` field + `policy_163`/`170_a`/`170_b`/`176` |
| **DEF-02** | Missing `years` unit & unmodeled prose sub-categories | Medium | **Partially Fixed** (`Exchange`/`OVGS`/`Probation` in `v4.0`; `years` open) | `policy_177`, `senate_policy_framework`, `policy_170_d` |
| **DEF-03** | Overloaded directional numeric clocks/metrics | Medium | **Open** (`7` fields flagged) | `layer3_ontology_calibration.overloaded_clocks` |
| **DEF-04** | Uncaptured prose numeric thresholds | Medium | **Open** (`24` policies flagged) | `layer1_prose_probe_gaps` |
| **DEF-05** | Non-blocking firing on `neutral_defaults` | Low | **Open** | `policy_118_foreign`, `policy_166` |
| **DEF-06** | Single-policy schema fields (`9` inputs, `3` decisions) | Low | **Accepted / Monitor** | `layer3_ontology_calibration` |
| **DEF-07** | High-fanout shared governance hubs in Tab 4 full-corpus view | Low | **Mitigated** | `governance_procedure_compliant` (`36`), `senate_or_board_approval_required` (`36`) |

---

## Detailed Defect Entries

### DEF-01: Collapsed Academic-Level and Enrolment-Status Axis (**FIXED in v4.0.0**)
- **Original Symptom (`v3.1`):** `TMU_SENATE_ONTOLOGY` originally included `"special_student"` inside `program_level` alongside `"undergraduate"` and `"graduate"`, making `"special_student"` mutually exclusive with academic level and leaving `0` compiled CNL rules referencing `"special_student"`. An interim split (`undergrad_special` / `grad_special`) still required every graduate/undergraduate rule to remember `IN ['graduate', 'grad_special']`.
- **Why It Matters:** TMU Senate rules split non-program/special students sharply by level:
  - **Graduate Special Status** is explicitly governed in [policy_163.md](../policies/tmu_senate/text/policy_163.md#L104-L106) (§5.6) and [policy_170_b.md](../policies/tmu_senate/text/policy_170_b.md#L175-L186) (§5.2.1), requiring graduate admission eligibility + GPD/instructor approval and capping enrolment at two courses.
  - **Undergraduate Special / Non-Degree Enrolment** is distributed across [policy_170_a.md](../policies/tmu_senate/text/policy_170_a.md), [policy_76.md](../policies/tmu_senate/text/policy_76.md), and [policy_176.md](../policies/tmu_senate/text/policy_176.md) (Chang School, Non-Degree Credit, Audit `AUD`, and Extended Academic Probation).
- **Resolution (`v4.0.0`):**
  - Restored `program_level` cleanly to `["undergraduate", "graduate", "md", "law", "continuing_education"]` in [tmu_library.py](../policies/tmu_library.py#L62-L75).
  - Added orthogonal **`enrolment_status`** (`["degree_program", "undergrad_special", "grad_special", "non_degree", "exchange", "ovgs", "audit", "extended_probation"]`, default `"degree_program"`).
  - Recompiled `policy_163`, `policy_170_b`, `policy_170_a`, and `policy_176` (`100%` AST parity & `opa test` pass), synced all `49` compiled TMU JSONs, and added cross-level regression coverage (`test_orthogonal_enrolment_status_grad_vs_undergrad_special`). Now `enrolment_status` explicitly distinguishes `grad_special` (`policy_163`/`170_b`) vs. `undergrad_special` (`policy_170_a`/`176`), while `program_level` stays purely `"graduate"` vs. `"undergraduate"` so Policy 60/168 rules compose without masking each other.

### DEF-02: Unmodeled Fine-Grained Prose Sub-Categories & Missing `years` Unit
- **Observed Symptom:** `TMU_SENATE_ONTOLOGY` lacks a `years`-based numeric clock field and omits dedicated enums/flags for some remaining prose variations.
- **Concrete Examples:**
  - **Missing `years` clock:** Periodic review cycles such as `5 years` in `policy_177` and `senate_policy_framework` (as well as multi-year completion spans in `policy_170_d` / degree-time-limit rules) cannot be expressed natively in `months` or `business_days` without conversion or omission.
  - **Program-specific variations:** *Exchange*, *OVGS*, *Non-Degree*, and *Extended Academic Probation* are now represented cleanly via `enrolment_status` (`v4.0.0`), while program-specific standing/graduation variations (e.g., Nursing, Engineering, Co-op placement conduct rules in `policy_170_a` §3.3) remain abstracted behind `policy_topic` and `senate_or_body_approval`.
- **Recommended Fix:** Add `review_or_timespan_years` (or `years` unit) if multi-year rules are evaluated operationally, and evaluate sub-family ontologies for deep admission/standing workflows.

### DEF-03: Overloaded Directional Numeric Clocks & Metrics (`7` Fields Flagged)
- **Observed Symptom:** `audit-tmu` Layer 3 (`overloaded_clocks`) flags `7` numeric `InputField`s where policies mix upper-bound (`<=` / `<`) and lower-bound (`>=` / `>`) constraints on the same field:
  1. `appeal_or_accommodation_business_days` (`<= 3` in `policy_167`, `<= 10` across `policy_150`/`162`/`168`/`170_a`/`170_c`/`175`, vs. `> 5` in `policy_174`, `> 10` in `policy_61`/`135`/`159`...)
  2. `duration_hours` (`<= 72` hours in `policy_167`, vs. `> 3.0` hours in `policy_135`, `> 336` hours in `policy_174`)
  3. `response_sla_business_days` (`<= 5` in `policy_150`, vs. `> 7` in `policy_48`)
  4. `integrity_notice_business_days` (`<= 5` in `policy_60`, `<= 10` in `policy_118`, vs. `> 5` / `> 10` failure branches)
  5. `curriculum_component_pct` (`< 15.0` / `< 50.0` / `> 35.0` / `> 75.0` in `policy_2`, vs. `>= 66.6667` / `>= 75.0` in `policy_160`)
  6. `assessment_weight_pct` (`<= 65.0` vs. `> 50.0` / `> 65.0` within `policy_166`)
  7. `independent_assessments_count` (`< 2` vs. `>= 2` within `policy_166`)
- **Analysis:** Items `4`–`7` are mostly expected pass/fail threshold complements (`<= X` vs. `> X`) or intra-policy bands (`policy_166`). Items `1`–`3` (especially `duration_hours` spanning `3h` exams, `72h` short-term medical documentation, and `336h` two-week absence windows, plus `response_sla_business_days` mixing SLA ceilings vs. overdue checks) are genuine cross-policy semantic overloads that rely on strict `policy_topic` gating to avoid cross-talk.
- **Recommended Fix:** Split `duration_hours` into `exam_duration_hours` vs. `absence_or_accommodation_hours`, and consider separate `appeal_filing_business_days` vs. `accommodation_advance_notice_business_days`.

### DEF-04: Uncaptured Prose Numeric Thresholds (`24` Policies Flagged)
- **Observed Symptom:** `audit-tmu` Layer 1 (`layer1_prose_probe_gaps`) detects `24` policies where numeric unit-bearing thresholds appear in the raw Senate prose (`policy_2`, `policy_48b`, `policy_51`, `policy_60`, `policy_110`, `policy_118`, `policy_127`, `policy_143`, `policy_144`, `policy_159`, `policy_160`, `policy_161`, `policy_162_b`, `policy_166`, `policy_168`, `policy_170_a`, `policy_170_b`, `policy_170_c`, `policy_170_d`, `policy_171`, `policy_172`, `policy_174`, `policy_177`, `senate_policy_framework`) without corresponding numeric literals in the compiled CNL.
- **Concrete Examples:**
  - `policy_2` (*Undergraduate Curriculum Structure*): captures `15%`, `35%`, `50%`, `75%`, but omits `3 hours`, `40 hours`, `4 month`, and additional percentage thresholds (`10%`, `20%`, `25%`, `45%`, `60%`, `70%`, `80%`, `85%`).
  - `policy_170_d`: prose specifies `8 months` / `17 months`, while CNL captures `2` / `10`.
  - `policy_171`, `policy_172`, `policy_174`, `policy_177`, `senate_policy_framework`: governance/operational numeric figures (`10%`/`50%`, `2`/`4 business days`, `10%`/`90%`, `5 years`) are abstracted to boolean/topic governance flags (`governance_procedure_compliant`, `senate_or_board_approval_required`).
- **Recommended Fix:** Keep global schema lean for general student/faculty governance, and spin out domain sub-families (e.g., `tmu_curriculum` for Policies 2/110/112/127) if fine-grained numeric compliance on curriculum tables is needed.

### DEF-05: Non-Blocking Activations on `neutral_defaults`
- **Observed Symptom:** In `audit-tmu` Layer 3 (`dormancy_probes.neutral_defaults`), running all `52` policies on bare ontology defaults activates `triggered_count = 2` (`policy_118_foreign` and `policy_166`), though with `conflicts = []` and `blocking_policies = []`.
- **Root Cause:** Rules whose condition matches default values directly (e.g., `TMU166-02` evaluating `early_feedback_pct >= 20.0 AND course_notice_business_days >= 5` -> `true` on defaults, or `policy_118_foreign` matching on a default predicate) populate `fired_rules` even when no `policy_topic` or violation is active.
- **Recommended Fix:** Gate `TMU166-02` / `policy_118_foreign` on `policy_topic` or non-default condition triggers so `neutral_defaults` yields `triggered_count = 0`.

### DEF-06: Single-Policy (`Singleton`) Ontology Fields
- **Observed Symptom:** `audit-tmu` reports `9` singleton `InputField`s (`admission_average_pct`, `admission_credential`, `assessment_weight_pct`, `course_notice_business_days`, `early_feedback_pct`, `independent_assessments_count`, `prior_incidents_count`, `qualifying_courses_count`, `requested_penalty`) and `3` singleton `DecisionField`s (`course_drop_permitted`, `integrity_def_hold_required`, `integrity_penalty_permitted`).
- **Analysis:** All `12` are intentional high-value rules for flagship policies (`policy_1`, `policy_60`, `policy_166`). Keep them scoped, and avoid adding further single-policy fields for minor policies unless creating a dedicated sub-family.

### DEF-07: High-Fanout Governance Outputs in Whole-Corpus Policy Graph (Tab 4)
- **Observed Symptom:** Even after hiding universal routing inputs and `escalation_level` rollup edges by default, `governance_procedure_compliant` (`36` policies) and `senate_or_board_approval_required` (`36` policies) create dense cross-policy cliques (`1,009` `shared_decision_edges`) when viewing all `52` policies simultaneously in **Tab 4**.
- **Mitigation Applied:** Tab 4 supports **Scope** bundle presets (`Core Trio`, `Exams & Appeals`, `Admissions & Standing`, `SRC & Ethics`), **Governance Category** filtering, enum/CNL keyword search (`grad_special`, `undergrad_special`), and **1-hop click isolation** so dense hubs remain inspectable without clutter.

---

## Reproducing & Deepening This Audit

- **Offline Layers 2 & 3 + Threshold Probes (0 LLM tokens):**
  ```bash
  python3 -m PaCER.cli audit-tmu --out-file /tmp/tmu_audit.json
  ```
- **Independent Layer 1 Prose Oracle + Layer 4 E2E Check (uses LLM on target policies):**
  ```bash
  python3 -m PaCER.cli audit-tmu --prose-policies policy_163,policy_170_a,policy_170_b,policy_176 --e2e
  ```
