# PaCER General Recipe: Onboarding a Policy Family, Designing a Family Ontology, and Running 4-Layer Verification

This playbook documents the repeatable methodology built in **PaCER** for turning any real-world multi-document policy corpus (e.g., university Senate bylaws, corporate HR/compliance handbooks, healthcare governance, municipal rules, or financial regulations) into a verified, queryable **Policy-as-Code** bundle.

---

## Phase 1: Corpus Ingestion & Boilerplate Hygiene

Before compiling rules, preserve full statutory prose while stripping navigation/web-scrape noise:
1. Keep the document title, revision metadata, operative sections, procedures, and appendices (`full_text=True` by default so silent excerpt truncation never drops late-document thresholds).
2. Remove only pure navigation chrome (`Table of Contents` bullet links, `"Swipe to see more"`, `"Back to top"`).
3. Strip numbered section headings (e.g., `### 5.3 Assessments` or `Section 12.1`) during numeric probe extraction so section IDs are never mistaken for statutory counts or limits.

---

## Phase 2: Designing a Family-Level Ontology (Calibration Recipe)

Sharing one typed `PolicyOntology` across an entire Policy Family enables **O(1) runtime parsing** (one LLM call maps a question for all policies) and **single-pass multi-package OPA evaluation**. However, naive family schemas fail in two opposite ways: **too coarse** (overloaded slots causing false conflicts) or **too specific** (bloated singleton fields with zero cross-policy reuse).

Follow these five invariants when designing any family ontology:

1. **Aspect-Scoped Outputs (No Overloaded Generic Verdicts)**
   - **Anti-pattern**: Making every policy write to generic `policy_compliant` or `action_permitted`. When Policy A fails a syllabus weight check while Policy B passes an integrity check, a router compares them on the same key and flags a false conflict.
   - **Rule**: Give each distinct regulatory domain its own `DecisionField` prefix (`integrity_*`, `course_management_*`, `appeal_*`, `governance_*`), and reserve shared target names **only** for genuinely shared actions/entities where opposing values truly mean a conflict (e.g., `course_drop_permitted`, `discussion_or_review_mode`).
2. **Never Share One Clock Across Incompatible Obligations**
   - **Anti-pattern**: Reusing a single `notice_or_filing_business_days` (`default = 3`) for misconduct notices (`<= 5` days), course deadline-change warnings (`>= 5` days), and appeal filings (`<= 10` days). Any scenario checking Course Management without explicit notice days falls back to `3`, causing spurious `3 >= 5 == false` compliance failures.
   - **Rule**: Separate incompatible clocks into dedicated `InputField`s with domain-appropriate defaults (`integrity_notice_business_days = 3`, `course_notice_business_days = 5`, `appeal_or_accommodation_business_days = 7`).
3. **Add High-Reuse Cross-Policy Dimensions; Split or Summarize One-Off Tables**
   - Add a new field to the shared family ontology when **multiple policies** enforce rules over the same dimension (e.g., `advance_notice_months` across `12`/`18`-month change notices, or `duration_hours`).
   - Do **not** pull single-policy credit/hour lookup matrices (e.g., 15 curriculum distribution percentages in one curriculum policy) into a general student-governance ontology. Either represent them at a high governance level (`governance_procedure_compliant` / `senate_or_board_approval_required`) or carve out a dedicated **sub-family** (`tmu_curriculum`) with its own focused ontology.
4. **Distinguish Contradictions from Monotonic/Hierarchical Aggregation**
   - Escalation tiers (`escalation_level`: `LOCAL < CHAIR_OR_DEAN < REGISTRAR < SENATE < HRS`) and institutional SLAs (`decision_sla_days`) combine via **`max` / strictest**, never as cross-policy conflicts.
   - True conflicts only trigger when two active policies govern the exact same normative target (`not field in _additive_or_monotonic_fields`) and output contradicting directives.
5. **Dormancy & Default-Preservation Invariant (For Multi-Policy Composition)**
   - **Rule**: Every compiled rule's `IF` / `ELSE IF` branches MUST gate on an explicit domain activation trigger (such as `policy_topic == '...'`, `violation_type != 'none'`, or `appeal_ground != 'None'`), and its trailing `ELSE SET <field> = <val>` branch MUST emit that decision field's exact Ontology default.
   - Otherwise, unrelated policies wake up on neutral defaults (e.g., triggering `false` on `senate_or_body_approval == false`) and pollute cross-policy bundles with spurious blocks and conflicts.

---

## Phase 3: Unified CNL & Bidirectional Round-Trip Rules

1. **One Rule per Target Decision Field**: Combine tiered logic (`> 65`, `> 50`, else compliant) into a single `RULE <ID>: IF ... THEN SET ... ELSE IF ... ELSE SET ...` chain. Validate this statically in `validate_rules_against_ontology` (`seen_targets` check) so duplicate-output Rego errors never reach `opa check`.
2. **Preserve Exact Strictness**: Branch order and strictness (`>` vs `>=`, `<` vs `<=`) are normalized and compared in `rules_semantically_equal` against AST decompilation (`opa parse --format json`).
3. **Keep Simple `InputField` Predicates on Branch 0**: Avoid cross-decision reads inside `IF` conditions so `RegoCompiler` synthesizes deterministic `opa test` unit tests for every rule cleanly.

---

## Phase 4: The 4-Layer Verification & Test-Generation Pipeline

AST round-trip parity (`CNL ↔ Rego`) **only proves the compiler**—it cannot catch errors in **Prose → CNL** or **Ontology Calibration**. Always audit all four layers using `PaCER/core/test_generator.py` (`python3 -m PaCER.cli audit-tmu`):

| Layer | Boundary Verified | Mechanism & Oracle (Zero Circularity) | Typical Defects Caught |
| :--- | :--- | :--- | :--- |
| **Layer 1** | **Prose → CNL** | Deterministic threshold-probe extractor (`extract_prose_number_probes`, filtering section headings) **+** Independent Prose-Only LLM Oracle (`audit_prose_to_cnl_llm`, never shown CNL/Rego) generating `compliant`, `violation`, `boundary`, and `exception` cases run in OPA. | Missed exceptions, flipped bounds (`>` vs `>=`), shared-clock default collisions, unexpressed constraints (e.g. `18 months`, `OutsideAllottedExamTime`). |
| **Layer 2** | **CNL → Rego** | Pure-Python CNL Reference Interpreter (`eval_cnl_rules_python`) compared against batched `opa eval` (`data.batch.results` using `with input as inp`) across AST boundary + random fuzz inputs **+** executable-line Rego mutant killing (`run_mutant_kill_check`). | DNF `OR`/`NOT` precedence bugs, `bool == int` leaks, `ELSE IF` ordering bugs, untested Rego branches. |
| **Layer 3** | **Ontology Calibration** | `audit_ontology_calibration`: counts per-field readers/writers, detects overloaded directional clocks (`<=` vs `>=` on the same field), and runs bundle-wide dormancy probes (`neutral_defaults`, single-domain scenarios). | Overloaded clocks, singleton dead fields, un-gated always-firing policies causing spurious cross-policy conflicts. |
| **Layer 4** | **Question → NL Answer** | `check_nl_answer_grounding`: validates OPA execution, verifies all rule IDs cited in `nl_answer` exist in OPA's `fired_rules`, and checks for verdict inversions. | Fabricated rule citations or LLM text contradicting deterministic OPA blocks. |

---

## Step-by-Step Checklist When Adding Any New Policy Family

1. **Ingest**: Load clean Markdown files + metadata JSON into a family module (`list_*`, `get_*`, boilerplate stripper).
2. **Draft Shared Family Ontology (`v1`)**: Pick canonical roles, domain topics, separated clocks (never share `<=` vs `>=` clocks), and aspect-scoped decision outputs with domain-neutral defaults.
3. **Batch Compile with Dormancy Prompting**: Run `compile_from_prose(..., fixed_ontology=FAMILY_ONTOLOGY)` enforcing `1` rule per target, domain activation gating, and default-preserving `ELSE` fallbacks; verify `100%` AST parity + `opa test` on every policy.
4. **Run Offline Audit (Layers 2 + 3 + Threshold Probes)**: Fix any differential Python-vs-OPA mismatch, split any clock flagged under `overloaded_clocks`, and add dormancy gates to any policy firing on `neutral_defaults`.
5. **Run Independent Prose-Only Audit (Layers 1 + 4)**: Run `audit_prose_to_cnl_llm` on flagship policies (`--prose-policies ... --e2e`); fix missing shared fields in Ontology `v2+` and re-run until prose compliance, differential parity, dormancy, and NL grounding all converge.

---

## Known TMU Senate Corpus Defects
See [TMU_ONTOLOGY_AND_COVERAGE_DEFECTS.md](./TMU_ONTOLOGY_AND_COVERAGE_DEFECTS.md) for the tracked register of ontology granularity, overloaded clock, dormancy, and prose threshold defects (`DEF-01`–`DEF-07`) discovered across the 52 TMU Senate policies.
