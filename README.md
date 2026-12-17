# PaCER — Policy as Code Engine with Rego

**PaCER** is a standalone implementation of the Policy-as-Code compilation, deterministic AST round-trip verification, multi-policy family evaluation, and natural-language Rego execution pipeline:

```text
Policy Prose (.md / .txt)
  ──(LLM + Ontology)──▶ Typed Domain Ontology + Unified CNL (`IF ... THEN SET ...`)
  ──(Deterministic AST Compiler)──▶ OPA Rego (.rego) + Unit Tests (_test.rego)
  ──(opa parse --format json)──▶ Decompiled CNL + Bidirectional 100% Parity Check
  ──(Natural Language & Family Console)──▶ Scenario Queries, Cross-Policy Bundles & Ad-Hoc Rego
```

PaCER separates **LLM reasoning** (translating messy prose or natural-language questions into typed schemas) from **deterministic policy execution** (compiling canonical Controlled Natural Language into Open Policy Agent Rego, verifying compiler parity via OPA's JSON AST, and evaluating rules directly in OPA).

---

## Features

- **Unified Controlled Natural Language (CNL) & Deterministic Rego Compiler** (`core/cnl_parser.py`, `core/rego_compiler.py`): Recursive-descent parser and AST-to-Rego compiler supporting `IF ... THEN SET ... ELSE IF ... ELSE SET ...`, boolean `AND`/`OR`/`NOT` logic, `IN [...]` membership, numeric comparisons (`<`, `<=`, `>`, `>=`, `==`, `!=`), arithmetic, and automatic `_test.rego` generation.
- **Bidirectional AST Round-Trip Verification** (`core/roundtrip.py`): Runs `opa check`, `opa test`, and `opa parse --format json`, walks the Rego JSON AST back into canonical CNL, and checks commutative/normalized semantic equivalence (`ast_parity_pct`).
- **Self-Repairing Prose → CNL Compiler** (`core/llm_pipeline.py`): Compiles raw Markdown/text policies against an inferred or fixed `PolicyOntology` with up to 3 reflection/repair rounds on parse, ontology, or OPA errors.
- **Multi-Policy Family Routing & Conflict Detection**: Evaluates entire policy families (`tmu_senate` with 52 policies, `fannie_mae` with 10 Part B policies) in a single OPA pass, aggregating monotonic escalations/SLAs and flagging contradictions on shared normative decision targets.
- **4-Layer End-to-End Test Generator & Auditor** (`core/test_generator.py`):
  - **Layer 1 (Prose → CNL)**: Deterministic numeric threshold probes + independent prose-only LLM oracle.
  - **Layer 2 (CNL → Rego)**: Pure-Python CNL reference interpreter cross-checked against batched OPA fuzzing + executable Rego mutant kill checks.
  - **Layer 3 (Ontology Calibration)**: Unused/singleton field counts, overloaded directional clock detection, and dormancy checks on neutral defaults.
  - **Layer 4 (Question → NL Answer)**: Grounding check verifying cited rule IDs and ruling consistency against OPA output.
- **4-Tab Interactive Web Workbench** (`server.py`, `ui/index.html`): Self-contained FastAPI + vanilla HTML/JS UI with zero external CDN dependencies.

---

## Prerequisites & Installation

### 1. Python & Dependencies
- **Python 3.9+** (tested on Python 3.9)

Clone the repository and install Python dependencies from the repo root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Optional editable install (exposes the `pacer` CLI command and allows importing `PaCER` from any working directory):

```bash
pip install -e ".[test]"
```

### 2. Open Policy Agent (`opa`) Binary
- `bin/opa` is bundled for **macOS Apple Silicon (`darwin/arm64`, OPA `v1.22.4`)**.
- On **Linux, Windows, or Intel macOS**, install OPA (`v1.x`) on your `PATH` (see [openpolicyagent.org](https://www.openpolicyagent.org/docs/latest/#running-opa)) and remove or replace `bin/opa` with the binary for your OS/architecture (`OPARunner` in `core/opa_runner.py` uses `bin/opa` first when executable, otherwise falls back to `opa` on `PATH`).

### 3. LLM Configuration (Optional)
Many PaCER workflows work **100% offline with zero LLM tokens**—including preset compilation, CNL editing/recompilation, AST round-trip verification, direct OPA JSON evaluation (`/api/eval` and `/api/eval-bundle`), family graph visualization, offline Layers 2 & 3 corpus audits, and the full test suite.

To enable LLM-powered features (`compile` from prose, `query`, `query-multi`, `adhoc`, and `--prose-policies` / `--e2e` audits), create a `.env` file in the repository root (or export environment variables):

```bash
OPENAI_API_KEY=sk-...
# Optional overrides:
OPENAI_BASE_URL=https://api.openai.com/v1
PACER_MODEL=gpt-5.4-mini          # or OPENAI_MODEL
```

You can also pass an API key or model directly in the Web UI or via `--model` in the CLI. `.env` files are excluded from git via `.gitignore`.

---

## Quick Start

### Launch the Web Workbench

```bash
python3 cli.py serve --port 8090
# or: uvicorn server:app --host 127.0.0.1 --port 8090
# or (if installed with `pip install -e .`): pacer serve --port 8090
```

Open `http://127.0.0.1:8090` in your browser. The workbench includes four tabs:

1. **Compiler & Round-Trip Inspector** — Load presets or TMU/Fannie Mae policies, compile prose via LLM, edit CNL live, inspect generated Rego + `_test.rego`, and verify `100%` AST round-trip parity.
2. **Natural Language → Rego Console** — Ask natural-language questions against the active policy (parsed into typed ontology inputs and executed in OPA), evaluate custom JSON inputs directly, or synthesize standalone ad-hoc Rego programs from plain English.
3. **Cross-Policy / Family Console** — Evaluate entire policy families (`tmu_senate` or `fannie_mae`) or scope bundles (`Core Trio`, `Exams & Appeals`, etc.) with aggregated verdicts, escalation rollups, and conflict detection.
4. **Policy Family Graph** — Interactive SVG dependency graph showing shared inputs, shared decision outputs, and 1-hop isolation across policies in a family.

---

## CLI Reference

Run commands directly from the repository root with `python3 cli.py <command>` (or `pacer <command>` after `pip install -e .`):

### Offline Commands (No API Key Required)

```bash
# List all 6 built-in starter presets
python3 cli.py presets

# List all 52 bundled TMU Senate policies
python3 cli.py tmu-list

# Deterministically compile & round-trip verify a preset (optionally write artifacts)
python3 cli.py verify-preset tmu_policy60_academic_integrity
python3 cli.py verify-preset banking77_plus --out-dir /tmp/pacer_out

# Run offline Layer 2 (differential Python-vs-OPA fuzzing) & Layer 3 (ontology calibration) across all 52 TMU policies
python3 cli.py audit-tmu --out-file /tmp/tmu_audit.json
```

### LLM-Backed Commands (`OPENAI_API_KEY` Required)

```bash
# Compile a Markdown/text policy file into Ontology + CNL + Rego + Tests + Round-Trip report
python3 cli.py compile path/to/policy.md --out-dir /tmp/pacer_out

# Ask a natural-language question against a built-in preset
python3 cli.py query banking77_plus "Premier customer withdrawing $300 after $900 ATM usage?"

# Synthesize and run a standalone Rego program from a natural-language request
python3 cli.py adhoc "Block outbound wires over $5,000 unless KYC is verified."

# Batch-compile TMU policies against TMU_SENATE_ONTOLOGY
python3 cli.py compile-tmu-all --workers 8

# Run full 4-layer audit including Layer 1 prose oracle & Layer 4 NL grounding
python3 cli.py audit-tmu --prose-policies policy_1,policy_60,policy_135,policy_166,policy_168 --e2e
```

---

## Bundled Policy Corpora & Presets

### Built-in Presets (`policies/presets.py`)
| Preset ID | Domain | Description |
| :--- | :--- | :--- |
| `tmu_policy60_academic_integrity` | `tmu_senate` | TMU Senate Policy 60 (Academic Integrity) |
| `tmu_policy166_course_management` | `tmu_senate` | TMU Senate Policy 166 (Course Management) |
| `tmu_policy168_grade_appeals` | `tmu_senate` | TMU Senate Policy 168 (Grade and Standing Appeals) |
| `banking77_plus` | `banking` | Retail Banking Governance (CFPB Reg E, FinCEN CTR, ATM fees) |
| `enterprise_rbac` | `enterprise_rbac` | Zero-Trust Enterprise Data Access Control |
| `expense_approval` | `expense_approval` | Corporate Expense & Travel Approval |

### Multi-Policy Families
- **TMU Senate Policies (`tmu_senate`)**: `52` official Toronto Metropolitan University Senate policy documents (`policies/tmu_senate/text/`, `metadata.json`, pre-compiled JSONs in `compiled/`) sharing `TMU_SENATE_ONTOLOGY` (`v4.0.0` in `policies/tmu_library.py`).
- **Fannie Mae Selling Guide (`fannie_mae`)**: `10` Part B underwriting/eligibility policies (`policies/fannie_mae/text/`, `metadata.json`, `compiled/`) sharing `FANNIE_MAE_ONTOLOGY` (`v1.0.0` in `policies/fannie_mae_library.py`).

---

## HTTP API Overview (`server.py`)

| Method & Path | Purpose |
| :--- | :--- |
| `GET /` | Serves the single-page Web Workbench (`ui/index.html`) |
| `GET /api/health` | Reports OPA binary path, default LLM model, and API key availability |
| `GET /api/presets` / `GET /api/presets/{preset_id}` | List or deterministically compile & verify a preset |
| `GET /api/families` / `GET /api/family-bundles/{family_id}` | List policy families, scope bundles, and sample questions |
| `GET /api/family-graph/{family_id}` | Build policy dependency graph (`?policy_keys=...` optional) |
| `GET /api/tmu` / `GET /api/tmu/{policy_key}` | Browse TMU Senate policies and compiled artifacts |
| `GET /api/fannie-mae` / `GET /api/fannie-mae/{policy_key}` | Browse Fannie Mae policies and compiled artifacts |
| `POST /api/compile` | Compile prose into Ontology + CNL + Rego + Round-Trip via LLM |
| `POST /api/recompile-cnl` | Deterministically recompile edited CNL + verify AST parity |
| `POST /api/roundtrip` | Verify Rego AST parity against CNL rules |
| `POST /api/eval` | Evaluate Rego directly in OPA with JSON `input_data` |
| `POST /api/eval-bundle` | Evaluate a multi-policy family bundle in OPA with conflict detection |
| `POST /api/query` / `POST /api/query-multi` | LLM NL-to-input parsing + OPA evaluation + grounded NL answer |
| `POST /api/adhoc` | Synthesize and execute an ad-hoc Rego program from NL |

---

## Running Tests

Run the full unit and integration test suite (25 tests covering CNL parsing, AST round-trip parity, boundary strictness, offline LLM self-repair stubs, FastAPI endpoints, Fannie Mae & TMU bundles, differential Python-vs-OPA fuzzing, and 100% mutant kill verification):

```bash
python3 -m unittest discover -s tests -v
```

---

## Repository Layout

```text
PaCER/
├── __init__.py                                 # Package root & default OPA binary path
├── cli.py                                      # Command-line interface
├── server.py                                   # FastAPI backend
├── requirements.txt                            # Python dependencies
├── pyproject.toml                              # Optional PEP 621 / editable packaging config
├── .gitignore                                  # Ignores .env secrets, caches, venvs & build files
├── bin/
│   └── opa                                     # Bundled OPA binary (darwin/arm64 v1.22.4)
├── core/
│   ├── ontology.py                             # Typed PolicyOntology schema & validation
│   ├── cnl_parser.py                           # Unified CNL lexer, parser, canonicalizer & AST diff
│   ├── rego_compiler.py                        # Deterministic CNL AST -> Rego + _test.rego compiler
│   ├── opa_runner.py                           # Subprocess wrapper for opa check/test/parse/eval
│   ├── roundtrip.py                            # Rego JSON AST -> CNL decompiler & parity verifier
│   ├── llm_pipeline.py                         # LLM compiler, reflection loop, NL query & family router
│   └── test_generator.py                       # 4-layer E2E test generator & family auditor
├── policies/
│   ├── presets.py                              # Starter policy packs & family bundle resolver
│   ├── tmu_library.py                          # TMU Senate family ontology & loader (52 policies)
│   ├── tmu_senate/                             # TMU prose, metadata.json & compiled JSON artifacts
│   ├── fannie_mae_library.py                   # Fannie Mae Part B family ontology & loader (10 policies)
│   └── fannie_mae/                             # Fannie Mae prose, metadata.json & compiled JSON artifacts
├── ui/
│   └── index.html                              # 4-tab standalone web workbench
├── tests/
│   ├── test_pacer.py                           # Core compiler, round-trip, OPA & FastAPI tests
│   ├── test_edge_cases_and_parsing.py          # Boundary strictness, conflict & LLM recovery tests
│   └── test_test_generator.py                  # Differential fuzzing, mutant kill & 52-policy audit tests
└── docs/
    ├── FAMILY_ONTOLOGY_AND_AUDIT_PLAYBOOK.md   # Playbook for designing family ontologies & 4-layer audits
    └── TMU_ONTOLOGY_AND_COVERAGE_DEFECTS.md    # Tracked TMU ontology & coverage defect register
```

---

## Additional Documentation

- [Family Ontology & 4-Layer Audit Playbook](docs/FAMILY_ONTOLOGY_AND_AUDIT_PLAYBOOK.md) — Methodology for ingesting new policy families, designing aspect-scoped shared ontologies without clock overload, and running 4-layer audits.
- [TMU Senate Ontology & Coverage Defect Register](docs/TMU_ONTOLOGY_AND_COVERAGE_DEFECTS.md) — Tracked ontology granularity, clock overload, dormancy, and prose-probe findings across the 52 TMU Senate policies.
