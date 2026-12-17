"""Command-line interface for PaCER (compile, verify, query, adhoc, serve)."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

if __package__ in (None, ""):
    _root = Path(__file__).resolve().parent
    if "PaCER" not in sys.modules:
        _spec = importlib.util.spec_from_file_location(
            "PaCER",
            _root / "__init__.py",
            submodule_search_locations=[str(_root)],
        )
        if _spec and _spec.loader:
            _mod = importlib.util.module_from_spec(_spec)
            sys.modules["PaCER"] = _mod
            _spec.loader.exec_module(_mod)
    __package__ = "PaCER"

from .core.llm_pipeline import OpenAIJSONClient, PaCEREngine
from .core.test_generator import run_full_family_audit
from .policies.presets import PRESET_POLICIES, get_preset, list_presets, resolve_family_bundle_items
from .policies.tmu_library import (
    TMU_SENATE_ONTOLOGY,
    get_tmu_policy,
    has_compiled_tmu_artifact,
    list_tmu_policies,
    save_compiled_tmu_artifact,
)


def main() -> None:
    parser = argparse.ArgumentParser(prog="pacer", description="PaCER: Policy as Code Engine with Rego")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("presets", help="List built-in policy packs")
    sub.add_parser("tmu-list", help="List all 52 bundled TMU Senate policies")
    p_tmu_all = sub.add_parser("compile-tmu-all", help="Batch-compile & verify TMU policies against shared TMU family ontology")
    p_tmu_all.add_argument("--workers", type=int, default=6)
    p_tmu_all.add_argument("--model", default=None)
    p_tmu_all.add_argument("--force", action="store_true")

    p_aud = sub.add_parser("audit-tmu", help="Run 4-layer E2E test generator & diagnostics on all 52 TMU policies")
    p_aud.add_argument("--prose-policies", default="", help="Comma-separated policy keys for Layer 1 LLM prose oracle, or 'all'")
    p_aud.add_argument("--e2e", action="store_true", help="Also run Layer 4 NL grounding checks")
    p_aud.add_argument("--model", default=None)
    p_aud.add_argument("--workers", type=int, default=4)
    p_aud.add_argument("--out-file", default=None)

    p_preset = sub.add_parser("verify-preset", help="Compile & round-trip verify a built-in preset")
    p_preset.add_argument("preset_id", default="banking77_plus", nargs="?")
    p_preset.add_argument("--out-dir", help="Optional directory to write generated artifacts")

    p_comp = sub.add_parser("compile", help="Compile a raw policy prose file via LLM -> CNL -> Rego + round-trip")
    p_comp.add_argument("prose_file", help="Path to markdown/text policy file")
    p_comp.add_argument("--model", default=None)
    p_comp.add_argument("--out-dir", default=None)

    p_q = sub.add_parser("query", help="Ask a natural-language question against a built-in preset")
    p_q.add_argument("preset_id")
    p_q.add_argument("question")
    p_q.add_argument("--model", default=None)

    p_ad = sub.add_parser("adhoc", help="Synthesize and execute a standalone Rego program from natural language")
    p_ad.add_argument("request")
    p_ad.add_argument("--model", default=None)

    p_srv = sub.add_parser("serve", help="Start the PaCER FastAPI Web Demo UI")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8090)

    args = parser.parse_args()
    eng = PaCEREngine(llm_client=OpenAIJSONClient(model=getattr(args, "model", None)))

    if args.cmd == "presets":
        print(json.dumps(list_presets(), indent=2))
        return

    if args.cmd == "tmu-list":
        print(json.dumps(list_tmu_policies(), indent=2))
        return

    if args.cmd == "compile-tmu-all":
        preset_tmu_keys = {p.get("tmu_key") for p in PRESET_POLICIES.values() if p.get("tmu_key")}
        targets = []
        for tp in list_tmu_policies():
            k = tp["key"]
            if k in preset_tmu_keys:
                continue
            if not args.force and has_compiled_tmu_artifact(k) is not None:
                continue
            targets.append(k)

        def _compile_one(key: str) -> tuple[str, bool, str]:
            local_eng = PaCEREngine(llm_client=OpenAIJSONClient(model=args.model))
            doc = get_tmu_policy(key, full_text=True)
            if not doc:
                return key, False, "missing"
            try:
                res = local_eng.compile_from_prose(
                    doc["prose"],
                    model=args.model,
                    max_reflections=3,
                    fixed_ontology=TMU_SENATE_ONTOLOGY,
                )
                save_compiled_tmu_artifact(key, res.model_dump())
                return key, True, f"rules={len(res.cnl_rules_text)} parity={res.roundtrip.ast_parity_pct}% attempts={res.reflection_attempts}"
            except Exception as ex:
                return key, False, str(ex)

        print(f"Compiling {len(targets)} TMU policies (workers={args.workers})...", flush=True)
        ok_cnt, fail_cnt = 0, 0
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = [pool.submit(_compile_one, k) for k in targets]
            for fut in as_completed(futs):
                k, ok, msg = fut.result()
                if ok:
                    ok_cnt += 1
                    print(f"[OK] {k}: {msg}", flush=True)
                else:
                    fail_cnt += 1
                    print(f"[FAIL] {k}: {msg}", flush=True)
        print(f"Done: {ok_cnt} ok, {fail_cnt} failed", flush=True)
        return

    if args.cmd == "audit-tmu":
        items = resolve_family_bundle_items("tmu_senate", None)
        prose_by_key = {}
        for it in items:
            doc = get_tmu_policy(it["key"], full_text=True)
            if doc:
                prose_by_key[it["key"]] = doc["prose"]

        prose_keys = None
        if args.prose_policies.strip().lower() == "all":
            prose_keys = [it["key"] for it in items]
        elif args.prose_policies.strip():
            prose_keys = [x.strip() for x in args.prose_policies.split(",") if x.strip()]

        e2e_qs = None
        if args.e2e:
            e2e_qs = [
                "A graduate student is suspected of plagiarism in supervised research with notice after 3 business days, and an instructor proposes a 70% final exam while a ProceduralError appeal is pending before the Dean.",
                "An undergraduate course has a 65% single final exam, 15% early feedback before drop, and a student files a ProceduralError appeal after 8 business days — what does the whole policy bundle decide?",
            ]

        report = run_full_family_audit(
            engine=eng,
            family_id="tmu_senate",
            ontology=TMU_SENATE_ONTOLOGY,
            bundle_items=items,
            prose_by_key=prose_by_key,
            prose_audit_keys=prose_keys,
            e2e_questions=e2e_qs,
            model=args.model,
            workers=args.workers,
        )
        out_txt = json.dumps(report, indent=2)
        if args.out_file:
            Path(args.out_file).write_text(out_txt, encoding="utf-8")
        print(out_txt)
        return

    if args.cmd == "verify-preset":
        p = get_preset(args.preset_id)
        art = eng.compile_deterministic(p["prose"], p["ontology"], p["cnl"], mode="preset")
        if args.out_dir:
            od = Path(args.out_dir)
            od.mkdir(parents=True, exist_ok=True)
            (od / "ontology.json").write_text(art.ontology.model_dump_json(indent=2), encoding="utf-8")
            (od / "rules.cnl").write_text("\n".join(art.cnl_rules_text) + "\n", encoding="utf-8")
            (od / "policy.rego").write_text(art.rego_source, encoding="utf-8")
            (od / "policy_test.rego").write_text(art.test_source, encoding="utf-8")
        print(json.dumps(art.roundtrip.model_dump(), indent=2))
        return

    if args.cmd == "compile":
        prose = Path(args.prose_file).read_text(encoding="utf-8")
        art = eng.compile_from_prose(prose, model=args.model)
        if args.out_dir:
            od = Path(args.out_dir)
            od.mkdir(parents=True, exist_ok=True)
            (od / "ontology.json").write_text(art.ontology.model_dump_json(indent=2), encoding="utf-8")
            (od / "rules.cnl").write_text("\n".join(art.cnl_rules_text) + "\n", encoding="utf-8")
            (od / "policy.rego").write_text(art.rego_source, encoding="utf-8")
            (od / "policy_test.rego").write_text(art.test_source, encoding="utf-8")
        print(json.dumps(art.model_dump(), indent=2))
        return

    if args.cmd == "query":
        p = get_preset(args.preset_id)
        art = eng.compile_deterministic(p["prose"], p["ontology"], p["cnl"], mode="preset")
        res = eng.query_policy(args.question, art.ontology, art.cnl_rules_text, art.rego_source, model=args.model)
        print(json.dumps(res.model_dump(), indent=2))
        return

    if args.cmd == "adhoc":
        res = eng.run_adhoc_nl_to_rego(args.request, model=args.model)
        print(json.dumps(res.model_dump(), indent=2))
        return

    if args.cmd == "serve":
        import uvicorn
        uvicorn.run("PaCER.server:app", host=args.host, port=args.port, reload=False)


if __name__ == "__main__":
    main()
