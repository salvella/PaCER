"""FastAPI web server powering the PaCER Policy-as-Code Workbench and NL Console."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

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

from . import PACER_ROOT
from .core.llm_pipeline import OpenAIJSONClient, PaCEREngine, build_family_graph
from .core.ontology import PolicyOntology
from .policies.presets import (
    get_family_ontology,
    get_preset,
    list_family_bundles,
    list_policy_families,
    list_presets,
    resolve_family_bundle_items,
)
from .policies.tmu_library import get_tmu_policy, list_tmu_policies, save_compiled_tmu_artifact
from .policies.fannie_mae_library import (
    get_fannie_policy,
    list_fannie_policies,
    save_compiled_fannie_artifact,
)

app = FastAPI(title="PaCER — Policy as Code Engine with Rego", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _engine(api_key: Optional[str] = None, model: Optional[str] = None) -> PaCEREngine:
    client = OpenAIJSONClient(api_key=api_key or None, model=model or None)
    return PaCEREngine(llm_client=client)


class CompileProseRequest(BaseModel):
    prose: str
    model: Optional[str] = None
    api_key: Optional[str] = None
    family_id: Optional[str] = None
    policy_key: Optional[str] = None


class RecompileCNLRequest(BaseModel):
    prose: str = ""
    ontology: PolicyOntology
    cnl_rules: List[str]


class RoundTripRequest(BaseModel):
    cnl_rules: Optional[List[str]] = None
    rego_source: str
    test_source: str = ""


class QueryPolicyRequest(BaseModel):
    question: str
    ontology: PolicyOntology
    cnl_rules: List[str]
    rego_source: str
    model: Optional[str] = None
    api_key: Optional[str] = None


class EvalDirectRequest(BaseModel):
    rego_source: str
    input_data: Dict[str, Any]
    query: str = "data.pacer.result"


class AdHocRequest(BaseModel):
    request: str
    model: Optional[str] = None
    api_key: Optional[str] = None


class MultiQueryRequest(BaseModel):
    family_id: str
    policy_keys: Optional[List[str]] = None
    question: str
    model: Optional[str] = None
    api_key: Optional[str] = None


class EvalBundleRequest(BaseModel):
    family_id: str
    policy_keys: Optional[List[str]] = None
    input_data: Dict[str, Any]


@app.get("/", response_class=HTMLResponse)
def serve_ui() -> HTMLResponse:
    ui_path = PACER_ROOT / "ui" / "index.html"
    return HTMLResponse(ui_path.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})


@app.get("/api/health")
def health() -> Dict[str, Any]:
    eng = _engine()
    return {
        "ok": True,
        "opa_bin": eng.opa.opa_bin,
        "default_model": eng.llm.model,
        "has_api_key": bool(eng.llm.api_key),
    }


@app.get("/api/presets")
def api_list_presets() -> Dict[str, Any]:
    return {"presets": list_presets()}


@app.get("/api/families")
def api_list_families() -> Dict[str, Any]:
    return {"families": list_policy_families()}


@app.get("/api/family-bundles/{family_id}")
def api_family_bundles(family_id: str) -> Dict[str, Any]:
    ont = get_family_ontology(family_id)
    if ont is None:
        raise HTTPException(status_code=404, detail=f"Unknown policy family '{family_id}'")
    return list_family_bundles(family_id)


@app.get("/api/tmu")
def api_list_tmu() -> Dict[str, Any]:
    return {"policies": list_tmu_policies()}


@app.get("/api/tmu/{policy_key}")
def api_load_tmu_policy(policy_key: str, full_text: bool = True) -> Dict[str, Any]:
    doc = get_tmu_policy(policy_key, full_text=full_text)
    if doc is None:
        raise HTTPException(status_code=404, detail=f"Unknown TMU Senate policy '{policy_key}'")
    return doc


@app.get("/api/fannie-mae")
def api_list_fannie_mae() -> Dict[str, Any]:
    return {"policies": list_fannie_policies()}


@app.get("/api/fannie-mae/{policy_key}")
def api_load_fannie_mae_policy(policy_key: str) -> Dict[str, Any]:
    doc = get_fannie_policy(policy_key)
    if doc is None:
        raise HTTPException(status_code=404, detail=f"Unknown Fannie Mae policy '{policy_key}'")
    return doc


@app.get("/api/presets/{preset_id}")
def api_load_preset(preset_id: str) -> Dict[str, Any]:
    try:
        p = get_preset(preset_id)
    except KeyError as ex:
        raise HTTPException(status_code=404, detail=str(ex))
    compiled = _engine().compile_deterministic(
        prose=p["prose"],
        ontology=p["ontology"],
        cnl_lines=p["cnl"],
        mode="preset",
    )
    return {
        "preset_id": preset_id,
        "title": p["title"],
        "sample_questions": p.get("sample_questions", []),
        "sample_adhoc": p.get("sample_adhoc", []),
        "artifact": compiled.model_dump(),
    }


@app.post("/api/compile")
def api_compile_prose(req: CompileProseRequest) -> Dict[str, Any]:
    try:
        fam_ont = get_family_ontology(req.family_id)
        res = _engine(req.api_key, req.model).compile_from_prose(
            req.prose,
            model=req.model,
            fixed_ontology=fam_ont,
        )
        art = res.model_dump()
        if req.family_id == "tmu_senate" and req.policy_key:
            save_compiled_tmu_artifact(req.policy_key, art)
        elif req.family_id == "fannie_mae" and req.policy_key:
            save_compiled_fannie_artifact(req.policy_key, art)
        return {"artifact": art}
    except Exception as ex:
        raise HTTPException(status_code=400, detail=str(ex))


@app.post("/api/recompile-cnl")
def api_recompile_cnl(req: RecompileCNLRequest) -> Dict[str, Any]:
    try:
        res = _engine().compile_deterministic(
            prose=req.prose,
            ontology=req.ontology,
            cnl_lines=req.cnl_rules,
            mode="cnl_edit",
        )
        return {"artifact": res.model_dump()}
    except Exception as ex:
        raise HTTPException(status_code=400, detail=str(ex))


@app.post("/api/roundtrip")
def api_roundtrip(req: RoundTripRequest) -> Dict[str, Any]:
    try:
        from .core.cnl_parser import parse_cnl_rules
        orig = parse_cnl_rules(req.cnl_rules) if req.cnl_rules else None
        rt = _engine().verifier.verify(orig, req.rego_source, req.test_source)
        return {"roundtrip": rt.model_dump()}
    except Exception as ex:
        raise HTTPException(status_code=400, detail=str(ex))


@app.post("/api/query")
def api_query_policy(req: QueryPolicyRequest) -> Dict[str, Any]:
    try:
        res = _engine(req.api_key, req.model).query_policy(
            question=req.question,
            ontology=req.ontology,
            cnl_rules_text=req.cnl_rules,
            rego_source=req.rego_source,
            model=req.model,
        )
        return {"result": res.model_dump()}
    except Exception as ex:
        raise HTTPException(status_code=400, detail=str(ex))


@app.post("/api/eval")
def api_eval_direct(req: EvalDirectRequest) -> Dict[str, Any]:
    res = _engine().opa.eval(req.rego_source, req.input_data, query=req.query)
    if not res["ok"]:
        raise HTTPException(status_code=400, detail=res["error"])
    return res


@app.post("/api/adhoc")
def api_adhoc(req: AdHocRequest) -> Dict[str, Any]:
    try:
        res = _engine(req.api_key, req.model).run_adhoc_nl_to_rego(req.request, model=req.model)
        return {"result": res.model_dump()}
    except Exception as ex:
        raise HTTPException(status_code=400, detail=str(ex))


@app.post("/api/query-multi")
def api_query_multi(req: MultiQueryRequest) -> Dict[str, Any]:
    ont = get_family_ontology(req.family_id)
    if ont is None:
        raise HTTPException(status_code=404, detail=f"Unknown policy family '{req.family_id}'")
    items = resolve_family_bundle_items(req.family_id, req.policy_keys)
    if not items:
        raise HTTPException(status_code=400, detail="No compiled policies selected in scope")
    try:
        res = _engine(req.api_key, req.model).query_family_policies(
            family_id=req.family_id,
            question=req.question,
            ontology=ont,
            bundle_items=items,
            model=req.model,
        )
        return {"result": res.model_dump()}
    except Exception as ex:
        raise HTTPException(status_code=400, detail=str(ex))


@app.post("/api/eval-bundle")
def api_eval_bundle(req: EvalBundleRequest) -> Dict[str, Any]:
    ont = get_family_ontology(req.family_id)
    if ont is None:
        raise HTTPException(status_code=404, detail=f"Unknown policy family '{req.family_id}'")
    items = resolve_family_bundle_items(req.family_id, req.policy_keys)
    if not items:
        raise HTTPException(status_code=400, detail="No compiled policies selected in scope")
    try:
        res = _engine().eval_family_bundle(
            family_id=req.family_id,
            ontology=ont,
            bundle_items=items,
            input_data=req.input_data,
        )
        return {"result": res.model_dump()}
    except Exception as ex:
        raise HTTPException(status_code=400, detail=str(ex))


@app.get("/api/family-graph/{family_id}")
def api_family_graph(family_id: str, policy_keys: Optional[str] = None) -> Dict[str, Any]:
    ont = get_family_ontology(family_id)
    if ont is None:
        raise HTTPException(status_code=404, detail=f"Unknown policy family '{family_id}'")
    parsed_keys = [k.strip() for k in policy_keys.split(",") if k.strip()] if policy_keys else None
    items = resolve_family_bundle_items(family_id, parsed_keys)
    if family_id == "tmu_senate":
        cat_by_key = {tp["key"]: tp.get("category", "General") for tp in list_tmu_policies()}
    elif family_id == "fannie_mae":
        cat_by_key = {fp["key"]: fp.get("category", "General") for fp in list_fannie_policies()}
    else:
        cat_by_key = {}
    return build_family_graph(family_id, ont, items, category_by_key=cat_by_key)
