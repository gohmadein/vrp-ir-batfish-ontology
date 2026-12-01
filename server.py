from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from pybatfish.datamodel.flow import HeaderConstraints

from agent import run_builtin_planner_turn, run_llm_agent_turn
from batfish_engine import BatfishHuaweiVerifier, _extract_hop_summary

BASE_DIR = Path(__file__).resolve().parent
CONFIGS_DIR = BASE_DIR / "configs"
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="Huawei VRP Dynamic Ontology × Batfish Agent Verification Demo",
    version="2.0.0",
)

_lock = threading.Lock()
_verifier: BatfishHuaweiVerifier | None = None


def get_verifier() -> BatfishHuaweiVerifier:
    global _verifier
    if _verifier is None:
        _verifier = BatfishHuaweiVerifier(CONFIGS_DIR, bf_host="127.0.0.1")
        _verifier.ensure_base_snapshots()
    return _verifier


class CustomTraceRequest(BaseModel):
    src_ip: str = "10.10.0.10"
    dst_ip: str = "10.20.0.20"
    dst_port: int = 3306
    protocol: str = "TCP"
    start_node: str = "hw-core-1[GigabitEthernet0/0/0]"


class AgentChatRequest(BaseModel):
    message: str
    history: list[dict[str, Any]] = Field(default_factory=list)
    use_builtin: bool = False


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    with _lock:
        v = get_verifier()
        return {
            "status": "ok",
            "batfish_network": v.network_name,
            "devices": sorted(v.huawei_configs.keys()),
            "applied_actions": list(v.applied_actions),
        }


@app.get("/api/live-status")
def api_live_status() -> dict[str, Any]:
    """Return real-time Batfish status of 3 key business checks for the clean dashboard."""
    with _lock:
        v = get_verifier()
        v.ensure_base_snapshots()
        checks = [
            ("web_https", "办公区 → Web 服务 (HTTPS 443)", "10.10.0.50", "10.20.0.10", "443", True),
            ("dba_mysql", "DBA (10.10.0.10) → 数据库 (MySQL 3306)", "10.10.0.10", "10.20.0.20", "3306", True),
            ("emp_mysql", "普通员工 (10.10.0.50) → 数据库 (MySQL 3306)", "10.10.0.50", "10.20.0.20", "3306", False),
        ]
        items = []
        for cid, label, src, dst, port, should_allow in checks:
            hdr = HeaderConstraints(srcIps=src, dstIps=dst, ipProtocols=["TCP"], dstPorts=port, fragmentOffsets="0")
            df = v.bf.q.traceroute(startLocation=v._onto_start_loc(), headers=hdr).answer(
                snapshot=v._base_ontology_snap
            ).frame()
            s = _extract_hop_summary(df.iloc[0]["Traces"]) if not df.empty else {"disposition": "NONE", "allowed": False, "hops": []}
            items.append({
                "id": cid,
                "label": label,
                "allowed": s["allowed"],
                "expected_allow": should_allow,
                "healthy": s["allowed"] == should_allow,
                "disposition": s["disposition"],
                "hops": s["hops"],
            })
        return {"applied_actions": list(v.applied_actions), "checks": items}


@app.get("/api/overview")
def api_overview() -> dict[str, Any]:
    with _lock:
        return get_verifier().get_overview()


@app.get("/api/control-plane-ab")
def api_control_plane_ab() -> dict[str, Any]:
    with _lock:
        return get_verifier().get_control_plane_and_ab_proof()


@app.get("/api/bdd-reachability")
def api_bdd_reachability() -> dict[str, Any]:
    with _lock:
        return get_verifier().get_bdd_symbolic_reachability()


@app.get("/api/topology")
def api_topology(cut_primary: bool = Query(default=False)) -> dict[str, Any]:
    with _lock:
        return get_verifier().get_topology_and_n1(cut_primary_link=cut_primary)


@app.get("/api/acl-shadowing")
def api_acl_shadowing() -> dict[str, Any]:
    with _lock:
        return get_verifier().get_acl_shadowing_with_provenance()


@app.get("/api/differential/{action_id}")
@app.post("/api/differential/{action_id}")
def api_differential(action_id: str) -> dict[str, Any]:
    with _lock:
        try:
            return get_verifier().evaluate_action_differential(action_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/sandbox/commit/{action_id}")
def api_sandbox_commit(action_id: str) -> dict[str, Any]:
    with _lock:
        try:
            return get_verifier().commit_action_to_sandbox(action_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/sandbox/reset")
def api_sandbox_reset() -> dict[str, Any]:
    with _lock:
        return get_verifier().reset_sandbox()


@app.get("/api/multivendor")
def api_multivendor() -> dict[str, Any]:
    with _lock:
        return get_verifier().get_multivendor_proof()


@app.post("/api/custom-trace")
def api_custom_trace(req: CustomTraceRequest) -> dict[str, Any]:
    with _lock:
        v = get_verifier()
        v.ensure_base_snapshots()
        proto = req.protocol.upper()
        kwargs: dict[str, Any] = {"srcIps": req.src_ip, "dstIps": req.dst_ip, "ipProtocols": [proto]}
        if proto in ("TCP", "UDP"):
            kwargs["dstPorts"] = str(req.dst_port)
        hdr = HeaderConstraints(**kwargs)
        tr_onto = v.bf.q.traceroute(startLocation=v._onto_start_loc(), headers=hdr).answer(
            snapshot=v._base_ontology_snap
        ).frame()
        tr_naive = v.bf.q.traceroute(startLocation=v._naive_start_loc(), headers=hdr).answer(
            snapshot=v._base_naive_snap
        ).frame()
        return {
            "request": req.model_dump(),
            "ontology": _extract_hop_summary(tr_onto.iloc[0]["Traces"]) if not tr_onto.empty else {"disposition": "NONE", "allowed": False, "hops": [], "details": []},
            "naive": _extract_hop_summary(tr_naive.iloc[0]["Traces"]) if not tr_naive.empty else {"disposition": "NONE", "allowed": False, "hops": [], "details": []},
        }


@app.post("/api/agent/chat")
def api_agent_chat(
    req: AgentChatRequest,
    x_llm_api_key: str | None = Header(default=None),
    x_llm_base_url: str | None = Header(default=None),
    x_llm_model: str | None = Header(default=None),
) -> dict[str, Any]:
    with _lock:
        v = get_verifier()
        api_key = (x_llm_api_key or "").strip()
        if api_key and not req.use_builtin:
            try:
                return run_llm_agent_turn(
                    verifier=v,
                    history=req.history,
                    user_message=req.message,
                    api_key=api_key,
                    base_url=(x_llm_base_url or "https://api.deepseek.com").strip(),
                    model=(x_llm_model or "deepseek-chat").strip(),
                )
            except Exception as exc:
                raise HTTPException(status_code=502, detail=str(exc))
        return run_builtin_planner_turn(verifier=v, user_message=req.message)


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
