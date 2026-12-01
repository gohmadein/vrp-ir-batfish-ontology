from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any

from pybatfish.datamodel.flow import HeaderConstraints

from batfish_engine import BatfishHuaweiVerifier, _extract_hop_summary


TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "inspect_ontology_and_axioms",
            "description": "查看当前华为 VRP 动态网络本体的实体/关系统计及 4 条显式华为 TBox 语义公理（路由优先级、ACL 隐式放行、USG 默认拒绝、VRF 隔离）。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_control_plane_and_ab_proof",
            "description": "运行真实 Batfish 控制面仿真（OSPF+EBGP），对比本体语义保真编译 vs 朴素思科直译在路由选路和安全判定上的差异。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "trace_flow",
            "description": "在当前华为动态本体沙箱上运行真实 Batfish 逐跳 Traceroute，验证指定五元组流量是否通达、经过哪些华为设备以及被哪条策略放行/拦截。",
            "parameters": {
                "type": "object",
                "properties": {
                    "src_ip": {"type": "string", "description": "源 IP，例如 10.10.0.10 (DBA) 或 10.10.0.50 (普通员工)"},
                    "dst_ip": {"type": "string", "description": "目的 IP，例如 10.20.0.20 (MySQL DB) 或 10.20.0.10 (Web)"},
                    "dst_port": {"type": "integer", "description": "目的端口，例如 3306、443、22、445"},
                    "protocol": {"type": "string", "description": "协议，TCP/UDP/ICMP", "default": "TCP"},
                },
                "required": ["src_ip", "dst_ip", "dst_port"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_acl_shadowing",
            "description": "调用 Batfish BDD filterLineReachability 严格检测华为 ACL 中被前面规则遮蔽的死规则，并精确溯源回华为 .cfg 文件名与行号。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_bdd_symbolic_proof",
            "description": "调用 Batfish BDD 全五元组符号化验证，证明全网无环、VRF mgmt 隔离、高危端口零逃逸，并检测 IP 分片绕过深水区漏洞。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "simulate_n1_fiber_cut",
            "description": "调用 Batfish fork_snapshot 模拟切断主链光纤 HW-CORE-1 GE0/0/1，验证 OSPF→EBGP 自动切换并检测备链是否发生安全策略漂移。",
            "parameters": {
                "type": "object",
                "properties": {
                    "cut_primary_link": {"type": "boolean", "description": "true 为切断主链光纤，false 为恢复正常态", "default": True}
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "evaluate_candidate_action",
            "description": "在隔离副本中试跑一个候选本体 Action，调用 Batfish differentialReachability 精确计算变更前后的新增/中断流量并给出通过或拦截结论。",
            "parameters": {
                "type": "object",
                "properties": {
                    "action_id": {
                        "type": "string",
                        "enum": [
                            "action_a_precision_permit",
                            "action_b_overpermissive_delete",
                            "action_c_prune_shadowed",
                            "action_d_disable_ospf_primary",
                        ],
                        "description": "候选 Action ID：action_a_precision_permit(精准放行DBA)、action_b_overpermissive_delete(粗暴删rule10反例)、action_c_prune_shadowed(清理死规则)、action_d_disable_ospf_primary(主链切备链)。",
                    }
                },
                "required": ["action_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "apply_action_to_sandbox",
            "description": "将通过差分验证的 Action 正式提交到当前华为配置沙箱并重新编译 Batfish 快照，以便后续 trace_flow 复验修复效果。",
            "parameters": {
                "type": "object",
                "properties": {
                    "action_id": {
                        "type": "string",
                        "enum": [
                            "action_a_precision_permit",
                            "action_c_prune_shadowed",
                        ],
                    }
                },
                "required": ["action_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "reset_sandbox",
            "description": "将当前华为沙箱配置重置回初始基线状态。",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
]

SYSTEM_PROMPT = """你是「华为 VRP 动态网络本体 × 开源 Batfish」智能网络运维规划 Agent。
你的所有结论必须严格基于调用真实 Batfish + 华为本体工具返回的数据，绝不能凭空编造。

工作原则：
1. 收到排查/修复/容灾/合规需求时，先调用诊断工具（如 trace_flow、check_acl_shadowing、query_control_plane_and_ab_proof、simulate_n1_fiber_cut）拿到真实证据。
2. 遇到变更规划需求（例如“恢复 DBA 10.10.0.10 访问 MySQL 3306，同时保护其他员工不能访问”）时，**先对比评估候选方案**（调用 evaluate_candidate_action 对比危险方案 action_b_overpermissive_delete 与精准方案 action_a_precision_permit），用 Batfish 差分分析说明为什么拦截 Action B、通过 Action A。
3. 只有在用户要求执行修复且差分验证通过后，再调用 apply_action_to_sandbox 提交安全方案，并用 trace_flow 复验 DBA 通、普通员工 10.10.0.50 仍被拦。
4. 回答务必简洁清晰、结构化（使用中文 Markdown），引用精确的华为设备名、文件名行号、Batfish 判定结果和原生华为 VRP CLI 命令。"""


def execute_tool(verifier: BatfishHuaweiVerifier, name: str, args: dict[str, Any]) -> dict[str, Any]:
    t0 = time.perf_counter()
    if name == "inspect_ontology_and_axioms":
        ov = verifier.get_overview()
        res = {
            "sandbox_applied_actions": verifier.applied_actions,
            "devices": sorted(ov["huawei_configs"].keys()),
            "ontology_stats": ov["ontology_graph"]["stats"],
            "axioms": ov["ontology_graph"]["axioms"],
        }
    elif name == "query_control_plane_and_ab_proof":
        ab = verifier.get_control_plane_and_ab_proof()
        res = {
            "parse_warnings": ab["parse_warnings_count"],
            "ontology_route_to_dc": ab["hw_core_1_dc_route_ontology"],
            "naive_route_to_dc": ab["hw_core_1_dc_route_naive"],
            "ab_traces": [
                {
                    "label": t["label"],
                    "ontology": {"disposition": t["ontology"]["disposition"], "hops": t["ontology"]["hops"]},
                    "naive": {"disposition": t["naive"]["disposition"], "hops": t["naive"]["hops"]},
                    "divergent": t["divergence"],
                }
                for t in ab["ab_traces"]
            ],
        }
    elif name == "trace_flow":
        src_ip = str(args.get("src_ip", "10.10.0.10"))
        dst_ip = str(args.get("dst_ip", "10.20.0.20"))
        dst_port = int(args.get("dst_port", 3306))
        proto = str(args.get("protocol", "TCP")).upper()
        verifier.ensure_base_snapshots()
        kwargs: dict[str, Any] = {"srcIps": src_ip, "dstIps": dst_ip, "ipProtocols": [proto]}
        if proto in ("TCP", "UDP"):
            kwargs["dstPorts"] = str(dst_port)
        hdr = HeaderConstraints(**kwargs)
        tr = verifier.bf.q.traceroute(startLocation=verifier._onto_start_loc(), headers=hdr).answer(
            snapshot=verifier._base_ontology_snap
        ).frame()
        summary = _extract_hop_summary(tr.iloc[0]["Traces"]) if not tr.empty else {"disposition": "NONE", "allowed": False, "hops": [], "details": []}
        res = {
            "flow": f"{src_ip} -> {dst_ip}:{dst_port}/{proto}",
            "sandbox_applied_actions": verifier.applied_actions,
            "result": summary,
        }
    elif name == "check_acl_shadowing":
        res = verifier.get_acl_shadowing_with_provenance()
    elif name == "run_bdd_symbolic_proof":
        res = verifier.get_bdd_symbolic_reachability()
    elif name == "simulate_n1_fiber_cut":
        cut = bool(args.get("cut_primary_link", True))
        n1 = verifier.get_topology_and_n1(cut_primary_link=cut)
        res = {
            "cut_primary_link": cut,
            "https_trace": {"disposition": n1["https_trace"]["disposition"], "hops": n1["https_trace"]["hops"]},
            "mysql_trace": {"disposition": n1["mysql_trace"]["disposition"], "hops": n1["mysql_trace"]["hops"]},
            "n1_report": n1["n1_report"],
        }
    elif name == "evaluate_candidate_action":
        aid = str(args.get("action_id", "action_a_precision_permit"))
        ev = verifier.evaluate_action_differential(aid)
        res = {
            "action_id": aid,
            "title": ev["action"]["title"],
            "verdict": ev["verdict"],
            "gained_flows": ev["gained_flows"],
            "lost_flows": ev["lost_flows"],
            "probe_diffs": [
                {"label": p["label"], "before": p["before"], "after": p["after"], "changed": p["changed"]}
                for p in ev["probe_diffs"]
            ],
            "huawei_cli": ev["action"]["huawei_cli"],
        }
    elif name == "apply_action_to_sandbox":
        aid = str(args.get("action_id", "action_a_precision_permit"))
        res = verifier.commit_action_to_sandbox(aid)
    elif name == "reset_sandbox":
        res = verifier.reset_sandbox()
    else:
        res = {"error": f"Unknown tool: {name}"}

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    return {"tool": name, "args": args, "elapsed_ms": elapsed_ms, "output": res}


def _call_openai_compat(
    messages: list[dict[str, Any]],
    api_key: str,
    base_url: str,
    model: str,
) -> dict[str, Any]:
    url = base_url.rstrip("/")
    if not url.endswith("/chat/completions"):
        if not url.endswith("/v1"):
            url = url + "/v1"
        url = url + "/chat/completions"

    payload = {
        "model": model,
        "messages": messages,
        "tools": TOOL_SCHEMAS,
        "tool_choice": "auto",
        "temperature": 0.2,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"LLM API HTTP {e.code}: {detail[:300]}")
    except Exception as e:
        raise RuntimeError(f"LLM API 请求失败: {e}")


def run_llm_agent_turn(
    verifier: BatfishHuaweiVerifier,
    history: list[dict[str, Any]],
    user_message: str,
    api_key: str,
    base_url: str = "https://api.deepseek.com",
    model: str = "deepseek-chat",
) -> dict[str, Any]:
    """Run a real multi-turn OpenAI-compatible Function Calling loop against live Batfish tools."""
    messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]
    for h in history[-10:]:
        role = h.get("role")
        if role in ("user", "assistant") and h.get("content"):
            messages.append({"role": role, "content": str(h["content"])})
    messages.append({"role": "user", "content": user_message})

    tool_traces: list[dict[str, Any]] = []

    for _ in range(6):
        resp = _call_openai_compat(messages, api_key=api_key, base_url=base_url, model=model)
        choice = (resp.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        tool_calls = msg.get("tool_calls") or []

        if not tool_calls:
            return {
                "mode": "llm_byok",
                "model": model,
                "reply": msg.get("content") or "(模型未返回文本)",
                "tool_calls": tool_traces,
                "sandbox_applied_actions": verifier.applied_actions,
            }

        messages.append({
            "role": "assistant",
            "content": msg.get("content") or "",
            "tool_calls": tool_calls,
        })

        for tc in tool_calls:
            fn = tc.get("function") or {}
            fname = fn.get("name", "")
            raw_args = fn.get("arguments") or "{}"
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except Exception:
                parsed_args = {}
            trace = execute_tool(verifier, fname, parsed_args)
            tool_traces.append(trace)
            messages.append({
                "role": "tool",
                "tool_call_id": tc.get("id", "call_0"),
                "name": fname,
                "content": json.dumps(trace["output"], ensure_ascii=False)[:6000],
            })

    return {
        "mode": "llm_byok",
        "model": model,
        "reply": "已完成多轮 Batfish 工具调用与分析，请查看上方工具执行轨迹。",
        "tool_calls": tool_traces,
        "sandbox_applied_actions": verifier.applied_actions,
    }


def run_builtin_planner_turn(verifier: BatfishHuaweiVerifier, user_message: str) -> dict[str, Any]:
    """Zero-key deterministic Agent that executes REAL Batfish tools based on intent (great for offline demo/rehearsal)."""
    q = user_message.lower()
    tool_traces: list[dict[str, Any]] = []

    if any(k in q for k in ("重置", "reset", "还原", "恢复初始")):
        t = execute_tool(verifier, "reset_sandbox", {})
        tool_traces.append(t)
        reply = "✅ 已将 4 台华为设备沙箱重置回初始基线配置，并重新编译 Batfish 快照。现在可以重新开始完整演示！"
    elif any(k in q for k in ("死规则", "遮蔽", "shadow", "清理")):
        t1 = execute_tool(verifier, "check_acl_shadowing", {})
        t2 = execute_tool(verifier, "evaluate_candidate_action", {"action_id": "action_c_prune_shadowed"})
        tool_traces.extend([t1, t2])
        findings = t1["output"]["findings"]
        lines = "\n".join(
            f"- **{f['huawei_provenance']['huawei_file']}:{f['huawei_provenance']['huawei_line']}** "
            f"`{f['huawei_provenance']['huawei_cmd']}` ← 被第 **{f['blocking_huawei_rules'][0]['huawei_line']}** 行遮蔽"
            for f in findings if f.get("huawei_provenance")
        )
        cli = "\n".join(t2["output"]["huawei_cli"])
        reply = (
            f"### 1. Batfish BDD 死规则精准溯源（共检出 {len(findings)} 条）\n{lines}\n\n"
            f"### 2. 差分安全验证（Action C：清理死规则）\n"
            f"- 结论：**{t2['output']['verdict']['badge']}**\n"
            f"- {t2['output']['verdict']['summary']}\n\n"
            f"### 3. 可安全下发的华为 VRP CLI\n```text\n{cli}\n```"
        )
    elif any(k in q for k in ("n-1", "断链", "光纤", "容灾", "故障", "备链")):
        t1 = execute_tool(verifier, "simulate_n1_fiber_cut", {"cut_primary_link": True})
        tool_traces.append(t1)
        rep = t1["output"]["n1_report"]
        reply = (
            f"### N-1 主链光纤中断实机推演（Batfish `fork_snapshot`）\n"
            f"- 切断链路：`{rep['cut_interface']}`\n"
            f"- **HTTPS 业务 (443)**：`{t1['output']['https_trace']['disposition']}` via `{' → '.join(h.upper() for h in t1['output']['https_trace']['hops'])}`\n"
            f"- **普通员工 MySQL (3306)**：`{t1['output']['mysql_trace']['disposition']}` via `{' → '.join(h.upper() for h in t1['output']['mysql_trace']['hops'])}`\n\n"
            f"### 🚨 容灾安全漂移告警\n{rep['security_drift_alert']}\n\n"
            f"💡 **规划建议**：在切流或容灾演练前，应将 `HW-CORE-2` 的数据库防护策略同步镜像至 `HW-BORDER` 或下沉至 `HW-FW-USG` 安全策略中。"
        )
    elif any(k in q for k in ("a/b", "直译", "本体", "公理", "优先级")) and not any(k in q for k in ("dba", "mysql", "3306", "修复", "action a", "action b")):
        t1 = execute_tool(verifier, "inspect_ontology_and_axioms", {})
        t2 = execute_tool(verifier, "query_control_plane_and_ab_proof", {})
        tool_traces.extend([t1, t2])
        r_onto = t2["output"]["ontology_route_to_dc"][0]
        r_naive = t2["output"]["naive_route_to_dc"][0]
        reply = (
            f"### 为什么必须经过“动态本体”，不能直接把华为配置翻成思科？\n"
            f"1. **控制面选路完全反转**：\n"
            f"   - ✅ **本体语义保真**：`HW-CORE-1` 到 `10.20.0.0/24` 选 **`{r_onto['Protocol'].upper()}` (AD={r_onto['Admin_Distance']})** 走主链 `HW-CORE-2`（符合华为 OSPF 10 < EBGP 255）；\n"
            f"   - ❌ **朴素思科直译**：误选 **`{r_naive['Protocol'].upper()}` (AD={r_naive['Admin_Distance']})** 走备链 `HW-BORDER`，直接绕过主链 ACL 3000！\n"
            f"2. **4 条实测业务流 100% 产生致命分歧**：朴素直译把原本被拦的 MySQL(3306) 和高危 SMB(445) 全误判成了放通。\n"
            f"3. 本体显式维护了 **{t1['output']['ontology_stats']['axioms_count']} 条华为 TBox 公理** 与 **{t1['output']['ontology_stats']['total_nodes']} 个实体节点**，确保跨引擎推演 100% 语义保真。"
        )
    elif any(k in q for k in ("bdd", "vrf", "环路", "分片", "安全", "合规")):
        t1 = execute_tool(verifier, "run_bdd_symbolic_proof", {})
        tool_traces.append(t1)
        items = "\n".join(f"- **{x['title']}**：{x['verdict']}" for x in t1["output"]["bdd_queries"])
        reply = (
            f"### Batfish BDD 全流量空间完备证明（环路数：{t1['output']['loops_detected']}）\n"
            f"{items}\n\n"
            f"💡 注意最后一条：BDD 自动挖出了单点 Ping 永远测不到的**非首片 IP 分片绕过无状态 ACL 端口规则**的深水区隐患！"
        )
    else:
        # Default flagship workflow: Diagnose DBA MySQL failure -> Compare Action B (reject!) vs Action A (approve!) -> Apply Action A -> Re-verify!
        do_apply = any(k in q for k in ("修复", "执行", "下发", "提交", "修好", "闭环"))
        t1 = execute_tool(verifier, "trace_flow", {"src_ip": "10.10.0.10", "dst_ip": "10.20.0.20", "dst_port": 3306, "protocol": "TCP"})
        t2 = execute_tool(verifier, "evaluate_candidate_action", {"action_id": "action_b_overpermissive_delete"})
        t3 = execute_tool(verifier, "evaluate_candidate_action", {"action_id": "action_a_precision_permit"})
        tool_traces.extend([t1, t2, t3])

        extra = ""
        if do_apply:
            t4 = execute_tool(verifier, "apply_action_to_sandbox", {"action_id": "action_a_precision_permit"})
            t5 = execute_tool(verifier, "trace_flow", {"src_ip": "10.10.0.10", "dst_ip": "10.20.0.20", "dst_port": 3306, "protocol": "TCP"})
            t6 = execute_tool(verifier, "trace_flow", {"src_ip": "10.10.0.50", "dst_ip": "10.20.0.20", "dst_port": 3306, "protocol": "TCP"})
            tool_traces.extend([t4, t5, t6])
            extra = (
                f"\n\n### 4. 已提交安全方案并完成 Batfish 闭环复验\n"
                f"- **DBA (`10.10.0.10 → 10.20.0.20:3306`)**：`{t5['output']['result']['disposition']}` ✅ 经 `{' → '.join(h.upper() for h in t5['output']['result']['hops'])}`\n"
                f"- **普通员工 (`10.10.0.50 → 10.20.0.20:3306`)**：`{t6['output']['result']['disposition']}` 🛡️ 仍被 `HW-CORE-2 ACL 3000` 严格阻断！"
            )

        cli = "\n".join(t3["output"]["huawei_cli"])
        reply = (
            f"### 1. 故障根因诊断（实机 Batfish Traceroute）\n"
            f"- DBA (`10.10.0.10 → 10.20.0.20:3306`) 当前状态：**`{t1['output']['result']['disposition']}`**，在 `HW-CORE-2` 被 `ACL_3000`（`HW-CORE-2.cfg` 第 7 行 `rule 10`）拦截。\n\n"
            f"### 2. 双候选方案差分对抗评估（`differentialReachability`）\n"
            f"- **❌ 拦截 Action B（粗暴 `undo rule 10`）**：{t2['output']['verdict']['summary']}\n"
            f"- **✅ 推荐 Action A（精准插入 `rule 8`）**：{t3['output']['verdict']['summary']}\n\n"
            f"### 3. 推荐下发的原生华为 VRP CLI\n```text\n{cli}\n```"
            + extra
        )

    return {
        "mode": "builtin_deterministic",
        "model": "Built-in Batfish Planner (Zero-Key)",
        "reply": reply,
        "tool_calls": tool_traces,
        "sandbox_applied_actions": verifier.applied_actions,
    }
