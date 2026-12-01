# Huawei VRP Dynamic Ontology × Batfish Shadow Verification & Agent (`vrp-ir-batfish-ontology`)

An executable **Dynamic Network Ontology** prototype for **Huawei VRP** networks that bridges real Huawei VRP configurations (`display current-configuration`) to the open-source **Apache 2.0 Batfish** formal verification engine via **Semantics-Preserving Shadow Compilation**, complete with a multi-turn **BYOK / Zero-Key Planning Agent**.

## Architecture

```text
Huawei VRP Configs (4 devices: OSPF + EBGP + ACL 3000 + USG Zone + VRF mgmt)
   │  1. vrp-ir + Huawei OSPF/BGP/traffic-filter parser (with exact file:line provenance)
   ▼
Dynamic Network Ontology (TBox Huawei Semantic Axioms + ABox Entity-Relation Graph)
   │  2. Semantics-Preserving Shadow Compilation (Cisco NX-OS intermediate representation, 0 warnings)
   │     • AXIOM-PREF-01: OSPF(10) < Static(60) < BGP(250)  (fixes Cisco EBGP 20 < OSPF 110 inversion)
   │     • AXIOM-ACL-01 : VRP router traffic-filter implicit tail permit
   │     • AXIOM-USG-01 : USG security-policy zone compilation + default action deny
   │     • AXIOM-VRF-01 : VPN-instance VRF RIB isolation
   ▼
Apache 2.0 Open-Source Batfish Engine (Docker: batfish/batfish)
   │  • Control-Plane OSPF/EBGP convergence & live A/B proof (Ontology vs Naive Translation)
   │  • BDD Symbolic All-Packet Reachability, Loop Detection, VRF Isolation & IP Fragment Audit
   │  • Cross-Device Topology, Session Compatibility & N-1 Fiber Cut Failover (fork_snapshot)
   │  • Semantic Differential Analysis (differentialReachability + compareFilters)
   │  • BDD ACL Shadowing Solver (filterLineReachability -> mapped back to Huawei .cfg line numbers!)
   │  • Multi-Vendor Mixed Network Verification (4 Huawei VRP + 1 Unmodified Native Cisco IOS)
   ▼
Multi-Turn Planning Agent (9 Live Batfish Tools · Zero-Key Built-in Planner & BYOK DeepSeek/OpenAI)
   └─► Renders 100% Native Huawei VRP CLI Repair Commands
```

## Quick Start

### 1. Start Open-Source Batfish Engine (Docker)
```bash
docker run -d --name huawei-ontology-batfish \
  -p 127.0.0.1:9996:9996 -p 127.0.0.1:9997:9997 \
  batfish/batfish:latest
```

### 2. Install Python Dependencies & Launch Web UI
```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn server:app --host 0.0.0.0 --port 18895
```

Open `http://localhost:18895` in your browser:
- **💬 智能运维助手**: Live 3-indicator traffic status dashboard + multi-turn Agent (works out-of-the-box with zero API key using the built-in Batfish planner, or click **🔑 API Key** to configure your own DeepSeek / OpenAI-compatible key stored strictly in browser `localStorage`).
- **🔬 能力实测台**: Interactive labs for Ontology vs Naive A/B Proof, Pre-Change Differential Analysis (`Action A / B / C / D`), N-1 Fiber Cut Failover, BDD Shadowed Rule Provenance, Symbolic All-Packet Proofs, and 4 Huawei + 1 Native Cisco Multi-Vendor Interop.
- **📄 配置文件与原理**: Inspect the 4 Huawei TBox Semantic Axioms and side-by-side Huawei VRP vs Shadow NX-OS configs.
- **❓ 疑问解答**: Transparent capability matrix comparing native Batfish vs this system, plus Q&A.

### 3. Run Headless Verification Suite
```bash
.venv/bin/python verify_all.py
```

## Project Structure

- `configs/` — 4 authentic Huawei VRP configs (`HW-CORE-1.cfg`, `HW-CORE-2.cfg`, `HW-BORDER.cfg`, `HW-FW-USG.cfg`) + 1 unmodified native Cisco branch (`CISCO-BRANCH-1.cfg`)
- `huawei_ontology.py` — `vrp-ir` + Huawei OSPF/BGP/traffic-filter parser, TBox semantic axioms, ABox graph builder, and Semantics-Preserving NX-OS / Naive IOS shadow compilers with bidirectional ACL line mapping
- `batfish_engine.py` — Real `pybatfish` verification engine covering all 7 capabilities + sandbox commit/reset
- `actions.py` — Formal Ontology Actions (`Action A / B / C / D`) with preconditions and native Huawei VRP CLI rendering
- `agent.py` — 9-tool Batfish Function-Calling Agent supporting both BYOK LLM (OpenAI-compatible) and zero-key deterministic planner modes
- `server.py` — FastAPI REST backend
- `static/index.html` — Single-file zero-CDN interactive web workspace
- `verify_all.py` — Automated CLI test script exercising all 7 Batfish capabilities

## Security & Licensing Note

- Uses **zero proprietary Cisco software** (no NSO, NDI, or CML); only uses Apache 2.0 open-source `batfish/batfish`.
- BYOK LLM API keys are kept strictly in the user's browser `localStorage` and passed per-request via `X-LLM-API-Key` header (never stored on disk or committed to git).
