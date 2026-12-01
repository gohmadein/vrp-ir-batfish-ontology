from pathlib import Path
from batfish_engine import BatfishHuaweiVerifier

v = BatfishHuaweiVerifier(Path("configs"))

print("=== 1. CONTROL PLANE + A/B SEMANTIC PROOF ===")
ab = v.get_control_plane_and_ab_proof()
print("ONTOLOGY HW-CORE-1 route to 10.20.0.0/24:", ab["hw_core_1_dc_route_ontology"])
print("NAIVE    HW-CORE-1 route to 10.20.0.0/24:", ab["hw_core_1_dc_route_naive"])
for tr in ab["ab_traces"]:
    print(f"  {tr['label']}:")
    print(f"    ONTOLOGY: {tr['ontology']['disposition']} via {tr['ontology']['hops']}")
    print(f"    NAIVE   : {tr['naive']['disposition']} via {tr['naive']['hops']} (divergent={tr['divergence']})")

print("\n=== 2. BDD SYMBOLIC REACHABILITY ===")
bdd = v.get_bdd_symbolic_reachability()
print("Loops:", bdd["loops_detected"])
for q in bdd["bdd_queries"]:
    print(f"  {q['id']}: count={q['matched_count']} | {q['verdict']}")

print("\n=== 4. TOPOLOGY & N-1 FIBER CUT ===")
n1 = v.get_topology_and_n1(cut_primary_link=True)
print("N-1 HTTPS:", n1["https_trace"]["disposition"], n1["https_trace"]["hops"])
print("N-1 MySQL:", n1["mysql_trace"]["disposition"], n1["mysql_trace"]["hops"])
print("N-1 Alert:", n1["n1_report"]["security_drift_alert"])

print("\n=== 6. ACL SHADOWING (MAPPED TO HUAWEI LINES!) ===")
sh = v.get_acl_shadowing_with_provenance()
for f in sh["findings"]:
    print("  SHADOWED:", f["device"], f["shadow_acl"], "->", f["huawei_provenance"], "BLOCKED BY:", f["blocking_huawei_rules"])

print("\n=== 5. DIFFERENTIAL ANALYSIS (ACTIONS A, B, C, D) ===")
for aid in [
    "action_a_precision_permit",
    "action_b_overpermissive_delete",
    "action_c_prune_shadowed",
    "action_d_disable_ospf_primary",
]:
    res = v.evaluate_action_differential(aid)
    print(
        f"  {aid}: {res['verdict']['badge']} | gained={len(res['gained_flows'])} lost={len(res['lost_flows'])}"
        f" | dba_ok={res['dba_ok']} emp_blocked={res['emp_db_blocked']}"
    )

print("\n=== 7. MULTI-VENDOR (4 HUAWEI + 1 NATIVE CISCO) ===")
mv = v.get_multivendor_proof()
print("Cisco->Huawei HTTPS:", mv["trace_cisco_to_huawei_https"]["disposition"], mv["trace_cisco_to_huawei_https"]["hops"])
print("Cisco->Huawei SMB  :", mv["trace_cisco_to_huawei_smb"]["disposition"], mv["trace_cisco_to_huawei_smb"]["hops"])
