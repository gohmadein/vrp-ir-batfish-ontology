from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from vrp_ir import parse_text


HUAWEI_TBOX_AXIOMS: list[dict[str, Any]] = [
    {
        "id": "AXIOM-PREF-01",
        "name": "HuaweiVRPRoutingPreferenceOrder",
        "category": "ControlPlane",
        "huawei_semantics": "Direct(0) < OSPF(10) < IS-IS(15) < Static(60) < OSPF-ASE(150) < EBGP/IBGP(255)",
        "cisco_default_conflict": "朴素直译为 Cisco IOS 时默认 Static(1) < EBGP(20) < OSPF(110) < IBGP(200) —— EBGP 会错误压倒 OSPF，导致流量走错备链并绕过主链防火墙！",
        "projection_rule": "本体选择支持可编程 AD 的 Cisco NX-OS 影子目标，显式注入 `router ospf -> distance 10`、`router bgp -> distance 250 250 250`（IOS/NX-OS 中 255 表示不可达，250 严格保序 10 < 60 < 250）与静态路由 `60`。",
    },
    {
        "id": "AXIOM-ACL-01",
        "name": "HuaweiVRPTrafficFilterDefaultPermit",
        "category": "DataPlane",
        "huawei_semantics": "华为 VRP 路由器/交换机 `traffic-filter` ACL 末尾隐式 PERMIT（未命中规则的流量默认放行，例如 SSH tcp/22）。",
        "cisco_default_conflict": "朴素直译成 Cisco ACL 时末尾强制隐含 `deny ip any any`，会把原本正常的 SSH(22) 等运维流量误判为拦截。",
        "projection_rule": "本体对 VRP 路由器 ACL 末尾显式补齐 `permit ip any any` 并记录公理溯源标签。",
    },
    {
        "id": "AXIOM-USG-01",
        "name": "HuaweiUSGSecurityPolicyDefaultDeny",
        "category": "FirewallZone",
        "huawei_semantics": "华为 USG 防火墙 `security-policy` 基于安全域对（`trust -> dmz`）+ address-set/service-set 匹配，且默认末尾为 `default action deny`。",
        "cisco_default_conflict": "与 VRP 路由器 `traffic-filter` 默认放行完全相反；朴素语法翻译会丢失安全域对象展开与默认拒绝语义，漏报高危端口(SMB 445)放通。",
        "projection_rule": "本体在 ABox 中解引用 address-set 与 service-set，编译至目的安全域出向接口并显式附加 `deny ip any any`。",
    },
    {
        "id": "AXIOM-VRF-01",
        "name": "HuaweiVPNInstanceIsolation",
        "category": "VirtualRouting",
        "huawei_semantics": "绑定 `ip binding vpn-instance <vrf>` 的接口位于独立 VPN 实例路由表，与全局 default 路由表零泄露隔离。",
        "cisco_default_conflict": "忽略 VRF 绑定会导致带外管理网段 (192.168.99.0/24) 被扁平化进全局表。",
        "projection_rule": "本体编译生成 `vrf context <name>` + `vrf member <name>`，在 Batfish 中保持严格 RIB 隔离。",
    },
]


def _val(obj: Any, default: Any = None) -> Any:
    if isinstance(obj, dict) and "value" in obj:
        return obj["value"]
    return obj if obj is not None else default


def _line(obj: Any) -> int | None:
    if isinstance(obj, dict):
        src = obj.get("source")
        if isinstance(src, dict):
            return src.get("line")
    return None


def _prefix_to_mask(prefix_len: int) -> str:
    return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix_len}").netmask)


def _prefix_to_wildcard(prefix_len: int) -> str:
    return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix_len}").hostmask)


def _ip_wc_to_cidr(ip_s: str, wc_s: str) -> str:
    if wc_s in ("0.0.0.0", "0"):
        return f"{ip_s}/32"
    wc_int = int(ipaddress.IPv4Address(wc_s))
    mask_int = (~wc_int) & 0xFFFFFFFF
    net = ipaddress.IPv4Network((int(ipaddress.IPv4Address(ip_s)) & mask_int, bin(mask_int).count("1")))
    return str(net)


def parse_huawei_extensions(raw_text: str, filename: str) -> dict[str, Any]:
    """Parse Huawei VRP OSPF, BGP, traffic-filter, ospf cost, and interface VRF with exact line numbers."""
    lines = raw_text.splitlines()
    ospf_processes: list[dict[str, Any]] = []
    bgp_processes: list[dict[str, Any]] = []
    iface_extras: dict[str, dict[str, Any]] = {}

    section: str | None = None
    cur_iface: str | None = None
    cur_ospf: dict[str, Any] | None = None
    cur_ospf_area: str | None = None
    cur_bgp: dict[str, Any] | None = None

    for lineno, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s == "#" or s == "return":
            if s == "#":
                section = None
                cur_iface = None
                cur_ospf = None
                cur_ospf_area = None
                cur_bgp = None
            continue

        m_if = re.match(r"^interface\s+(\S+)", s)
        if m_if:
            section = "interface"
            cur_iface = m_if.group(1)
            iface_extras.setdefault(cur_iface, {"ospf_cost": None, "traffic_filters": [], "vrf": None})
            continue

        m_ospf = re.match(r"^ospf\s+(\d+)(?:\s+router-id\s+(\S+))?", s)
        if m_ospf:
            section = "ospf"
            cur_ospf = {
                "process_id": int(m_ospf.group(1)),
                "router_id": m_ospf.group(2),
                "areas": {},
                "line": lineno,
                "file": filename,
            }
            ospf_processes.append(cur_ospf)
            cur_ospf_area = None
            continue

        m_bgp = re.match(r"^bgp\s+(\d+)", s)
        if m_bgp:
            section = "bgp"
            cur_bgp = {
                "asn": int(m_bgp.group(1)),
                "router_id": None,
                "peers": [],
                "networks": [],
                "line": lineno,
                "file": filename,
            }
            bgp_processes.append(cur_bgp)
            continue

        if section == "interface" and cur_iface:
            m_cost = re.match(r"^ospf\s+cost\s+(\d+)", s)
            if m_cost:
                iface_extras[cur_iface]["ospf_cost"] = {"value": int(m_cost.group(1)), "line": lineno}
            m_tf = re.match(r"^traffic-filter\s+(inbound|outbound)\s+acl\s+(\S+)", s)
            if m_tf:
                iface_extras[cur_iface]["traffic_filters"].append({
                    "direction": m_tf.group(1),
                    "acl": m_tf.group(2),
                    "line": lineno,
                })
            m_vrf = re.match(r"^ip\s+binding\s+vpn-instance\s+(\S+)", s)
            if m_vrf:
                iface_extras[cur_iface]["vrf"] = {"value": m_vrf.group(1), "line": lineno}

        elif section == "ospf" and cur_ospf:
            m_area = re.match(r"^area\s+(\S+)", s)
            if m_area:
                cur_ospf_area = m_area.group(1)
                cur_ospf["areas"].setdefault(cur_ospf_area, [])
                continue
            m_net = re.match(r"^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", s)
            if m_net and cur_ospf_area is not None:
                cur_ospf["areas"][cur_ospf_area].append({
                    "network": m_net.group(1),
                    "wildcard": m_net.group(2),
                    "line": lineno,
                })

        elif section == "bgp" and cur_bgp:
            m_rid = re.match(r"^router-id\s+(\d+\.\d+\.\d+\.\d+)", s)
            if m_rid:
                cur_bgp["router_id"] = m_rid.group(1)
            m_peer = re.match(r"^peer\s+(\d+\.\d+\.\d+\.\d+)\s+as-number\s+(\d+)", s)
            if m_peer:
                cur_bgp["peers"].append({
                    "ip": m_peer.group(1),
                    "remote_as": int(m_peer.group(2)),
                    "line": lineno,
                })
            m_bnet = re.match(r"^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+|\d+)", s)
            if m_bnet:
                mask = m_bnet.group(2)
                if mask.isdigit():
                    plen = int(mask)
                    mask = _prefix_to_mask(plen)
                else:
                    plen = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
                cur_bgp["networks"].append({
                    "network": m_bnet.group(1),
                    "mask": mask,
                    "prefix_len": plen,
                    "line": lineno,
                })

    return {
        "ospf_processes": ospf_processes,
        "bgp_processes": bgp_processes,
        "iface_extras": iface_extras,
    }


def _vrp_acl_rule_to_ios(action: str, body: str) -> str:
    """Convert Huawei VRP extended ACL rule body to Cisco IOS extended ACL entry."""
    tokens = body.split()
    proto = tokens[0] if tokens else "ip"
    src = "any"
    dst = "any"
    dport = ""

    i = 1
    while i < len(tokens):
        t = tokens[i]
        if t == "source" and i + 2 < len(tokens):
            ip_s, wc_s = tokens[i + 1], tokens[i + 2]
            src = f"host {ip_s}" if wc_s in ("0.0.0.0", "0") else f"{ip_s} {wc_s}"
            i += 3
        elif t == "destination" and i + 2 < len(tokens):
            ip_d, wc_d = tokens[i + 1], tokens[i + 2]
            dst = f"host {ip_d}" if wc_d in ("0.0.0.0", "0") else f"{ip_d} {wc_d}"
            i += 3
        elif t == "destination-port" and i + 2 < len(tokens):
            op, port = tokens[i + 1], tokens[i + 2]
            dport = f"{op} {port}"
            i += 3
        else:
            i += 1

    parts = [action, proto, src, dst]
    if dport:
        parts.append(dport)
    return " ".join(parts)


def _vrp_acl_rule_to_nxos(action: str, body: str) -> str:
    """Convert Huawei VRP extended ACL rule body to Cisco NX-OS ACL entry."""
    tokens = body.split()
    proto = tokens[0] if tokens else "ip"
    src = "any"
    dst = "any"
    dport = ""

    i = 1
    while i < len(tokens):
        t = tokens[i]
        if t == "source" and i + 2 < len(tokens):
            ip_s, wc_s = tokens[i + 1], tokens[i + 2]
            src = f"host {ip_s}" if wc_s in ("0.0.0.0", "0") else _ip_wc_to_cidr(ip_s, wc_s)
            i += 3
        elif t == "destination" and i + 2 < len(tokens):
            ip_d, wc_d = tokens[i + 1], tokens[i + 2]
            dst = f"host {ip_d}" if wc_d in ("0.0.0.0", "0") else _ip_wc_to_cidr(ip_d, wc_d)
            i += 3
        elif t == "destination-port" and i + 2 < len(tokens):
            op, port = tokens[i + 1], tokens[i + 2]
            dport = f"{op} {port}"
            i += 3
        else:
            i += 1

    parts = [action, proto, src, dst]
    if dport:
        parts.append(dport)
    return " ".join(parts)


def _huawei_iface_to_nxos(iname: str) -> str:
    """Map Huawei interface names to clean Cisco NX-OS interface names."""
    if iname.startswith("LoopBack"):
        return "loopback" + iname[8:]
    m = re.match(r"^GigabitEthernet(\d+)/(\d+)/(\d+)$", iname)
    if m:
        # GE0/0/0 -> Ethernet1/1, GE0/0/1 -> Ethernet1/2, GE0/0/2 -> Ethernet1/3, ...
        return f"Ethernet1/{int(m.group(3)) + 1}"
    return iname


def _ip_matches_ospf_network(ip_str: str, net_str: str, wc_str: str) -> bool:
    ip_int = int(ipaddress.IPv4Address(ip_str))
    net_int = int(ipaddress.IPv4Address(net_str))
    wc_int = int(ipaddress.IPv4Address(wc_str))
    mask_int = (~wc_int) & 0xFFFFFFFF
    return (ip_int & mask_int) == (net_int & mask_int)


@dataclass
class CompiledShadowBundle:
    mode: str  # "ontology" | "naive"
    configs: dict[str, str]
    line_map: dict[str, list[dict[str, Any]]]  # key: f"{device}:{acl_name}" -> ordered ACE provenance
    iface_map: dict[str, dict[str, str]]  # dev -> {huawei_if: shadow_if}
    axioms_applied: list[str]
    ontology_graph: dict[str, Any]
    parsed_devices: dict[str, dict[str, Any]]


class HuaweiOntologyEngine:
    """Lifts Huawei VRP configs into a Dynamic Ontology and compiles shadow snapshots for Batfish."""

    def __init__(self, huawei_configs: dict[str, str], extra_native_configs: dict[str, str] | None = None):
        self.huawei_configs = dict(huawei_configs)
        self.extra_native_configs = dict(extra_native_configs or {})
        self.parsed_devices: dict[str, dict[str, Any]] = {}
        for dev, raw in self.huawei_configs.items():
            filename = f"{dev}.cfg"
            vrp_dict = parse_text(raw, filename=filename).to_dict()
            ext = parse_huawei_extensions(raw, filename=filename)
            self.parsed_devices[dev] = {
                "device": dev,
                "filename": filename,
                "raw": raw,
                "vrp_ir": vrp_dict,
                "ext": ext,
                "is_usg": bool(vrp_dict.get("security_rules") or vrp_dict.get("firewall_zones")),
            }

    def build_ontology_graph(self) -> dict[str, Any]:
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        seen: set[str] = set()

        def add_node(nid: str, ntype: str, label: str, **props: Any) -> None:
            if nid not in seen:
                seen.add(nid)
                nodes.append({"id": nid, "type": ntype, "label": label, "props": props})

        def add_edge(src: str, rel: str, dst: str, **props: Any) -> None:
            edges.append({"source": src, "relation": rel, "target": dst, "props": props})

        for dev, info in self.parsed_devices.items():
            ir = info["vrp_ir"]
            ext = info["ext"]
            dev_id = f"dev:{dev}"
            add_node(
                dev_id,
                "Firewall" if info["is_usg"] else "Router",
                dev,
                vendor="Huawei VRP",
                is_usg=info["is_usg"],
                vrp_ir_lines=ir.get("analyzed_line_count", 0),
                ospf_count=len(ext["ospf_processes"]),
                bgp_count=len(ext["bgp_processes"]),
            )

            for vrf in ir.get("vrfs") or []:
                vname = _val(vrf.get("name"))
                vid = f"vrf:{dev}:{vname}"
                add_node(vid, "VRF", f"{dev}/{vname}", rd=_val(vrf.get("route_distinguisher")), line=_line(vrf))
                add_edge(dev_id, "HAS_VRF", vid)

            for iface in ir.get("interfaces") or []:
                iname = _val(iface.get("name"))
                ifid = f"if:{dev}:{iname}"
                ipv4_list = iface.get("ipv4") or []
                ip_str = None
                subnet_str = None
                if ipv4_list:
                    ip_addr = _val(ipv4_list[0].get("address"))
                    plen = _val(ipv4_list[0].get("prefix_length"))
                    if ip_addr and plen is not None:
                        ip_str = f"{ip_addr}/{plen}"
                        if int(plen) < 32:
                            subnet_str = str(ipaddress.IPv4Interface(ip_str).network)
                ex = ext["iface_extras"].get(iname, {})
                vrf_name = ex["vrf"]["value"] if ex.get("vrf") else None
                add_node(
                    ifid,
                    "Interface",
                    f"{dev}:{iname}",
                    ip=ip_str,
                    description=_val(iface.get("description")),
                    ospf_cost=ex["ospf_cost"]["value"] if ex.get("ospf_cost") else None,
                    vrf=vrf_name or "default",
                    line=_line(iface),
                )
                add_edge(dev_id, "HAS_INTERFACE", ifid)
                if vrf_name:
                    add_edge(ifid, "BOUND_TO_VRF", f"vrf:{dev}:{vrf_name}")
                if subnet_str:
                    sid = f"subnet:{subnet_str}"
                    add_node(sid, "Subnet", subnet_str)
                    add_edge(ifid, "CONNECTED_TO", sid)
                for tf in ex.get("traffic_filters") or []:
                    add_edge(ifid, f"APPLIES_ACL_{tf['direction'].upper()}", f"acl:{dev}:{tf['acl']}", line=tf["line"])

            for acl in ir.get("acls") or []:
                aid = _val(acl.get("identifier"))
                acl_node = f"acl:{dev}:{aid}"
                add_node(acl_node, "ACL", f"{dev}:ACL-{aid}", default_action="permit (VRP traffic-filter)", line=_line(acl))
                add_edge(dev_id, "DEFINES_ACL", acl_node)
                for r in acl.get("rules") or []:
                    seq = _val(r.get("seq"))
                    rid = f"aclrule:{dev}:{aid}:{seq}"
                    add_node(
                        rid,
                        "ACLRule",
                        f"rule {seq} ({_val(r.get('action'))})",
                        action=_val(r.get("action")),
                        body=_val(r.get("body")),
                        line=_line(r),
                    )
                    add_edge(acl_node, "CONTAINS_RULE", rid)

            for z in ir.get("firewall_zones") or []:
                zname = _val(z.get("name"))
                zid = f"zone:{dev}:{zname}"
                add_node(zid, "FirewallZone", f"{dev}:zone/{zname}", line=_line(z))
                add_edge(dev_id, "HAS_ZONE", zid)
                for zif in z.get("interfaces") or []:
                    add_edge(f"if:{dev}:{_val(zif)}", "IN_ZONE", zid)

            for sr in ir.get("security_rules") or []:
                rname = _val(sr.get("name"))
                srid = f"secrule:{dev}:{rname}"
                add_node(srid, "SecurityRule", f"{dev}:{rname}", action=_val(sr.get("action")), line=_line(sr))
                add_edge(dev_id, "ENFORCES_POLICY", srid)

            for op in ext["ospf_processes"]:
                oid = f"ospf:{dev}:{op['process_id']}"
                add_node(oid, "OSPFProcess", f"{dev}:OSPF-{op['process_id']}", router_id=op["router_id"], huawei_preference=10)
                add_edge(dev_id, "RUNS_OSPF", oid)
            for bp in ext["bgp_processes"]:
                bid = f"bgp:{dev}:{bp['asn']}"
                add_node(bid, "BGPProcess", f"{dev}:AS{bp['asn']}", router_id=bp["router_id"], huawei_preference=255)
                add_edge(dev_id, "RUNS_BGP", bid)

        for ndev in self.extra_native_configs:
            add_node(f"dev:{ndev}", "CiscoRouter", ndev, vendor="Cisco IOS (Native)")

        type_counts: dict[str, int] = {}
        for n in nodes:
            type_counts[n["type"]] = type_counts.get(n["type"], 0) + 1

        return {
            "nodes": nodes,
            "edges": edges,
            "stats": {
                "total_nodes": len(nodes),
                "total_edges": len(edges),
                "by_type": type_counts,
                "axioms_count": len(HUAWEI_TBOX_AXIOMS),
            },
            "axioms": HUAWEI_TBOX_AXIOMS,
        }

    def compile_to_shadow_cisco(self, mode: str = "ontology") -> CompiledShadowBundle:
        """Compile Huawei Ontology into Batfish-compatible Cisco shadow configs.

        mode='ontology': Semantics-Preserving Cisco NX-OS target with explicit Huawei
                         TBox axioms (OSPF AD=10 < Static AD=60 < BGP AD=250, VRP
                         traffic-filter implicit permit, USG security-policy zone
                         compilation + default deny, VRF isolation).
        mode='naive':    Literal Cisco IOS syntax translation without Huawei semantic
                         axioms (used for live A/B proof showing routing & ACL bugs).
        """
        assert mode in ("ontology", "naive")
        if mode == "ontology":
            return self._compile_ontology_nxos()
        return self._compile_naive_ios()

    def _compile_ontology_nxos(self) -> CompiledShadowBundle:
        configs: dict[str, str] = {}
        line_map: dict[str, list[dict[str, Any]]] = {}
        iface_map: dict[str, dict[str, str]] = {}

        for dev, info in self.parsed_devices.items():
            ir = info["vrp_ir"]
            ext = info["ext"]
            iface_map[dev] = {}
            out: list[str] = [
                "!RANCID-CONTENT-TYPE: cisco-nx",
                f"! Semantics-Preserving Shadow Cisco NX-OS compiled from Huawei VRP ({dev}.cfg)",
                f"hostname {dev}",
            ]
            if ext["ospf_processes"]:
                out.append("feature ospf")
            if ext["bgp_processes"]:
                out.append("feature bgp")
            out.append("!")

            # 1. VRFs (AXIOM-VRF-01)
            for vrf in ir.get("vrfs") or []:
                vname = _val(vrf.get("name"))
                rd = _val(vrf.get("route_distinguisher"))
                out.append(f"vrf context {vname}")
                if rd:
                    out.append(f"  rd {rd}")
                out.append("!")

            # Dereference USG zones, address-sets, service-sets (AXIOM-USG-01)
            zone_to_ifaces: dict[str, list[str]] = {}
            for z in ir.get("firewall_zones") or []:
                zone_to_ifaces[_val(z.get("name"))] = [_val(x) for x in (z.get("interfaces") or [])]

            addr_sets: dict[str, list[tuple[str, int]]] = {}
            for aset in ir.get("address_sets") or []:
                members = []
                for m in aset.get("members") or []:
                    ip_a = _val(m.get("address"))
                    plen = _val(m.get("prefix_length"))
                    if ip_a and plen is not None:
                        members.append((ip_a, int(plen)))
                addr_sets[_val(aset.get("name"))] = members

            svc_sets: dict[str, list[tuple[str, int]]] = {}
            for sset in ir.get("service_sets") or []:
                items = []
                for it in sset.get("items") or []:
                    expr = str(_val(it.get("expression"), ""))
                    m_s = re.search(r"protocol\s+(\w+)\s+destination-port\s+(\d+)", expr)
                    if m_s:
                        items.append((m_s.group(1), int(m_s.group(2))))
                svc_sets[_val(sset.get("name"))] = items

            usg_iface_out_acl: dict[str, str] = {}
            sec_rules = ir.get("security_rules") or []
            if sec_rules:
                dest_zones: set[str] = set()
                for sr in sec_rules:
                    for dz in sr.get("destination_zones") or []:
                        dest_zones.add(_val(dz))
                for dz in sorted(dest_zones):
                    acl_name = f"USG_POLICY_TO_{dz.upper()}"
                    ace_prov: list[dict[str, Any]] = []
                    out.append(f"ip access-list {acl_name}")
                    seq_num = 10
                    for sr in sec_rules:
                        dzs = [_val(x) for x in (sr.get("destination_zones") or [])]
                        if dz not in dzs:
                            continue
                        act = _val(sr.get("action"), "deny")
                        rname = _val(sr.get("name"), "unnamed")
                        rline = _line(sr)
                        src_cidrs: list[tuple[str, int]] = []
                        for sa in sr.get("source_addresses") or []:
                            m_as = re.match(r"address-set\s+(\S+)", str(_val(sa, "")))
                            if m_as and m_as.group(1) in addr_sets:
                                src_cidrs.extend(addr_sets[m_as.group(1)])
                        dst_cidrs: list[tuple[str, int]] = []
                        for da in sr.get("destination_addresses") or []:
                            m_as = re.match(r"address-set\s+(\S+)", str(_val(da, "")))
                            if m_as and m_as.group(1) in addr_sets:
                                dst_cidrs.extend(addr_sets[m_as.group(1)])
                        svcs: list[tuple[str, int]] = []
                        for sv_item in sr.get("services") or []:
                            sv_name = _val(sv_item)
                            if sv_name in svc_sets:
                                svcs.extend(svc_sets[sv_name])

                        for sip, splen in src_cidrs:
                            s_tok = f"host {sip}" if splen == 32 else f"{sip}/{splen}"
                            for dip, dplen in dst_cidrs:
                                d_tok = f"host {dip}" if dplen == 32 else f"{dip}/{dplen}"
                                for proto, dport in svcs:
                                    ace = f"{seq_num} {act} {proto} {s_tok} {d_tok} eq {dport}"
                                    out.append(f"  {ace}")
                                    ace_prov.append({
                                        "shadow_ace": ace,
                                        "huawei_file": f"{dev}.cfg",
                                        "huawei_line": rline,
                                        "huawei_rule": f"security-policy rule {rname}",
                                        "synthetic": False,
                                    })
                                    seq_num += 10
                    def_act = _val(ir.get("security_default_action"), "deny")
                    tail_ace = f"{seq_num} {def_act} ip any any"
                    out.append(f"  {tail_ace}")
                    ace_prov.append({
                        "shadow_ace": tail_ace,
                        "huawei_file": f"{dev}.cfg",
                        "huawei_line": _line(ir.get("security_default_action")),
                        "huawei_rule": f"default action {def_act} [AXIOM-USG-01]",
                        "synthetic": True,
                    })
                    out.append("!")
                    line_map[f"{dev}:{acl_name}"] = ace_prov
                    for target_if in zone_to_ifaces.get(dz, []):
                        usg_iface_out_acl[target_if] = acl_name

            # 2. VRP ACLs (AXIOM-ACL-01: explicit permit ip any any tail)
            for acl in ir.get("acls") or []:
                aid = _val(acl.get("identifier"))
                acl_name = f"ACL_{aid}"
                ace_prov = []
                out.append(f"ip access-list {acl_name}")
                max_seq = 0
                for r in sorted(acl.get("rules") or [], key=lambda x: int(_val(x.get("seq"), 0))):
                    seq = int(_val(r.get("seq"), 0))
                    max_seq = max(max_seq, seq)
                    act = _val(r.get("action"))
                    body = _val(r.get("body"), "")
                    nx_body = _vrp_acl_rule_to_nxos(act, body)
                    ace = f"{seq} {nx_body}"
                    out.append(f"  {ace}")
                    ace_prov.append({
                        "shadow_ace": ace,
                        "huawei_file": f"{dev}.cfg",
                        "huawei_line": _line(r),
                        "huawei_rule": f"acl {aid} rule {seq}",
                        "huawei_seq": seq,
                        "huawei_cmd": f"rule {seq} {act} {body}",
                        "synthetic": False,
                    })
                tail_seq = max_seq + 100
                tail_ace = f"{tail_seq} permit ip any any"
                out.append(f"  {tail_ace}")
                ace_prov.append({
                    "shadow_ace": tail_ace,
                    "huawei_file": f"{dev}.cfg",
                    "huawei_line": _line(acl),
                    "huawei_rule": "[AXIOM-ACL-01] Huawei VRP traffic-filter implicit permit",
                    "synthetic": True,
                })
                out.append("!")
                line_map[f"{dev}:{acl_name}"] = ace_prov

            # 3. Interfaces (with OSPF interface-level attachment + VRF + ACLs)
            for iface in ir.get("interfaces") or []:
                iname = _val(iface.get("name"))
                ex = ext["iface_extras"].get(iname, {})
                nx_iname = _huawei_iface_to_nxos(iname)
                iface_map[dev][iname] = nx_iname
                out.append(f"interface {nx_iname}")
                if not nx_iname.startswith("loopback"):
                    out.append("  no switchport")
                desc = _val(iface.get("description"))
                if desc:
                    out.append(f"  description {desc} [Huawei:{iname}]")
                if ex.get("vrf"):
                    out.append(f"  vrf member {ex['vrf']['value']}")
                ipv4_list = iface.get("ipv4") or []
                ip_addr = None
                plen = None
                if ipv4_list:
                    ip_addr = _val(ipv4_list[0].get("address"))
                    plen = _val(ipv4_list[0].get("prefix_length"))
                    if ip_addr and plen is not None:
                        out.append(f"  ip address {ip_addr}/{plen}")
                # Bind matching OSPF process/area directly on NX-OS interface
                if ip_addr and not ex.get("vrf"):
                    for op in ext["ospf_processes"]:
                        for area_id, nets in op["areas"].items():
                            if any(_ip_matches_ospf_network(ip_addr, n["network"], n["wildcard"]) for n in nets):
                                out.append(f"  ip router ospf {op['process_id']} area {area_id}")
                                break
                if ex.get("ospf_cost"):
                    out.append(f"  ip ospf cost {ex['ospf_cost']['value']}")
                for tf in ex.get("traffic_filters") or []:
                    d_tok = "in" if tf["direction"] == "inbound" else "out"
                    out.append(f"  ip access-group ACL_{tf['acl']} {d_tok}")
                if iname in usg_iface_out_acl:
                    out.append(f"  ip access-group {usg_iface_out_acl[iname]} out")
                out.append("  no shutdown")
                out.append("!")

            # 4. Static routes (AXIOM-PREF-01: Huawei static pref=60)
            for sr in ir.get("static_routes") or []:
                pfx = _val(sr.get("prefix"))
                nh = _val(sr.get("next_hop"))
                if pfx and nh:
                    out.append(f"ip route {pfx} {nh} 60")

            # 5. OSPF (AXIOM-PREF-01: Huawei OSPF pref=10)
            for op in ext["ospf_processes"]:
                out.append(f"router ospf {op['process_id']}")
                if op.get("router_id"):
                    out.append(f"  router-id {op['router_id']}")
                out.append("  distance 10")
                out.append("!")

            # 6. BGP (AXIOM-PREF-01: Huawei BGP pref=255 -> order-preserving 250 > OSPF 10)
            for bp in ext["bgp_processes"]:
                out.append(f"router bgp {bp['asn']}")
                if bp.get("router_id"):
                    out.append(f"  router-id {bp['router_id']}")
                out.append("  address-family ipv4 unicast")
                out.append("    distance 250 250 250")
                for n in bp["networks"]:
                    out.append(f"    network {n['network']}/{n['prefix_len']}")
                for p in bp["peers"]:
                    out.append(f"  neighbor {p['ip']}")
                    out.append(f"    remote-as {p['remote_as']}")
                    out.append("    address-family ipv4 unicast")
                out.append("!")

            configs[f"{dev}.cfg"] = "\n".join(out) + "\n"

        for ndev, nraw in self.extra_native_configs.items():
            configs[f"{ndev}.cfg"] = nraw

        return CompiledShadowBundle(
            mode="ontology",
            configs=configs,
            line_map=line_map,
            iface_map=iface_map,
            axioms_applied=[a["id"] for a in HUAWEI_TBOX_AXIOMS],
            ontology_graph=self.build_ontology_graph(),
            parsed_devices=self.parsed_devices,
        )

    def _compile_naive_ios(self) -> CompiledShadowBundle:
        """Literal syntax translation to Cisco IOS WITHOUT Huawei semantic axioms (for A/B proof)."""
        configs: dict[str, str] = {}
        line_map: dict[str, list[dict[str, Any]]] = {}
        iface_map: dict[str, dict[str, str]] = {}

        for dev, info in self.parsed_devices.items():
            ir = info["vrp_ir"]
            ext = info["ext"]
            iface_map[dev] = {}
            out: list[str] = [
                "!",
                f"! NAIVE Cisco IOS syntax translation of Huawei VRP ({dev}.cfg) [NO ONTOLOGY AXIOMS]",
                "version 15.2",
                f"hostname {dev}",
                "!",
            ]

            for acl in ir.get("acls") or []:
                aid = _val(acl.get("identifier"))
                acl_name = f"ACL_{aid}"
                out.append(f"ip access-list extended {acl_name}")
                for r in sorted(acl.get("rules") or [], key=lambda x: int(_val(x.get("seq"), 0))):
                    out.append(f" {_vrp_acl_rule_to_ios(_val(r.get('action')), _val(r.get('body'), ''))}")
                # NO explicit permit ip any any! (Triggers Cisco IOS implicit deny bug!)
                out.append("!")

            for iface in ir.get("interfaces") or []:
                iname = _val(iface.get("name"))
                ex = ext["iface_extras"].get(iname, {})
                ios_iname = "Loopback" + iname[8:] if iname.startswith("LoopBack") else iname
                iface_map[dev][iname] = ios_iname
                out.append(f"interface {ios_iname}")
                ipv4_list = iface.get("ipv4") or []
                if ipv4_list:
                    ip_addr = _val(ipv4_list[0].get("address"))
                    plen = _val(ipv4_list[0].get("prefix_length"))
                    if ip_addr and plen is not None:
                        out.append(f" ip address {ip_addr} {_prefix_to_mask(int(plen))}")
                for tf in ex.get("traffic_filters") or []:
                    d_tok = "in" if tf["direction"] == "inbound" else "out"
                    out.append(f" ip access-group ACL_{tf['acl']} {d_tok}")
                out.append(" no shutdown")
                out.append("!")

            for op in ext["ospf_processes"]:
                out.append(f"router ospf {op['process_id']}")
                if op.get("router_id"):
                    out.append(f" router-id {op['router_id']}")
                for area_id, nets in op["areas"].items():
                    for n in nets:
                        out.append(f" network {n['network']} {n['wildcard']} area {area_id}")
                out.append("!")

            for bp in ext["bgp_processes"]:
                out.append(f"router bgp {bp['asn']}")
                if bp.get("router_id"):
                    out.append(f" bgp router-id {bp['router_id']}")
                for p in bp["peers"]:
                    out.append(f" neighbor {p['ip']} remote-as {p['remote_as']}")
                for n in bp["networks"]:
                    out.append(f" network {n['network']} mask {n['mask']}")
                out.append("!")

            out.append("end")
            configs[f"{dev}.cfg"] = "\n".join(out) + "\n"

        return CompiledShadowBundle(
            mode="naive",
            configs=configs,
            line_map=line_map,
            iface_map=iface_map,
            axioms_applied=[],
            ontology_graph=self.build_ontology_graph(),
            parsed_devices=self.parsed_devices,
        )
