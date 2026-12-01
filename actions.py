from __future__ import annotations

import re
from typing import Any


ACTION_CATALOG: list[dict[str, Any]] = [
    {
        "id": "action_a_precision_permit",
        "title": "Action A（推荐）：精准放行 DBA 10.10.0.10 → DB 10.20.0.20:3306",
        "short_name": "Action A: 精准放行 DBA",
        "target_device": "HW-CORE-2",
        "category": "Minimal-Privilege Repair",
        "intent": "仅恢复 DBA 主机 (10.10.0.10) 访问数据库 MySQL (10.20.0.20:3306)，同时确保办公网其他 253 台主机仍被阻断。",
        "preconditions": [
            "目标设备 HW-CORE-2 存在 acl number 3000 且绑定至 GE0/0/0 inbound",
            "rule 10 正在阻断 10.10.0.0/24 → 10.20.0.20:3306",
            "新插入规则序号 seq=8 严格小于 seq=10，且不与现有规则号冲突",
        ],
        "huawei_cli": [
            "system-view",
            "acl number 3000",
            " rule 8 permit tcp source 10.10.0.10 0.0.0.0 destination 10.20.0.20 0.0.0.0 destination-port eq 3306",
            "quit",
            "return",
        ],
    },
    {
        "id": "action_b_overpermissive_delete",
        "title": "Action B（危险反例）：直接删除 rule 10（全网暴露 MySQL 3306）",
        "short_name": "Action B: 粗暴删规则",
        "target_device": "HW-CORE-2",
        "category": "Over-Permissive Trap",
        "intent": "简单粗暴删除阻断规则 rule 10 —— 看 Batfish 差分分析如何瞬间捕获安全爆炸半径失控！",
        "preconditions": [
            "目标设备 HW-CORE-2 存在 acl number 3000 中的 rule 10",
            "注意：由于下游还存在被遮蔽的 rule 15（deny 10.10.0.10），删掉 rule 10 后不仅暴露其余 253 台主机，DBA 自己反倒被原本的死规则 rule 15 拦住了！",
        ],
        "huawei_cli": [
            "system-view",
            "acl number 3000",
            " undo rule 10",
            "quit",
            "return",
        ],
    },
    {
        "id": "action_c_prune_shadowed",
        "title": "Action C（安全治理）：清理 BDD 检出的遮蔽死规则 (rule 15 & rule 20)",
        "short_name": "Action C: 清理死规则",
        "target_device": "HW-CORE-2",
        "category": "Zero-Impact Hygiene",
        "intent": "根据 Batfish BDD filterLineReachability 结果删除永远无法命中的死规则 rule 15 与 rule 20，并用差分分析数学证明对全网流量 0 影响。",
        "preconditions": [
            "Batfish BDD filterLineReachability 证明 rule 15 被 rule 10 完全遮蔽",
            "Batfish BDD filterLineReachability 证明 rule 20 被 rule 5 完全遮蔽",
        ],
        "huawei_cli": [
            "system-view",
            "acl number 3000",
            " undo rule 15",
            " undo rule 20",
            "quit",
            "return",
        ],
    },
    {
        "id": "action_d_disable_ospf_primary",
        "title": "Action D（路径切换）：主链 OSPF 维护/退服，触发 EBGP 备链收敛",
        "short_name": "Action D: 主链切备链",
        "target_device": "HW-CORE-1",
        "category": "Traffic Engineering / Failover",
        "intent": "模拟将 HW-CORE-1 ↔ HW-CORE-2 主链退出 OSPF 转发（切流到 HW-BORDER EBGP 备链），用差分分析提前暴露备链绕过 HW-CORE-2 ACL 带来的安全策略漂移！",
        "preconditions": [
            "HW-CORE-1 与 HW-BORDER 之间 EBGP AS 65001↔65002 会话健康",
            "备链路径 HW-CORE-1 → HW-BORDER → HW-FW-USG 具备双向路由",
        ],
        "huawei_cli": [
            "system-view",
            "interface GigabitEthernet0/0/1",
            " shutdown",
            "quit",
            "return",
        ],
    },
]


def apply_action(huawei_configs: dict[str, str], action_id: str) -> tuple[dict[str, str], dict[str, Any]]:
    """Apply an ontology Action onto a copy-on-write snapshot of Huawei VRP configs."""
    action = next((a for a in ACTION_CATALOG if a["id"] == action_id), None)
    if action is None:
        raise ValueError(f"Unknown action_id: {action_id}")

    new_configs = dict(huawei_configs)
    if action_id == "action_a_precision_permit":
        cfg = new_configs["HW-CORE-2"]
        new_rule = " rule 8 permit tcp source 10.10.0.10 0.0.0.0 destination 10.20.0.20 0.0.0.0 destination-port eq 3306\n"
        cfg = cfg.replace(" rule 10 deny ", new_rule + " rule 10 deny ", 1)
        new_configs["HW-CORE-2"] = cfg
    elif action_id == "action_b_overpermissive_delete":
        cfg = new_configs["HW-CORE-2"]
        cfg = re.sub(r"^ rule 10 deny .*\n", "", cfg, flags=re.MULTILINE)
        new_configs["HW-CORE-2"] = cfg
    elif action_id == "action_c_prune_shadowed":
        cfg = new_configs["HW-CORE-2"]
        cfg = re.sub(r"^ rule 15 deny .*\n", "", cfg, flags=re.MULTILINE)
        cfg = re.sub(r"^ rule 20 permit .*\n", "", cfg, flags=re.MULTILINE)
        new_configs["HW-CORE-2"] = cfg
    elif action_id == "action_d_disable_ospf_primary":
        cfg = new_configs["HW-CORE-1"]
        # Remove GigabitEthernet0/0/1 from OSPF network statement to cleanly shift traffic via BGP backup
        cfg = re.sub(r"^  network 172\.16\.12\.0 0\.0\.0\.3\n", "", cfg, flags=re.MULTILINE)
        new_configs["HW-CORE-1"] = cfg

    return new_configs, action
