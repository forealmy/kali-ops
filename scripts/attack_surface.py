#!/usr/bin/env python3
"""
Kali-ops M2: 攻击面收敛与优先级排序
读取 M1 资产测绘报告，进行攻击面收敛、风险评分、优先级排序

用法:
  python attack_surface.py                      # 读取最新 M1 报告
  python attack_surface.py --input asset_101_126_156_25_latest.json
  python attack_surface.py --batch               # 扫描 reports/ 下所有 asset_*.json
  python attack_surface.py --demo                # 使用模拟数据演示

公式: 风险分 = CVSS基础分 × 业务权重 × 利用可达性
"""

import argparse
import glob
import json
import os
import sys
from datetime import datetime
from pathlib import Path

# ========== 配置 ==========

SKILL_DIR = Path(__file__).parent.parent.resolve()
CONFIG_DIR = SKILL_DIR / "config"
REPORTS_DIR = SKILL_DIR / "reports"
CONFIG_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)

# 优先级阈值
PRIORITY_THRESHOLDS = [
    (80, "P0"),
    (60, "P1"),
    (40, "P2"),
    (0,  "P3"),
]

# ---- 外部配置加载 ----

def _load_json_config(filename: str, default=None):
    """安全加载 JSON 配置文件，不存在则返回默认值"""
    path = CONFIG_DIR / filename
    if not path.exists():
        return default if default is not None else {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default if default is not None else {}


# 指纹规则库（外部化: config/fingerprints.json）
# 结构: {"fingerprint_rules": [{name, port, path?, keywords, risk_boost, level}, ...]}
FINGERPRINT_CONFIG = _load_json_config("fingerprints.json", {"fingerprint_rules": []})

# 端口业务权重（外部化: config/risk_weights.json）
# 结构: {"port_weights": {"22": 1.0, "80": 0.7, ...}}
_RISK_WEIGHTS_RAW = _load_json_config("risk_weights.json", {})
# JSON 的 key 必须是字符串，转为 int-keyed dict 以便快速查询
PORT_WEIGHTS = {}
for k, v in _RISK_WEIGHTS_RAW.get("port_weights", {}).items():
    if k == "default":
        PORT_WEIGHTS["default"] = float(v)
    else:
        try:
            PORT_WEIGHTS[int(k)] = float(v)
        except (ValueError, TypeError):
            pass
# 保证有 default
if "default" not in PORT_WEIGHTS:
    PORT_WEIGHTS["default"] = 0.3

# ========== 风险评分算法 ==========

def get_reachability_factor(state: str) -> float:
    """利用可达性因子"""
    s = str(state).lower()
    if s == "open":
        return 1.0
    if s in ("filtered",):
        return 0.2
    if s in ("closed",):
        return 0.0
    return 0.5  # unknown/default

def get_base_cvss(port: int, state: str, version: str, banner: str) -> float:
    """
    CVSS 基础分计算（无 CVE 数据时的默认值）
    
    规则:
    - 有已知高危 CVE 匹配 = 9.0
    - 版本过旧（如 SSH < 7.0）= 7.0
    - 一般 = 5.0
    - 低危 banner = 3.0
    """
    if state.lower() != "open":
        return 2.0  # closed/filtered 不参与评分

    v = (version + " " + banner).lower()

    # 已知高危版本特征
    high_risk_patterns = [
        ("openssh 5.", 8.5),
        ("openssh 6.", 8.0),
        ("redis 2.", 8.5),
        ("redis 3.", 8.0),
        ("redis 4.", 7.5),
        ("mysql 5.0", 7.5),
        ("mysql 5.1", 7.5),
        ("mysql 5.5", 7.0),
        ("postgresql 9.", 7.0),
        ("apache 2.2", 7.5),
        ("nginx 1.1", 5.0),
        ("tomcat 6.", 7.0),
        ("weblogic", 8.0),
        ("jboss", 8.0),
        ("struts", 9.0),
    ]

    for pattern, score in high_risk_patterns:
        if pattern in v:
            return score

    # 旧版本 SSH 检测 (SSH < 7.0)
    if "ssh" in v or "openssh" in v:
        import re
        m = re.search(r"openssh[_\s]?(\d+)\.(\d+)", v)
        if m:
            major, minor = int(m.group(1)), int(m.group(2))
            if major < 7:
                return 7.0
            elif major == 7 and minor <= 9:
                return 5.5
            return 5.0

    # 低危 banner（默认/未知/_generic）
    low_risk_patterns = ["_generic", "unknown", "tcpwrapped", "filtered", "wvs"]
    for p in low_risk_patterns:
        if p in v:
            return 3.0

    # 高危端口默认较高
    if port in (22, 3306, 3389, 5432, 6379, 9736, 27017, 1433, 5900):
        return 6.5

    return 5.0

def get_business_weight(port: int) -> float:
    """业务权重因子（端口固定权重）"""
    return PORT_WEIGHTS.get(port, 0.3)

def fingerprint_mismatch(port: int, banner: str, service: str) -> bool:
    """
    指纹一致性检查：banner 与端口标注服务是否匹配
    如果不匹配返回 True（表示有异常/伪装风险）
    """
    if not banner or not service:
        return False

    b = banner.lower()
    s = service.lower()

    # 常见误匹配
    mismatches = [
        ("ssh", "http"), ("ssh", "http-proxy"),
        ("mysql", "http"), ("redis", "http"),
        ("http", "ssh"), ("http", "redis"),
        ("https", "ssh"), ("http-proxy", "ssh"),
    ]
    for wrong_service, fake_service in mismatches:
        if wrong_service in b and fake_service == s:
            return True
    return False


def match_fingerprints(port: int, banner: str) -> list:
    """
    通用指纹匹配：从外部配置文件读取指纹规则，遍历匹配。
    返回匹配到的指纹列表: [{"name": ..., "port": ..., "risk_boost": ...}]
    """
    if not banner:
        return []

    matched = []
    rules = FINGERPRINT_CONFIG.get("fingerprint_rules", [])
    b = banner.lower()

    for rule in rules:
        rule_port = rule.get("port")
        keywords = rule.get("keywords", [])

        # 端口必须匹配
        if rule_port is not None and rule_port != port:
            continue

        # 至少有一个 keyword 匹配
        if keywords and any(kw.lower() in b for kw in keywords):
            matched.append({
                "name": rule.get("name", "unknown"),
                "port": port,
                "risk_boost": rule.get("risk_boost", 0),
            })

    return matched

def calc_risk_score(port: int, state: str, version: str, banner: str, svc_fingerprint: str = "") -> tuple:
    """
    风险分 = min(100, (CVSS基础分 × 业务权重 × 利用可达性) + Σ risk_boost)
    结果映射到 0-100。

    返回 (risk_score: float, fingerprints_matched: list)
    
    指纹匹配：同时匹配 nmap banner（version）和 phase4_fingerprints 的 service_fingerprint，
    两者之一命中即可触发 risk_boost。
    """
    if state.lower() == "closed":
        return 0.0, []

    cvss = get_base_cvss(port, state, version, banner)
    weight = get_business_weight(port)
    reach = get_reachability_factor(state)

    # 通用指纹匹配：nmap banner
    fps_matched = match_fingerprints(port, banner)
    # 额外匹配：phase4_fingerprints 的 service_fingerprint（含应用层指纹，如"泛微OA ecology"）
    if svc_fingerprint:
        fps_from_svc = match_fingerprints(port, svc_fingerprint)
        # 合并去重（按 name 判断）
        existing_names = {fp["name"] for fp in fps_matched}
        for fp in fps_from_svc:
            if fp["name"] not in existing_names:
                fps_matched.append(fp)
                existing_names.add(fp["name"])

    risk_boost = sum(fp["risk_boost"] for fp in fps_matched)

    score = cvss * weight * reach
    # 映射到 0-100（CVSS 最大10，权重最大1，可达性最大1，理论最大10）
    # 乘以10映射到百分制，加上指纹 risk_boost，超100封顶
    final = min(score * 10 + risk_boost, 100.0)
    return round(final, 1), fps_matched

def get_priority(score: float) -> str:
    """根据风险分获取优先级"""
    for threshold, level in PRIORITY_THRESHOLDS:
        if score >= threshold:
            return level
    return "P3"

# ========== 数据加载 ==========

def extract_ips_from_report(filepath: Path):
    """
    读取一个 M1 报告，提取所有 IP:Port 的开放端口信息。
    支持新旧两种 JSON 格式。
    返回结构: { ip: { "ports": [(port, state, service, version, banner, risk), ...], "isp": "", "location": "" } }
    """
    try:
        raw = filepath.read_text(encoding="utf-8")
        # 去掉末尾的 EOF 标记（有些报告末尾是 "}\nEOF"）
        raw = raw.rstrip()
        if raw.endswith("EOF"):
            raw = raw[:-3].rstrip()
        # 处理双转义：JSON 序列化了两次导致引号变成 \"
        if '\\"' in raw:
            raw = raw.replace('\\"', '"')
        # 尝试解析 JSON
        data = json.loads(raw)
    except Exception as e:
        print(f"  [WARN] 读取失败 {filepath.name}: {e}")
        return {}

    assets = {}

    # ---- 新格式: results[].phase2_port_scan.ports ----
    if "results" in data:
        for result in data["results"]:
            ip = result.get("resolved_ip") or result.get("ip") or ""
            if not ip or "." not in str(ip):
                continue

            ports_info = []
            isp = ""
            location = ""

            # Phase1 location
            p1 = result.get("phase1_ip_location", {})
            if isinstance(p1, dict):
                isp = p1.get("isp", "")
                loc_parts = [p1.get(k, "") for k in ("country", "province", "city") if p1.get(k)]
                location = " ".join(loc_parts).strip()

            # Phase2 ports
            p2 = result.get("phase2_port_scan", {})
            if isinstance(p2, dict):
                for p in p2.get("ports", []):
                    port = p.get("port")
                    state = p.get("state", "unknown")
                    service = p.get("service", "")
                    version = p.get("version", "")
                    risk = p.get("risk", "")
                    ports_info.append((port, state, service, version, "", risk, ""))

            # Phase4 fingerprints (for SSH banner etc)
            p4_list = result.get("phase4_fingerprints", [])
            for fp in p4_list:
                fp_port = fp.get("port")
                ssh_banner = fp.get("ssh_banner", "")
                http_fp = fp.get("http_fingerprint", {})
                server = http_fp.get("server", "")
                # 新增：从 phase4_fingerprints 提取 service_fingerprint（含应用指纹）
                svc_fp = fp.get("service_fingerprint", "")
                # update ports_info，把 service_fingerprint 也带上（作为第7个元素）
                for i, item in enumerate(ports_info):
                    if item[0] == fp_port:
                        p_port, p_state, p_svc, p_ver, p_banner, p_risk = item[0], item[1], item[2], item[3], item[4], item[5]
                        svc_fp_existing = item[6] if len(item) > 6 else ""
                        banner_to_use = ssh_banner or server or p_banner
                        # 合并 service_fingerprint（两者都要保留）
                        combined_svc_fp = svc_fp or svc_fp_existing
                        ports_info[i] = (p_port, p_state, p_svc, p_ver, banner_to_use, p_risk, combined_svc_fp)
                        break

            if ip not in assets:
                assets[ip] = {"ports": [], "isp": isp, "location": location}
            assets[ip]["ports"].extend(ports_info)

    # ---- 旧格式: port_summary / phase2_ports ----
    elif "port_summary" in data or "phase2_ports" in data:
        ip = data.get("target") or data.get("ip") or data.get("resolved_ip") or ""
        if not ip or "." not in str(ip):
            return {}

        isp = data.get("ip_info", {}).get("运营商", "")
        location = data.get("ip_info", {}).get("地址", "")
        ports_info = []

        if "port_summary" in data:
            open_ports_list = data["port_summary"].get("open_ports", [])
            for port_str, p in data.get("nmap_result", {}).items():
                try:
                    port = int(port_str)
                except (ValueError, TypeError):
                    continue
                state = "open" if port in open_ports_list else "unknown"
                service = p.get("service", "")
                version = p.get("version", "")
                ports_info.append((port, state, service, version, "", ""))
        elif "phase2_ports" in data:
            for p in data.get("phase2_ports", []):
                port = p.get("port")
                state = p.get("state", "unknown")
                service = p.get("service", "")
                version = p.get("version", "")
                risk = p.get("risk", "")
                ports_info.append((port, state, service, version, "", risk))

        assets[ip] = {"ports": ports_info, "isp": isp, "location": location}

    return assets

def load_all_reports(patterns):
    """加载所有匹配的 M1 报告"""
    all_assets = {}

    for pattern in patterns:
        # 支持 glob 路径
        files = glob.glob(str(pattern))
        if not files:
            # 可能是相对路径相对于 reports 目录
            files = glob.glob(str(REPORTS_DIR / pattern))
        if not files:
            files = glob.glob(str(REPORTS_DIR / f"*{pattern}*"))
        if not files:
            files = glob.glob(str(REPORTS_DIR / f"asset_*{pattern}*_latest.json"))

        for f in files:
            fp = Path(f)
            if fp.is_file():
                print(f"  加载: {fp.name}")
                extracted = extract_ips_from_report(fp)
                for ip, info in extracted.items():
                    if ip not in all_assets:
                        all_assets[ip] = {"ports": [], "isp": info["isp"], "location": info["location"]}
                    all_assets[ip]["ports"].extend(info["ports"])

    return all_assets

def merge_assets(assets: dict) -> list:
    """
    合并去重：对同一个 IP 的多个端口，合并为一条记录。
    计算综合风险分（取所有端口中最高的那个）
    """
    merged = []

    for ip, info in assets.items():
        ports_raw = info["ports"]
        if not ports_raw:
            continue

        # 去重（同端口保留最完整记录）
        port_map = {}
        for item in ports_raw:
            # item 是 7元组: (port, state, service, version, banner, risk, svc_fingerprint)
            port, state, service, version, banner, risk = item[0], item[1], item[2], item[3], item[4], item[5]
            svc_fingerprint = item[6] if len(item) > 6 else ""
            key = (port, state)
            if key not in port_map:
                port_map[key] = (port, state, service, version, banner, risk, svc_fingerprint)
            else:
                # 保留信息更多的
                existing = port_map[key]
                if len([x for x in (version, banner, risk, svc_fingerprint) if x]) > len([x for x in (existing[3], existing[4], existing[5], existing[6] if len(existing) > 6 else "") if x]):
                    port_map[key] = (port, state, service, version, banner, risk, svc_fingerprint)

        open_ports = []
        risky_ports = []
        all_reasons = []
        all_reasons_set = set()
        all_fingerprints_matched = []  # 收集所有端口匹配到的指纹

        highest_score = 0.0
        best_port_score = None
        best_port_cvss = None
        best_port_weight = None
        best_port_reach = None

        for item in port_map.values():
            # item 是 (port, state, service, version, banner, risk, svc_fingerprint) 7元组
            port, state, service, version, banner, risk = item[0], item[1], item[2], item[3], item[4], item[5]
            svc_fingerprint = item[6] if len(item) > 6 else ""
            if state.lower() == "open":
                open_ports.append(port)
                # 把 service_fingerprint 也传入，与 nmap banner 一起匹配
                score, fps_matched = calc_risk_score(port, state, version, banner, svc_fingerprint)

                # 记录所有匹配到的指纹（去重）
                for fp in fps_matched:
                    if fp not in all_fingerprints_matched:
                        all_fingerprints_matched.append(fp)
                cvss_base = get_base_cvss(port, state, version, banner)
                weight = get_business_weight(port)
                reach = get_reachability_factor(state)

                if risk and risk not in all_reasons_set:
                    all_reasons.append(risk)
                    all_reasons_set.add(risk)

                # 指纹不匹配告警
                if fingerprint_mismatch(port, banner, service):
                    all_reasons.append(f"端口{port}指纹异常({banner}/{service})")
                    all_reasons_set.add(f"端口{port}指纹异常")

                if port in (22, 3306, 3389, 5432, 6379, 9736, 1433, 27017, 5900):
                    if port not in risky_ports:
                        risky_ports.append(port)

                if score > highest_score:
                    highest_score = score
                    best_port_score = score
                    best_port_cvss = cvss_base
                    best_port_weight = weight
                    best_port_reach = reach

        if not open_ports:
            continue

        level = get_priority(highest_score)

        # 生成原因描述
        reasons = []
        if 22 in risky_ports:
            reasons.append("SSH暴露直连互联网")
        if 3306 in risky_ports or 3366 in risky_ports:
            reasons.append("MySQL数据库暴露")
        if 3389 in risky_ports:
            reasons.append("RDP远程桌面暴露")
        if 5432 in risky_ports:
            reasons.append("PostgreSQL暴露")
        if 6379 in risky_ports or 9736 in risky_ports:
            reasons.append("Redis未授权访问风险")
        if 27017 in risky_ports:
            reasons.append("MongoDB未授权风险")
        if 1433 in risky_ports:
            reasons.append("MSSQL暴露")
        if 5900 in risky_ports:
            reasons.append("VNC未加密")
        if 443 in open_ports and 80 in open_ports:
            reasons.append("同时开放HTTP/HTTPS")
        if any(p in open_ports for p in (8080, 8443, 4443)):
            reasons.append("管理后台暴露")
        if 80 in open_ports:
            reasons.append("HTTP明文传输")
        if reasons:
            main_reason = reasons[0]
        else:
            main_reason = "端口暴露风险"

        merged.append({
            "ip": ip,
            "score": best_port_score or highest_score,
            "level": level,
            "open_ports": sorted(open_ports),
            "risky_ports": sorted(risky_ports),
            "main_reason": main_reason,
            "cvss_score": best_port_cvss or 5.0,
            "weight_factor": best_port_weight or 0.3,
            "reachability_factor": best_port_reach or 1.0,
            "all_reasons": reasons,
            "fingerprints_matched": all_fingerprints_matched,
            "isp": info["isp"],
            "location": info["location"],
        })

    # 按风险分降序
    merged.sort(key=lambda x: x["score"], reverse=True)
    return merged

# ========== 生成演示数据 ==========

def generate_demo_data():
    """没有 M1 报告时，生成模拟数据进行演示"""
    print("  [DEMO] 生成模拟资产数据...")
    return {
        "101.126.156.25": {
            "ports": [
                (22, "open", "ssh", "OpenSSH 8.7", "SSH-2.0-OpenSSH_8.7", "SSH暴露"),
                (80, "open", "http", "Golang net/http server (Gotify)", "Golang", "Web服务"),
                (443, "filtered", "https", "", "", ""),
            ],
            "isp": "Beijing Volcano Engine",
            "location": "China Beijing",
        },
        "111.6.0.130": {
            "ports": [
                (22, "open", "ssh", "tcpwrapped", "", "SSH暴露"),
                (80, "open", "http", "tcpwrapped", "", "HTTP明文"),
                (4443, "open", "https", "Vue.js vpn-portal", "self-signed", "VPN Portal"),
                (8443, "open", "https", "Vue.js 飞书后台", "self-signed", "管理后台"),
            ],
            "isp": "China Mobile",
            "location": "China 河南 新乡",
        },
        "111.6.0.163": {
            "ports": [
                (8080, "filtered", "http-proxy", "", "", "HTTP代理"),
            ],
            "isp": "China Mobile",
            "location": "China 河南 新乡",
        },
        "192.168.1.100": {
            "ports": [
                (22, "open", "ssh", "OpenSSH 6.0 (protocol 2.0)", "SSH-2.0-OpenSSH_6.0", "SSH旧版本"),
                (3306, "open", "mysql", "MySQL 5.5.62", "MySQL 5.5.62", "MySQL暴露"),
                (80, "open", "http", "Apache 2.2.34", "Apache/2.2.34", "Web服务"),
                (443, "open", "https", "Apache 2.2.34", "Apache/2.2.34", "HTTPS"),
            ],
            "isp": "Internal LAN",
            "location": "内网",
        },
        "10.0.0.50": {
            "ports": [
                (6379, "open", "redis", "Redis 3.2.12", "Redis 3.2.12", "Redis未授权"),
                (8080, "open", "http", "Apache Tomcat 6.0", "Tomcat 6.0", "老旧Tomcat"),
            ],
            "isp": "Private Cloud",
            "location": "内网",
        },
    }

# ========== 攻击面收敛统计 ==========

def summarize_attack_surface(assets: list):
    """生成攻击面收敛统计"""
    total = len(assets)
    by_priority = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}

    # 高危端口暴露清单
    high_risk_port_ips = {p: [] for p in (22, 3306, 3366, 3389, 5432, 6379, 9736, 1433, 27017, 5900, 4443, 8080, 8443, 80, 443)}

    # 所有开放端口统计
    all_open_ports = []

    # 指纹不匹配清单
    fingerprint_issues = []

    # 指纹命中清单（全局去重）
    fps_seen = set()
    fingerprints_matched = []
    for a in assets:
        for fp in a.get("fingerprints_matched", []):
            key = (fp["name"], fp["port"])
            if key not in fps_seen:
                fps_seen.add(key)
                fingerprints_matched.append(fp)

    for a in assets:
        by_priority[a["level"]] += 1
        for p in a["open_ports"]:
            all_open_ports.append(p)

        for rp in (22, 3306, 3366, 3389, 5432, 6379, 9736, 1433, 27017, 5900):
            if rp in a["risky_ports"]:
                high_risk_port_ips[rp].append(a["ip"])

        for reason in a.get("all_reasons", []):
            if "指纹异常" in reason:
                fingerprint_issues.append(f"{a['ip']}: {reason}")

    # 端口暴露统计（开放端口计数）
    port_count = {}
    for p in all_open_ports:
        port_count[p] = port_count.get(p, 0) + 1

    return {
        "total_assets": total,
        "by_priority": by_priority,
        "high_risk_port_ips": {k: v for k, v in high_risk_port_ips.items() if v},
        "port_exposure": dict(sorted(port_count.items(), key=lambda x: -x[1])),
        "fingerprint_issues": fingerprint_issues,
        "fingerprints_matched": fingerprints_matched,
    }

# ========== 输出报告 ==========

def get_recommendations(assets: list) -> list:
    """生成修复建议"""
    recs = []
    high_risk_ips = [a for a in assets if a["level"] in ("P0", "P1")]

    ssh_ips = set()
    mysql_ips = set()
    rdp_ips = set()
    redis_ips = set()
    postgres_ips = set()
    old_ssh = set()
    http_only = set()

    for a in assets:
        if 22 in a.get("risky_ports", []):
            ssh_ips.add(a["ip"])
            # 检查旧版本
            for port, state, svc, ver, banner, risk in []:
                if ver and ("6." in ver or "5." in ver):
                    old_ssh.add(a["ip"])
        if 3306 in a.get("risky_ports", []) or 3366 in a.get("risky_ports", []):
            mysql_ips.add(a["ip"])
        if 3389 in a.get("risky_ports", []):
            rdp_ips.add(a["ip"])
        if 6379 in a.get("risky_ports", []) or 9736 in a.get("risky_ports", []):
            redis_ips.add(a["ip"])
        if 5432 in a.get("risky_ports", []):
            postgres_ips.add(a["ip"])
        if 80 in a["open_ports"] and 443 not in a["open_ports"]:
            http_only.add(a["ip"])

    if ssh_ips:
        recs.append(f"【P0】SSH暴力破解风险: {len(ssh_ips)}台主机开放SSH，建议禁用密码登录、改用密钥认证，配置fail2ban")
    if old_ssh:
        recs.append(f"【P0】SSH旧版本({len(old_ssh)}台): OpenSSH < 7.0 存在高危漏洞，建议升级到最新版本")
    if mysql_ips:
        recs.append(f"【P0】MySQL数据库暴露: {len(mysql_ips)}台，建议限制3306来源IP，禁用远程root空密码")
    if redis_ips:
        recs.append(f"【P0】Redis未授权访问: {len(redis_ips)}台，建议绑定127.0.0.1，启用认证(requirepass)")
    if rdp_ips:
        recs.append(f"【P1】RDP远程桌面暴露: {len(rdp_ips)}台，建议禁用NLA+强密码，限制来源IP")
    if postgres_ips:
        recs.append(f"【P1】PostgreSQL暴露: {len(postgres_ips)}台，建议pg_hba.conf限制来源，禁用trust认证")
    if http_only:
        recs.append(f"【P2】HTTP明文传输: {len(http_only)}台仅开放HTTP，建议强制跳转到HTTPS")
    if not recs:
        recs.append("当前攻击面风险可控，建议持续监控新开放端口")

    return recs

def print_console_report(assets: list, summary: dict):
    """打印控制台汇总表"""
    print()
    print("=" * 60)
    print("  === 攻击面收敛报告 ===")
    print(f"  生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  总资产数: {summary['total_assets']}  |  高危资产(P0+P1): {summary['by_priority']['P0'] + summary['by_priority']['P1']}")
    print()
    p = summary['by_priority']
    print(f"  风险分布:  [P0]x{p['P0']}  [P1]x{p['P1']}  [P2]x{p['P2']}  [P3]x{p['P3']}")
    print()
    print("-" * 60)
    print(f"  {'优先级':<6} {'IP':<18} {'开放端口':<22} {'风险分':<7} {'主要风险'}")
    print("-" * 60)

    for a in assets[:30]:  # 最多显示30条
        ports_str = ",".join(str(p) for p in a["open_ports"])
        if len(ports_str) > 20:
            ports_str = ports_str[:18] + ".."
        level_icon = {"P0": "[P0]", "P1": "[P1]", "P2": "[P2]", "P3": "[P3]"}.get(a["level"], "[--]")
        print(f"  {level_icon:<6} {a['ip']:<18} {ports_str:<22} {a['score']:<7} {a['main_reason']}")

    if len(assets) > 30:
        print(f"  ... 还有 {len(assets) - 30} 条记录")

    print()
    print("=" * 60)
    print("  === 高危端口暴露清单 ===")

    hrp = summary.get("high_risk_port_ips", {})
    port_names = {22: "SSH", 3306: "MySQL", 3366: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
                  6379: "Redis", 9736: "Redis", 1433: "MSSQL", 27017: "MongoDB",
                  5900: "VNC", 4443: "VPN Portal", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
                  80: "HTTP", 443: "HTTPS"}

    has_hr = False
    for port, ips in sorted(hrp.items()):
        if ips:
            has_hr = True
            print(f"  {port} ({port_names.get(port, 'unknown')}): {', '.join(ips)}")
    if not has_hr:
        print("  无高危端口暴露")

    print()
    print("=" * 60)
    print("  === 端口暴露面统计 ===")
    for port, count in list(summary.get("port_exposure", {}).items())[:10]:
        print(f"  {port}/tcp: {count} 台主机开放")

    print()
    print("=" * 60)
    print("  === 指纹一致性检查 ===")
    issues = summary.get("fingerprint_issues", [])
    if issues:
        for issue in issues:
            print(f"  [!] {issue}")
    else:
        print("  [OK] 未发现明显的指纹不匹配")

    print()
    print("=" * 60)
    print("  === 指纹识别（外部规则库）===")
    fps = summary.get("fingerprints_matched", [])
    if fps:
        for fp in fps:
            print(f"  [{fp['port']}/tcp] {fp['name']} → risk_boost +{fp['risk_boost']}")
    else:
        print("  未匹配到已知指纹规则")
    print()
    print("=" * 60)

def write_json_report(assets: list, summary: dict, scan_time: str):
    """写入 JSON 报告"""
    output = {
        "scan_time": scan_time,
        "total_assets": summary["total_assets"],
        "by_priority": summary["by_priority"],
        "high_risk_ports": summary["high_risk_port_ips"],
        "port_exposure": summary["port_exposure"],
        "fingerprint_issues": summary["fingerprint_issues"],
        "fingerprints_matched": summary.get("fingerprints_matched", []),
        "assets": assets,
    }

    out_path = REPORTS_DIR / "attack_surface_latest.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)
    print(f"  JSON报告已写入: {out_path}")
    return out_path

def write_markdown_report(assets: list, summary: dict, scan_time: str):
    """写入 Markdown 报告"""
    lines = []
    lines.append(f"# 攻击面收敛报告")
    lines.append(f"")
    lines.append(f"**生成时间**: {scan_time}")
    lines.append(f"")
    lines.append(f"## 1. 风险分布")
    lines.append(f"")
    p = summary["by_priority"]
    lines.append(f"| 🔴 P0 极高风险 | 🟠 P1 高风险 | 🟡 P2 中风险 | 🟢 P3 低风险 |")
    lines.append(f"|:---:|:---:|:---:|:---:|")
    lines.append(f"| {p['P0']} | {p['P1']} | {p['P2']} | {p['P3']} |")
    lines.append(f"")
    lines.append(f"**总资产**: {summary['total_assets']} 台  |  **高危资产(P0+P1)**: {p['P0'] + p['P1']} 台")
    lines.append(f"")
    lines.append(f"## 2. 资产优先级列表")
    lines.append(f"")
    lines.append(f"| 等级 | IP | 开放端口 | 风险分 | 主要风险 | 归属地 |")
    lines.append(f"|:---:|:---|:---|:---:|:---|:---|")

    for a in assets:
        ports_str = ",".join(str(p) for p in a["open_ports"])
        loc = a.get("location", "") or a.get("isp", "")
        lines.append(f"| {a['level']} | `{a['ip']}` | {ports_str} | **{a['score']}** | {a['main_reason']} | {loc} |")

    lines.append(f"")
    lines.append(f"## 3. 高危端口暴露清单")
    lines.append(f"")

    hrp = summary.get("high_risk_port_ips", {})
    port_names = {22: "SSH", 3306: "MySQL", 3366: "MySQL非标", 3389: "RDP", 5432: "PostgreSQL",
                  6379: "Redis", 9736: "Redis非标", 1433: "MSSQL", 27017: "MongoDB",
                  5900: "VNC", 4443: "VPN Portal", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
                  80: "HTTP", 443: "HTTPS"}

    has_hr = False
    for port, ips in sorted(hrp.items()):
        if ips:
            has_hr = True
            lines.append(f"### {port}/tcp — {port_names.get(port, 'unknown')}")
            for ip in ips:
                lines.append(f"- `{ip}`")
            lines.append(f"")

    if not has_hr:
        lines.append("未发现高危端口直接暴露互联网。")

    lines.append(f"")
    lines.append(f"## 4. 端口暴露面统计")
    lines.append(f"")
    lines.append(f"| 端口 | 服务 | 暴露主机数 |")
    lines.append(f"|:---:|:---|:---:|")
    for port, count in list(summary.get("port_exposure", {}).items())[:15]:
        lines.append(f"| {port} | {port_names.get(port, 'unknown')} | {count} |")

    lines.append(f"")
    lines.append(f"## 5. 指纹一致性检查")
    lines.append(f"")
    issues = summary.get("fingerprint_issues", [])
    if issues:
        for issue in issues:
            lines.append(f"- ⚠️ {issue}")
    else:
        lines.append("✅ 未发现明显的 banner 与端口服务不匹配情况。")

    lines.append(f"")
    lines.append(f"## 5b. 指纹识别结果（外部规则库）")
    lines.append(f"")
    fps_total = summary.get("fingerprints_matched", [])
    if fps_total:
        lines.append(f"| 指纹名称 | 端口 | 风险加成 |")
        lines.append(f"|:---|:---:|:---:|")
        for fp in fps_total:
            lines.append(f"| {fp['name']} | {fp['port']} | +{fp['risk_boost']} |")
    else:
        lines.append("未匹配到已知指纹规则（无泛微OA/致远OA等特征）")

    lines.append(f"")
    lines.append(f"## 6. 修复建议")
    lines.append(f"")
    recs = get_recommendations(assets)
    for rec in recs:
        lines.append(f"- {rec}")

    lines.append(f"")
    lines.append(f"---")
    lines.append(f"*本报告由 Kali-ops M2 模块自动生成*")

    content = "\n".join(lines)
    out_path = REPORTS_DIR / "attack_surface_latest.md"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"  Markdown报告已写入: {out_path}")
    return out_path

# ========== CLI 入口 ==========

def find_latest_reports(tag: str = None):
    """
    查找 M1 报告文件。
    - tag=None（默认）：只返回最新的一个 asset_*_latest.json
    - tag='xxx'：只返回 asset_{tag}_latest.json（若存在）
    """
    if tag:
        # 精确匹配指定 tag
        pattern = str(REPORTS_DIR / f"asset_{tag}_latest.json")
        matches = glob.glob(pattern)
        return matches  # 返回空列表也不算错
    else:
        # 默认：只取最新的一个
        pattern = str(REPORTS_DIR / "asset_*_latest.json")
        all_files = sorted(glob.glob(pattern), key=os.path.getmtime, reverse=True)
        return all_files[:1] if all_files else []


def main():
    parser = argparse.ArgumentParser(description="Kali-ops M2: 攻击面收敛与优先级排序")
    parser.add_argument("--input", "-i", metavar="FILE", help="指定单个 M1 报告文件（不含路径）")
    parser.add_argument("--batch", "-b", action="store_true", help="扫描 reports/ 下所有 asset_*.json")
    parser.add_argument("--demo", "-d", action="store_true", help="使用模拟数据进行演示")
    parser.add_argument("--output-dir", "-o", default=str(REPORTS_DIR), help="报告输出目录")
    parser.add_argument(
        "--tag", "-t", metavar="TAG",
        help="指定 tag 隔离，只处理 asset_{TAG}_latest.json（如 src_seres_cn）"
    )
    args = parser.parse_args()

    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # 1. 加载数据
    print()
    print("=== M2 攻击面收敛 ===")

    if args.demo:
        assets_raw = generate_demo_data()
    elif args.input:
        print(f"  加载指定报告: {args.input}")
        assets_raw = load_all_reports([args.input])
        if not assets_raw:
            print(f"  [WARN] 未找到指定报告，使用演示数据")
            assets_raw = generate_demo_data()
    elif args.batch:
        print(f"  [BATCH] 扫描 reports/ 下所有 asset_*.json...")
        assets_raw = load_all_reports(["asset_*_latest.json"])
        if not assets_raw:
            print(f"  [WARN] 未找到 M1 报告，使用演示数据")
            assets_raw = generate_demo_data()
    else:
        # 默认：找最新的 M1 报告（单个，按 --tag 隔离）
        latest = find_latest_reports(tag=args.tag)
        if latest:
            tag_desc = f" tag={args.tag}" if args.tag else ""
            print(f"  找到 {len(latest)} 个 M1 报告（默认模式{tag_desc}）:")
            assets_raw = {}
            for f in latest:
                fp = Path(f)
                print(f"    加载: {fp.name}")
                extracted = extract_ips_from_report(fp)
                for ip, info in extracted.items():
                    if ip not in assets_raw:
                        assets_raw[ip] = {"ports": [], "isp": info["isp"], "location": info["location"]}
                    assets_raw[ip]["ports"].extend(info["ports"])
        else:
            tag_hint = f"（tag={args.tag}）" if args.tag else ""
            print(f"  [WARN] 未找到 M1 报告{tag_hint}，使用演示数据")
            assets_raw = generate_demo_data()

    # 2. 合并去重
    print("  合并去重...")
    merged = merge_assets(assets_raw)
    print(f"  共 {len(merged)} 条资产记录")

    if not merged:
        print("  [ERROR] 没有可用的资产数据")
        return None, None

    # 3. 攻击面收敛统计
    summary = summarize_attack_surface(merged)

    # 4. 输出
    print_console_report(merged, summary)
    json_path = write_json_report(merged, summary, scan_time)
    md_path = write_markdown_report(merged, summary, scan_time)

    print()
    print(f"[OK] M2 攻击面收敛完成")
    print(f"   JSON: {json_path}")
    print(f"   MD:   {md_path}")

    # 打印简要信息供调用方使用
    return merged, summary

if __name__ == "__main__":
    result = main()
    if result is not None:
        merged, summary = result
    else:
        merged, summary = None, None
