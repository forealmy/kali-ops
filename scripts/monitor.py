#!/usr/bin/env python3
"""
Kali-ops M5: 持续监控与基线比对
功能：
  1. 建立资产基线 baseline_{date}.json
  2. 增量对比（新增/消失端口、版本变化、风险分变化）
  3. 告警触发（高危端口暴露、风险分飙升、CVE出现）
  4. 企业微信 webhook 推送
  5. 定时任务注册（Windows schtasks / Kali crontab）
"""

import json
import os
import sys
import re
import subprocess
import requests
import hashlib
from datetime import datetime, date
from pathlib import Path
from typing import Any
import copy

# ---- 全局配置路径 ----
SKILL_DIR = Path(__file__).parent.parent.resolve()
CONFIG_PATH = SKILL_DIR / "config" / "monitor_config.json"
REPORTS_DIR = SKILL_DIR / "reports"
BASELINE_DIR = REPORTS_DIR / "baselines"

def load_config() -> dict:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

def load_json(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read()
    # 处理双转义 JSON
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        raw = raw.replace('\\"', '"').replace("\\n", "\n")
        # 去掉末尾 EOF 标记
        raw = re.sub(r'\s*EOF\s*$', '', raw)
        return json.loads(raw)

def save_json(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def ip_port_key(ip: str, port: int) -> str:
    return f"{ip}:{port}"

def normalize_ports(ports: list) -> list:
    """统一端口列表格式 [{port: int, service: str, version: str}, ...]"""
    result = []
    for p in ports:
        if isinstance(p, dict):
            result.append({
                "port": int(p["port"]),
                "service": str(p.get("service", "")),
                "version": str(p.get("version", "")),
            })
        elif isinstance(p, int):
            result.append({"port": int(p), "service": "", "version": ""})
    return result

def get_open_ports(result: dict) -> list:
    """从不同格式的扫描结果中提取开放端口"""
    ports = []
    # 新格式 (batch_scan_v2)
    if "results" in result and isinstance(result["results"], list):
        for t in result["results"]:
            for p in t.get("phase2_port_scan", {}).get("ports", []):
                if p.get("state") == "open":
                    ports.append({
                        "port": p["port"],
                        "service": p.get("service", ""),
                        "version": p.get("version", "")
                    })
    # 旧格式 (asset_xxx_latest.json)
    elif "nmap_result" in result:
        for port_str, info in result.get("nmap_result", {}).items():
            ports.append({
                "port": int(port_str),
                "service": info.get("service", ""),
                "version": info.get("version", "")
            })
    # 新格式无 results 但有 phase2_ports
    elif "targets" in result and isinstance(result["targets"], list):
        for t in result["targets"]:
            for p in t.get("phase2_ports", []):
                state = p.get("state", "open")
                if state == "open":
                    ports.append({
                        "port": p["port"],
                        "service": p.get("service", ""),
                        "version": p.get("version", "")
                    })
            for p in t.get("phase2_port_scan", {}).get("ports", []):
                if p.get("state") == "open":
                    ports.append({
                        "port": p["port"],
                        "service": p.get("service", ""),
                        "version": p.get("version", "")
                    })
    return normalize_ports(ports)

def get_risk_score(result: dict) -> int:
    """计算风险分（简单加权模型）"""
    score = 0
    config = load_config()
    high_risk = config.get("high_risk_ports", [22, 3306, 3389, 5432, 6379])
    ports = get_open_ports(result)
    for p in ports:
        port = p["port"]
        svc = p["service"].lower()
        ver = p["version"].lower()
        if port in high_risk:
            if port == 22:
                score += 25
            elif port in (3306, 1433, 5432):
                score += 30
            elif port in (3389, 5900):
                score += 25
            elif port in (6379, 27017):
                score += 30
            else:
                score += 20
        elif svc in ("http", "https") and port in (80, 443, 8080, 8443, 4443):
            score += 5
        else:
            score += 2
    return min(score, 100)

def build_current_snapshot() -> dict:
    """扫描所有 targets，生成当前资产快照"""
    config = load_config()
    targets = config.get("scan_targets", [])
    snapshot = {
        "generated_at": datetime.now().isoformat(),
        "baseline_date": date.today().isoformat(),
        "total_assets": 0,
        "total_risk_score": 0,
        "assets": {}
    }
    for ip in targets:
        # 尝试读取最新的 asset 报告
        asset_file = REPORTS_DIR / f"asset_{ip.replace('.', '_')}_latest.json"
        # 也尝试用点号格式
        if not asset_file.exists():
            asset_file = REPORTS_DIR / f"asset_{ip}_latest.json"
        # batch 合并报告
        batch_file = REPORTS_DIR / "batch_scan_latest.json"

        report_data = None
        for candidate in [asset_file, batch_file]:
            if candidate.exists():
                try:
                    report_data = load_json(candidate)
                    break
                except Exception:
                    pass

        if report_data is None:
            print(f"[WARN] 未找到 {ip} 的扫描报告，跳过")
            continue

        # 提取该 IP 的数据
        ip_data = None
        if "results" in report_data and isinstance(report_data["results"], list):
            for r in report_data["results"]:
                if r.get("resolved_ip") == ip or r.get("original_input") == ip:
                    ip_data = r
                    break
        elif "target" in report_data and report_data.get("target") == ip:
            ip_data = report_data

        if ip_data is None and "targets" in report_data:
            for t in report_data["targets"]:
                if t.get("ip") == ip or t.get("host") == ip:
                    ip_data = t
                    break

        if ip_data is None:
            ip_data = report_data  # fallback

        ports = get_open_ports(ip_data)
        risk_score = get_risk_score(ip_data)
        high_risk_ports = [p for p in ports if p["port"] in config.get("high_risk_ports", [])]

        # IP 归属
        location = ""
        isp = ""
        if "ip_info" in ip_data:
            location = ip_data["ip_info"].get("地址", "")
            isp = ip_data["ip_info"].get("运营商", "")
        elif "phase1_location" in ip_data:
            location = ip_data["phase1_location"].get("city", "")
            isp = ip_data["phase1_location"].get("isp", "")
        elif "phase1_ip_location" in ip_data:
            loc = ip_data["phase1_ip_location"]
            location = f"{loc.get('country','')} {loc.get('province','')} {loc.get('city','')}".strip()
            isp = loc.get("isp", "")

        snapshot["assets"][ip] = {
            "ip": ip,
            "location": location,
            "isp": isp,
            "scan_time": ip_data.get("scan_time", datetime.now().isoformat()),
            "open_ports": ports,
            "high_risk_ports": high_risk_ports,
            "risk_score": risk_score,
            "report_file": str(asset_file if asset_file.exists() else batch_file)
        }
        snapshot["total_assets"] += 1
        snapshot["total_risk_score"] += risk_score

    snapshot["aggregate_risk_score"] = min(100, snapshot["total_risk_score"])
    return snapshot

def create_baseline(snapshot: dict) -> dict:
    """将当前快照保存为基线"""
    config = load_config()
    today = date.today().isoformat()
    baseline_file = BASELINE_DIR / f"baseline_{today}.json"
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)

    baseline = copy.deepcopy(snapshot)
    baseline["type"] = "baseline"
    baseline["created_at"] = datetime.now().isoformat()
    save_json(baseline_file, baseline)
    print(f"[+] 基线已创建: {baseline_file}")

    # 更新 latest 链接
    latest_file = REPORTS_DIR / config["baseline_path"].replace("reports/", "")
    if not latest_file.parent.exists():
        latest_file.parent.mkdir(parents=True, exist_ok=True)
    save_json(latest_file, baseline)
    print(f"[+] 基线已同步到: {latest_file}")

    return baseline

def load_baseline() -> dict:
    """加载当前基线"""
    config = load_config()
    latest_file = REPORTS_DIR / config["baseline_path"].replace("reports/", "")
    if latest_file.exists():
        return load_json(latest_file)
    # 尝试找最新的 dated baseline
    baselines = sorted(BASELINE_DIR.glob("baseline_*.json"), reverse=True)
    if baselines:
        return load_json(baselines[0])
    return None

def compare_with_baseline(current: dict, baseline: dict) -> dict:
    """增量对比，返回变化内容"""
    config = load_config()
    high_risk_ports = set(config.get("high_risk_ports", []))

    result = {
        "compared_at": datetime.now().isoformat(),
        "baseline_date": baseline.get("baseline_date", ""),
        "current_date": current.get("baseline_date", ""),
        "new_alerts": [],
        "new_ports": [],
        "removed_ports": [],
        "version_changes": [],
        "risk_score_delta": 0,
        "new_high_risk_assets": [],
        "summary": ""
    }

    baseline_assets = baseline.get("assets", {})
    current_assets = current.get("assets", {})

    # 整体风险分变化
    base_risk = baseline.get("aggregate_risk_score", 0)
    curr_risk = current.get("aggregate_risk_score", 0)
    result["risk_score_delta"] = curr_risk - base_risk

    all_ips = set(baseline_assets.keys()) | set(current_assets.keys())

    for ip in all_ips:
        b_asset = baseline_assets.get(ip, {})
        c_asset = current_assets.get(ip, {})

        if ip not in baseline_assets:
            # 新增资产
            result["new_alerts"].append({
                "type": "new_asset",
                "ip": ip,
                "message": f"🆕 新增监控资产: {ip}"
            })
            continue

        if ip not in current_assets:
            # 资产消失
            result["new_alerts"].append({
                "type": "asset_gone",
                "ip": ip,
                "message": f"⚠️ 资产消失: {ip}"
            })
            continue

        # 端口对比
        b_ports = {p["port"]: p for p in b_asset.get("open_ports", [])}
        c_ports = {p["port"]: p for p in c_asset.get("open_ports", [])}

        new_port_nums = set(c_ports.keys()) - set(b_ports.keys())
        removed_port_nums = set(b_ports.keys()) - set(c_ports.keys())

        for port in new_port_nums:
            port_info = c_ports[port]
            is_high = port in high_risk_ports
            alert = {
                "type": "new_port",
                "ip": ip,
                "port": port,
                "service": port_info.get("service", ""),
                "version": port_info.get("version", ""),
                "high_risk": is_high,
                "message": f"{'🔴' if is_high else '🟡'} {ip} 新增开放端口 {port}/{port_info.get('service','')}"
            }
            result["new_ports"].append(alert)
            if is_high:
                result["new_alerts"].append(alert)

        for port in removed_port_nums:
            port_info = b_ports[port]
            result["removed_ports"].append({
                "ip": ip,
                "port": port,
                "service": port_info.get("service", ""),
                "message": f"✅ {ip} 关闭端口 {port}/{port_info.get('service','')}"
            })

        # 版本变化
        for port in set(c_ports.keys()) & set(b_ports.keys()):
            b_ver = b_ports[port].get("version", "")
            c_ver = c_ports[port].get("version", "")
            if b_ver and c_ver and b_ver != c_ver:
                result["version_changes"].append({
                    "ip": ip,
                    "port": port,
                    "old_version": b_ver,
                    "new_version": c_ver,
                    "message": f"🔄 {ip}:{port} 版本变更 {b_ver} → {c_ver}"
                })

        # 单资产风险分变化
        b_score = b_asset.get("risk_score", 0)
        c_score = c_asset.get("risk_score", 0)
        delta = c_score - b_score
        if delta >= config.get("risk_score_delta_threshold", 20):
            result["new_alerts"].append({
                "type": "risk_increase",
                "ip": ip,
                "old_score": b_score,
                "new_score": c_score,
                "delta": delta,
                "message": f"🔺 {ip} 风险分上升 {b_score} → {c_score} (+{delta})"
            })

    # 总体风险分告警
    if result["risk_score_delta"] >= config.get("risk_score_delta_threshold", 20):
        result["new_alerts"].append({
            "type": "aggregate_risk_increase",
            "old_score": base_risk,
            "new_score": curr_risk,
            "delta": result["risk_score_delta"],
            "message": f"🔺 整体风险分上升 {base_risk} → {curr_risk} (+{result['risk_score_delta']})"
        })

    # 生成摘要
    alert_count = len(result["new_alerts"])
    if alert_count > 0:
        result["summary"] = f"⚠️ 检测到 {alert_count} 项变化，请查看详情"
    else:
        result["summary"] = "✅ 基线对比无异常"

    return result

def send_wechat_alert(comparison: dict, current: dict):
    """企业微信 webhook 推送"""
    config = load_config()
    webhook_url = config.get("alert_webhook")
    if not webhook_url:
        print("[WARN] 未配置 webhook，跳过告警推送")
        return

    alerts = comparison.get("new_alerts", [])
    if not alerts:
        print("[*] 无新增告警，跳过推送")
        return

    # 构建消息
    lines = ["🔍 **Kali-ops 资产监控告警**", ""]
    lines.append(f"📅 对比时间: {comparison['compared_at']}")
    lines.append(f"📊 整体风险分变化: {comparison['risk_score_delta']:+d}")
    lines.append("")

    # 按类型分组
    high_alerts = [a for a in alerts if a.get("high_risk") or a.get("type") in ("new_port", "risk_increase")]
    other_alerts = [a for a in alerts if a not in high_alerts]

    if high_alerts:
        lines.append("**🔴 高危变化:**")
        for a in high_alerts:
            lines.append(f"  {a['message']}")
        lines.append("")

    if other_alerts:
        lines.append("**🟡 其他变化:**")
        for a in other_alerts:
            lines.append(f"  {a['message']}")
        lines.append("")

    # 资产风险分明细
    lines.append("**📋 资产风险分:**")
    for ip, asset in current.get("assets", {}).items():
        score = asset.get("risk_score", 0)
        high = len(asset.get("high_risk_ports", []))
        lines.append(f"  {ip}: {score}分 (高危端口 {high} 个)")

    content = "\n".join(lines)

    payload = {
        "msgtype": "markdown",
        "markdown": {
            "content": content
        }
    }

    try:
        resp = requests.post(webhook_url, json=payload, timeout=10)
        resp_json = resp.json()
        if resp_json.get("errcode") == 0:
            print(f"[+] 企业微信告警推送成功 ({len(alerts)} 条)")
        else:
            print(f"[WARN] 企业微信推送失败: {resp_json}")
    except Exception as e:
        print(f"[ERROR] 企业微信推送异常: {e}")

def run_delta_scan():
    """执行一次增量扫描并比对"""
    print("=" * 60)
    print(f"  Kali-ops 持续监控  |  {datetime.now().isoformat()}")
    print("=" * 60)

    config = load_config()

    # 1. 生成当前快照
    print("\n[1/4] 扫描当前资产状态...")
    current = build_current_snapshot()
    print(f"    扫描资产数: {current['total_assets']}")
    print(f"    整体风险分: {current.get('aggregate_risk_score', 0)}")

    # 2. 加载基线
    print("\n[2/4] 加载资产基线...")
    baseline = load_baseline()
    if baseline is None:
        print("    ⚠️ 未找到基线，首次创建基线...")
        baseline = create_baseline(current)
        print("\n[RESULT] 首次基线建立完成，无历史数据可比对")
        return

    print(f"    基线日期: {baseline.get('baseline_date', 'unknown')}")
    print(f"    基线风险分: {baseline.get('aggregate_risk_score', 0)}")

    # 3. 增量对比
    print("\n[3/4] 执行增量对比...")
    comparison = compare_with_baseline(current, baseline)
    print(f"    新增端口: {len(comparison['new_ports'])}")
    print(f"    关闭端口: {len(comparison['removed_ports'])}")
    print(f"    版本变化: {len(comparison['version_changes'])}")
    print(f"    风险分变化: {comparison['risk_score_delta']:+d}")
    print(f"    高危告警: {len([a for a in comparison['new_alerts'] if a.get('high_risk')])}")
    print(f"    摘要: {comparison['summary']}")

    # 4. 告警推送
    print("\n[4/4] 告警判定与推送...")
    send_wechat_alert(comparison, current)

    # 保存对比报告
    report_file = REPORTS_DIR / f"comparison_{date.today().isoformat()}.json"
    save_json(report_file, {
        "generated_at": datetime.now().isoformat(),
        "comparison": comparison,
        "current_snapshot": current
    })
    print(f"\n[+] 对比报告已保存: {report_file}")

    print("\n" + "=" * 60)
    print(f"  对比完成  |  {comparison['summary']}")
    print("=" * 60)

def init_baseline():
    """初始化基线（手动调用或首次运行）"""
    print("=" * 60)
    print("  Kali-ops 基线初始化")
    print("=" * 60)
    current = build_current_snapshot()
    baseline = create_baseline(current)
    print("\n[✓] 基线建立完成")
    print(f"    资产数: {baseline['total_assets']}")
    print(f"    整体风险分: {baseline.get('aggregate_risk_score', 0)}")
    for ip, asset in baseline.get("assets", {}).items():
        print(f"    - {ip}: {asset.get('risk_score', 0)}分, 端口{[p['port'] for p in asset.get('open_ports', [])]}")
    print("=" * 60)

def simulate_new_port_scenario():
    """模拟新增端口场景（演示用）"""
    print("\n" + "=" * 60)
    print("  模拟场景: 新增高危端口")
    print("=" * 60)

    baseline = load_baseline()
    if baseline is None:
        print("[ERROR] 请先建立基线")
        return

    # 构造"带新增端口"的模拟快照
    simulated = copy.deepcopy(baseline)
    # 在 111.6.0.130 上模拟新增 3306 (MySQL) 和 3389 (RDP)
    if "111.6.0.130" in simulated["assets"]:
        orig_ports = simulated["assets"]["111.6.0.130"]["open_ports"]
        # 加上新增端口
        simulated["assets"]["111.6.0.130"]["open_ports"] = orig_ports + [
            {"port": 3306, "service": "mysql", "version": "8.0.23"},
            {"port": 3389, "service": "rdp", "version": "tcpwrapped"},
        ]
        # 重新计算风险分
        new_risk = get_risk_score({"nmap_result": {str(p["port"]): {"service": p["service"], "version": p["version"]} for p in simulated["assets"]["111.6.0.130"]["open_ports"]}})
        simulated["assets"]["111.6.0.130"]["risk_score"] = new_risk
        # 更新聚合分
        simulated["aggregate_risk_score"] = sum(a.get("risk_score", 0) for a in simulated["assets"].values())
        simulated["total_risk_score"] = simulated["aggregate_risk_score"]

    print("\n[模拟快照] 111.6.0.130 新增端口: 3306(MySQL), 3389(RDP)")
    print(f"  模拟风险分: {simulated['assets']['111.6.0.130']['risk_score']}")

    comparison = compare_with_baseline(simulated, baseline)
    print(f"\n对比结果:")
    new_ports_str = ", ".join(f"{a['ip']}:{a['port']}" for a in comparison['new_ports'])
    print(f"  风险分变化: {comparison['risk_score_delta']:+d}")
    print(f"  告警数: {len(comparison['new_alerts'])}")
    for alert in comparison["new_alerts"]:
        print(f"    → {alert['message']}")

    # 模拟 webhook
    print("\n[模拟推送] 企业微信告警:")
    send_wechat_alert(comparison, simulated)

def register_scheduled_task():
    """注册 Windows 定时任务 (schtasks)"""
    import platform
    if platform.system() != "Windows":
        print("[INFO] 非 Windows 系统，请使用 crontab 注册")
        return

    config = load_config()
    task_name = config.get("windows_task_name", "KaliOpsDailyMonitor")
    script_path = Path(__file__).resolve()
    # 使用 pythonw 或 python
    python_exe = sys.executable

    # 每日凌晨 2:00 执行
    cmd = [
        "schtasks", "/create",
        "/tn", task_name,
        "/tr", f'"{python_exe}" "{script_path}" --run',
        "/sc", "daily",
        "/st", "02:00",
        "/f"
    ]

    print(f"[*] 注册 Windows 定时任务: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            print(f"[+] 定时任务 '{task_name}' 注册成功（每日 02:00）")
        else:
            print(f"[WARN] schtasks 返回: {result.stdout} {result.stderr}")
    except Exception as e:
        print(f"[ERROR] 注册失败: {e}")

def main():
    if len(sys.argv) > 1:
        cmd = sys.argv[1]
        if cmd == "--init":
            init_baseline()
        elif cmd == "--simulate":
            simulate_new_port_scenario()
        elif cmd == "--register":
            register_scheduled_task()
        elif cmd == "--run":
            run_delta_scan()
        else:
            print(f"用法: {sys.argv[0]} [--init|--simulate|--register|--run]")
    else:
        # 默认：尝试比对，有基线则比对，无则初始化
        baseline = load_baseline()
        if baseline is None:
            print("[*] 未找到基线，自动初始化...")
            init_baseline()
        else:
            run_delta_scan()

if __name__ == "__main__":
    main()
