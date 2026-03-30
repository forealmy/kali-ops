#!/usr/bin/env python3
"""
Kali-ops M6: 数据可视化与报告生成
纯 Python 输出，不依赖 matplotlib 等图形库
"""

import json
import os
from datetime import datetime
from typing import Optional

# 报告基础路径
REPORTS_DIR = os.path.join(os.path.dirname(__file__), "..", "reports")
SCRIPT_DIR = os.path.dirname(__file__)


def load_json(filepath: str) -> Optional[dict]:
    """加载 JSON 文件"""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def load_attack_surface() -> Optional[dict]:
    """加载攻击面报告"""
    path = os.path.join(REPORTS_DIR, "attack_surface_latest.json")
    return load_json(path)


def load_vuln_report() -> Optional[dict]:
    """加载漏洞验证报告（最新）"""
    import glob
    pattern = os.path.join(REPORTS_DIR, "vuln_verification_*.json")
    files = sorted(glob.glob(pattern), reverse=True)
    if files:
        return load_json(files[0])
    return None


def load_baseline() -> Optional[dict]:
    """加载基线报告"""
    path = os.path.join(REPORTS_DIR, "baseline_latest.json")
    return load_json(path)


def render_risk_map(assets: list) -> str:
    """
    输出 ASCII 风险地图
    """
    lines = []
    lines.append("=" * 60)
    lines.append("              🗺️  网络风险拓扑图")
    lines.append("=" * 60)
    lines.append("")

    # 按风险分降序排列
    sorted_assets = sorted(assets, key=lambda x: x.get("score", 0), reverse=True)

    for asset in sorted_assets:
        level = asset.get("level", "P3")
        tag = "🔴" if level == "P0" else "🟠" if level == "P1" else "🟡" if level == "P2" else "🟢"
        ip = asset.get("ip", "unknown")
        score = asset.get("score", 0)
        open_ports = asset.get("open_ports", [])
        ports = ",".join(str(p) for p in open_ports)
        location = asset.get("location", "未知")
        isp = asset.get("isp", "未知")

        lines.append(f"{tag} {ip}")
        lines.append(f"   📍 {location} | {isp}")
        lines.append(f"   🔌 端口: {ports}")
        lines.append(f"   ⚠️  风险: {asset.get('main_reason', 'N/A')}")
        lines.append(f"   📊 分值: {score} ({level})")
        lines.append("-" * 40)

    lines.append("")
    lines.append(f"总计: {len(assets)} 个资产")
    return "\n".join(lines)


def render_ascii_pie(distribution: dict) -> str:
    """
    输出 ASCII 饼图（风险分布）
    """
    lines = []
    lines.append("📊 风险分布")
    lines.append("-" * 40)

    total = sum(distribution.values())
    if total == 0:
        return "无数据"

    # 简化的条形图表示
    for level in ["P0", "P1", "P2", "P3"]:
        count = distribution.get(level, 0)
        pct = int(count / total * 20)  # 最多20个方块
        bar = "█" * pct + "░" * (20 - pct)
        emoji = "🔴" if level == "P0" else "🟠" if level == "P1" else "🟡" if level == "P2" else "🟢"
        lines.append(f"{emoji} {level}: {bar} {count} ({int(count/total*100)}%)")

    return "\n".join(lines)


def render_risk_trend(assets: list, days: int = 7) -> str:
    """
    风险分趋势时序图（文字版）
    """
    lines = []
    lines.append(f"\n📈 风险分趋势 (最近{days}天模拟数据)")
    lines.append("-" * 50)

    for asset in sorted(assets, key=lambda x: x.get("score", 0), reverse=True):
        ip = asset.get("ip", "")
        level = asset.get("level", "P3")
        score = int(asset.get("score", 0))
        # 模拟7天趋势（实际应该从历史数据读取）
        bar_len = int(score / 5)  # 每10分一个方块
        bar = "█" * bar_len + "░" * (20 - bar_len)
        lines.append(f"{ip:<18} {level:<4} {bar} {score}")

    return "\n".join(lines)


def render_asset_table(assets: list) -> str:
    """
    资产详情表（Markdown格式）
    """
    lines = []
    lines.append("\n## 📋 资产详情")
    lines.append("")
    lines.append("| IP | 风险等级 | 风险分 | 开放端口 | 主要风险 | 归属地 |")
    lines.append("| --- | --- | --- | --- | --- | --- |")

    for asset in sorted(assets, key=lambda x: x.get("score", 0), reverse=True):
        ip = asset.get("ip", "")
        level = asset.get("level", "P3")
        score = asset.get("score", 0)
        ports = ",".join(str(p) for p in asset.get("open_ports", []))
        reason = asset.get("main_reason", "N/A")
        location = asset.get("location", "未知")
        lines.append(f"| {ip} | {level} | {score} | {ports} | {reason} | {location} |")

    return "\n".join(lines)


def render_vuln_list(vuln_report: dict) -> str:
    """
    高危漏洞列表
    """
    lines = []
    lines.append("\n## 🚨 高危漏洞列表")
    lines.append("")

    targets = vuln_report.get("targets", [])

    if not targets:
        lines.append("*暂无待验证漏洞*")
        return "\n".join(lines)

    lines.append("| IP | 级别 | 端口 | 漏洞 | CVSS | 状态 |")
    lines.append("| --- | --- | --- | --- | --- | --- |")

    for target in targets:
        ip = target.get("ip", "")
        level = target.get("level", "P3")
        services = target.get("services", [])

        for svc in services:
            port = svc.get("port", "")
            cves = svc.get("cves", [])

            for cve in cves:
                cve_info = cve.get("cve", {})
                cve_id = cve_info.get("cve_id", "N/A")
                cvss = cve_info.get("cvss", "N/A")
                desc = cve_info.get("description", "N/A")
                status = cve.get("status", "unknown")
                lines.append(f"| {ip} | {level} | {port} | {cve_id} | {cvss} | {status} |")

    return "\n".join(lines)


def render_fix_suggestions(assets: list, vuln_report: dict) -> str:
    """
    修复建议
    """
    lines = []
    lines.append("\n## 🔧 修复建议")
    lines.append("")

    # 按资产生成建议
    for asset in sorted(assets, key=lambda x: x.get("score", 0), reverse=True):
        ip = asset.get("ip", "")
        level = asset.get("level", "P3")
        reasons = asset.get("all_reasons", [])
        ports = asset.get("open_ports", [])

        lines.append(f"### {ip} ({level})")
        lines.append("")

        if 22 in ports:
            lines.append("1. **SSH 安全**: 建议使用密钥登录，禁用密码认证；配置 fail2ban 防暴力破解")
        if 80 in ports or 8080 in ports:
            lines.append("2. **Web服务**: 强制 HTTPS，禁用 HTTP 明文传输；配置 Web 应用防火墙(WAF)")
        if any(p in [3306, 5432, 6379, 27017] for p in ports):
            lines.append("3. **数据库端口**: 禁止公网访问，限制 IP 白名单访问")
        if reasons:
            lines.append(f"4. **风险原因**: {', '.join(reasons)}")
        lines.append("")

    return "\n".join(lines)


def generate_markdown_report(attack_surface_report: dict, vuln_report: Optional[dict] = None,
                              baseline_report: Optional[dict] = None) -> str:
    """
    生成综合 Markdown 报告
    """
    scan_time = attack_surface_report.get("scan_time", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    assets = attack_surface_report.get("assets", [])
    by_priority = attack_surface_report.get("by_priority", {})

    lines = []

    # 1. 执行摘要
    lines.append("# 🔒 渗透测试综合报告")
    lines.append("")
    lines.append(f"**生成时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"**扫描时间**: {scan_time}")
    lines.append("")
    lines.append("## 📌 执行摘要")
    lines.append("")
    lines.append(f"- **扫描资产总数**: {attack_surface_report.get('total_assets', len(assets))}")
    lines.append(f"- **P0 (极高风险)**: {by_priority.get('P0', 0)} 个")
    lines.append(f"- **P1 (高风险)**: {by_priority.get('P1', 0)} 个")
    lines.append(f"- **P2 (中风险)**: {by_priority.get('P2', 0)} 个")
    lines.append(f"- **P3 (低风险)**: {by_priority.get('P3', 0)} 个")
    lines.append("")

    # 2. 风险分布饼图
    lines.append("## 📊 风险分布")
    lines.append("")
    lines.append("```")
    lines.append(render_ascii_pie(by_priority))
    lines.append("```")
    lines.append("")

    # 3. 风险拓扑图
    lines.append("## 🗺️ 风险拓扑")
    lines.append("")
    lines.append("```")
    lines.append(render_risk_map(assets))
    lines.append("```")
    lines.append("")

    # 4. 风险趋势
    lines.append(render_risk_trend(assets))
    lines.append("")

    # 5. 资产详情表
    lines.append(render_asset_table(assets))

    # 6. 高危漏洞列表
    if vuln_report:
        lines.append(render_vuln_list(vuln_report))

    # 7. 修复建议
    lines.append(render_fix_suggestions(assets, vuln_report or {}))

    # 8. 附录
    lines.append("\n## 📎 附录")
    lines.append("")
    lines.append("### 扫描参数")
    lines.append("- 扫描工具: nmap, masscan, whatweb")
    lines.append(f"- 攻击面数据: attack_surface_latest.json")
    if vuln_report:
        lines.append(f"- 漏洞验证数据: vuln_verification_*.json")
    lines.append("")
    lines.append("### 高危端口参考")
    lines.append("| 端口 | 服务 | 风险 |")
    lines.append("| --- | --- | --- |")
    high_risk_ports = [
        ("22", "SSH", "暴力破解"),
        ("3306", "MySQL", "弱口令/未授权"),
        ("3389", "RDP", "远程桌面攻击"),
        ("6379", "Redis", "未授权访问"),
        ("8080", "HTTP", "Web漏洞"),
    ]
    for port, svc, risk in high_risk_ports:
        lines.append(f"| {port} | {svc} | {risk} |")

    return "\n".join(lines)


def print_colored_risk_map(assets: list):
    """控制台打印彩色风险地图（带emoji）"""
    print(render_risk_map(assets))


def main():
    """主函数"""
    import sys
    if sys.platform == "win32":
        import io
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

    print("=" * 60)
    print("    Kali-ops M6: 报告生成器")
    print("=" * 60)
    print()

    # 加载数据
    attack_surface = load_attack_surface()
    vuln_report = load_vuln_report()
    baseline = load_baseline()

    if not attack_surface:
        print("❌ 未找到攻击面报告 (attack_surface_latest.json)")
        return

    print(f"✅ 已加载攻击面报告: {attack_surface.get('total_assets', 0)} 个资产")

    if vuln_report:
        print(f"✅ 已加载漏洞报告: {vuln_report.get('total_targets', 0)} 个目标")
    else:
        print("⚠️  未找到漏洞验证报告")

    # 生成风险地图
    assets = attack_surface.get("assets", [])
    print()
    print_colored_risk_map(assets)

    # 生成 Markdown 报告
    report = generate_markdown_report(attack_surface, vuln_report, baseline)

    # 保存报告
    today = datetime.now().strftime("%Y%m%d")
    report_path = os.path.join(REPORTS_DIR, f"daily_report_{today}.md")
    risk_map_path = os.path.join(REPORTS_DIR, f"risk_map_{today}.txt")

    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"\n✅ 综合报告已保存: {report_path}")

    # 保存纯文本风险地图
    with open(risk_map_path, "w", encoding="utf-8") as f:
        f.write(render_risk_map(assets))
    print(f"✅ 风险地图已保存: {risk_map_path}")

    return report_path, risk_map_path


if __name__ == "__main__":
    main()
