# -*- coding: utf-8 -*-
"""
Kali-ops M3 - 自动化漏洞验证链
PoC 执行需用户确认，不自动执行
"""
import os
import sys
import json
import glob
import argparse
import subprocess
from datetime import datetime
from pathlib import Path

# 路径解析（兼容 Windows/Linux）
SCRIPT_DIR = Path(__file__).parent.resolve()
SKILL_DIR = SCRIPT_DIR.parent.resolve()
CONFIG_DIR = SKILL_DIR / "config"
REPORTS_DIR = SKILL_DIR / "reports"
sys.path.insert(0, str(SCRIPT_DIR))

from ssh_client import KaliConnector


# ==================== 配置加载 ====================

def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def get_config_path(name):
    return CONFIG_DIR / name


# ==================== CVE 数据源插件基类 ====================

class CVE:
    """CVE 对象"""
    def __init__(self, cve_id, cvss=0.0, description="", edb_id="",
                 path="", poc_command="", verify_method="", source=""):
        self.cve_id = cve_id
        self.cvss = cvss
        self.description = description
        self.edb_id = edb_id
        self.path = path
        self.poc_command = poc_command
        self.verify_method = verify_method
        self.source = source

    def to_dict(self):
        return {
            "cve_id": self.cve_id,
            "cvss": self.cvss,
            "description": self.description,
            "edb_id": self.edb_id,
            "path": self.path,
            "poc_command": self.poc_command,
            "verify_method": self.verify_method,
            "source": self.source,
        }


class CVESourcePlugin:
    """CVE 数据源插件基类"""
    def search(self, service: str, version: str) -> list[CVE]:
        """查询 CVE 列表"""
        raise NotImplementedError

    def update(self):
        """更新本地缓存"""
        raise NotImplementedError

    @property
    def name(self) -> str:
        return self.__class__.__name__


class SearchsploitSource(CVESourcePlugin):
    """本地 searchsploit CVE 数据源"""

    def __init__(self, config: dict, kali_connector: KaliConnector = None):
        self.config = config
        self.path = config.get("path", "/usr/share/exploitdb")
        self._kali = kali_connector

    def _run(self, cmd: str, timeout=30) -> tuple:
        """通过 SSH 在 Kali 上执行命令"""
        if self._kali and self._kali.is_connected():
            return self._kali.run(cmd, timeout=timeout)
        # 回退：本地执行
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout, result.stderr, result.returncode

    def search(self, service: str, version: str = "") -> list[CVE]:
        """
        执行: searchsploit -s "service version"
        解析输出，返回 CVE 列表
        """
        query = f"{service} {version}".strip()
        if not query:
            return []

        cmd = f'searchsploit -s "{query}" --format=json 2>/dev/null || searchsploit -s "{query}"'
        stdout, stderr, code = self._run(cmd, timeout=30)

        cves = []
        # 尝试 JSON 解析
        try:
            data = json.loads(stdout)
            if isinstance(data, dict) and "RESULTS" in data:
                for item in data["RESULTS"]:
                    cve = CVE(
                        cve_id=item.get("EDB-ID", ""),
                        description=item.get("Title", ""),
                        edb_id=item.get("EDB-ID", ""),
                        path=item.get("Path", ""),
                        source="searchsploit",
                    )
                    cves.append(cve)
            return cves
        except (json.JSONDecodeError, KeyError):
            pass

        # 文本解析 fallback
        # searchsploit 输出格式：Exploit Title | Path
        for line in stdout.splitlines():
            if "|" not in line:
                continue
            parts = line.split("|")
            if len(parts) < 2:
                continue
            title = parts[0].strip()
            path = parts[-1].strip()
            # 提取 EDB-ID
            edb_id = ""
            cve_id = ""
            for tok in title.split():
                if tok.startswith("EDB-"):
                    edb_id = tok
                elif tok.startswith("CVE-"):
                    cve_id = tok
            if edb_id or cve_id:
                cve = CVE(
                    cve_id=cve_id or edb_id,
                    description=title,
                    edb_id=edb_id,
                    path=path,
                    source="searchsploit",
                )
                cves.append(cve)
        return cves

    def update(self):
        """执行: searchsploit -u 更新本地数据库"""
        print("[Searchsploit] Updating ExploitDB...")
        stdout, stderr, code = self._run("searchsploit -u", timeout=120)
        if code == 0:
            print("[Searchsploit] Update complete.")
        else:
            print(f"[Searchsploit] Update failed: {stderr[:200]}")


# ==================== PoC 验证器 ====================

class PoCVerification:
    """PoC 验证（待确认模式）"""

    def __init__(self, kali_connector: KaliConnector = None):
        self._kali = kali_connector

    def _run(self, cmd: str, timeout=15) -> tuple:
        """执行命令"""
        if self._kali and self._kali.is_connected():
            return self._kali.run(cmd, timeout=timeout)
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout, result.stderr, result.returncode

    def prepare(self, cve: CVE, target_ip: str, port: int) -> dict:
        """
        准备 PoC 命令，但不执行。
        返回验证状态和命令信息
        """
        method = cve.verify_method
        if method == "path":
            # 路径验证：curl 检测路径是否存在
            url = f"http://{target_ip}:{port}{cve.path}"
            cmd = f"curl -sk --connect-timeout 10 -o /dev/null -w '%{{http_code}}' {url}"
            return {
                "status": "pending_confirm",
                "command": cmd,
                "display_command": f"curl -sk http://{target_ip}:{port}{cve.path}",
                "reason": f"路径验证: 检测 {cve.path} 是否存在 (HTTP {port})",
                "method": method,
                "cve": cve.to_dict(),
            }
        elif method == "searchsploit":
            # searchsploit 匹配版本
            cmd = f'searchsploit -s "{cve.description}"'
            return {
                "status": "pending_confirm",
                "command": cmd,
                "display_command": cmd,
                "reason": f"Searchsploit 匹配: {cve.description}",
                "method": method,
                "cve": cve.to_dict(),
            }
        elif method == "nvd_api":
            # NVD API 查询
            cve_id_clean = cve.cve_id.replace("CVE-", "")
            cmd = f"curl -sk 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve.cve_id}'"
            return {
                "status": "pending_confirm",
                "command": cmd,
                "display_command": cmd,
                "reason": f"NVD API 查询: {cve.cve_id}",
                "method": method,
                "cve": cve.to_dict(),
            }
        else:
            # 默认 curl 验证
            cmd = f"curl -sk --connect-timeout 10 http://{target_ip}:{port}/"
            return {
                "status": "pending_confirm",
                "command": cmd,
                "display_command": cmd,
                "reason": f"默认 HTTP 检测 (端口 {port})",
                "method": method or "http",
                "cve": cve.to_dict(),
            }

    def execute(self, cmd: str, method: str) -> dict:
        """
        实际执行 PoC 命令（用户确认后）
        """
        stdout, stderr, code = self._run(cmd, timeout=20)

        if method == "path":
            # 解析 HTTP 状态码
            try:
                http_code = int(stdout.strip())
                if 200 <= http_code < 400:
                    return {"status": "verified", "output": stdout, "http_code": http_code}
                else:
                    return {"status": "excluded", "output": stdout, "http_code": http_code}
            except ValueError:
                return {"status": "excluded", "output": stdout}
        else:
            if code == 0 and stdout:
                return {"status": "verified", "output": stdout[:500]}
            else:
                return {"status": "excluded", "output": stderr[:200] or stdout[:200]}


# ==================== 指纹 -> CVE 匹配引擎 ====================

class FingerprintMatcher:
    """指纹匹配引擎：优先用专项规则，再用 searchsploit"""

    def __init__(self, fingerprint_rules: list, cve_fingerprint_rules: list):
        self.fp_rules = fingerprint_rules  # config/fingerprints.json
        self.cve_fp_rules = cve_fingerprint_rules  # config/cve_fingerprints.json

    def match_by_fingerprint(self, service: str, port: int, banner: str = "") -> list[CVE]:
        """
        根据指纹匹配专项 CVE 规则
        """
        matched = []
        service_lower = service.lower()
        banner_lower = (banner or "").lower()

        for rule in self.cve_fp_rules:
            keywords = rule.get("service_keywords", [])
            for kw in keywords:
                kw_lower = kw.lower()
                if kw_lower in service_lower or kw_lower in banner_lower:
                    for cve_def in rule.get("cves", []):
                        cve = CVE(
                            cve_id=cve_def["cve_id"],
                            cvss=cve_def.get("cvss", 0.0),
                            description=cve_def.get("description", ""),
                            verify_method=cve_def.get("verify_method", "path"),
                            path=cve_def.get("path", "/"),
                            poc_command=cve_def.get("poc_command", ""),
                            source=f"fingerprint:{rule['name']}",
                        )
                        matched.append(cve)
                    break  # 命中一条规则就跳过其他关键词
        return matched

    def search_by_service(self, service: str, version: str, sources: list) -> list[CVE]:
        """
        通过数据源搜索 CVE
        """
        results = []
        for source in sources:
            if source["type"] == "local" and source.get("name") == "searchsploit":
                src = SearchsploitSource(source)
                cves = src.search(service, version)
                results.extend(cves)
        return results


# ==================== M1 报告读取 ====================

def load_m1_report_for_ip(ip: str) -> dict:
    """
    通过 glob 匹配同一目录下的 asset_*_latest.json
    返回包含指纹信息的 M1 报告字典
    """
    pattern = str(REPORTS_DIR / f"asset_*_{ip}_latest.json")
    matches = glob.glob(pattern)
    if not matches:
        # 尝试旧格式
        pattern2 = str(REPORTS_DIR / f"asset_{ip}_latest.json")
        matches = glob.glob(pattern2)
    if matches:
        return load_json(matches[0])
    return {}


def get_fingerprints_from_m1(m1_report: dict) -> dict:
    """
    从 M1 报告提取指纹信息
    phase4_fingerprints / phase2_port_scan
    """
    result = {}
    # 新格式
    for target in m1_report.get("results", []):
        resolved_ip = target.get("resolved_ip") or target.get("target")
        nmap = target.get("phase2_port_scan", {}).get("ports", [])
        fps = target.get("phase4_fingerprints", [])
        result[resolved_ip] = {
            "nmap_ports": nmap,
            "fingerprints": fps,
        }
    # 旧格式（asset_xxx_latest.json）
    if not result:
        nmap = m1_report.get("nmap_result", {})
        fps = m1_report.get("web_fingerprint", {})
        ip = m1_report.get("target", "")
        if ip:
            result[ip] = {
                "nmap_ports": nmap,
                "fingerprints": fps,
            }
    return result


# ==================== M2 报告读取 ====================

def load_attack_surface_report(path=None) -> dict:
    """
    读取 attack_surface_latest.json，返回资产列表
    按 level 过滤：P0/P1 必须验证，P2 可选
    """
    if path is None:
        path = REPORTS_DIR / "attack_surface_latest.json"
    if isinstance(path, str):
        path = Path(path)

    if not path.exists():
        print(f"[!] M2 报告不存在: {path}")
        print(f"[!] 请先运行 attack_surface.py 生成报告")
        return {}

    data = load_json(path)
    return data


def filter_by_level(assets: list, min_level: str = "P1") -> list:
    """
    按优先级过滤
    P0 > P1 > P2 > P3
    默认只取 P0/P1
    """
    levels = ["P0", "P1", "P2", "P3"]
    if min_level not in levels:
        min_level = "P1"
    min_idx = levels.index(min_level)
    return [a for a in assets if levels.index(a.get("level", "P3")) <= min_idx]


# ==================== 主验证流程 ====================

def build_verification_plan(
    assets: list,
    m1_fingerprints: dict,
    cve_fp_rules: list,
    search_sources: list,
    matcher: FingerprintMatcher,
) -> list:
    """
    构建验证计划：为每个资产匹配 CVE，生成待确认命令
    """
    plan = []
    poc = PoCVerification()

    for asset in assets:
        ip = asset.get("ip", "")
        level = asset.get("level", "P2")
        open_ports = asset.get("open_ports", [])

        # 从 M1 获取指纹
        m1_data = m1_fingerprints.get(ip, {})
        nmap_ports = m1_data.get("nmap_ports", {})
        web_fps = m1_data.get("fingerprints", {})

        asset_plan = {
            "ip": ip,
            "level": level,
            "services": [],
        }

        # 合并端口信息：M2 open_ports + M1 nmap_result
        port_services = {}
        for port in open_ports:
            port_services[port] = {"service": "unknown", "version": ""}

        # 从 M1 nmap_result 补充信息
        for port_str, info in nmap_ports.items():
            try:
                p = int(port_str)
            except (ValueError, TypeError):
                continue
            port_services[p] = {
                "service": info.get("service", "unknown"),
                "version": info.get("version", ""),
                "banner": info.get("banner", ""),
            }

        # 补充 web_fingerprint 信息
        if isinstance(web_fps, dict):
            for key, val in web_fps.items():
                if key.startswith("port_"):
                    try:
                        port = int(key.split("_")[1])
                        if port in port_services:
                            port_services[port]["banner"] = val
                            port_services[port]["service"] = val
                    except (ValueError, IndexError):
                        pass

        # M2 报告的 fingerprints_matched 补充/覆盖服务信息
        for fp in asset.get("fingerprints_matched", []):
            fp_port = fp.get("port")
            if fp_port:
                if fp_port in port_services:
                    # 用指纹名称覆盖 "unknown" 服务名
                    if port_services[fp_port].get("service") == "unknown":
                        port_services[fp_port]["service"] = fp.get("name", "")
                        port_services[fp_port]["banner"] = fp.get("name", "")
                else:
                    port_services[fp_port] = {"service": fp.get("name", ""), "version": "", "banner": fp.get("name", "")}

        for port, sinfo in port_services.items():
            service_name = sinfo.get("service", "unknown")
            version = sinfo.get("version", "")
            banner = sinfo.get("banner", "")

            # 1. 先用专项指纹规则匹配
            matched_cves = matcher.match_by_fingerprint(service_name, port, banner)

            # 2. 没用专项规则？用 searchsploit 搜索
            if not matched_cves and search_sources:
                generic_cves = matcher.search_by_service(service_name, version, search_sources)
                matched_cves.extend(generic_cves)

            if not matched_cves:
                continue

            service_plan = {
                "port": port,
                "service": service_name,
                "version": version,
                "banner": banner,
                "cves": [],
            }

            for cve in matched_cves:
                # 跳过非 CVE ID 的结果
                if not cve.cve_id or not cve.cve_id.startswith(("CVE-", "EDB-")):
                    continue

                # 填充 poc_command 模板
                poc_cmd = cve.poc_command
                if "{ip}" in poc_cmd:
                    poc_cmd = poc_cmd.replace("{ip}", ip)
                if "{port}" in poc_cmd:
                    poc_cmd = poc_cmd.replace("{port}", str(port))
                if not poc_cmd:
                    poc_cmd = f"curl -sk http://{ip}:{port}/"

                cve.poc_command = poc_cmd
                if not cve.verify_method:
                    cve.verify_method = "path"
                    cve.path = "/"

                # 准备 PoC
                prep = poc.prepare(cve, ip, port)
                service_plan["cves"].append(prep)

            if service_plan["cves"]:
                asset_plan["services"].append(service_plan)

        if asset_plan["services"]:
            plan.append(asset_plan)

    return plan


# ==================== 控制台交互 ====================

def print_verification_plan(plan: list):
    """打印待确认列表"""
    print()
    print("=" * 60)
    print("=== 漏洞验证 - 待确认 ===")
    print("=" * 60)

    total_pending = 0
    for asset in plan:
        ip = asset["ip"]
        level = asset["level"]
        print(f"\n目标: {ip} ({level})")
        for svc in asset["services"]:
            print(f"  端口: {svc['port']} - {svc['service']}")
            for i, cve_item in enumerate(svc["cves"], 1):
                cve = cve_item["cve"]
                status = cve_item["status"]
                display = cve_item.get("display_command", "")
                desc = cve.get("description", "")
                cvss = cve.get("cvss", 0.0)
                source = cve.get("source", "")
                reason = cve_item.get("reason", "")

                # 状态 emoji（兼容 Windows GBK 终端）
                status_emoji = {"pending_confirm": "[WAIT]", "verified": "[OK]", "excluded": "[X]"}.get(
                    status, "[?]"
                )
                cvss_color = "[CRIT]" if cvss >= 9.0 else "[HIGH]" if cvss >= 7.0 else "[MED]" if cvss >= 4.0 else "[LOW]"

                print(f"  [{i}] {cve['cve_id']} | CVSS {cvss} | {cvss_color} {status_emoji}")
                print(f"      描述: {desc}")
                print(f"      命令: {display}")
                print(f"      来源: {source}")
                print(f"      原因: {reason}")
                total_pending += 1

    print(f"\n总计待确认: {total_pending} 项")
    print("=" * 60)
    return total_pending


def interactive_confirm(plan: list, poc: PoCVerification, auto_execute: bool = False) -> list:
    """
    交互式确认并执行
    返回执行结果列表
    """
    results = []
    queue = []
    # 收集所有待确认项
    for asset in plan:
        for svc in asset["services"]:
            for cve_item in svc["cves"]:
                if cve_item["status"] == "pending_confirm":
                    queue.append((asset, svc, cve_item))

    if not queue:
        print("[*] 没有待确认的验证项")
        return []

    if not auto_execute:
        # 非交互模式（无 TTY）直接跳过执行
        if not sys.stdin.isatty():
            print(f"\n[!] 非交互模式：跳过 {len(queue)} 项待确认验证")
            print("[*] 使用 --execute 参数直接执行，或手动逐个确认")
            return []
        print(f"\n共 {len(queue)} 项待确认命令，是否逐个执行？")
        print("输入 y 逐个确认执行，n 跳过，q 退出")
        try:
            resp = input(">>> ").strip().lower()
        except EOFError:
            print("\n[!] 非交互模式：跳过验证执行")
            return []
        if resp == "q":
            print("退出")
            return []
        if resp != "y":
            print("跳过执行")
            return []

    for asset, svc, cve_item in queue:
        ip = asset["ip"]
        cve = cve_item["cve"]
        cmd = cve_item.get("command", "")
        method = cve_item.get("method", "path")
        display = cve_item.get("display_command", cmd)

        print(f"\n--- 执行确认 ---")
        print(f"目标: {ip}:{svc['port']}")
        print(f"CVE: {cve['cve_id']} - {cve['description']}")
        print(f"命令: {display}")

        if not auto_execute:
            try:
                confirm = input("执行? (y/n/q): ").strip().lower()
            except EOFError:
                cve_item["status"] = "excluded"
                cve_item["result"] = {"status": "skipped_by_user"}
                results.append(cve_item)
                continue
            if confirm == "q":
                break
            if confirm != "y":
                cve_item["status"] = "excluded"
                cve_item["result"] = {"status": "skipped_by_user"}
                results.append(cve_item)
                continue

        print(f"[*] 执行中...")
        result = poc.execute(cmd, method)
        cve_item["status"] = result["status"]
        cve_item["result"] = result
        results.append(cve_item)
        print(f"[*] 结果: {result['status']}")
        if "output" in result:
            print(f"    {result['output'][:200]}")

    return results


# ==================== 报告生成 ====================

def generate_report(
    scan_time: str,
    plan: list,
    results: list,
    output_path: Path = None,
) -> dict:
    """生成 JSON 验证报告"""
    # 统计
    total_targets = len(plan)
    pending = sum(
        1 for a in plan for s in a["services"] for c in s["cves"] if c["status"] == "pending_confirm"
    )
    verified = sum(
        1 for a in plan for s in a["services"] for c in s["cves"] if c["status"] == "verified"
    )
    excluded = sum(
        1 for a in plan for s in a["services"] for c in s["cves"] if c["status"] == "excluded"
    )

    report = {
        "scan_time": scan_time,
        "total_targets": total_targets,
        "pending_confirm": pending,
        "verified": verified,
        "excluded": excluded,
        "targets": plan,
    }

    if output_path is None:
        date_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = REPORTS_DIR / f"vuln_verification_{date_str}.json"
    elif isinstance(output_path, str):
        output_path = Path(output_path)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    print(f"[*] 报告已保存: {output_path}")
    return report


# ==================== CLI 入口 ====================

def main():
    parser = argparse.ArgumentParser(description="Kali-ops M3 自动化漏洞验证")
    parser.add_argument("--level", default="P1", choices=["P0", "P1", "P2"], help="验证到哪个优先级")
    parser.add_argument("--input", dest="target_ip", default="", help="指定目标 IP")
    parser.add_argument("--execute", action="store_true", help="直接执行所有待确认（不逐个询问）")
    parser.add_argument("--m2-report", dest="m2_report", default="", help="M2 报告路径")
    parser.add_argument("--m1-report", dest="m1_report", default="", help="M1 报告路径（单个）")
    parser.add_argument("--no-fingerprint", dest="no_fp", action="store_true", help="跳过指纹匹配")
    parser.add_argument("--update-db", action="store_true", help="更新 searchsploit 数据库")
    parser.add_argument(
        "--output", dest="output", default="", help="输出报告路径（默认自动命名）"
    )
    parser.add_argument(
        "--tag", "-t", metavar="TAG",
        help="指定 tag 隔离，只读取 attack_surface_{TAG}_latest.json"
    )
    args = parser.parse_args()

    print("[*] Kali-ops M3 漏洞验证器")
    print(f"[*] 时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    # 加载配置
    try:
        cve_sources = load_json(get_config_path("cve_sources.json"))
        cve_fps = load_json(get_config_path("cve_fingerprints.json"))
        fps_rules = load_json(get_config_path("fingerprints.json"))
    except FileNotFoundError as e:
        print(f"[!] 配置文件缺失: {e}")
        cve_sources = {"sources": []}
        cve_fps = {"rules": []}
        fps_rules = {"fingerprint_rules": []}

    sources = [s for s in cve_sources.get("sources", []) if s.get("enabled", True)]
    cve_fp_rules = cve_fps.get("rules", [])
    fp_rules = fps_rules.get("fingerprint_rules", [])

    # 更新 searchsploit
    if args.update_db:
        with KaliConnector() as k:
            for src in sources:
                if src.get("name") == "searchsploit":
                    s = SearchsploitSource(src, k)
                    s.update()
        return

    # 读取 M2 报告
    if args.m2_report:
        m2_path = args.m2_report
    elif args.tag:
        m2_path = str(REPORTS_DIR / f"attack_surface_{args.tag}_latest.json")
    else:
        m2_path = str(REPORTS_DIR / "attack_surface_latest.json")
    m2_data = load_attack_surface_report(m2_path)
    if not m2_data:
        return

    assets = m2_data.get("assets", [])
    if not assets:
        print("[!] M2 报告中无资产数据")
        return

    # 按优先级过滤
    filtered = filter_by_level(assets, min_level=args.level)
    if not filtered:
        print(f"[!] 没有 >= {args.level} 级别的资产")
        return

    # 指定 IP 过滤
    if args.target_ip:
        filtered = [a for a in filtered if a.get("ip") == args.target_ip]
        if not filtered:
            print(f"[!] IP {args.target_ip} 不在报告的 {args.level} 资产中")
            return

    print(f"[*] 加载 {len(filtered)} 个 {args.level}+ 资产待验证")

    # 读取 M1 指纹
    m1_fingerprints = {}
    if not args.no_fp:
        unique_ips = list({a["ip"] for a in filtered})
        for ip in unique_ips:
            m1 = load_m1_report_for_ip(ip)
            if m1:
                fps = get_fingerprints_from_m1(m1)
                m1_fingerprints.update(fps)
        print(f"[*] 加载 {len(m1_fingerprints)} 个 M1 指纹报告")

    # 构建匹配器
    matcher = FingerprintMatcher(fp_rules, cve_fp_rules)

    # 构建验证计划
    plan = build_verification_plan(
        filtered, m1_fingerprints, cve_fp_rules, sources, matcher
    )

    if not plan:
        print("[*] 没有匹配到任何 CVE，验证计划为空")
        return

    print(f"[*] 生成验证计划: {len(plan)} 个目标")

    # 打印待确认列表
    print_verification_plan(plan)

    # 交互执行
    with KaliConnector() as k:
        poc = PoCVerification(k)
        results = interactive_confirm(plan, poc, auto_execute=args.execute)

    # 生成报告
    output_path = Path(args.output) if args.output else None
    report = generate_report(
        datetime.now().strftime("%Y-%m-%d %H:%M"),
        plan,
        results,
        output_path,
    )

    # 汇总输出
    print()
    print("=" * 60)
    print("验证完成汇总")
    print(f"  总目标:    {report['total_targets']}")
    print(f"  待确认:    {report['pending_confirm']}")
    print(f"  已验证:    {report['verified']}")
    print(f"  已排除:    {report['excluded']}")
    print("=" * 60)


if __name__ == "__main__":
    main()
