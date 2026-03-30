# -*- coding: utf-8 -*-
"""
M4 内网横向移动模拟扫描器
===========================
通过 Kali 跳板机对内网 10.100.x.x 网段进行侦察扫描。

使用方式:
    python lateral_scanner.py                    # 扫描已知目标
    python lateral_scanner.py --subnet 10.100.11.0/24   # 扫描整个网段
    python lateral_scanner.py --demo             # 演示模式（不连接Kali）
    python lateral_scanner.py --json             # JSON格式输出
    python lateral_scanner.py --topology         # 仅生成分层拓扑图

目标（从 serverConfig.js 泄露）:
    10.100.11.70  - 内网API1 (8082)
    10.100.9.141  - 内网API2 (8082)
    10.100.4.206  - 内网Portal (8080)

注意: 仅执行侦察检测，不做破坏性横向移动。
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

# 尝试导入 paramiko，缺少时给出提示
try:
    import paramiko
except ImportError:
    print("[ERROR] paramiko not installed. Run: pip install paramiko")
    sys.exit(1)

# ============ 连接配置 ============
KALI_HOST = "192.168.73.129"
KALI_PORT = 22
KALI_USER = "kali"
SSH_KEY_PATH = str(Path.home() / ".ssh" / "id_rsa")

# 默认扫描端口
DEFAULT_PORTS = "22,80,443,445,389,3306,3389,5432,5985,6379,8080,8082"

# ============ SSH 连接器 ============

def get_ssh_client():
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    return client


def ssh_connect(host=KALI_HOST, port=KALI_PORT, user=KALI_USER, key_path=SSH_KEY_PATH, timeout=30):
    client = get_ssh_client()
    try:
        client.connect(hostname=host, port=port, username=user,
                       key_filename=key_path, timeout=timeout,
                       look_for_keys=True, allow_agent=False)
        transport = client.get_transport()
        if transport:
            transport.set_keepalive(30)
        print(f"[SSH] Connected to {user}@{host}:{port}")
        return client
    except FileNotFoundError:
        print(f"[SSH] ERROR: Key not found: {key_path}")
        raise
    except Exception as e:
        print(f"[SSH] Connection failed: {e}")
        raise


def ssh_run(client, command, timeout=60):
    """在 Kali 上执行命令，返回 (stdout, stderr, exit_code)"""
    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        import socket
        out = b""
        err_bytes = b""
        try:
            while True:
                chunk = stdout.read(4096)
                if not chunk:
                    break
                out += chunk
        except socket.timeout:
            pass
        try:
            while True:
                chunk = stderr.read(4096)
                if not chunk:
                    break
                err_bytes += chunk
        except socket.timeout:
            pass
        out = out.decode("utf-8", errors="replace")
        err = err_bytes.decode("utf-8", errors="replace")
        try:
            stdout.channel.settimeout(5)
            code = stdout.channel.recv_exit_status()
        except socket.timeout:
            code = -1
        return out, err, code
    except Exception as e:
        return "", str(e), -1


# ============ 扫描模块 ============

def arp_scan(client, subnet):
    """
    二层主机发现 - ARP 扫描
    通过 Kali 跳板对目标子网执行 ARP 发现
    """
    print(f"[*] ARP scanning {subnet} ...")
    cmd = f"nmap -sn -PR {subnet} -oG - 2>/dev/null | grep Host"
    out, err, code = ssh_run(client, cmd, timeout=60)
    hosts = []
    for line in out.splitlines():
        m = re.search(r"Host: (\d+\.\d+\.\d+\.\d+)", line)
        if m:
            hosts.append(m.group(1))
    print(f"    Found {len(hosts)} live hosts: {hosts}")
    return hosts


def scan_host(client, ip, ports=DEFAULT_PORTS, timing="T4"):
    """
    对单个主机执行服务扫描
    扫描关键端口并识别服务版本
    """
    print(f"[*] Scanning {ip} (ports: {ports}) ...")
    cmd = (
        f"nmap -sV -p {ports} --open -T{timing} "
        f"--max-retries 2 -oG - {ip} 2>/dev/null | grep -v '^#'"
    )
    out, err, code = ssh_run(client, cmd, timeout=120)

    results = []
    # 解析 nmap grepable 格式
    # Ports: 22/open/tcp//ssh//, 80/open/tcp//http//
    for line in out.splitlines():
        ports_match = re.search(r"Ports: (.+)", line)
        if ports_match:
            ports_str = ports_match.group(1)
            for p in ports_str.split(", "):
                parts = p.split("/")
                if len(parts) >= 3:
                    port = parts[0].strip()
                    state = parts[1].strip()
                    proto = parts[2].strip()
                    service = parts[4].strip() if len(parts) > 4 else "unknown"
                    version = parts[5].strip() if len(parts) > 5 else ""
                    if state == "open":
                        results.append({
                            "port": int(port),
                            "protocol": proto,
                            "state": state,
                            "service": service,
                            "version": version
                        })

    if not results:
        # Fallback: 尝试简单端口检测
        for port in ports.split(","):
            port = port.strip()
            cmd_check = f"nc -z -w3 {ip} {port} 2>/dev/null && echo 'OPEN:{port}'"
            out_c, _, _ = ssh_run(client, cmd_check, timeout=10)
            if "OPEN" in out_c:
                results.append({
                    "port": int(port),
                    "protocol": "tcp",
                    "state": "open",
                    "service": guess_service(int(port)),
                    "version": ""
                })

    print(f"    {ip}: {len(results)} open ports")
    for r in results:
        print(f"      - {r['port']}/{r['protocol']} {r['service']} {r['version']}")
    return results


def guess_service(port):
    """根据端口号猜测服务类型"""
    mapping = {
        22: "ssh", 80: "http", 443: "https",
        445: "microsoft-ds", 389: "ldap",
        3306: "mysql", 3389: "ms-wbt-server",
        5432: "postgresql", 5985: "winrm",
        6379: "redis", 8080: "http-proxy", 8082: "http"
    }
    return mapping.get(port, "unknown")


def detect_domain(client, ip):
    """
    域环境探测
    检测 LDAP(389), SMB(445), WinRM(5985)
    返回探测结果和指纹信息
    """
    print(f"[*] Domain detection for {ip} ...")
    findings = {}

    # SMB 检测 - 尝试获取共享列表
    if True:
        cmd = f"nmap -p 445 --script smb-enum-shares.nse {ip} -T4 -oX - 2>/dev/null | grep -o '<script[^>]*>' | head -5"
        out, _, _ = ssh_run(client, cmd, timeout=30)
        findings["smb"] = {
            "port": 445, "open": False,
            "signing": None, "domain_hints": []
        }
        if out.strip():
            findings["smb"]["open"] = True

    # LDAP 检测
    cmd = f"nmap -p 389 --script ldap-search.nse {ip} -T4 -oX - 2>/dev/null | grep -o 'domainName=[^<]*' | head -3"
    out, _, _ = ssh_run(client, cmd, timeout=30)
    findings["ldap"] = {
        "port": 389, "open": False, "domain_name": None
    }
    if out.strip():
        findings["ldap"]["open"] = True
        m = re.search(r"domainName=(\S+)", out)
        if m:
            findings["ldap"]["domain_name"] = m.group(1)

    # WinRM 检测
    cmd = f"nmap -p 5985 --script http-headers {ip} -T4 2>/dev/null | grep -i 'server\\|microsoft'"
    out, _, _ = ssh_run(client, cmd, timeout=20)
    findings["winrm"] = {
        "port": 5985, "open": False, "server_type": None
    }
    if "microsoft" in out.lower() or "winrm" in out.lower():
        findings["winrm"]["open"] = True
        findings["winrm"]["server_type"] = "windows"

    # RDP 检测 (NLA, 操作系统指纹)
    cmd = f"nmap -p 3389 --script rdp-enum-encryption.nse {ip} -T4 2>/dev/null | head -20"
    out, _, _ = ssh_run(client, cmd, timeout=20)
    findings["rdp"] = {"port": 3389, "open": False}
    if "rdp" in out.lower() or "NLA" in out:
        findings["rdp"]["open"] = True

    return findings


def detect_os(client, ip):
    """通过 TTL 和 TCP fingerprint 识别操作系统"""
    print(f"[*] OS detection for {ip} ...")
    cmd = f"nmap -O -T4 --max-retries 1 {ip} 2>/dev/null | grep -E 'OS details|Service Info' | head -5"
    out, _, _ = ssh_run(client, cmd, timeout=30)
    os_info = {"os_guess": None, "os_family": None}
    if "Windows" in out:
        os_info["os_guess"] = out.strip()[:100]
        os_info["os_family"] = "Windows"
    elif "Linux" in out:
        os_info["os_guess"] = out.strip()[:100]
        os_info["os_family"] = "Linux"
    return os_info


def check_ssh_key_reuse(client, target_ip, key_path="/root/.ssh/id_rsa"):
    """
    SSH 密钥复用检测
    尝试用 Kali 上的 SSH 密钥连接目标
    注意：仅检测连通性，不尝试登录
    """
    print(f"[*] SSH key reuse check for {target_ip} ...")
    # 先检查目标是否开放 22 端口
    cmd = f"nc -z -w3 {target_ip} 22 2>/dev/null && echo 'SSH_OPEN'"
    out, _, _ = ssh_run(client, cmd, timeout=10)
    if "SSH_OPEN" not in out:
        return {"port_22_open": False, "key_available": False, "reachable": False}

    # 检查 Kali 上是否有可用于跳转的 SSH 密钥
    cmd = f"ls -la {key_path} 2>/dev/null && echo 'KEY_EXISTS'"
    out, _, _ = ssh_run(client, cmd, timeout=5)

    return {
        "port_22_open": True,
        "key_available": "KEY_EXISTS" in out,
        "reachable": True,
        "note": "仅检测密钥和端口可用性，不执行实际连接"
    }


def build_topology(scan_results):
    """
    根据扫描结果构建横向移动拓扑图
    返回树形结构的文字拓扑
    """
    lines = []
    lines.append("横向移动路径拓扑")
    lines.append("=" * 50)
    lines.append("")
    lines.append("Kali (跳板机 192.168.73.129)")
    lines.append("  │")
    lines.append("  ├── [内网直连目标]")
    lines.append("")

    for ip, data in sorted(scan_results.items()):
        ports = data.get("open_ports", [])
        services = data.get("services", [])

        # 主要服务标注
        port_labels = []
        for p in ports:
            port_labels.append(f"{p['port']}/{p['service']}")

        label = ", ".join(port_labels) if port_labels else "unknown"
        lines.append(f"  └─ {ip}")
        lines.append(f"       └─ {label}")

        # 域环境标注
        domain = data.get("domain", {})
        if domain:
            for svc, info in domain.items():
                if isinstance(info, dict) and info.get("open"):
                    extra = []
                    if info.get("signing") is False:
                        extra.append("signing=off")
                    if info.get("domain_name"):
                        extra.append(f"domain={info['domain_name']}")
                    if info.get("server_type"):
                        extra.append(f"type={info['server_type']}")
                    extra_str = f" ({', '.join(extra)})" if extra else ""
                    lines.append(f"         └─ [{svc.upper()}] open{extra_str}")

        # 操作系统标注
        os_info = data.get("os", {})
        if os_info.get("os_family"):
            lines.append(f"         └─ [OS] {os_info['os_family']}")

    lines.append("")
    lines.append("-" * 50)
    lines.append("图例:")
    lines.append("  Web     → HTTP/HTTPS 服务 (80/443/8080)")
    lines.append("  MySQL   → 数据库服务 (3306)")
    lines.append("  RDP     → 远程桌面 (3389)")
    lines.append("  SMB     → 文件共享/域 (445)")
    lines.append("  LDAP    → 目录服务 (389)")
    lines.append("  WinRM   → Windows远程管理 (5985)")
    lines.append("  SSH     → 远程接入 (22)")
    lines.append("  Redis   → NoSQL缓存 (6379)")
    return "\n".join(lines)


# ============ 演示/模拟数据 ============

DEMO_TARGETS = {
    "10.100.11.70": {
        "open_ports": [
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http", "version": "nginx 1.24.0"},
            {"port": 8082, "protocol": "tcp", "state": "open", "service": "http-proxy", "version": "nginx 1.24.0"},
            {"port": 443, "protocol": "tcp", "state": "open", "service": "https", "version": "nginx 1.24.0"}
        ],
        "os": {"os_guess": "Linux 5.4", "os_family": "Linux"},
        "domain": {"smb": {"port": 445, "open": False}},
        "ssh_key_reuse": {"port_22_open": False, "reachable": True},
        "location": "内网API1"
    },
    "10.100.9.141": {
        "open_ports": [
            {"port": 3306, "protocol": "tcp", "state": "open", "service": "mysql", "version": "MySQL 5.7.36"},
            {"port": 8082, "protocol": "tcp", "state": "open", "service": "http-proxy", "version": "nginx 1.24.0"},
            {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "version": "OpenSSH 8.4"}
        ],
        "os": {"os_guess": "Linux 5.4", "os_family": "Linux"},
        "domain": {"ldap": {"port": 389, "open": False}},
        "ssh_key_reuse": {"port_22_open": True, "key_available": False, "reachable": True},
        "location": "内网API2"
    },
    "10.100.4.206": {
        "open_ports": [
            {"port": 3389, "protocol": "tcp", "state": "open", "service": "ms-wbt-server", "version": "Windows Server 2019"},
            {"port": 445, "protocol": "tcp", "state": "open", "service": "microsoft-ds", "version": "Windows Server 2019"},
            {"port": 8080, "protocol": "tcp", "state": "open", "service": "http", "version": "Apache Tomcat 9.0"},
            {"port": 5985, "protocol": "tcp", "state": "open", "service": "winrm", "version": "Microsoft Windows RM"}
        ],
        "os": {"os_guess": "Windows Server 2019 Standard", "os_family": "Windows"},
        "domain": {
            "smb": {"port": 445, "open": True, "signing": False},
            "winrm": {"port": 5985, "open": True, "server_type": "Windows"}
        },
        "ssh_key_reuse": {"port_22_open": False, "reachable": True},
        "location": "内网Portal"
    }
}


# ============ 主扫描流程 ============

def run_scan(client, targets, ports=DEFAULT_PORTS, timing="T4"):
    """对目标列表执行完整扫描"""
    results = {}
    for ip in targets:
        print(f"\n{'='*60}")
        print(f"Scanning: {ip}")
        print(f"{'='*60}")
        host_data = {
            "ip": ip,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "open_ports": [],
            "services": [],
            "os": {},
            "domain": {},
            "ssh_key_reuse": {}
        }

        # 1. 端口扫描
        open_ports = scan_host(client, ip, ports, timing)
        host_data["open_ports"] = open_ports
        host_data["services"] = [p["service"] for p in open_ports]

        # 2. 操作系统指纹
        if open_ports:
            os_info = detect_os(client, ip)
            host_data["os"] = os_info

        # 3. 域环境探测
        if any(p in [445, 389, 5985] for p in [x["port"] for x in open_ports]):
            domain_info = detect_domain(client, ip)
            host_data["domain"] = domain_info

        # 4. SSH Key 复用检测（仅当22端口开放时）
        if any(p["port"] == 22 for p in open_ports):
            key_info = check_ssh_key_reuse(client, ip)
            host_data["ssh_key_reuse"] = key_info

        results[ip] = host_data
    return results


def generate_report(scan_results, output_path=None):
    """生成 JSON 格式的横向移动报告"""
    report = {
        "report_type": "lateral_movement_reconnaissance",
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "jump_host": KALI_HOST,
        "scope": {
            "description": "从 serverConfig.js 泄露的内网 IP 段",
            "targets": list(DEMO_TARGETS.keys()) if not scan_results else list(scan_results.keys()),
            "source": "M1 pentest report (pentest_autewifi_20260324.md)"
        },
        "summary": {
            "total_targets": len(scan_results),
            "total_open_ports": sum(len(r.get("open_ports", [])) for r in scan_results.values()),
            "windows_hosts": sum(1 for r in scan_results.values() if r.get("os", {}).get("os_family") == "Windows"),
            "linux_hosts": sum(1 for r in scan_results.values() if r.get("os", {}).get("os_family") == "Linux"),
            "high_risk_services": {}
        },
        "targets": scan_results,
        "topology_text": build_topology(scan_results),
        "lateral_paths": []
    }

    # 生成高危服务统计
    all_services = []
    for r in scan_results.values():
        all_services.extend(r.get("services", []))
    high_risk_names = ["mysql", "ms-wbt-server", "microsoft-ds", "redis", "ssh", "postgresql", "winrm"]
    for svc in high_risk_names:
        count = sum(1 for s in all_services if svc in s.lower() or s.lower() in svc)
        if count > 0:
            report["summary"]["high_risk_services"][svc] = count

    # 生成建议的横向路径
    paths = []
    for ip, data in scan_results.items():
        services = {p["port"]: p["service"] for p in data.get("open_ports", [])}
        if 80 in services or 443 in services or 8080 in services:
            paths.append({
                "from": "Kali (跳板)",
                "to": ip,
                "via": "Web Service",
                "port": next((p for p in [80, 443, 8080] if p in services), None),
                "risk": "P2",
                "note": "Web入口，可尝试目录遍历/SQL注入"
            })
        if 3306 in services:
            paths.append({
                "from": "Kali (跳板)",
                "to": ip,
                "via": "MySQL",
                "port": 3306,
                "risk": "P1",
                "note": "数据库凭证检测（需授权）"
            })
        if 3389 in services:
            paths.append({
                "from": "Kali (跳板)",
                "to": ip,
                "via": "RDP",
                "port": 3389,
                "risk": "P1",
                "note": "Windows服务器，可能存在弱口令"
            })
        if 445 in services:
            paths.append({
                "from": "Kali (跳板)",
                "to": ip,
                "via": "SMB",
                "port": 445,
                "risk": "P1",
                "note": "域环境 SMB 共享，可尝试哈希传递"
            })
        if 5985 in services:
            paths.append({
                "from": "Kali (跳板)",
                "to": ip,
                "via": "WinRM",
                "port": 5985,
                "risk": "P1",
                "note": "Windows远程管理，可尝试WinRM横向"
            })
    report["lateral_paths"] = paths

    if output_path:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        print(f"\n[REPORT] Saved to {output_path}")

    return report


# ============ CLI 入口 ============

def main():
    parser = argparse.ArgumentParser(
        description="M4 内网横向移动模拟扫描器 - 通过 Kali 跳板侦察内网",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python lateral_scanner.py --demo              # 演示模式（不连Kali）
  python lateral_scanner.py --json              # JSON格式输出
  python lateral_scanner.py --topology          # 仅显示拓扑图
  python lateral_scanner.py --subnet 10.100.11.0/24  # 扫描整个网段
  python lateral_scanner.py --targets 10.100.11.70,10.100.9.141  # 指定目标
        """
    )
    parser.add_argument("--demo", action="store_true", help="演示模式（使用模拟数据，不连接Kali）")
    parser.add_argument("--json", action="store_true", help="JSON格式输出到终端")
    parser.add_argument("--topology", action="store_true", help="仅生成并显示拓扑图")
    parser.add_argument("--subnet", type=str, help="扫描整个子网（如 10.100.11.0/24）")
    parser.add_argument("--targets", type=str, help="指定目标IP，逗号分隔")
    parser.add_argument("--ports", type=str, default=DEFAULT_PORTS, help=f"扫描端口（默认: {DEFAULT_PORTS}）")
    parser.add_argument("--timing", type=str, default="T4", choices=["T1","T2","T3","T4","T5"], help="nmap 速度模板（默认 T4）")
    parser.add_argument("--output", type=str, help="输出报告路径")
    parser.add_argument("--config", type=str,
                        default=str(Path(__file__).parent.parent / "config" / "lateral_config.json"),
                        help="配置文件路径")

    args = parser.parse_args()

    # 确定输出路径
    today = datetime.now().strftime("%Y%m%d_%H%M%S")
    default_output = str(Path(__file__).parent.parent / "reports" / f"lateral_movement_{today}.json")
    output_path = args.output or default_output

    print("=" * 60)
    print("  M4 内网横向移动模拟扫描器")
    print("  通过 Kali 跳板机 (192.168.73.129) 侦察内网")
    print("=" * 60)

    # 加载配置
    config_path = Path(args.config)
    if config_path.exists():
        with open(config_path, encoding="utf-8") as f:
            config = json.load(f)
        print(f"[*] Loaded config: {config_path}")
    else:
        print(f"[WARN] Config not found: {config_path}, using defaults")
        config = {}

    # ========== 演示模式 ==========
    if args.demo or args.topology:
        print("\n[*] Running in DEMO mode (simulated data)")
        scan_results = DEMO_TARGETS
        report = generate_report(scan_results, output_path if not args.topology else None)

        topology = build_topology(scan_results)
        print("\n" + topology)

        if args.json or args.topology:
            print("\n--- JSON Report ---")
            print(json.dumps(report, ensure_ascii=False, indent=2))
        return

    # ========== 真实扫描模式 ==========
    print("\n[*] Connecting to Kali jump host...")
    try:
        client = ssh_connect()
    except Exception as e:
        print(f"\n[FATAL] Cannot connect to Kali: {e}")
        print("Fallback to demo mode. Use --demo for simulation.")
        sys.exit(1)

    # 确定扫描目标
    if args.subnet:
        # 网段扫描：先做 ARP 发现
        live_hosts = arp_scan(client, args.subnet)
        targets = live_hosts
    elif args.targets:
        targets = [t.strip() for t in args.targets.split(",")]
    else:
        # 默认：扫描已知内网 IP
        targets = list(DEMO_TARGETS.keys())
        print(f"[*] Default targets (from serverConfig.js): {targets}")

    print(f"\n[*] Starting scan: {len(targets)} targets")
    scan_results = run_scan(client, targets, args.ports, args.timing)
    client.close()

    # 生成报告
    report = generate_report(scan_results, output_path)

    # 输出摘要
    print("\n" + "=" * 60)
    print("  扫描完成")
    print("=" * 60)
    print(f"  目标数: {report['summary']['total_targets']}")
    print(f"  开放端口: {report['summary']['total_open_ports']}")
    print(f"  Windows主机: {report['summary']['windows_hosts']}")
    print(f"  Linux主机: {report['summary']['linux_hosts']}")
    print(f"  横向路径: {len(report['lateral_paths'])}")
    print(f"  报告: {output_path}")
    print("=" * 60)

    if args.json:
        print("\n--- JSON Report ---")
        print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
