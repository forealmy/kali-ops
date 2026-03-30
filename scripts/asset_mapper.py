# -*- coding: utf-8 -*-
"""
M1 全维度资产测绘 (Asset Mapper)
增强版 - 阶段化执行，每个阶段必须有代码执行，不许跳过不许猜测

用法:
    python asset_mapper.py "111.6.0.130"
    python asset_mapper.py "111.6.0.130:8080"
    python asset_mapper.py "111.6.0.0/24"
    python asset_mapper.py "host:port"
"""
import sys
import json
import time
import re
import os
import socket
import ipaddress
from datetime import datetime
from pathlib import Path
from collections import defaultdict

# ==================== 路径配置 ====================
SCRIPT_DIR = Path(__file__).parent
SKILL_DIR = SCRIPT_DIR.parent
REPORT_DIR = SKILL_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)
sys.path.insert(0, str(SCRIPT_DIR))

from ssh_client import KaliConnector
from target_parser import parse_targets, format_targets


# ==================== 高危端口表 ====================
HIGH_RISK_PORTS = {
    21: "FTP匿名访问", 22: "SSH暴露", 23: "Telnet明文",
    445: "SMB共享", 1433: "MSSQL", 3306: "MySQL",
    3366: "MySQL(非标)", 3389: "RDP", 4443: "VPN Portal",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis未授权",
    8080: "HTTP代理", 8082: "Portal", 8443: "管理后台",
    8888: "AAA认证", 9000: "Webmin暴露", 9736: "Redis",
    16000: "通知管理", 27017: "MongoDB",
}

# CDN/WAF 特征
CDN_PATTERNS = {
    "Cloudflare": ["__cfduid", "cf-ray", "cloudflare", "cloudflared"],
    "AWS CloudFront": ["x-amz-cf-id", "x-amz-id-cf", "cloudfront"],
    "阿里云CDN": ["Alicdn", "alidns", "aliyuncs"],
    "腾讯云CDN": ["cdn/cache/eagleeye", "wanya.tencent.com"],
    "百度云加速": ["bce-gateway", "baidu.com"],
    "Nginx Cache": ["X-Cache-Status", "X-Cache"],
    "Varnish": ["X-Varnish", "varnish"],
    "Akamai": ["akamai", "akamaized"],
}
WAF_PATTERNS = {
    "Cloudflare": ["cloudflare-nginx", "__cf_chl_jschl_tk__"],
    "AWS WAF": ["AWSWAF", "awswaf"],
    "阿里云WAF": ["aliyundun", "aliyunwaf"],
    "腾讯WAF": ["qcloudwaf", "waf.tencent"],
    "Nginx WAF": ["ngx_waf", "lwaf"],
    "SQL注入拦截": ["sqlmap", "SQLMAP", "sql injection"],
}


# ==================== 阶段0: 目标解析 ====================
def phase0_parse_targets(raw_input):
    """阶段0: 解析目标（代码执行，不许跳过）"""
    print(f"[Phase 0] 目标解析")
    targets = parse_targets(raw_input)
    if not targets:
        print(f"  [错误] 无法解析目标: {repr(raw_input)}")
        return []
    print(f"  解析出 {len(targets)} 个目标")
    for t in targets[:10]:
        print(f"    {t['display']} (type={t['type']})")
    if len(targets) > 10:
        print(f"    ... 还有 {len(targets) - 10} 个")
    return targets


# ==================== 阶段1: IP归属查询 ====================
def phase1_ip_location(ip, k):
    """阶段1: 查询IP归属地（必须调用 cip.cc，不许猜测）"""
    print(f"[Phase 1] IP归属查询: {ip}")

    result = {
        "ip": ip,
        "source": "cip.cc",
        "raw": "",
        "country": "",
        "province": "",
        "city": "",
        "isp": "",
        "operator": "",
        "net_type": "",
    }

    # 方法1: cip.cc API (必须执行)
    out, err, code = k.run(
        f"curl -s --connect-timeout 8 -m 15 http://www.cip.cc/{ip}",
        timeout=20
    )
    if out:
        result["raw"] = out
        print(f"  cip.cc原始响应:\n{out[:300]}")

        for line in out.split("\n"):
            line_s = line.strip()
            if not line_s:
                continue
            # 常见格式: "IP  : 111.6.0.130"  "地址  : 中国 河南 新乡"  "运营商: 中国移动"
            for sep in ["  :  ", ":\t", ":\s", "\t"]:
                if sep in line_s:
                    parts = line_s.split(sep, 1)
                    if len(parts) == 2:
                        key = parts[0].strip()
                        val = parts[1].strip()
                        # 归属地
                        if any(kw in key for kw in ["地址", "归属地", "Location"]):
                            # 解析国家/省/市
                            tokens = re.split(r'[\s/]+', val)
                            if len(tokens) >= 1:
                                result["country"] = tokens[0] if "中国" in val or tokens[0] == "中国" else ""
                            if len(tokens) >= 2:
                                result["province"] = tokens[1]
                            if len(tokens) >= 3:
                                result["city"] = tokens[2]
                        # 运营商
                        if any(kw in key for kw in ["运营商", "ISP", "网络", "运营商"]):
                            result["isp"] = val
                            result["operator"] = val
                    break

        # 备选解析：正则直接搜索
        if not result["isp"]:
            isp_m = re.search(r'运营商[：:\s]+([^\s,，]+)', out)
            if isp_m:
                result["isp"] = isp_m.group(1)

        # 尝试从"中国 河南 新乡"这样的字符串提取
        location_m = re.search(r'中国\s+(河南|北京|上海|广东|深圳|浙江|江苏|山东|四川|湖北|湖南|河北|山西|陕西|辽宁|吉林|黑龙江|安徽|福建|江西|海南|贵州|云南|甘肃|青海|内蒙古|广西|西藏|宁夏|新疆|天津|重庆)', out)
        if location_m and not result["province"]:
            result["province"] = location_m.group(1)

    print(f"  归属: {result['country']} {result['province']} {result['city']} | ISP: {result['isp']}")
    return result


# ==================== 阶段2: 全端口扫描 ====================
def phase2_full_port_scan(ip, k, scan_24=False):
    """阶段2: 全端口扫描 + 服务版本检测"""
    print(f"[Phase 2] 端口扫描: {ip}")

    results = []

    # 如果是/24网段，先做存活主机发现
    live_hosts = []
    if scan_24:
        print(f"  执行/24网段存活主机发现...")
        out_ping, err_ping, code_ping = k.run(
            f"nmap -sn -T4 --max-retries 2 {ip}/24 -oG - 2>/dev/null | grep 'Up' | cut -d' ' -f2",
            timeout=60
        )
        if out_ping:
            for line in out_ping.strip().split("\n"):
                line = line.strip()
                if line and re.match(r'\d+\.\d+\.\d+\.\d+', line):
                    live_hosts.append(line)
        print(f"  存活主机: {live_hosts if live_hosts else '无'}")

    # 全端口扫描
    print(f"  执行全端口扫描: nmap -sV -p- -T4 --max-retries 2 {ip}")
    out, err, code = k.run(
        f"nmap -sV -p- -T4 --max-retries 2 {ip} -oN /tmp/nmap_full_{ip.replace('.', '_')}.txt",
        timeout=300
    )
    scan_raw = out[:2000] if out else ""

    # 解析nmap结果
    in_port_section = False
    for line in out.split("\n"):
        line = line.strip()

        # 开始端口部分
        if "PORT" in line and "STATE" in line and "SERVICE" in line:
            in_port_section = True
            continue
        if in_port_section and line.startswith("Nmap scan report"):
            in_port_section = False
            continue

        if in_port_section and "/tcp" in line:
            parts = line.split()
            if len(parts) >= 3:
                port_str = parts[0].replace("/tcp", "").replace("/udp", "")
                try:
                    port = int(port_str)
                except ValueError:
                    continue
                state = parts[1]
                service = parts[2] if len(parts) > 2 else "unknown"
                version = " ".join(parts[3:])[:80] if len(parts) > 3 else ""
                risk = HIGH_RISK_PORTS.get(port, "")
                results.append({
                    "port": port,
                    "protocol": "tcp",
                    "state": state,
                    "service": service,
                    "version": version,
                    "risk": risk,
                    "nmap_line": line,
                })

    # 去重（同端口只保留open的）
    seen = set()
    deduped = []
    for r in results:
        if r["port"] not in seen:
            seen.add(r["port"])
            deduped.append(r)
    results = deduped

    # 按端口排序
    results.sort(key=lambda x: x["port"])

    open_count = sum(1 for r in results if r["state"] == "open")
    print(f"  扫描完成: {len(results)} 个端口记录, {open_count} 个 open")

    for r in results:
        if r["state"] == "open":
            print(f"    :{r['port']} {r['service']} {r['version'][:40]}")

    return {"ports": results, "live_hosts": live_hosts, "nmap_raw": scan_raw}


# ==================== 阶段3: CDN/WAF 检测 ====================
def phase3_cdn_waf_detect(ip, port, proto, k):
    """阶段3: CDN/WAF 检测"""
    print(f"[Phase 3] CDN/WAF检测: {proto}://{ip}:{port}")

    result = {
        "port": port,
        "proto": proto,
        "is_cdn": False,
        "cdn_type": "",
        "is_waf": False,
        "waf_type": "",
        "cdn_evidence": [],
        "waf_evidence": [],
        "headers": {},
    }

    url = f"{proto}://{ip}:{port}"

    # 获取HTTP响应头
    h_out, h_err, h_code = k.run(
        f"curl -sI --connect-timeout 8 -m 15 -L {url}/ 2>&1",
        timeout=20
    )

    if not h_out:
        result["error"] = "无法获取HTTP头"
        return result

    # 解析响应头
    for line in h_out.split("\n"):
        line = line.strip()
        if ":" in line and not line.startswith("HTTP"):
            try:
                key, val = line.split(":", 1)
                result["headers"][key.strip().lower()] = val.strip()
            except Exception:
                pass

    headers_str = json.dumps(result["headers"])

    # CDN 检测
    for cdn_name, patterns in CDN_PATTERNS.items():
        for pattern in patterns:
            if pattern.lower() in headers_str.lower():
                result["is_cdn"] = True
                result["cdn_type"] = cdn_name
                result["cdn_evidence"].append(f"header匹配: {pattern}")
                break

    # Server头辅助判断
    server = result["headers"].get("server", "")
    if server:
        sv_lower = server.lower()
        if "cloudflare" in sv_lower:
            result["is_cdn"] = True
            result["cdn_type"] = "Cloudflare"
            result["cdn_evidence"].append(f"Server头: {server}")
        elif "cloudfront" in sv_lower:
            result["is_cdn"] = True
            result["cdn_type"] = "AWS CloudFront"
            result["cdn_evidence"].append(f"Server头: {server}")
        elif "broadcache" in sv_lower or "tencent" in sv_lower:
            result["is_cdn"] = True
            result["cdn_type"] = "腾讯云CDN"
            result["cdn_evidence"].append(f"Server头: {server}")

    # WAF 检测
    for waf_name, patterns in WAF_PATTERNS.items():
        for pattern in patterns:
            if pattern.lower() in headers_str.lower():
                result["is_waf"] = True
                result["waf_type"] = waf_name
                result["waf_evidence"].append(f"header匹配: {pattern}")
                break

    # X-Cache/X-Cache-Status 常见于CDN缓存
    x_cache = result["headers"].get("x-cache-status", result["headers"].get("x-cache", ""))
    if x_cache:
        result["cdn_evidence"].append(f"X-Cache: {x_cache}")

    # Via头（CDN Proxy）
    via = result["headers"].get("via", "")
    if via:
        result["cdn_evidence"].append(f"Via: {via}")

    print(f"  CDN: {'是 ' + result['cdn_type'] if result['is_cdn'] else '否'}")
    print(f"  WAF: {'是 ' + result['waf_type'] if result['is_waf'] else '否'}")
    if result["cdn_evidence"]:
        print(f"  CDN证据: {result['cdn_evidence'][:2]}")

    return result


# ==================== 阶段4: 协议指纹深度识别 ====================
def phase4_fingerprint(ip, port, proto, k):
    """阶段4: 协议指纹深度识别"""
    print(f"[Phase 4] 协议指纹: {proto}://{ip}:{port}")

    result = {
        "port": port,
        "proto": proto,
        "http_fingerprint": {},
        "tls_fingerprint": {},
        "ssh_banner": "",
        "self_signed_cert": False,
        "whatweb": "",
    }

    # 4.1 HTTP Server 指纹 (whatweb)
    url = f"{proto}://{ip}:{port}"
    ww_out, ww_err, ww_code = k.run(
        f"whatweb {url}/ 2>&1 | head -5",
        timeout=30
    )
    if ww_out and "ERROR" not in ww_out and ww_out.strip():
        result["whatweb"] = ww_out.strip()[:300]
        print(f"  WhatWeb: {result['whatweb'][:100]}")

    # 4.2 HTTP 头指纹（curl）
    h_out, h_err, h_code = k.run(
        f"curl -sI --connect-timeout 8 -m 15 -L {url}/ 2>&1",
        timeout=20
    )
    if h_out:
        http_fp = {}
        for line in h_out.split("\n"):
            line = line.strip()
            if ":" in line and not line.startswith("HTTP"):
                try:
                    k_key, k_val = line.split(":", 1)
                    http_fp[k_key.strip().lower()] = k_val.strip()
                except Exception:
                    pass
        result["http_fingerprint"] = http_fp
        server = http_fp.get("server", "")
        if server:
            print(f"  Server: {server}")

    # 4.3 TLS 指纹 (HTTPS端口)
    if proto == "https" or port in [443, 8443, 4443, 993, 995]:
        tls_out, tls_err, tls_code = k.run(
            f"echo | openssl s_client -connect {ip}:{port} -servername {ip} 2>&1 | head -30",
            timeout=15
        )
        if tls_out:
            tls_fp = {}
            # 提取证书信息
            cert_m = re.search(r'Subject: (.+)', tls_out)
            if cert_m:
                tls_fp["subject"] = cert_m.group(1).strip()
            issuer_m = re.search(r'Issuer: (.+)', tls_out)
            if issuer_m:
                tls_fp["issuer"] = issuer_m.group(1).strip()
            # 自签名检测
            if cert_m and issuer_m:
                subject = cert_m.group(1).strip()
                issuer = issuer_m.group(1).strip()
                if "CN=" in subject and subject == issuer:
                    result["self_signed_cert"] = True
                    tls_fp["self_signed"] = True
                    print(f"  [警告] 自签名证书: {subject}")
            # 协议版本
            version_m = re.search(r'Protocol.*TLSv[0-9.]+', tls_out)
            if version_m:
                tls_fp["protocol"] = version_m.group(0)
            cipher_m = re.search(r'Cipher    : ([A-Z0-9_]+)', tls_out)
            if cipher_m:
                tls_fp["cipher"] = cipher_m.group(1)
            result["tls_fingerprint"] = tls_fp
            if tls_fp.get("subject"):
                print(f"  TLS Subject: {tls_fp['subject']}")

    # 4.4 SSH 横幅 (SSH端口)
    if port == 22:
        ssh_out, ssh_err, ssh_code = k.run(
            f"ssh -V 2>&1; echo '---'; nc -w 3 {ip} {port} < /dev/null 2>&1 | head -3",
            timeout=10
        )
        if ssh_out:
            # SSH版本字符串通常在第一行
            first_line = ssh_out.strip().split("\n")[0]
            if "SSH" in first_line or re.search(r'SSH.*[0-9]', first_line):
                result["ssh_banner"] = first_line.strip()
                print(f"  SSH Banner: {result['ssh_banner']}")

    return result


# ==================== 阶段5: WHOIS/ASN 归属 ====================
def phase5_whois_asn(ip, k):
    """阶段5: WHOIS/ASN 查询"""
    print(f"[Phase 5] WHOIS/ASN查询: {ip}")

    result = {
        "ip": ip,
        "whois_raw": "",
        "asn": "",
        "isp": "",
        "net_name": "",
        "net_range": "",
        "description": "",
        "country": "",
        "route": "",
    }

    # whois 命令
    out, err, code = k.run(
        f"whois {ip} 2>/dev/null | head -40",
        timeout=20
    )

    if out:
        result["whois_raw"] = out[:1000]

        for line in out.split("\n"):
            line = line.strip()
            line_l = line.lower()

            # ASN
            if line_l.startswith("origin:") or line_l.startswith("origin_as:"):
                result["asn"] = line.split(":", 1)[-1].strip()
            elif "asn:" in line_l:
                m = re.search(r'asn[:\s]+([A-Z0-9]+)', line, re.I)
                if m:
                    result["asn"] = m.group(1)

            # ISP
            if any(kw in line_l for kw in ["netname:", "org-name:", "orgname:", "descr:"]):
                val = line.split(":", 1)[-1].strip()
                if not result["net_name"] and len(val) > 2:
                    result["net_name"] = val
                if not result["isp"] and any(isp in val for isp in ["China Mobile", "China Telecom", "China Unicom", "移动", "电信", "联通", "阿里云", "腾讯云", "华为", "AWS", "Amazon"]):
                    result["isp"] = val

            # NetRange
            if line_l.startswith("netrange:") or line_l.startswith("inetnum:") or line_l.startswith("CIDR:"):
                result["net_range"] = line.split(":", 1)[-1].strip()

            # Country
            if line_l.startswith("country:") or line_l.startswith("Country:"):
                result["country"] = line.split(":", 1)[-1].strip()

            # Route
            if line_l.startswith("route:") or line_l.startswith("route6:"):
                result["route"] = line.split(":", 1)[-1].strip()

        print(f"  ASN: {result['asn'] or '未知'} | ISP: {result['isp'] or '未知'}")
        print(f"  NetRange: {result['net_range'] or '未知'} | NetName: {result['net_name'] or '未知'}")

    else:
        # 备选: 通过 ipinfo.io API
        out2, err2, code2 = k.run(
            f"curl -s --connect-timeout 8 -m 15 https://ipinfo.io/{ip}/json 2>/dev/null",
            timeout=15
        )
        if out2 and "org" in out2:
            try:
                info = json.loads(out2)
                result["isp"] = info.get("org", "")
                result["net_range"] = info.get("city", "") + " " + info.get("region", "")
                result["asn"] = re.search(r'AS(\d+)', info.get("org", ""), re.I)
                if result["asn"]:
                    result["asn"] = "AS" + result["asn"].group(1)
                print(f"  ipinfo备用: ASN={result['asn']}, ISP={result['isp']}")
            except Exception:
                pass

    return result


# ==================== 阶段6: 网络拓扑关系 ====================
def phase6_network_topology(ip, k, is_cidr=False):
    """阶段6: 网络拓扑关系"""
    print(f"[Phase 6] 网络拓扑: {ip}{'/24' if is_cidr else ''}")

    result = {
        "ip": ip,
        "is_cidr": is_cidr,
        "subnet_live_hosts": [],
        "gateway": "",
        "dns_servers": [],
        "gateway_detected": False,
        "same_subnet_count": 0,
    }

    if not is_cidr:
        # 对单个IP，检查其所在的/24段是否有其他存活主机
        ip_parts = ip.split(".")
        if len(ip_parts) == 4:
            subnet_base = ".".join(ip_parts[:3])
            print(f"  探测同段存活主机: {subnet_base}.0/24")
            out, err, code = k.run(
                f"nmap -sn -T4 --max-retries 2 {subnet_base}.0/24 -oG - 2>/dev/null | grep 'Up' | cut -d' ' -f2",
                timeout=60
            )
            if out:
                for line in out.strip().split("\n"):
                    line = line.strip()
                    if line and re.match(r'\d+\.\d+\.\d+\.\d+', line) and line != ip:
                        result["subnet_live_hosts"].append(line)
            result["same_subnet_count"] = len(result["subnet_live_hosts"])
            print(f"  同段存活主机: {result['subnet_live_hosts'] if result['subnet_live_hosts'] else '无'}")

    # 检测网关 (尝试常见网关IP)
    ip_parts = ip.split(".")
    subnet_base = ""
    if len(ip_parts) == 4:
        subnet_base = ".".join(ip_parts[:3])
        # 常见网关: .1 和 .254
        for gw_suffix in ["1", "254"]:
            gw_ip = f"{subnet_base}.{gw_suffix}"
            if gw_ip == ip:
                continue
            ping_out, ping_err, ping_code = k.run(
                f"nmap -sn -T4 --max-retries 1 -PM {gw_ip} 2>/dev/null | grep -i 'host is up'",
                timeout=10
            )
            if ping_out and "up" in ping_out.lower():
                result["gateway"] = gw_ip
                result["gateway_detected"] = True
                print(f"  检测到网关: {gw_ip}")
                break

    # DNS服务器检测 (常用DNS IP)
    dns_ips = ["8.8.8.8", "114.114.114.114", "1.1.1.1"]
    for dns_ip in dns_ips:
        # 尝试通过ping检测DNS可达性
        dns_out, dns_err, dns_code = k.run(
            f"nmap -sn -T4 --max-retries 1 -PS53 {dns_ip} 2>/dev/null | grep -i 'host is up'",
            timeout=10
        )
        if dns_out and "up" in dns_out.lower():
            if dns_ip not in result["dns_servers"]:
                result["dns_servers"].append(dns_ip)

    # ARP表检查
    arp_out, arp_err, arp_code = k.run(
        "arp -a 2>/dev/null | head -20",
        timeout=10
    )
    if arp_out:
        for line in arp_out.strip().split("\n"):
            m = re.search(r'(\d+\.\d+\.\d+\.\d+).*?(([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})', line)
            if m:
                found_ip = m.group(1)
                mac = m.group(2)
                if subnet_base and found_ip.startswith(subnet_base):
                    result["subnet_live_hosts"].append(found_ip)

    # 去重
    result["subnet_live_hosts"] = list(set(result["subnet_live_hosts"]))
    result["same_subnet_count"] = len(result["subnet_live_hosts"])

    print(f"  拓扑完成: 同段主机={result['same_subnet_count']}, 网关={result['gateway'] or '未检测到'}, DNS={result['dns_servers']}")

    return result


# ==================== 主扫描流程 ====================
def _resolve_hostname(host):
    """解析主机名为IP地址，支持 socket.gethostbyname 和 /etc/hosts 格式"""
    import socket
    try:
        # 尝试 DNS 解析
        addr = socket.gethostbyname(host)
        print(f"  [DNS解析] {host} -> {addr}")
        return addr
    except socket.gaierror:
        # DNS 解析失败，返回原值（可能是IP）
        print(f"  [DNS解析] {host} 解析失败，尝试其他方式...")
        return host


def scan_single_target(target_obj):
    """扫描单个目标对象，返回完整报告"""
    host = target_obj["host"]
    port = target_obj.get("port")
    original = target_obj["original"]
    is_cidr = target_obj["type"] in ["cidr", "ip_range"]

    # 判断IP类型
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    # Bug Fix #1: 如果是主机名（非IP），先解析为IP
    if not is_ip and not is_cidr:
        resolved = _resolve_hostname(host)
        if resolved != host:
            host = resolved
            # 重新验证是否变成了有效IP
            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False
            # 如果是 CIDR 格式，重新判断
            if "/" in host:
                try:
                    network = ipaddress.ip_network(host, strict=False)
                    is_cidr = True
                    is_ip = False
                except ValueError:
                    pass

    print(f"\n{'=' * 70}")
    print(f"目标: {host}{':' + str(port) if port else ''} (type={target_obj['type']})")
    print(f"{'=' * 70}")

    # 如果是CIDR网段，先提取基础IP
    scan_ip = host
    if "/" in host:
        network = ipaddress.ip_network(host, strict=False)
        scan_ip = str(network.network_address).replace("/", "")

    result = {
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "original_input": original,
        "resolved_ip": scan_ip,
        "target_type": target_obj["type"],
        "target_obj": target_obj,
        "phase1_ip_location": None,
        "phase2_port_scan": {"ports": [], "live_hosts": []},
        "phase3_cdn_waf": [],
        "phase4_fingerprints": [],
        "phase5_whois": {},
        "phase6_topology": {},
        "summary": {
            "open_ports": 0,
            "high_risk_ports": 0,
            "web_ports": 0,
            "cdn_detected": False,
            "waf_detected": False,
            "self_signed_cert": False,
            "asn": "",
            "isp": "",
            "location": "",
        },
    }

    try:
        # ===== Phase 1: IP归属查询 (必须执行) =====
        with KaliConnector() as k:
            result["phase1_ip_location"] = phase1_ip_location(scan_ip, k)
        time.sleep(1)

        # ===== Phase 2: 端口扫描 =====
        if is_cidr:
            # CIDR网段先做基础扫描
            with KaliConnector() as k:
                scan_result = phase2_full_port_scan(scan_ip, k, scan_24=True)
                result["phase2_port_scan"] = scan_result
                # 从存活主机获取端口信息
                ports_list = [p["port"] for p in scan_result["ports"]]
        elif port:
            # 单个端口指定
            with KaliConnector() as k:
                out_nmap, err_nmap, code_nmap = k.run(
                    f"nmap -sV -p {port} -T4 --max-retries 2 {scan_ip}",
                    timeout=60
                )
                scan_result = {"ports": [], "live_hosts": []}
                for line in out_nmap.split("\n"):
                    line = line.strip()
                    if "/tcp" in line and "open" in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            port_str = parts[0].replace("/tcp", "")
                            try:
                                p = int(port_str)
                                scan_result["ports"].append({
                                    "port": p,
                                    "protocol": "tcp",
                                    "state": "open",
                                    "service": parts[2] if len(parts) > 2 else "unknown",
                                    "version": " ".join(parts[3:])[:80] if len(parts) > 3 else "",
                                    "risk": HIGH_RISK_PORTS.get(p, ""),
                                })
                            except ValueError:
                                pass
                result["phase2_port_scan"] = scan_result
                ports_list = [port]
        else:
            # 全端口扫描
            with KaliConnector() as k:
                scan_result = phase2_full_port_scan(scan_ip, k, scan_24=False)
                result["phase2_port_scan"] = scan_result
                ports_list = [p["port"] for p in scan_result["ports"]]
        time.sleep(1)

        # ===== Phase 3: CDN/WAF 检测 (对HTTP端口) =====
        http_ports = [80, 443, 8080, 8081, 8082, 8000, 8008, 8443, 4443, 8888, 16000]
        for p in ports_list:
            proto = "https" if p in [443, 8443, 4443, 993, 995] else "http"
            if p in http_ports or result["phase2_port_scan"]["ports"]:
                port_info = next((x for x in result["phase2_port_scan"]["ports"] if x["port"] == p), None)
                if port_info and port_info.get("service") and ("http" in port_info["service"].lower() or "nginx" in port_info["service"].lower() or "apache" in port_info["service"].lower() or p in http_ports):
                    try:
                        with KaliConnector() as k:
                            cdn_result = phase3_cdn_waf_detect(scan_ip, p, proto, k)
                            result["phase3_cdn_waf"].append(cdn_result)
                            if cdn_result.get("is_cdn"):
                                result["summary"]["cdn_detected"] = True
                            if cdn_result.get("is_waf"):
                                result["summary"]["waf_detected"] = True
                    except Exception as e:
                        print(f"  CDN/WAF检测异常: {e}")
                    time.sleep(0.5)
        time.sleep(1)

        # ===== Phase 4: 协议指纹深度识别 =====
        for p in ports_list:
            proto = "https" if p in [443, 8443, 4443, 993, 995] else "http"
            try:
                with KaliConnector() as k:
                    fp_result = phase4_fingerprint(scan_ip, p, proto, k)
                    result["phase4_fingerprints"].append(fp_result)
                    if fp_result.get("self_signed_cert"):
                        result["summary"]["self_signed_cert"] = True
            except Exception as e:
                print(f"  指纹识别异常: {e}")
            time.sleep(0.5)
        time.sleep(1)

        # ===== Phase 5: WHOIS/ASN =====
        with KaliConnector() as k:
            result["phase5_whois"] = phase5_whois_asn(scan_ip, k)
        time.sleep(1)

        # ===== Phase 6: 网络拓扑 =====
        with KaliConnector() as k:
            result["phase6_topology"] = phase6_network_topology(scan_ip, k, is_cidr=is_cidr)
        time.sleep(1)

        # ===== 汇总统计 =====
        for p_info in result["phase2_port_scan"]["ports"]:
            if p_info["state"] == "open":
                result["summary"]["open_ports"] += 1
            if p_info.get("risk"):
                result["summary"]["high_risk_ports"] += 1
            if p in http_ports:
                result["summary"]["web_ports"] += 1

        loc = result["phase1_ip_location"]
        if loc:
            result["summary"]["location"] = f"{loc.get('country', '')} {loc.get('province', '')} {loc.get('city', '')}"
            result["summary"]["isp"] = loc.get("isp", "")

        whois = result["phase5_whois"]
        if whois.get("asn"):
            result["summary"]["asn"] = whois.get("asn")
        if whois.get("isp") and not result["summary"]["isp"]:
            result["summary"]["isp"] = whois.get("isp")

    except Exception as e:
        result["error"] = str(e)
        print(f"[错误] 扫描异常: {e}")
        import traceback
        traceback.print_exc()

    return result


# ==================== 批量扫描入口 ====================
def run_recon(target_text, full_scan=False):
    """
    主入口: 解析目标 → 逐个扫描 → 汇总报告

    Args:
        target_text: 任意格式的目标文本
        full_scan: 是否全端口扫描（默认只扫指定端口或top端口）
    """
    # Step 0: 解析目标
    targets = phase0_parse_targets(target_text)
    if not targets:
        return None

    # Step 1: 按IP分组
    by_ip = defaultdict(list)
    for t in targets:
        by_ip[t["host"]].append(t)

    # Step 2: 逐个IP扫描
    all_results = []
    for ip, t_list in by_ip.items():
        # 取第一个目标对象作为主扫描对象
        primary_target = t_list[0]
        # 如果有指定端口，用第一个指定的
        for t in t_list:
            if t.get("port") is not None:
                primary_target = t
                break
        r = scan_single_target(primary_target)
        if r:
            all_results.append(r)
        time.sleep(2)

    # Step 3: 生成汇总报告
    tag = all_results[0]["resolved_ip"] if len(all_results) == 1 else "batch"
    out_path = REPORT_DIR / f"asset_{tag.replace('.', '_')}_latest.json"

    summary = {
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_targets": len(all_results),
        "total_open_ports": sum(r["summary"]["open_ports"] for r in all_results),
        "total_high_risk": sum(r["summary"]["high_risk_ports"] for r in all_results),
        "cdns_detected": [r["resolved_ip"] for r in all_results if r["summary"]["cdn_detected"]],
        "wafs_detected": [r["resolved_ip"] for r in all_results if r["summary"]["waf_detected"]],
    }

    # 重建targets结构（按原始要求格式）
    targets_out = []
    for r in all_results:
        targets_out.append({
            "display": r["target_obj"]["display"],
            "host": r["resolved_ip"],
            "port": r["target_obj"].get("port"),
            "type": r["target_type"],
        })

    report = {
        "scan_time": summary["scan_time"],
        "summary": summary,
        "targets": targets_out,
        "results": all_results,  # 详细结果
    }

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    print(f"\n{'=' * 70}")
    print("扫描完成!")
    print(f"总目标: {summary['total_targets']} | 开放端口: {summary['total_open_ports']} | 高危: {summary['total_high_risk']}")
    print(f"CDN目标: {summary['cdns_detected'] or '无'}")
    print(f"WAF目标: {summary['wafs_detected'] or '无'}")
    print(f"报告: {out_path}")
    print(f"{'=' * 70}")

    # 打印快速汇总
    print("\n快速汇总:")
    for r in all_results:
        open_ports = [f":{p['port']}({p['service']})" for p in r["phase2_port_scan"]["ports"] if p["state"] == "open"]
        loc = r["summary"]["location"]
        isp = r["summary"]["isp"]
        asn = r["summary"]["asn"]
        cdn_tag = " [CDN]" if r["summary"]["cdn_detected"] else ""
        waf_tag = " [WAF]" if r["summary"]["waf_detected"] else ""
        print(f"  {r['resolved_ip']} ({loc} {isp}){cdn_tag}{waf_tag}")
        print(f"    端口: {', '.join(open_ports) if open_ports else '无开放端口'}")
        if asn:
            print(f"    ASN: {asn}")

    return report


# ==================== CLI ====================
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("M1 全维度资产测绘")
        print("用法:")
        print("  python asset_mapper.py 111.6.0.130")
        print("  python asset_mapper.py 111.6.0.130:8080")
        print("  python asset_mapper.py 111.6.0.0/24")
        print("  python asset_mapper.py \"111.6.0.130\\n111.6.0.158:8080\"")
    else:
        target = " ".join(sys.argv[1:])
        run_recon(target)
