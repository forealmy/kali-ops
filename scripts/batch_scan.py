# -*- coding: utf-8 -*-
"""
批量资产测绘脚本 - 通过SSH连接Kali执行
"""
import sys
import os
import json
import re
import time
from datetime import datetime

# 添加scripts目录到path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ssh_client import KaliConnector

# 目标配置
TARGET_IPS = [
    "111.6.0.130",
    "111.6.0.131",
    "111.6.0.132",
    "111.6.0.133",
    "111.6.0.134",
]

TARGET_PORTS = "31697,16100,63801,33062,22100,3690,57017,10017,32697"

REPORT_PATH = "/home/kali/batch_scan_latest.json"
LOCAL_REPORT_PATH = r"C:\Users\qq110\.openclaw\workspace\skills\kali-ops\reports\batch_scan_latest.json"

def get_http_info(ip, port):
    """获取HTTP服务信息"""
    result = {
        "http_title": "",
        "http_server": "",
        "favicon_desc": "",
        "http_banner": "",
    }
    
    proto = "http"
    
    try:
        # curl -sI 获取HTTP头
        cmd = f"curl -sI --connect-timeout 5 -m 5 {proto}://{ip}:{port}/ 2>&1 | head -20"
        out, err, code = kali.run(cmd, timeout=15)
        result["http_banner"] = out[:500] if out else ""
        
        # 提取Server头
        server_match = re.search(r'[Ss]erver:\s*(.+)', out)
        if server_match:
            result["http_server"] = server_match.group(1).strip()
        
        # curl -s 获取页面内容提取title
        cmd = f"curl -s --connect-timeout 5 -m 5 {proto}://{ip}:{port}/ 2>&1"
        out, err, code = kali.run(cmd, timeout=15)
        
        # 提取title
        title_match = re.search(r'<title[^>]*>([^<]+)</title>', out, re.IGNORECASE)
        if title_match:
            result["http_title"] = title_match.group(1).strip()
        else:
            result["http_title"] = out[:100].strip() if out else ""
        
        # whatweb指纹
        cmd = f"whatweb --no-errors {proto}://{ip}:{port}/ 2>&1 | head -5"
        out, err, code = kali.run(cmd, timeout=20)
        result["whatweb"] = out.strip()[:300] if out else ""
        
        # 下载favicon
        favicon_path = f"/tmp/favicon_{ip}_{port}.ico"
        cmd = f"curl -s --connect-timeout 5 -m 5 {proto}://{ip}:{port}/favicon.ico -o {favicon_path} 2>&1"
        out, err, code = kali.run(cmd, timeout=15)
        
        # 检查文件是否存在且有内容
        cmd = f"ls -la {favicon_path} 2>&1"
        out, err, code = kali.run(cmd, timeout=5)
        if "No such file" not in out and code == 0:
            # 检查文件大小
            cmd = f"stat -c%s {favicon_path} 2>/dev/null || wc -c < {favicon_path}"
            out, err, code = kali.run(cmd, timeout=5)
            size = int(out.strip()) if out.strip().isdigit() else 0
            if size > 0 and size < 500000:
                # 复制到可访问路径，描述为"图标存在"
                result["favicon_desc"] = f"Icon exists, size={size} bytes"
            else:
                result["favicon_desc"] = "No favicon"
        else:
            result["favicon_desc"] = "No favicon"
            
    except Exception as e:
        result["error"] = str(e)
    
    return result

def search_cves(service, version):
    """使用searchsploit搜索CVE"""
    cves = []
    if not service or service == "unknown":
        return cves
    
    # searchsploit 搜索
    cmd = f"searchsploit --color=0 '{service} {version}' 2>&1 | head -10"
    out, err, code = kali.run(cmd, timeout=20)
    
    # 提取CVE编号
    cve_patterns = re.findall(r'(CVE-\d{4}-\d{4,7})', out, re.IGNORECASE)
    cves.extend(cve_patterns[:5])  # 最多5个
    
    # 也搜索服务名
    if len(cves) < 3:
        cmd = f"searchsploit --color=0 '{service}' 2>&1 | head -5"
        out, err, code = kali.run(cmd, timeout=15)
        cve_patterns2 = re.findall(r'(CVE-\d{4}-\d{4,7})', out, re.IGNORECASE)
        for c in cve_patterns2[:3]:
            if c not in cves:
                cves.append(c)
    
    return list(set(cves))

def scan_ip(ip):
    """扫描单个IP"""
    print(f"\n[SCAN] Starting scan for {ip}")
    
    target_data = {
        "ip": ip,
        "location": "",
        "ports": []
    }
    
    # 1. IP归属查询
    print(f"[SCAN] Getting location for {ip}...")
    try:
        cmd = f"curl -s --connect-timeout 10 cip.cc/{ip} 2>&1"
        out, err, code = kali.run(cmd, timeout=20)
        target_data["location"] = out.strip()[:200] if out else ""
    except Exception as e:
        print(f"[WARN] Location query failed: {e}")
    
    if not target_data["location"]:
        try:
            cmd = f"whois {ip} 2>&1 | grep -i 'country\\|netname\\|descr\\|org' | head -10"
            out, err, code = kali.run(cmd, timeout=20)
            target_data["location"] = out.strip()[:200] if out else ""
        except:
            pass
    
    # 2. 端口扫描
    print(f"[SCAN] Port scanning {ip}...")
    cmd = f"nmap -sV -p {TARGET_PORTS} -T5 --open {ip} 2>&1"
    out, err, code = kali.run(cmd, timeout=120)
    
    print(f"[DEBUG] Nmap output for {ip}:\n{out[:1000]}")
    
    # 解析nmap输出
    port_results = {}
    lines = out.split('\n')
    for line in lines:
        # 匹配端口行: 31697/tcp open redis 5.0.5
        match = re.match(r'^(\d+)/(tcp|udp)\s+(\w+)\s+(\S+)(?:\s+(.*))?', line)
        if match:
            port = int(match.group(1))
            proto = match.group(2)
            state = match.group(3)
            service = match.group(4)
            version = match.group(5) or ""
            port_results[port] = {
                "port": port,
                "protocol": proto,
                "state": state,
                "service": service,
                "version": version.strip(),
                "http_title": "",
                "http_server": "",
                "favicon_desc": "",
                "cves": []
            }
            print(f"[FOUND] Port {port}: {state} {service} {version}")
    
    # 3. 对开放端口进行深入检测
    for port, port_data in port_results.items():
        if port_data["state"] == "open":
            print(f"[SCAN] Deep scan port {port}...")
            
            # HTTP检测（尝试常见端口）
            http_ports = [80, 443, 8080, 8443, 8000, 8888, 10017, 16100, 31697, 63801, 33062, 22100, 3690, 57017, 32697]
            if port in http_ports or port_data["service"] in ["http", "https", "http-proxy"]:
                http_info = get_http_info(ip, port)
                port_data["http_title"] = http_info.get("http_title", "")[:200]
                port_data["http_server"] = http_info.get("http_server", "")[:100]
                port_data["favicon_desc"] = http_info.get("favicon_desc", "")
                port_data["whatweb"] = http_info.get("whatweb", "")[:300]
            else:
                # 非HTTP端口尝试TCP连接检测
                cmd = f"timeout 5 nc -zv {ip} {port} 2>&1 || echo 'nc_failed'"
                out, err, code = kali.run(cmd, timeout=10)
                port_data["tcp_banner"] = out.strip()[:200]
            
            # 漏洞搜索
            cves = search_cves(port_data["service"], port_data["version"])
            port_data["cves"] = cves
    
    target_data["ports"] = list(port_results.values())
    print(f"[SCAN] Completed scan for {ip}: {len(port_results)} ports found")
    
    return target_data

def main():
    global kali
    
    scan_start = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[START] Batch scan started at {scan_start}")
    print(f"[TARGET] IPs: {TARGET_IPS}")
    print(f"[TARGET] Ports: {TARGET_PORTS}")
    
    with KaliConnector() as kali:
        # 确保reports目录存在
        kali.run("mkdir -p /home/kali/reports", timeout=10)
        
        all_results = []
        for ip in TARGET_IPS:
            try:
                result = scan_ip(ip)
                all_results.append(result)
            except Exception as e:
                print(f"[ERROR] Scan failed for {ip}: {e}")
                import traceback
                traceback.print_exc()
                all_results.append({
                    "ip": ip,
                    "location": "",
                    "error": str(e),
                    "ports": []
                })
        
        # 汇总结果
        report = {
            "scan_time": scan_start,
            "total_ips": len(TARGET_IPS),
            "targets": all_results
        }
        
        # 写入Kali
        report_json = json.dumps(report, ensure_ascii=False, indent=2)
        # 用heredoc写入
        cmd = f'cat > {REPORT_PATH} << \'EOFREPORT\'\n{report_json}\nEOFREPORT'
        out, err, code = kali.run(cmd, timeout=30)
        
        if code != 0:
            print(f"[ERROR] Failed to write report to Kali: {err}")
        else:
            print(f"[OK] Report written to Kali: {REPORT_PATH}")
        
        # 下载到本地
        try:
            kali.download(REPORT_PATH, LOCAL_REPORT_PATH)
            print(f"[OK] Report downloaded to: {LOCAL_REPORT_PATH}")
        except Exception as e:
            print(f"[WARN] Failed to download report: {e}")
            # 尝试通过SFTP
            print("[INFO] Report content preview:")
            print(report_json[:2000])
    
    print(f"\n[DONE] Batch scan completed at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    return report

if __name__ == "__main__":
    main()
