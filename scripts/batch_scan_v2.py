# -*- coding: utf-8 -*-
"""
批量资产测绘脚本 v2 - 支持追加扫描
新增目标: 111.6.0.211
"""
import sys
import os
import json
import re
from datetime import datetime

sys.path.insert(0, r'C:\Users\qq110\.openclaw\workspace\skills\kali-ops\scripts')
from ssh_client import KaliConnector

# ========== 目标配置 ==========
# 原有目标
ORIGINAL_TARGETS = {
    "111.6.0.130": "31697,16100,63801,33062,22100,3690,57017,10017,32697",
    "111.6.0.131": "31697,16100,63801,33062,22100,3690,57017,10017,32697",
    "111.6.0.132": "31697,16100,63801,33062,22100,3690,57017,10017,32697",
    "111.6.0.133": "31697,16100,63801,33062,22100,3690,57017,10017,32697",
    "111.6.0.134": "31697,16100,63801,33062,22100,3690,57017,10017,32697",
}

# 新增目标
NEW_TARGETS = {
    "111.6.0.211": "2230,2231,8080,8999,5222,7070,9090,11521",
}

ALL_TARGETS = {**ORIGINAL_TARGETS, **NEW_TARGETS}

REPORT_PATH = "/home/kali/reports/batch_scan_latest.json"
LOCAL_REPORT_PATH = r"C:\Users\qq110\.openclaw\workspace\skills\kali-ops\reports\batch_scan_latest.json"


def get_location(ip, k):
    """IP归属查询 - 只用 cip.cc，whois太慢会超时"""
    out, err, code = k.run(f"curl -s --connect-timeout 8 -m 12 http://www.cip.cc/{ip} 2>&1", timeout=25)
    if out and len(out) > 5:
        # 取有用的行（IP、运营商、地址）
        lines = [l.strip() for l in out.split('\n') if l.strip() and '不支持' not in l and 'URL' not in l]
        result = ' | '.join(lines[:4])
        return result[:300] if result else "Unknown"
    return "Unknown"


def parse_nmap_ports(output):
    """解析nmap输出，提取开放端口"""
    results = {}
    for line in output.split('\n'):
        # 匹配: 31697/tcp open  redis     5.0.5
        m = re.match(r'^(\d+)/(tcp|udp)\s+(open|closed|filtered|open\|filtered)\s+(\S+)(?:\s+(.*))?', line)
        if m:
            port = int(m.group(1))
            results[port] = {
                "port": port,
                "protocol": m.group(2),
                "state": m.group(3),
                "service": m.group(4),
                "version": (m.group(5) or "").strip(),
                "http_title": "",
                "http_server": "",
                "favicon_desc": "",
                "cves": [],
            }
    return results


def get_http_info(ip, port, k):
    """HTTP深入检测"""
    info = {"title": "", "server": "", "favicon": "", "whatweb": "", "banner": ""}
    proto = "http"
    
    # HTTP头
    out, err, code = k.run(f"curl -sI --connect-timeout 5 -m 8 {proto}://{ip}:{port}/ 2>&1", timeout=15)
    info["banner"] = out[:600]
    
    # 提取Server头
    m = re.search(r'[Ss]erver:\s*(.+)', out)
    if m:
        info["server"] = m.group(1).strip()[:100]
    
    # 页面title
    out, err, code = k.run(f"curl -s --connect-timeout 5 -m 8 {proto}://{ip}:{port}/ 2>&1", timeout=15)
    m = re.search(r'<title[^>]*>([^<]+)</title>', out, re.IGNORECASE)
    info["title"] = m.group(1).strip()[:200] if m else out[:100].strip()
    
    # whatweb指纹
    out, err, code = k.run(f"whatweb --no-errors {proto}://{ip}:{port}/ 2>&1 | head -3", timeout=30)
    info["whatweb"] = out.strip()[:300] if out else ""
    
    # favicon
    favicon_path = f"/tmp/fav_{port}_{ip.replace('.','_')}.ico"
    k.run(f"rm -f {favicon_path}", timeout=5)
    k.run(f"curl -s --connect-timeout 5 -m 8 {proto}://{ip}:{port}/favicon.ico -o {favicon_path} 2>&1", timeout=15)
    out, err, code = k.run(f"ls -la {favicon_path} 2>&1", timeout=5)
    if "No such file" not in out and code == 0:
        out2, _, _ = k.run(f"stat -c%s {favicon_path} 2>/dev/null || wc -c < {favicon_path}", timeout=5)
        size = int(out2.strip()) if out2.strip().isdigit() else 0
        if 0 < size < 200000:
            # 复制到web可访问路径
            info["favicon"] = f"存在, {size} bytes"
        else:
            info["favicon"] = "不存在"
    else:
        info["favicon"] = "不存在"
    
    return info


def search_cves(service, version, k):
    """searchsploit搜索CVE"""
    cves = []
    if not service or service in ["unknown", "tcpwrapped"]:
        return cves
    
    # 精确搜索
    out, err, code = k.run(f"searchsploit --color=0 '{service} {version}' 2>&1 | head -8", timeout=20)
    found = re.findall(r'(CVE-\d{4}-\d{4,7})', out, re.IGNORECASE)
    cves.extend(found[:5])
    
    # 模糊搜索
    if len(cves) < 3:
        out, err, code = k.run(f"searchsploit --color=0 '{service}' 2>&1 | grep -i cve | head -3", timeout=15)
        found2 = re.findall(r'(CVE-\d{4}-\d{4,7})', out, re.IGNORECASE)
        for c in found2[:3]:
            if c not in cves:
                cves.append(c)
    
    return list(set(cves))[:5]


def scan_ip(ip, ports, k):
    """扫描单个IP"""
    print(f"\n{'='*50}")
    print(f"[SCAN] >>> {ip}")
    print(f"{'='*50}")
    
    data = {"ip": ip, "location": "", "ports": []}
    
    # 1. IP归属
    print(f"[1/5] 归属查询...")
    data["location"] = get_location(ip, k)
    print(f"  -> {data['location'][:80]}")
    
    # 2. 端口扫描（去掉--open，显示所有状态包括filtered）
    print(f"[2/5] 端口扫描...")
    out, err, code = k.run(f"nmap -sV -p {ports} -T5 {ip} 2>&1", timeout=180)
    ports_data = parse_nmap_ports(out)
    print(f"  -> 发现 {len(ports_data)} 个端口")
    
    # 3. 深入检测
    print(f"[3/5] 深入检测...")
    http_ports = {2230,2231,8080,8999,9090,11521,31697,16100,63801,33062,22100,3690,57017,10017,32697}
    
    for port, pdata in sorted(ports_data.items()):
        print(f"  Port {port}/{pdata['service']} ({pdata['state']})...")
        
        # HTTP检测 - 只对 open 端口做完整检测
        if pdata["state"] == "open" and (port in http_ports or "http" in pdata["service"].lower()):
            info = get_http_info(ip, port, k)
            pdata["http_title"] = info["title"]
            pdata["http_server"] = info["server"]
            pdata["favicon_desc"] = info["favicon"]
            pdata["whatweb"] = info["whatweb"]
        elif pdata["state"] == "filtered":
            # filtered 端口尝试快速HTTP探针（2秒超时）
            out, err, code = k.run(f"curl -sI --connect-timeout 2 -m 3 http://{ip}:{port}/ 2>&1", timeout=8)
            server_m = re.search(r'[Ss]erver:\s*(.+)', out)
            if server_m:
                pdata["http_server"] = server_m.group(1).strip()[:100]
            # CVE搜索
            cves = search_cves(pdata["service"], pdata["version"], k)
            pdata["cves"] = cves
            continue
        
        # CVE搜索
        cves = search_cves(pdata["service"], pdata["version"], k)
        pdata["cves"] = cves
        if cves:
            print(f"    -> CVEs: {cves}")
    
    data["ports"] = list(ports_data.values())
    
    # 4. 汇总
    open_count = sum(1 for p in data["ports"] if p["state"] == "open")
    filtered_count = sum(1 for p in data["ports"] if p["state"] == "filtered")
    print(f"[4/5] 开放端口: {open_count}, 被过滤: {filtered_count}")
    
    # 5. 安全标记
    print(f"[5/5] 安全标记...")
    high_risk = {21:"FTP",22:"SSH",23:"Telnet",445:"SMB",3306:"MySQL",3389:"RDP",
                  5432:"PostgreSQL",6379:"Redis",27017:"MongoDB",11211:"Memcached",
                  5000:"UPnP",5001:"UPnP"}
    for p in data["ports"]:
        if p["port"] in high_risk and p["state"] in ["open", "filtered"]:
            p["risk_note"] = f"高危端口: {high_risk[p['port']]} ({p['state']})"
    
    print(f"[DONE] {ip} 扫描完成\n")
    return data


def main():
    scan_start = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n{'#'*60}")
    print(f"# 批量资产测绘 开始时间: {scan_start}")
    print(f"# 目标数量: {len(ALL_TARGETS)} ({', '.join(ALL_TARGETS.keys())})")
    print(f"# 新增目标: 111.6.0.211")
    print(f"{'#'*60}\n")
    
    results = {
        "scan_time": scan_start,
        "total_ips": len(ALL_TARGETS),
        "targets": [],
        "summary": {
            "original_targets": list(ORIGINAL_TARGETS.keys()),
            "new_targets": list(NEW_TARGETS.keys()),
        }
    }
    
    with KaliConnector() as k:
        k.run("mkdir -p /home/kali/reports", timeout=10)
        
        for ip, ports in ALL_TARGETS.items():
            try:
                data = scan_ip(ip, ports, k)
                results["targets"].append(data)
            except Exception as e:
                print(f"[ERROR] {ip}: {e}")
                import traceback
                traceback.print_exc()
                results["targets"].append({"ip": ip, "location": "", "error": str(e), "ports": []})
    
    # 写入报告 - 先写本地临时文件，再上传SFTP（避免heredoc编码问题）
    report_json = json.dumps(results, ensure_ascii=False, indent=2)
    
    # 本地临时文件
    import tempfile
    tmp_local = os.path.join(tempfile.gettempdir(), "batch_scan_tmp.json")
    with open(tmp_local, "w", encoding="utf-8") as f:
        f.write(report_json)
    
    with KaliConnector() as k:
        k.run("mkdir -p /home/kali/reports", timeout=10)
        k.upload(tmp_local, REPORT_PATH)
        print(f"\n[WRITE] Report on Kali: {REPORT_PATH}")
        
        # 下载到本地reports目录
        try:
            os.makedirs(os.path.dirname(LOCAL_REPORT_PATH), exist_ok=True)
            k.download(REPORT_PATH, LOCAL_REPORT_PATH)
            print(f"[WRITE] Report local: {LOCAL_REPORT_PATH}")
        except Exception as e:
            print(f"[WARN] Download failed: {e}")
            # 写本地备份
            with open(LOCAL_REPORT_PATH, "w", encoding="utf-8") as f:
                f.write(report_json)
            print(f"[FALLBACK] Written locally: {LOCAL_REPORT_PATH}")
    
    scan_end = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n{'#'*60}")
    print(f"# 批量资产测绘 结束时间: {scan_end}")
    print(f"# 结果: {LOCAL_REPORT_PATH}")
    print(f"{'#'*60}")
    
    return results


if __name__ == "__main__":
    main()
