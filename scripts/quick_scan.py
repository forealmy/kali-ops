# -*- coding: utf-8 -*-
import sys, json, time, socket, re, subprocess, os
from datetime import datetime

RESULTS = []

def run(cmd, timeout=60):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    return r.stdout, r.stderr, r.returncode

def resolve_host(host):
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        return host
    try:
        ip = socket.gethostbyname(host)
        print(f"  [DNS] {host} -> {ip}")
        return ip
    except Exception as e:
        print(f"  [DNS] 解析失败: {e}")
        return host

def ip_location(ip):
    out, _, _ = run(f"curl -s --connect-timeout 8 -m 15 http://www.cip.cc/{ip}")
    result = {"ip": ip, "country": "", "province": "", "city": "", "isp": ""}
    if out and "404" not in out:
        for line in out.split("\n"):
            line = line.strip()
            if "地址" in line or "归属地" in line:
                parts = re.split(r"[:：\s]+", line)
                if len(parts) >= 2:
                    val = parts[-1]
                    for prov in ["北京","上海","广东","河南","浙江","江苏","山东","四川","湖北","湖南","河北","山西","陕西","辽宁","吉林","黑龙江","安徽","福建","江西","海南","贵州","云南","甘肃","青海","内蒙古","广西","西藏","宁夏","新疆","天津","重庆","深圳"]:
                        if prov in val:
                            result["province"] = prov
                            break
                    if "中国" in val:
                        result["country"] = "中国"
            if "运营商" in line:
                for isp in ["移动","电信","联通","阿里云","腾讯云","华为","AWS","Amazon","教育网","长城宽带","方正宽带"]:
                    if isp in line:
                        result["isp"] = isp
                        break
    if not result.get("isp"):
        out2, _, _ = run(f"curl -s --connect-timeout 8 -m 10 https://ipinfo.io/{ip}/json")
        if out2 and "org" in out2:
            try:
                j = json.loads(out2)
                result["isp"] = j.get("org","")
                result["city"] = j.get("city","")
                result["province"] = j.get("region","")
            except:
                pass
    print(f"  归属: {result['country']} {result['province']} {result['city']} | ISP: {result['isp']}")
    return result

def port_scan(ip, port=None):
    port_str = f":{port}" if port else ""
    print(f"  端口扫描 {ip}{port_str}...")
    if port:
        out, _, _ = run(f"nmap -sV -p {port} -T4 --max-retries 2 {ip} -oN /tmp/nmap_{port}.txt", timeout=90)
    else:
        out, _, _ = run(f"nmap -sV -p- -T4 --max-retries 2 {ip} -oN /tmp/nmap_full.txt", timeout=300)
    ports = []
    in_port = False
    for line in out.split("\n"):
        line = line.strip()
        if "PORT" in line and "STATE" in line:
            in_port = True
            continue
        if in_port and line.startswith("Nmap scan report"):
            in_port = False
            continue
        if in_port and "/tcp" in line and "open" in line:
            parts = line.split()
            if len(parts) >= 3:
                try:
                    p = int(parts[0].replace("/tcp",""))
                    ports.append({"port": p, "service": parts[1], "state": "open", "version": " ".join(parts[2:])[:80]})
                except:
                    pass
    open_ports = [f":{p['port']}({p['service']})" for p in ports]
    print(f"  开放端口: {open_ports}")
    return ports

def cdn_waf_check(ip, port, proto="http"):
    url = f"{proto}://{ip}:{port}"
    print(f"  CDN/WAF检测 {url}/")
    out, err, code = run(f"curl -sI --connect-timeout 8 -m 15 -L {url}/ 2>&1")
    headers = {}
    for line in out.split("\n"):
        line = line.strip()
        if ":" in line and not line.startswith("HTTP"):
            try:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
            except:
                pass
    hdr_str = json.dumps(headers)
    cdn_type = ""; waf_type = ""
    cdn_evidence = []; waf_evidence = []
    is_cdn = False; is_waf = False
    cdn_patterns = [
        ("Cloudflare",["cloudflare","cf-ray","__cfduid"]),
        ("阿里云CDN",["alicdn","aliyuncs"]),
        ("腾讯云CDN",["tencent","wanya"]),
        ("AWS CloudFront",["cloudfront","x-amz"]),
        ("Nginx Cache",["X-Cache","X-Cache-Status"]),
        ("Varnish",["X-Varnish","varnish"]),
        ("Akamai",["akamai","akamaized"]),
    ]
    for name, patterns in cdn_patterns:
        for p in patterns:
            if p.lower() in hdr_str.lower():
                is_cdn = True; cdn_type = name; cdn_evidence.append(p)
                break
    waf_patterns = [
        ("Cloudflare WAF",["cloudflare-nginx","__cf_chl"]),
        ("阿里云WAF",["aliyundun","aliyunwaf"]),
        ("腾讯WAF",["qcloudwaf","waf.tencent"]),
    ]
    for name, patterns in waf_patterns:
        for p in patterns:
            if p.lower() in hdr_str.lower():
                is_waf = True; waf_type = name; waf_evidence.append(p)
                break
    server = headers.get("server","")
    print(f"  CDN: {'是 '+cdn_type if is_cdn else '否'} | WAF: {'是 '+waf_type if is_waf else '否'} | Server: {server}")
    return {"is_cdn": is_cdn, "cdn_type": cdn_type, "is_waf": is_waf, "waf_type": waf_type, "cdn_evidence": cdn_evidence, "waf_evidence": waf_evidence, "server": server, "headers": headers}

def whois_asn(ip):
    print(f"  WHOIS/ASN查询 {ip}")
    out, _, _ = run(f"whois {ip} 2>/dev/null | head -40")
    result = {"asn":"","isp":"","net_name":"","net_range":"","country":""}
    for line in out.split("\n"):
        line = line.strip()
        if line.lower().startswith("origin:"):
            result["asn"] = line.split(":",1)[-1].strip()
        if any(k in line.lower() for k in ["netname:","org-name:","orgname:"]):
            val = line.split(":",1)[-1].strip()
            if not result["net_name"] and len(val) > 2:
                result["net_name"] = val
        if line.lower().startswith("country:"):
            result["country"] = line.split(":",1)[-1].strip()
        if line.lower().startswith("netrange:") or line.lower().startswith("inetnum:"):
            result["net_range"] = line.split(":",1)[-1].strip()
    print(f"  ASN: {result['asn'] or '未知'} | ISP: {result['isp'] or '未知'} | NetName: {result['net_name'] or '未知'}")
    return result

def scan_target(url):
    print(f"\n{'='*60}")
    print(f"扫描: {url}")
    print(f"{'='*60}")
    
    m = re.match(r"^(https?)://([^/:]+)(:\d+)?(/.*)?$", url.strip())
    if not m:
        print(f"[错误] 无法解析URL: {url}")
        return None
    proto = m.group(1)
    host = m.group(2)
    port = int(m.group(3)[1:]) if m.group(3) else (443 if proto == "https" else 80)
    
    resolved_ip = resolve_host(host)
    
    r = {
        "url": url, "host": host, "resolved_ip": resolved_ip,
        "port": port, "proto": proto,
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    
    if resolved_ip and resolved_ip != host:
        r["location"] = ip_location(resolved_ip)
    else:
        r["location"] = {"ip": host, "country":"", "province":"", "city":"", "isp":""}
        print(f"  [警告] 无法解析IP，跳过归属查询")
    
    time.sleep(1)
    
    r["ports"] = port_scan(resolved_ip, port)
    
    time.sleep(1)
    
    r["cdn_waf"] = cdn_waf_check(resolved_ip, port, proto)
    
    time.sleep(1)
    
    url_full = f"{proto}://{resolved_ip}:{port}"
    print(f"  WhatWeb指纹...")
    ww_out, _, _ = run(f"whatweb {url_full}/ 2>&1 | head -3", timeout=30)
    r["whatweb"] = ww_out.strip()[:300] if ww_out else ""
    if r["whatweb"]:
        print(f"  WhatWeb: {r['whatweb'][:100]}")
    
    time.sleep(1)
    
    if resolved_ip and resolved_ip != host:
        r["whois"] = whois_asn(resolved_ip)
    else:
        r["whois"] = {"asn":"","isp":"","net_name":"","net_range":""}
    
    RESULTS.append(r)
    return r

targets = [
    "http://oanew.autewifi.cn:8080/",
    "http://117.159.39.2:7000/",
    "http://hmxd.autewifi.net/",
]

for t in targets:
    try:
        scan_target(t)
    except Exception as e:
        print(f"[错误] {t}: {e}")
        import traceback
        traceback.print_exc()
    print()
    time.sleep(2)

os.makedirs("/home/kali/kali-ops/reports", exist_ok=True)
out_path = "/home/kali/kali-ops/reports/scan_results.json"
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(RESULTS, f, ensure_ascii=False, indent=2)
print(f"\n报告已保存: {out_path}")

print(f"\n{'='*60}")
print("扫描汇总")
print(f"{'='*60}")
for r in RESULTS:
    ip = r.get("resolved_ip","?")
    loc = r.get("location",{})
    ports = r.get("ports",[])
    cdn = r.get("cdn_waf",{})
    print(f"\n目标: {r['url']}")
    print(f"  IP: {ip} ({loc.get('country','')} {loc.get('province','')} {loc.get('city','')})")
    print(f"  ISP: {loc.get('isp','')}")
    open_ports = [f":{p['port']}({p['service']})" for p in ports]
    print(f"  开放端口: {open_ports}")
    print(f"  CDN: {cdn.get('cdn_type','无')} | WAF: {cdn.get('waf_type','无')} | Server: {cdn.get('server','')}")
    if r.get('whatweb'):
        print(f"  指纹: {r['whatweb'][:150]}")
    whois = r.get('whois',{})
    if whois.get('asn'):
        print(f"  ASN: {whois['asn']}")
    if whois.get('net_name'):
        print(f"  NetName: {whois['net_name']}")
