# -*- coding: utf-8 -*-
"""
扫描 Kali 工具版本，记录到缓存文件
用法: python scan_tools.py [--cache <cache_path>]
"""
import json
import os
import sys
import re
import argparse
from datetime import datetime
from pathlib import Path

# 导入 SSH 连接器
sys.path.insert(0, str(Path(__file__).parent))
from ssh_client import KaliConnector

# 要扫描的工具及版本命令
TOOLS = [
    {"name": "nmap",        "cmd": "nmap --version 2>&1 | head -1"},
    {"name": "sqlmap",      "cmd": "sqlmap --version 2>&1 | head -2"},
    {"name": "dirb",        "cmd": "dirb 2>&1 | head -5"},
    {"name": "gobuster",    "cmd": "gobuster version 2>&1"},
    {"name": "whatweb",     "cmd": "whatweb --version 2>&1 | head -3"},
    {"name": "nikto",       "cmd": "nikto -Version 2>&1 | head -3"},
    {"name": "wpscan",      "cmd": "wpscan --version 2>&1"},
    {"name": "hydra",       "cmd": "hydra 2>&1 | head -3"},
    {"name": "msfconsole",  "cmd": "msfconsole --version 2>&1 | head -3"},
    {"name": "john",        "cmd": "john --version 2>&1 | head -1"},
    {"name": "hashcat",     "cmd": "hashcat --version 2>&1 | head -1"},
    {"name": "wifite",      "cmd": "wifite --help 2>&1 | head -3"},
    {"name": "python3",     "cmd": "python3 --version 2>&1"},
    {"name": "pip3",        "cmd": "pip3 list 2>&1 | grep -iE 'requests|paramiko|scapy'"},
    {"name": "git",         "cmd": "git --version 2>&1"},
    {"name": "gcc",         "cmd": "gcc --version 2>&1 | head -1"},
    {"name": "searchsploit", "cmd": "searchsploit --version 2>&1 | head -2"},
]


def extract_version(output, tool_name):
    """从命令输出中提取版本号"""
    lines = [l.strip() for l in output.strip().split("\n") if l.strip()]
    if not lines:
        return None
    # 通用模式：版本号格式
    patterns = [
        r"(\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9]+)?)",  # 1.2.3 或 1.2.3-beta
        r"[Vv]ersion[:\s]+(\d+\.\d+(?:\.\d+)?)",
        r"(\d+\.\d+)",
    ]
    for line in lines[:3]:  # 只看前3行
        for pat in patterns:
            m = re.search(pat, line, re.IGNORECASE)
            if m:
                return m.group(1)
    return lines[0]  # fallback: 返回第一行非空内容


def scan_all(kali_conn: KaliConnector):
    """扫描所有工具版本"""
    results = []
    for tool in TOOLS:
        try:
            out, err, code = kali_conn.run(tool["cmd"], timeout=15)
            combined = out + err
            version = extract_version(combined, tool["name"])
            results.append({
                "name": tool["name"],
                "cmd": tool["cmd"],
                "version": version,
                "status": "ok" if code == 0 and version else "unknown",
                "raw": out.strip()[:200],  # 保存原始输出前200字符
            })
        except Exception as e:
            results.append({
                "name": tool["name"],
                "cmd": tool["cmd"],
                "version": None,
                "status": "error",
                "error": str(e)[:100],
            })
    return results


def check_updates(results):
    """检查工具是否有已知漏洞版本（简单规则）"""
    warnings = []
    for r in results:
        if r["status"] != "ok" or not r["version"]:
            continue
        v = r["version"]
        # 简单版本规则，后续可扩展
        # nmap < 7.95 建议更新
        if r["name"] == "nmap":
            try:
                major, minor = v.split(".")[0], v.split(".")[1]
                if int(major) < 7 or (int(major) == 7 and int(minor) < 95):
                    warnings.append(f"{r['name']} {v} 可能已过时，建议更新")
            except:
                pass
    return warnings


def main():
    parser = argparse.ArgumentParser(description="扫描 Kali 工具版本")
    parser.add_argument("--cache", default=None, help="缓存文件路径")
    parser.add_argument("--host", default="192.168.73.129")
    args = parser.parse_args()

    if args.cache:
        cache_path = Path(args.cache)
    else:
        cache_path = Path(__file__).parent.parent / "cache" / "tools_version.json"
        cache_path.parent.mkdir(parents=True, exist_ok=True)

    print(f"[工具扫描] 连接 Kali {args.host}...")

    with KaliConnector(host=args.host) as k:
        print("[工具扫描] 开始扫描...")
        results = scan_all(k)

    # 汇总
    total = len(results)
    ok = sum(1 for r in results if r["status"] == "ok")
    err = sum(1 for r in results if r["status"] == "error")
    unk = total - ok - err

    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # 检查更新
    warnings = check_updates(results)

    output = {
        "scan_time": scan_time,
        "host": args.host,
        "summary": {
            "total": total,
            "ok": ok,
            "error": err,
            "unknown": unk,
        },
        "warnings": warnings,
        "tools": results,
    }

    # 写入缓存
    with open(cache_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)

    print(f"\n[工具扫描] 完成！")
    print(f"  总计: {total} | 正常: {ok} | 错误: {err} | 未知: {unk}")
    print(f"  缓存: {cache_path}")

    if warnings:
        print(f"\n[警告]")
        for w in warnings:
            print(f"  - {w}")

    # 打印版本列表
    print(f"\n{'='*50}")
    print(f"{'工具':<16} {'版本':<20} {'状态'}")
    print(f"{'='*50}")
    for r in results:
        status_icon = {"ok": "✅", "error": "❌", "unknown": "❓"}.get(r["status"], "?")
        print(f"{r['name']:<16} {str(r['version'] or '-'):<20} {status_icon}")

    return output


if __name__ == "__main__":
    main()
