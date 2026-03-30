# -*- coding: utf-8 -*-
"""
目标解析器 - Target Parser
输入任意格式的目标文本，输出标准化目标列表
支持: IP / IP段 / CIDR / IP:端口 / 域名 / 混合文本 / Nmap结果

用法:
    from target_parser import parse_targets
    targets = parse_targets("111.6.0.130\n111.6.0.1-254\n192.168.1.0/24")
    for t in targets:
        print(t)  # {"host": "111.6.0.130", "port": None, "type": "ip"}
"""
import re
import ipaddress
from typing import List, Dict, Any


# ==================== 解析规则 ====================

def parse_targets(raw_input: str) -> List[Dict[str, Any]]:
    """
    解析任意格式的目标输入，返回标准化目标列表

    支持格式:
        111.6.0.130          -> 单个IP
        111.6.0.1-254       -> IP范围
        111.6.0.0/24          -> CIDR网段
        111.6.0.130:8443    -> IP+端口
        111.6.0.1-254:80    -> IP段+端口
        example.com           -> 域名
        example.com:443       -> 域名+端口
        http://example.com    -> URL
        https://example.com:8443
        192.168.1.1,8080     -> CSV格式
        192.168.1.1 8080     -> 空格分隔
        nmap输出行            -> 从nmap结果中提取IP:端口
        /tmp/nmap.xml        -> 文件路径

    Returns:
        [{"host": str, "port": int|None, "type": str, "original": str}, ...]
    """
    raw_input = raw_input.strip()
    results = []

    # 如果是文件路径，读取内容
    if _is_file_path(raw_input):
        try:
            with open(raw_input, "r", encoding="utf-8", errors="ignore") as f:
                raw_input = f.read()
        except Exception:
            pass

    # 统一换行符
    raw_input = raw_input.replace("\r\n", "\n").replace("\r", "\n")

    # 按行拆分
    lines = raw_input.split("\n")

    for line in lines:
        line = line.strip()
        if not line:
            continue

        # 跳过注释和空行
        if line.startswith("#") or line.startswith("//") or line.startswith("--"):
            continue

        # 逐个尝试解析格式
        parsed = _parse_line(line)
        if parsed:
            for item in parsed:
                if item not in results:  # 去重
                    results.append(item)

    return results


def _is_file_path(text: str) -> bool:
    """判断是否看起来像文件路径"""
    if "\n" in text or "\r" in text:
        return False
    path_indicators = ["/", "\\", ".txt", ".json", ".xml", ".gnmap", ".csv", ".lst"]
    return any(text.startswith(p) or text.endswith(p) for p in path_indicators) and len(text) < 512


def _parse_line(line: str) -> List[Dict[str, Any]]:
    """逐行解析，返回一个或多个标准目标"""
    results = []

    # 1. URL格式: http://xxx / https://xxx / ftp://xxx
    url_match = re.match(r'^(https?|ftp)://([^/:]+)(:\d+)?(/.*)?$', line.strip(), re.IGNORECASE)
    if url_match:
        host = url_match.group(2)
        port = int(url_match.group(3)[1:]) if url_match.group(3) else 443 if url_match.group(1).lower() == "https" else 80
        results.append(_make_target(host, port, "url", line))
        return results

    # 2. IP:端口 格式
    ip_port_match = re.match(r'^([\d.]+):(\d+)$', line.strip())
    if ip_port_match:
        ip = ip_port_match.group(1)
        port = int(ip_port_match.group(2))
        if _is_valid_ip(ip):
            results.append(_make_target(ip, port, "ip_port", line))
            return results

    # 3. IP范围格式: 111.6.0.1-254 或 111.6.0.1-111.6.0.254 或 111.6.0.1-10
    range_match = re.match(r'^([\d.]+)-([\d.]+)$', line.strip())
    if range_match:
        start_ip = range_match.group(1)
        end_str = range_match.group(2)
        if _is_valid_ip(start_ip):
            # 如果end不是完整IP，扩展为同一段的最后一位
            if not _is_valid_ip(end_str):
                # 尝试解析为最后一个段的数字
                if re.match(r'^\d+$', end_str):
                    parts = start_ip.rsplit('.', 1)
                    if len(parts) == 2:
                        end_ip = parts[0] + '.' + end_str
                    else:
                        end_ip = end_str
                else:
                    end_ip = end_str
            else:
                end_ip = end_str
            ips = _expand_ip_range(start_ip, end_ip)
            for ip in ips:
                results.append(_make_target(ip, None, "ip_range", line))
            return results

    # 4. CIDR格式: 111.6.0.0/24
    cidr_match = re.match(r'^([\d./]+)$', line.strip())
    if cidr_match and "/" in line:
        try:
            network = ipaddress.ip_network(line.strip(), strict=False)
            for ip in network.hosts():
                results.append(_make_target(str(ip), None, "cidr", line))
            return results
        except Exception:
            pass

    # 5. 单个IP或IP:端口（无协议）
    ip_match = re.match(r'^([\d.]+)$', line.strip())
    if ip_match and _is_valid_ip(line.strip()):
        results.append(_make_target(line.strip(), None, "ip", line))
        return results

    # 6. 域名:端口
    domain_port_match = re.match(r'^([a-zA-Z0-9.-]+):(\d+)$', line.strip())
    if domain_port_match:
        domain = domain_port_match.group(1)
        port = int(domain_port_match.group(2))
        if _is_valid_domain(domain):
            results.append(_make_target(domain, port, "domain_port", line))
            return results

    # 7. 纯域名
    if _is_valid_domain(line.strip()):
        results.append(_make_target(line.strip(), None, "domain", line))
        return results

    # 8. Nmap/Gnmap 格式行: Host: 111.6.0.130 ()    Ports: 8443/open/tcp//https///
    nmap_match = re.search(r'Host: ([\d.]+)', line)
    if nmap_match:
        ip = nmap_match.group(1)
        # 提取端口
        ports_match = re.search(r'Ports: (.+?)(?:\s+\d+\/\w+\/\w+\/\w+\/\/\/\s*$|$)', line)
        if ports_match:
            port_strs = re.findall(r'(\d+)/(?:open|closed|filtered)', ports_match.group(1))
            for p in port_strs:
                results.append(_make_target(ip, int(p), "nmap", line))
            if not results:
                results.append(_make_target(ip, None, "nmap_host", line))
            return results

    # 9. Nmap XML 格式: <host><address addr="1.2.3.4"/>
    if "<address" in line and 'addr="' in line:
        ip_m = re.search(r'addr="([\d.]+)"', line)
        if ip_m:
            results.append(_make_target(ip_m.group(1), None, "nmap_xml", line))
            return results

    # 10. Masscan JSON 格式行
    if "portid" in line and "tcp" in line:
        ip_m = re.search(r'"ip":\s*"([\d.]+)"', line)
        port_m = re.search(r'"portid":\s*(\d+)"', line)
        if ip_m and port_m:
            results.append(_make_target(ip_m.group(1), int(port_m.group(1)), "masscan", line))
            return results

    # 11. CSV格式: 192.168.1.1,8080
    csv_match = re.match(r'^([\d.]+),(\d+)$', line.strip())
    if csv_match:
        ip = csv_match.group(1)
        port = int(csv_match.group(2))
        if _is_valid_ip(ip):
            results.append(_make_target(ip, port, "csv", line))
            return results

    # 12. 空格分隔: 192.168.1.1 8080
    space_match = re.match(r'^([\d.]+)\s+(\d+)$', line.strip())
    if space_match:
        ip = space_match.group(1)
        port = int(space_match.group(2))
        if _is_valid_ip(ip):
            results.append(_make_target(ip, port, "space", line))
            return results

    return results


def _is_valid_ip(text: str) -> bool:
    """验证是否是有效IP"""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _is_valid_domain(text: str) -> bool:
    """验证是否是有效域名"""
    if not text or len(text) > 253:
        return False
    if text.startswith(".") or text.endswith("."):
        return False
    if re.match(r'^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]$', text):
        return True
    return False


def _expand_ip_range(start_ip: str, end_ip: str) -> List[str]:
    """展开IP范围"""
    try:
        start = ipaddress.ip_address(start_ip)
        end = ipaddress.ip_address(end_ip)
        if start.version != end.version:
            return []
        start_int = int(start)
        end_int = int(end)
        if start_int > end_int:
            return []
        # 限制展开数量，避免爆炸
        if end_int - start_int > 65536:
            return [start_ip]
        return [str(ipaddress.ip_address(i)) for i in range(start_int, end_int + 1)]
    except Exception:
        return [start_ip]


def _make_target(host: str, port: int or None, typ: str, original: str) -> Dict[str, Any]:
    """创建标准目标对象"""
    return {
        "host": host,
        "port": port,
        "type": typ,
        "original": original,
        "display": f"{host}" + (f":{port}" if port else ""),
    }


def format_targets(targets: List[Dict], summary_only: bool = False) -> str:
    """格式化输出目标列表"""
    if not targets:
        return "无可用目标"

    lines = []
    lines.append(f"共 {len(targets)} 个目标:")

    # 按类型分组
    by_type = {}
    for t in targets:
        typ = t["type"]
        if typ not in by_type:
            by_type[typ] = []
        by_type[typ].append(t)

    # 有端口的放前面
    with_port = [t for t in targets if t["port"] is not None]
    without_port = [t for t in targets if t["port"] is None]

    if with_port:
        lines.append(f"\n有端口目标 ({len(with_port)}):")
        seen = set()
        for t in with_port:
            key = t["display"]
            if key not in seen:
                lines.append(f"  {key}")
                seen.add(key)

    if without_port:
        unique_hosts = list({t["host"]: t for t in without_port}.values())
        lines.append(f"\n无端口目标 ({len(unique_hosts)}):")
        for t in unique_hosts[:20]:  # 最多显示20个
            lines.append(f"  {t['host']}")
        if len(unique_hosts) > 20:
            lines.append(f"  ... 还有 {len(unique_hosts) - 20} 个")

    return "\n".join(lines)


# ==================== CLI ====================
if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        raw = sys.argv[1]
        if len(sys.argv) > 2 and sys.argv[2] == "--list":
            targets = parse_targets(raw)
            for t in targets:
                print(t["display"])
        else:
            targets = parse_targets(raw)
            print(format_targets(targets))
    else:
        print("用法: python target_parser.py <目标> [--list]")
        print("示例:")
        print("  python target_parser.py 111.6.0.130")
        print("  python target_parser.py 111.6.0.0/24")
        print("  python target_parser.py '111.6.0.130:8443\n192.168.1.0/24'")
