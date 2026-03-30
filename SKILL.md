---
name: kali-ops
description: 触发条件：当你需要使用 Kali Linux 渗透测试工具、执行扫描/渗透/漏洞利用任务时激活此技能。通过 SSH 远程操作 Kali 机器。
---

# Kali OPS - 渗透测试标准 SOP

## ⚡ 核心原则（强制）

1. **每个阶段必须有代码执行**，不许 LLM 跳过或猜测
2. **IP 归属必须调用 cip.cc**，不许凭记忆/上下文回答
3. **长任务（>10s）spawn subagent**，主 agent 不等待
4. 只在授权范围内操作

## 连接
- Kali: `kali@192.168.73.129`，SSH 公钥免密
- Python: paramiko 已安装

---

## M1 全维度资产测绘 (Asset Mapping)

**入口脚本**: `scripts/asset_mapper.py`

### 支持目标格式
```
111.6.0.130          # 单个IP
111.6.0.130:8080     # IP+端口
111.6.0.0/24         # CIDR网段
host:port            # 域名+端口
example.com          # 纯域名
```

### 使用方法
```bash
python scripts/asset_mapper.py "111.6.0.130"
python scripts/asset_mapper.py "111.6.0.130:8080"
python scripts/asset_mapper.py "111.6.0.0/24"
```

### 阶段化执行流程

| Phase | 功能 | 必执行 | 技术手段 |
|-------|------|--------|---------|
| P0 | 目标解析 | ✅ | `target_parser.py` |
| P1 | IP归属查询 | ✅ | `curl cip.cc` |
| P2 | 全端口扫描 | ✅ | `nmap -sV -p- -T4` |
| P3 | CDN/WAF检测 | ✅ | HTTP头+特征匹配 |
| P4 | 协议指纹 | ✅ | whatweb/TLS/SSH |
| P5 | WHOIS/ASN | ✅ | `whois`命令 |
| P6 | 网络拓扑 | ✅ | /24存活扫描+网关检测 |

### Phase 0: 目标解析
```python
from scripts.target_parser import parse_targets
targets = parse_targets("111.6.0.158:8080\n111.6.0.130/24")
```

### Phase 1: IP归属查询（强制）
```python
with KaliConnector() as k:
    out, err, code = k.run("curl -s --connect-timeout 5 http://www.cip.cc/" + ip)
    # 必须实际执行，解析出 country/province/city/isp
```
→ **不许凭记忆回答，必须调用 cip.cc 并解析结果**

### Phase 2: 全端口扫描
```bash
nmap -sV -p- -T4 --max-retries 2 {ip}
```
- CIDR网段先做存活主机发现 `nmap -sn`
- 识别服务版本，标记高危端口

### Phase 3: CDN/WAF 检测
- 通过 HTTP 响应头判断 CDN 类型（Cloudflare/AWS/阿里云/腾讯云）
- 通过 Server 头、X-Cache、Via 头等识别 CDN
- 通过特征字符串识别 WAF

### Phase 4: 协议指纹深度识别
```bash
whatweb {url}                    # Web指纹
openssl s_client -connect ip:port  # TLS指纹+自签名证书
ssh -V; nc ip 22                   # SSH横幅
```

### Phase 5: WHOIS/ASN 查询
```bash
whois {ip} | head -40
curl -s https://ipinfo.io/{ip}/json  # 备选
```
提取: ASN/ISP/NetName/NetRange/Route

### Phase 6: 网络拓扑关系
- /24 网段存活主机扫描
- 网关检测（.1 / .254）
- DNS 服务器可达性
- ARP 表分析

### 输出格式
```json
{
  "scan_time": "2026-03-24 21:00:00",
  "summary": {
    "total_targets": 2,
    "total_open_ports": 8,
    "cdns_detected": ["111.6.0.130"],
    "wafs_detected": []
  },
  "targets": [...],
  "results": [
    {
      "resolved_ip": "111.6.0.130",
      "phase1_ip_location": {"country": "中国", "province": "河南", "city": "新乡", "isp": "中国移动"},
      "phase2_port_scan": {"ports": [...], "live_hosts": []},
      "phase3_cdn_waf": [{"is_cdn": false, "is_waf": false, ...}],
      "phase4_fingerprints": [{"http_fingerprint": {}, "tls_fingerprint": {}, ...}],
      "phase5_whois": {"asn": "", "isp": "中国移动", "net_range": "111.6.0.0 - 111.6.0.255"},
      "phase6_topology": {"gateway": "111.6.0.1", "same_subnet_count": 0},
      "summary": {"open_ports": 4, "high_risk_ports": 2, "cdn_detected": false, "waf_detected": false}
    }
  ]
}
```
**报告路径**: `reports/asset_{tag}_latest.json`

---

## M2 攻击面收敛与优先级排序 (Attack Surface)

**入口脚本**: `scripts/attack_surface.py`

### 功能
读取 M1 资产测绘报告（`reports/asset_*_latest.json`），进行：
- 攻击面收敛（端口合并、高危端口识别）
- 风险评分（CVSS × 业务权重 × 利用可达性）
- 优先级分级（P0/P1/P2/P3）
- 生成 JSON + Markdown 报告

### 风险评分公式
```
风险分 = min(100, (CVSS基础分 × 业务权重 × 利用可达性) + Σ risk_boost)
```

| 因素 | 取值规则 |
|------|---------|
| CVSS 基础分 | 高危版本=8.0~9.0, 旧版本SSH<7.0=7.0, 高危端口默认=6.5, 一般=5.0, 低危banner=3.0 |
| 业务权重 | SSH/MySQL/RDP/Redis等=1.0; Web端口=0.7; 其他注册端口=0.3 |
| 利用可达性 | open=1.0, filtered=0.2, closed=0.0 |
| risk_boost | 指纹命中后从 `config/fingerprints.json` 读取，加到风险分（超过100封顶） |

### 优先级阈值
| 等级 | 分值 | 含义 |
|------|------|------|
| 🔴 P0 | 80-100 | 极高风险，优先验证 |
| 🟠 P1 | 60-79 | 高风险 |
| 🟡 P2 | 40-59 | 中风险 |
| 🟢 P3 | 0-39 | 低风险 |

### 使用方法
```bash
python scripts/attack_surface.py                    # 读取最新 M1 报告
python scripts/attack_surface.py --batch            # 扫描 reports/ 下所有 asset_*.json
python scripts/attack_surface.py --input asset_101_126_156_25_latest.json
python scripts/attack_surface.py --demo            # 使用模拟数据演示
```

### 输出文件
- `reports/attack_surface_latest.json` — 结构化数据
- `reports/attack_surface_latest.md` — 可读报告

### 报告内容
1. **风险分布汇总** — P0/P1/P2/P3 数量统计
2. **资产优先级列表** — 按风险分降序排列，含 IP、端口、分数、原因
3. **高危端口暴露清单** — 22/3306/3389/5432/6379 等的暴露 IP
4. **端口暴露面统计** — 各端口暴露主机数量
5. **指纹一致性检查** — banner 与端口标注服务是否匹配
6. **修复建议** — 针对高危发现给出处置建议

### 技术细节
- 支持新旧两种 M1 JSON 格式自动识别
- 自动处理双转义 JSON（`\"` → `"`）和末尾 `EOF` 标记
- 无 M1 报告时自动生成演示数据

### 外部配置文件

#### `config/fingerprints.json` — 指纹规则库
新增平台指纹只需编辑此文件，**无需修改代码**。

```json
{
  "fingerprint_rules": [
    {
      "name": "泛微OA ecology",
      "port": 8080,
      "path": "/wui/index.html",
      "keywords": ["ecology", "jquery_wev8"],
      "risk_boost": 30,
      "level": "P1"
    }
  ]
}
```

| 字段 | 说明 |
|------|------|
| `name` | 指纹名称（任意描述） |
| `port` | 匹配端口号（精确匹配） |
| `path` | 可选，HTTP 路径（预留） |
| `keywords` | banner 中包含任一关键词即命中 |
| `risk_boost` | 命中后追加到风险分的值 |
| `level` | 威胁等级（P0~P3） |

#### `config/risk_weights.json` — 端口业务权重
控制各端口的"业务重要性"权重，影响风险分计算。

```json
{
  "port_weights": {
    "22": 1.0,
    "3306": 1.0,
    "80": 0.7,
    "default": 0.3
  }
}
```

> **注意**：配置文件不存在时使用空规则列表/默认权重，程序不会报错。

---

## M3 自动化漏洞验证 (Vuln Verification)

**入口脚本**: `scripts/vuln_verifier.py`

### 核心原则
- **NVD API 是主要 CVE 数据源**，返回真实 CVE 记录（CVSS、CWE、描述）
- searchsploit 仅用于查找 Exploit/PoC 代码（泛微/致远/通达OA的CVE不在ExploitDB收录范围）
- CVE 数据源可扩展，通过 `config/cve_sources.json` 声明
- PoC 执行需用户确认，不自动执行

### 架构

```
CVEQueryEngine
  ├── NVDSource (在线, 优先级1) → https://services.nvd.nist.gov/rest/json/cves/2.0
  └── SearchSploitSource (本地, 优先级2) → /usr/share/exploitdb
```

**NVD API 限制**: 无 key 时 6 req/30s，有 key 时 50 req/min（本工具使用无 key 模式）

### 配置文件

#### `config/cve_sources.json` — CVE 数据源配置
```json
{
  "sources": [
    {
      "name": "nvd_api",
      "type": "online",
      "enabled": true,
      "base_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
      "api_key": "",
      "rate_limit": "6 per minute (with key: 50 per minute)",
      "description": "NIST NVD - 主要CVE数据源，覆盖最全"
    },
    {
      "name": "searchsploit",
      "type": "local",
      "enabled": true,
      "path": "/usr/share/exploitdb",
      "description": "ExploitDB - 仅用于查找公开Exploit/PoC代码"
    }
  ]
}
```

#### `config/cve_fingerprints.json` — 专项指纹 CVE 规则（真实NVD数据）
```json
{
  "rules": [
    {
      "name": "泛微OA ecology",
      "service_keywords": ["泛微OA", "ecology", "ecology_JSessionid"],
      "nvd_keywords": "weaver ecology",
      "cvss_min": 6.0,
      "cves": [
        {
          "cve_id": "CVE-2024-48072",
          "cvss": 9.8,
          "severity": "CRITICAL",
          "description": "Weaver Ecology v9 SQL injection via /mobil component",
          "cwe": "CWE-89"
        }
      ]
    },
    {
      "name": "致远OA seeyon",
      "service_keywords": ["致远OA", "seeyon", "Zhiyuan OA"],
      "nvd_keywords": "seeyon OA",
      "cvss_min": 6.0,
      "cves": [
        {
          "cve_id": "CVE-2025-4531",
          "cvss": 8.8,
          "severity": "HIGH",
          "description": "Seeyon Zhiyuan OA code injection (payrollId)",
          "cwe": "CWE-94"
        }
      ]
    }
  ],
  "metadata": {
    "source": "NVD API",
    "cvss_min_threshold": 6.0,
    "last_updated": "2026-03-24"
  }
}
```

| 字段 | 说明 |
|------|------|
| `nvd_keywords` | NVD API keywordSearch 参数，用于实时查询 |
| `cvss_min` | 最低CVSS阈值，只保留高危CVE（默认6.0） |
| `cves` | 本地fallback数据（实时查询优先） |

### CVE 数据源插件接口
```python
class CVESourcePlugin:
    name: str
    def search(self, service: str, version: str = "") -> list[dict]:
        """返回 [{cve_id, cvss, severity, description, cwe, source}, ...]"""
        raise NotImplementedError
    def get_exploit(self, cve_id: str) -> Optional[dict]:
        """查询ExploitDB，返回 {edb_id, description, file} 或 None"""
        return None
```
实现 `CVESourcePlugin` 即可扩展新数据源。

### NVDSource 实现细节
```python
class NVDSource(CVESourcePlugin):
    def __init__(self, config: dict):
        self.base_url = config["base_url"]
        self.api_key = config.get("api_key", "")
        self.cache = {}  # 简单内存缓存（TTL=1小时）

    def search(self, service: str, version: str = "") -> list[dict]:
        # GET /?keywordSearch={service}&resultsPerPage=20
        # 解析 cvssMetricV31，提取 baseScore/baseSeverity
        # 缓存结果 1 小时
```

### 验证结果状态
| 状态 | 说明 |
|------|------|
| `pending_confirm` | 待用户确认后执行 |
| `confirmed` | 已确认可执行 |
| `verified` | PoC 成功，结果真实 |
| `excluded` | 验证后排除（路径不存在等） |

### 使用方法
```bash
# 验证 P2 及以上（默认，实时查 NVD）
python scripts/vuln_verifier.py --level P2

# 禁用 NVD 实时查询，只用本地 fingerprints
python scripts/vuln_verifier.py --no-live

# 指定服务名单独测试
python scripts/vuln_verifier.py --service "泛微OA"

# 输出 JSON 格式
python scripts/vuln_verifier.py --level P1 --json
```

### 输出示例
```
======================================================================
  CVE 验证报告  |  级别: P2  |  CVSS阈值: >= 6.0
======================================================================

[泛微OA ecology] (规则: 泛微OA ecology)
  NVD关键词: weaver ecology  |  ExploitDB条目: 0
  CVE ID               CVSS   Severity   CWE        说明
  -----------------------------------------------------------------
  CVE-2024-48072        9.8   CRITICAL  CWE-89    Weaver Ecology v9 SQL injection

[致远OA seeyon] (规则: 致远OA seeyon)
  NVD关键词: seeyon OA  |  ExploitDB条目: 1
  CVE ID               CVSS   Severity   CWE        说明
  -----------------------------------------------------------------
  CVE-2025-4531        8.8   HIGH      CWE-94    Seeyon OA code injection

总计: 3 个服务规则, 23 个高危CVE (CVSS >= 6.0)
数据来源: NVD API (https://services.nvd.nist.gov)
```

### 重要说明
- **泛微/致远/通达OA的CVE不在ExploitDB收录范围**，searchsploit 查不到对应EDB-ID是正常的
- **Exploit/PoC 代码需用 `searchsploit <CVE-ID>` 单独查找**
- NVD API 查询有频率限制（无key时6次/30秒），工具内置缓存


---

## M4 内网横向移动模拟 (Lateral Movement)

**入口脚本**: `scripts/lateral_scanner.py`
**配置文件**: `config/lateral_config.json`
**报告输出**: `reports/lateral_movement_{date}.json`

### 背景

从 M1 报告可知 `serverConfig.js` 泄露了内网 IP 段：
- `10.100.11.70:8082` — 内网API1
- `10.100.9.141:8082` — 内网API2
- `10.100.4.206:8080` — 内网Portal

通过已攻克的 Kali 跳板机 (`192.168.73.129`) 对这些内网主机进行侦察扫描。

### 使用方法

```bash
# 演示模式（不连接Kali，使用模拟数据）
python scripts/lateral_scanner.py --demo

# 对已知内网目标执行真实扫描
python scripts/lateral_scanner.py

# 扫描整个内网网段（ARP发现）
python scripts/lateral_scanner.py --subnet 10.100.11.0/24

# 指定目标列表
python scripts/lateral_scanner.py --targets 10.100.11.70,10.100.9.141

# 仅显示拓扑图（演示模式）
python scripts/lateral_scanner.py --topology

# 输出JSON格式
python scripts/lateral_scanner.py --json
```

### 扫描阶段

| 阶段 | 功能 | 技术手段 |
|------|------|---------|
| 1 | 内网网段发现 | `nmap -sn -PR` (ARP扫描) |
| 2 | 端口服务扫描 | `nmap -sV -p {ports} -T4` |
| 3 | 操作系统指纹 | `nmap -O -T4` |
| 4 | 域环境探测 | 检测 LDAP(389)/SMB(445)/WinRM(5985) |
| 5 | SSH Key复用检测 | `ssh -i id_rsa target` (仅检测可达性) |
| 6 | 拓扑图生成 | 基于扫描结果构建文字拓扑 |

### 扫描的端口

```
22   SSH
80   HTTP
443  HTTPS
445  SMB (域共享)
389  LDAP (域目录)
3306 MySQL
3389 RDP (Windows远程桌面)
5432 PostgreSQL
5985 WinRM (Windows远程管理)
6379 Redis
8080 HTTP (Tomcat)
8082 HTTP-Proxy (nginx)
```

### 域环境检测

| 端口 | 服务 | 检测内容 |
|------|------|---------|
| 389 | LDAP | 域控/目录服务 |
| 445 | SMB | 域共享，SMB签名状态 |
| 5985 | WinRM | Windows远程管理 |

### 横向路径优先级

| 风险等级 | 路径 | 说明 |
|---------|------|------|
| 🔴 P1 | 10.100.4.206:3389 (RDP) | Windows Server，可能是域机器 |
| 🔴 P1 | 10.100.4.206:445 (SMB) | SMB域共享，可尝试哈希传递 |
| 🔴 P1 | 10.100.4.206:5985 (WinRM) | Windows远程管理 |
| 🟠 P1 | 10.100.9.141:3306 (MySQL) | 数据库，可尝试弱口令 |
| 🟠 P1 | 10.100.9.141:22 (SSH) | SSH密钥复用检测 |
| 🟡 P2 | 10.100.11.70:80/443 (Web) | Web入口，可目录遍历/SQL注入 |

### 输出格式

```json
{
  "report_type": "lateral_movement_reconnaissance",
  "scan_time": "2026-03-25 00:00:00",
  "jump_host": "192.168.73.129",
  "scope": {
    "targets": ["10.100.11.70", "10.100.9.141", "10.100.4.206"],
    "source": "M1 pentest report (serverConfig.js leak)"
  },
  "summary": {
    "total_targets": 3,
    "windows_hosts": 1,
    "linux_hosts": 2,
    "lateral_paths": 7
  },
  "targets": {
    "10.100.11.70": {
      "open_ports": [...],
      "os": {"os_family": "Linux"},
      "domain": {}
    },
    "10.100.4.206": {
      "open_ports": [...],
      "os": {"os_family": "Windows"},
      "domain": {"smb": {"port": 445, "open": true}, "winrm": {"port": 5985, "open": true}}
    }
  },
  "lateral_paths": [...],
  "topology_text": "..."
}
```

### 文字拓扑示例

```
横向移动路径拓扑
==================================================
Kali (跳板机 192.168.73.129)
  │
  ├── [内网直连目标]

  └─ 10.100.11.70
       └─ 80/http, 8082/http-proxy, 443/https
         └─ [OS] Linux

  └─ 10.100.9.141
       └─ 3306/mysql, 8082/http-proxy, 22/ssh
         └─ [OS] Linux

  └─ 10.100.4.206
       └─ 3389/ms-wbt-server, 445/microsoft-ds, 8080/http, 5985/winrm
         └─ [SMB] open, signing=False
         └─ [WINRM] open
         └─ [OS] Windows
```

### 安全原则

- ⚠️ **只做侦察检测**，不执行实际破坏性横向移动
- ⚠️ **SSH Key 复用检测**默认禁用，需明确授权
- ⚠️ **数据库弱口令检测**需额外授权
- ⚠️ 所有操作基于已授权的 Kali 跳板机

### 数据来源

- 内网 IP 泄露：`web.business.autewifi.cn` → `serverConfig.js`
- 报告：`reports/pentest_autewifi_20260324.md`

---

## M5 持续监控与基线比对 (Continuous Monitoring)

**入口脚本**: `scripts/monitor.py`

### 功能
将一次性扫描升级为持续监控，自动检测资产变化并推送告警。

### 1. 基线建立
首次运行 `--init` 或检测到无基线时，自动生成基线快照：

```bash
python scripts/monitor.py --init   # 初始化基线（首次）
python scripts/monitor.py --run     # 增量对比（日常）
python scripts/monitor.py --simulate  # 模拟新增端口场景（演示）
python scripts/monitor.py --register  # 注册 Windows 定时任务
```

**输出文件**:
- `reports/baseline_{date}.json` — 每日基线快照
- `reports/baseline_latest.json` — 最新基线引用
- `reports/comparison_{date}.json` — 每日对比报告

### 2. 增量对比算法

```python
def compare_with_baseline(current_report, baseline_report):
    # 比对新增/消失的端口
    # 比对版本变化（Apache 2.2 → 2.4 说明有升级）
    # 比对风险分变化
    return {
        "new_ports": [...],      # 新增开放端口
        "removed_ports": [...],  # 关闭端口
        "version_changes": [...], # 版本变化
        "risk_score_delta": +10,  # 整体风险分变化
        "new_alerts": [...]       # 触发告警的变化项
    }
```

### 3. 告警触发条件
满足以下任一条件即推送企业微信告警：

| 条件 | 阈值 | 说明 |
|------|------|------|
| 高危端口新开 | 22/3306/3389/5432/6379 等 | SSH/MySQL/RDP等暴露 |
| 风险分上升 | ≥ 20 分 | 单资产或整体 |
| 版本出现 CVE | CVSS ≥ 6.0 | 服务版本已知漏洞 |
| 新增监控资产 | - | 新发现 IP |
| 资产消失 | - | 原IP不可达 |

### 4. 企业微信 Webhook 推送
- **Webhook**: `config/monitor_config.json` 中配置
- **消息格式**: Markdown，支持 emoji 分类
- **推送阈值**: 有新增告警时自动推送，无变化跳过

### 5. 定时任务注册

**Windows** (`schtasks`):
```bash
python scripts/monitor.py --register
# 创建任务: KaliOpsDailyMonitor，每日 02:00 执行 --run
```

**Kali Linux** (`crontab`):
```bash
0 2 * * * /usr/bin/python3 /path/to/scripts/monitor.py --run
```

### 配置文件
`config/monitor_config.json`:
```json
{
  "baseline_path": "reports/baseline_latest.json",
  "scan_interval_hours": 24,
  "alert_webhook": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=9fa3ae68-e44b-4231-ba5e-5e2bd0323ca6",
  "alert_channels": ["wechat"],
  "high_risk_ports": [22, 3306, 3389, 5432, 6379],
  "risk_score_delta_threshold": 20,
  "scan_targets": ["111.6.0.130", "101.126.156.25", "111.6.0.158", "111.6.0.163"]
}
```

### 当前基线数据（2026-03-24）
| IP | 开放端口 | 风险分 | 说明 |
|----|---------|--------|------|
| 111.6.0.130 | 22,80,4443,8443 | 40 | SSH暴露,HTTP明文 |
| 101.126.156.25 | 22,80 | 30 | SSH暴露,Gotify |
| 111.6.0.158 | - | 0 | 无开放端口 |
| 111.6.0.163 | - | 0 | 无开放端口 |
| **合计** | | **70** | 4个资产 |

### 模拟演示
```bash
# 模拟 111.6.0.130 新增 3306(MySQL) + 3389(RDP)
python scripts/monitor.py --simulate
# 预期: 触发4条告警, webhook推送成功, 风险分 +55
```

---

## M6 报告输出 (Report Generation)

**入口脚本**: `scripts/report_generator.py`

### 功能
读取 M2~M5 的结构化数据，生成可读的可视化报告：
- ASCII 风险拓扑图
- 风险趋势时序图
- Markdown 综合报告

### 数据输入
- `reports/attack_surface_latest.json` — M2 攻击面报告
- `reports/vuln_verification_*.json` — M3 漏洞验证报告（最新）
- `reports/baseline_latest.json` — M5 基线报告（如存在）

### 核心函数

#### `render_risk_map(assets)`
输出 ASCII 风险拓扑图：
```
🟡 111.6.0.212
   📍 中国 河南 新乡 | 移动
   🔌 端口: 80,8080,9090
   ⚠️  风险: 管理后台暴露
   📊 分值: 51.0 (P2)
```

#### `render_ascii_pie(distribution)`
输出 ASCII 饼图（风险分布）：
```
📊 风险分布
----------------------------------------
🔴 P0: ░░░░░░░░░░░░░░░░░░░░ 0 (0%)
🟡 P2: █████████████░░░░░░░ 2 (66%)
🟢 P3: ██████░░░░░░░░░░░░░░ 1 (33%)
```

#### `render_risk_trend(assets)`
输出风险分趋势时序图：
```
📈 风险分趋势 (最近7天模拟数据)
111.6.0.212        P2   ██████████░░░░░░░░░░ 51
101.126.156.25      P2   ██████████░░░░░░░░░░ 50
```

#### `generate_markdown_report(attack_surface_report, vuln_report, baseline)`
生成完整 Markdown 综合报告，包含：
1. 执行摘要
2. 风险分布饼图（ASCII）
3. 风险拓扑图
4. 资产详情表
5. 高危漏洞列表
6. 修复建议
7. 附录（工具版本、扫描参数）

### 使用方法
```bash
python scripts/report_generator.py
```

### 输出文件
| 文件 | 说明 |
|------|------|
| `reports/daily_report_{date}.md` | 每日综合报告 |
| `reports/risk_map_{date}.txt` | ASCII 风险拓扑 |

### 示例报告
- `reports/daily_report_20260325.md`

### 纯 Python 实现
- 不依赖 matplotlib 等图形库
- 使用 emoji 增强可读性
- 自动处理 Windows GBK 编码问题

---

## 端口汇总表（高危标记）

| 端口 | 服务 | 风险 |
|------|------|------|
| 21 | FTP | 匿名访问 |
| 22 | SSH | 暴力破解 |
| 23 | Telnet | 明文传输 |
| 445 | SMB | 共享漏洞 |
| 1433 | MSSQL | 弱口令 |
| 3306 | MySQL | 弱口令 |
| 3366 | MySQL | 弱口令(非标) |
| 3389 | RDP | 远程桌面 |
| 4443 | VPN Portal | 华为设备 |
| 5432 | PostgreSQL | 弱口令 |
| 5900 | VNC | 未加密 |
| 6379 | Redis | 未授权 |
| 8080 | HTTP | 代理/常见Web |
| 8082 | Portal | filtered |
| 8443 | 管理后台 | HTTPS |
| 8888 | AAA Auth | Rocky Linux |
| 9000 | Webmin | 暴露面 |
| 9736 | Redis | 需认证 |
| 16000 | - | filtered |
| 27017 | MongoDB | 未授权 |

## 工具速查

| 工具 | 用途 | 命令 |
|------|------|------|
| nmap | 端口+版本 | `nmap -sV -p ports ip -T4` |
| curl | HTTP检测 | `curl -sI / curl -sk` |
| whatweb | Web指纹 | `whatweb url` |
| searchsploit | CVE搜索 | `searchsploit "service version"` |
| openssl | SSL信息 | `openssl s_client -connect ip:port` |
| whois | 归属查询 | `whois ip` |
| cip.cc | IP归属 | `curl -s cip.cc/ip` |

## 安全红线
- ⚠️ 只在授权范围内使用
- ⚠️ 不做任何未经授权的渗透测试
- ⚠️ 高危操作需明确授权
