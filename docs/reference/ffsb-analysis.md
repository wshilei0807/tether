# FFSB (付费上班 / Claude 专线) 安装包深度分析报告

> 面向开发交接的完整技术报告。分析对象为 v0.75.39-alpha 官方分发包的静态分析结果（strings / xar / cpio / PE 解析 / LZMA 解压 / GitHub 上游比对），全部证据为逐字摘录，推断与缺口在 §11 明确标注。
>
> 分析日期：2026-12-08。分析者：静态分析，未运行样本、未做动态抓包、未分析服务端。

> 本文件是外部参考资料，不是 Tether 的规格说明。Tether 的差距分析见 `ffsb-to-tether-gaps.md`。

---

## 1. 结论速览

**FFSB 是什么：** 一个基于开源 NetBird（WireGuard mesh VPN）深度改造的 GUI 客户端，Go 1.26.5 后端 + Wails v3 / React 前端，macOS 与 Windows 双平台。核心卖点是把 Claude 相关域名（api.anthropic.com、claude.ai 等）通过服务端下发的域名路由强制走 WireGuard 隧道出口（"Claude 专线"），并附带自研的 pf 防火墙防泄漏层（routeguard / killswitch）。

**回答原始问题——是不是 "VPN + Claude 客户端流量劫持"：**

- **是 VPN**：确认。NetBird/WireGuard fork，utun（macOS）/ Wintun（Windows）隧道，管理面推送域名路由。
- **不是流量劫持（MITM/篡改）**：确认否定。
  - BOM 仅 23 个文件，**没有任何 Network Extension / NEFilterDataProvider / NEPacketTunnelProvider**——macOS 上不存在系统级流量拦截点；
  - 未发现本地代理、TLS 解密、自签 CA 安装、证书注入的任何痕迹；
  - 二进制内的 `DNSHijack*`（CheckDNSHijack / DNSHijackResult / DNSHijackHost）是**检测第三方 DNS 污染**的诊断代码，不是实施劫持的代码；
  - 域名列表中的 `api.anthropic.com` 只出现在线路健康检查（`FFSB-Line-Check/1` UA 探测）里，不是被代理的对象。
- **准确的定性**：VPN + 域名强制路由 + 断线防泄漏阻断。隧道断开时，Claude 流量被 pf **阻断**（宁可不通也不直连走本地网络），直到隧道恢复——这是"专线"语义的实现，也是它与普通 VPN 最大的体验差异。用户可见文案直接证实了这一意图（§7.4）。

**对上游 NetBird 的增量**（GitHub 全树比对，`routeguard` 命中数为 0）：`client/internal/routeguard`、killswitch 增强、Claude 线路状态机（CheckClaude / checkClaudeEndpoint）、线路检查（CheckWAN / CheckDNSHijack / diagnoseInterference）、i18n 文案、MDM 策略层为 FFSB 新增，全部不在上游。

---

## 2. 样本清单与完整性

| 项 | 值 |
|---|---|
| 下载页 | `https://ffsb.sg/downloads/` |
| macOS 安装包 | `FFSB-arm64.pkg`，22,638,626 B |
| SHA256 | `4419485d3e6a42ecd2e4f059255f4c9d86c10d7d3ea20e94292c0b2b9751f978` |
| 厂商校验和 | `SHA256SUMS` 请求返回 S3 `AccessDenied`，**无法对照官方值**（见 §11） |
| Windows 安装包 | `ffsb-win.exe`，20,452,698 B，NSIS v3.12，`requireAdministrator` |

签名信息（macOS 两个二进制）：
- `TeamIdentifier=R7LSX6KCQ6`，hardened runtime（`flags=0x10000(runtime)`），签名日期 2026-12-06。
- UI 二进制 identifier `com.fufeishangban.ffsb.ui`；服务二进制 identifier `ffsb-service`。

---

## 3. 打包结构

### 3.1 macOS（xar → cpio）

`PackageInfo`：`identifier="com.fufeishangban.ffsb"`，`version="0.75.39"`，`auth="root"`，`install-location="/"`，`postinstall-action="none"`，附带 `preinstall` / `postinstall` 脚本（timeout 600s，内容未解压，见 §11）。

BOM 全量 23 个文件，核心仅：

```
Contents/Info.plist
Contents/MacOS/ffsb              # 27,521,584 B  Wails UI 二进制
Contents/MacOS/ffsb-service      # 35,059,648 B  NetBird 守护进程
Contents/Resources/icons.icns
Contents/_CodeSignature/CodeResources
```

**BOM 中不存在任何 .systemextension / Network Extension / NEFilterDataProvider / NEPacketTunnelProvider** —— 这是"非劫持"结论最重要的阴性证据：macOS 上要做系统级流量拦截/解密必须走 NE，而这个包完全没用。

`Info.plist`：`CFBundleIdentifier=com.fufeishangban.ffsb`，`CFBundleShortVersionString=0.75.39`，`LSMinimumSystemVersion=10.15.0`，`NSHumanReadableCopyright=付费上班南洋无限公司`。

### 3.2 Windows（NSIS）

- NSIS v3.12 self-extracting，`requestedExecutionLevel="requireAdministrator"`；
- PE 头在偏移 216，5 个节（.text/.rdata/.data/.ndata/.rsrc），节区止于 75,264；overlay 20,377,434 B 起于魔数 `efbeadde "NullsoftInstT"`；
- 真实载荷是 overlay+33 处的 LZMA-raw 流，解压后 16,902,129 B，内含 3 个 PE：`pe_0_x86.exe`（36,864 B）、`pe_1_x86.exe`（28,672 B，小型 x86 DLL）、`pe_2_x64.exe`（16,817,675 B，主程序，machine 0x8664）。

### 3.3 构建元数据（macOS 侧 `go version -m`）

- module `github.com/netbirdio/netbird`（devel），Go 1.26.5，`CGO_ENABLED=1`，tags=`production`，trimpath。
- 两个二进制的包路径：UI = `github.com/netbirdio/netbird/client/ui`；服务 = `github.com/netbirdio/netbird/client`。
- 依赖中出现 `rosenpass`（后量子密钥交换），说明保留了上游的 PQ 能力。

---

## 4. 进程架构

```
┌─────────────────────────────┐        ┌──────────────────────────────────┐
│ FFSB.app (UI, 普通权限)      │  Unix  │ ffsb-service (LaunchDaemon, root)│
│ Wails v3 + React SPA        │ socket │ NetBird fork daemon              │
│ - GUI/托盘/通知             │◄──────►│ - WireGuard 隧道 (utun/wintun)   │
│ - 线路状态轮询/展示         │        │ - routeguard/killswitch (pf)     │
│ - 自更新 (wails:updater:*)  │        │ - DNS / 路由 / MDM 策略          │
└─────────────────────────────┘        └──────────────────────────────────┘
```

- IPC：`/var/run/ffsb.sock`（主）、`/var/run/ffsb-http.sock`（HTTP）。
- 守护进程：`/Library/LaunchDaemons/ffsb.plist`，`SMAppService`（macOS 登录项注册）。
- 数据/日志：`/var/lib/ffsb`，`/etc/ffsb/client.log`。
- UI 侧事件通道（Wails）：`wails:runtime:ready`、`wails:event:emit:*`、`wails:updater:*`。
- UI 通过 daemon 暴露的 `services.*` 绑定调用：`CheckClaude`、`CheckClaude.func1/2/3`、`checkClaudeEndpoint`、`CheckDNSHijack`、`CheckWAN`、`diagnoseInterference`；类型 `ClaudeCheckResult`、`DNSHijackResult`、`DNSHijackHost`、`WanInfo`。

---

## 5. 与上游 NetBird 的差异（FFSB 增量清单）

方法：GitHub API 拉取 `netbirdio/netbird` main 全树，`client/internal` 下不存在 `routeguard` 目录；全树 `routeguard` 命中 **0**。以下均为 FFSB 新增：

| 增量 | 位置 | 证据 |
|---|---|---|
| routeguard 包 | `client/internal/routeguard`（guard.go, backend_darwin.go, routeguard_event.go） | 符号：`Engage/Release/ForceRelease/Cleanup/Woke/SleepStarting/Released/SetRecoveredFunc/RecoveredFunc/flush`、`guard.{engageLocked,list,releaseAllLocked,resetLocked,wallWatch}`、`pfBackend.{set,ready,cleanup}`、`backend` iface |
| killswitch 增强 | `killswitch_darwin.go` | `killswitch.pfKillSwitch`、`killswitch.noopKillSwitch`、`killswitch.flush` |
| Claude 线路检查 | services 绑定层 | `CheckClaude`、`checkClaudeEndpoint`、`FFSB-Line-Check/1` UA、探测 `api.anthropic.com` |
| 线路状态机 | UI JS | `off \| syncing \| degraded \| primary` 四级（§6.2） |
| DNS 污染检测 | services | `CheckDNSHijack`、`DNSHijackResult`、`DNSHijackHost`（检测别人污染，非实施） |
| WAN 诊断 | services | `CheckWAN`、`WanInfo`、`wan.fufeishangban.com/api/wan-ip` |
| 干扰诊断 | services | `diagnoseInterference`、`proxyInterference` 设置项 |
| MDM 策略层 | `client/mdm` | `LoadPolicy/loadPlatformPolicy/NewPolicy/policiesEqual/diffPolicies/NewTicker`、`"MDM policy reload ticker started (interval=%s)"`、`notify.mdm.policyApplied.*` |
| i18n 文案 | 前端 | `notify.routeGuard.recovered.*` 等（§7.4） |

上游保留部分：NetBird 全部管理面/信号面、WireGuard、`api.wiretrustee.com`（上游遗留端点）、rosenpass。

---

## 6. Claude 专线：域名集与路由机制

### 6.1 强制路由域名全集（UI JS 常量，逐字）

```js
Kn=["api.anthropic.com","anthropic.com","*.anthropic.com",
    "claude.ai","a.claude.ai","assets.claude.ai","pivot.claude.ai","www.claude.ai",
    "claude.com","*.claude.com","clau.de","*.clau.de",
    "claudemcpclient.com","*.claudemcpclient.com",
    "claudemcpcontent.com","*.claudemcpcontent.com",
    "claudeusercontent.com","*.claudeusercontent.com",
    "api.ipify.org","icanhazip.com","ifconfig.me","ip.net.coffee",   // 出口 IP 自检
    "join.fufeishangban.com","ffsb.sg","*.ffsb.sg",                  // 厂商自身
    "hcaptcha.com","*.hcaptcha.com","challenges.cloudflare.com"]     // 人机验证
```

其中"最小主线路集"：

```js
Q9=["api.anthropic.com","claude.ai"]
```

覆盖面设计值得注意：不止 anthropic/claude 官方域，还包括 **clau.de 短域**、**MCP 相关域（claudemcpclient / claudemcpcontent / claudeusercontent）**、验证码域（hcaptcha / cloudflare challenges）和公网 IP 自检域——即把 Claude 生态的完整链路（网页、API、MCP、验证、IP 显示）都纳入专线，避免旁路泄漏造成账号风控。

### 6.2 线路状态机（UI 层）

判定逻辑（逐字）：

```js
Q9.every(be => F.has(be.toLowerCase()))
// F = 已选路由域名集合；同时选中 api.anthropic.com 与 claude.ai 才判"主线路"
```

状态梯度：`off | syncing | degraded | primary`。
轮询节拍：`nS=3e4`（30s 主轮询）、`r$=[0,4e3,15e3]`（退避序列）、`i$=6e4`（60s 慢轮询）。

路由聚合逻辑：

```js
for(const Me of a) if(Me.selected) for(const st of Me.domains) be.add(st.toLowerCase())
```

hook 接口：`{routes, networkRoutes, exitNodes, activeExitNode, refresh, toggleNetwork, toggleExitNode, setNetworksSelected}` —— 支持按网络（域名路由包）和出口节点两个维度选择。

### 6.3 路由下发机制

NetBird 原生机制：management 面向客户端推送 network routes，route 携带 `domains[]` 字段；客户端解析域名 → 解析 IP → 安装路由进隧道。FFSB 的"Claude 专线"就是服务端预置的一个含上述 domains 的 network，客户端 UI 只是勾选开关。UI JS 中另有硬编码兜底 IP 列表（`t$`）：

```js
t$=["147.93.172.146","56.10.168.58","54.179.22.95","168.138.173.107","185.180.19.82","185.180.19.201"]
```

（AWS 新加坡/日本段为主，推测为出口节点/信号面地址，未做归属验证。）

---

## 7. routeguard / killswitch：防泄漏阻断层（FFSB 核心自研）

### 7.1 机制概述

macOS 上用 **pf 锚点**做双层封锁：

- 锚点 `com.apple/ffsb.routeguard`：隧道异常时封锁指定前缀（"blocking invalid routed traffic for %s" / "blocking route"）。
- 锚点 `com.apple/ffsb.killswitch`：全局开关（`killswitch: engaged / disengaged`，通过 `pfctl -e` 与 rules 文件装卸）。
- 关键行为字符串："**blocking non-loopback outbound traffic until the tunnel reconnects**" —— 隧道断开期间，非回环出站流量全部阻断，宁可断网也不让 Claude 流量直连泄漏。
- 实现入口是 pf（`pfctlpath`、`flushAnchor`、`dlopen`），`backend` 接口 + `backend_darwin.go` 说明有平台抽象，但 **Windows 侧未发现对应实现**（§8）。

### 7.2 生命周期事件（routeguard_event.go 符号）

`Engage` / `Release` / `ForceRelease` / `Cleanup` / `Woke` / `SleepStarting` / `Released` / `SetRecoveredFunc` / `RecoveredFunc` / `flush`；内部锁函数 `guard.{engageLocked, list, releaseAllLocked, resetLocked, wallWatch}`。

状态机可还原为：

```
正常 ──(隧道断/网络切换)──► Engage：pf 阻断 tunnel 前缀 / 非回环出站
     │   ├─ 睡眠: SleepStarting → "engaged (sleep), blocking ... until the tunnel is back"
     │   ├─ 唤醒: Woke → 若前缀仍在阻断 → "holding until the tunnel is back (cap %s awake)"
     │   │          （唤醒后有上限时长 cap，超时 force-release 兜底）
     │   ├─ 恢复: Released → "released after %s (tunnel back: %t, sleep: %t)"
     │   ├─ 前缀轮换: "releasing %d prefixes that did not come back (rotated)"
     │   └─ 兜底: "still engaged after %s, force-releasing (backstop)"
Engage 失败路径："engage failed, reconnect will be unprotected: %v"（明确记录降级为无保护重连）
```

逐字日志（全量摘录）：

```
routeguard: engaged, blocking %d tunnel prefixes (
routeguard: engaged (sleep), blocking %d tunnel prefixes until the tunnel is back
routeguard: released after %s (tunnel back: %t, sleep: %t)
routeguard: releasing %d prefixes that did not come back (rotated
routeguard: still engaged after %s, force-releasing (backstop)
routeguard: tunnel still not back %s after wake, force-releasing (backstop)
routeguard: woke with %d prefixes still blocked, holding until the tunnel is back (cap %s awake)
routeguard: engage failed, reconnect will be unprotected: %v
routeguard: not engaging: %v / extending block failed: %v / partial release failed: %v / release failed: %v
blocking non-loopback outbound traffic until the tunnel reconnects
blocking invalid routed traffic for %s
killswitch: engaged  /  killswitch: disengaged
killswitch: load anchor: %w: %s   /  killswitch: flush anchor: %w   /  killswitch: pfctl -e: %v: %s
killswitch: create rules file: %w / write rules file: %w / close rules file: %w
killswitch: startup cleanup found nothing to clear: %v
killswitch: still engaged %s after sleep, force-disabling as a safety fallback (wakeup handling may have crashed or hung
```

### 7.3 干扰检测

- `default route for %s points to foreign tunnel %s (another VPN/proxy in TUN mode)` + `FFSB traffic may be forwarded by that tunnel` —— 检测系统默认路由被其他 TUN 模式 VPN/代理抢占，提示流量可能被第三方隧道转发。
- `diagnoseInterference` + `proxyInterference` 设置项：针对系统代理干扰的诊断与规避。
- 控制台前缀：`[ClaudeLineStatus] wan check failed` / `line check failed` / `dns hijack check failed`。

### 7.4 用户可见文案（i18n，逐字，证明产品意图）

```
notify.routeGuard.recovered.body =
  "The network just changed. FFSB held back Claude traffic for {seconds}s
   so nothing went out over your local network. The line is back."
Network changed: Claude traffic was held back for s instead of going out directly. The line is back.
route guard released: tunnel back after reconnect
header.menu.logoutConfirmMessage =
  "You'll need to log in again with your work email to keep using the Claude line."
```

"held back ... instead of going out directly" 直译即"扣住而不是直连放行"——产品语义就是防泄漏阻断，与 pf 层实现互相印证。Windows 侧存在同样的 `RouteGuardToast` / `ffsb_route_guard_recovered` 事件与 i18n（§8）。

---

## 8. 平台差异对照

| 维度 | macOS (ffsb-service) | Windows (pe_2_x64.exe) |
|---|---|---|
| 隧道后端 | utun（`com.apple.net.utun_control`，校验名形如 `utun`+数字，如 utun100） | `golang.zx2c4.com/wintun`（`wintun.dll` 懒加载：`wintun.lazyDLL/lazyProc/loggerLevel`，全套 CreateAdapter/StartSession/SendPacket/… 符号）+ `tap`（TAP 适配器回退：`tap.Info`、`tap.ServerInHandle`） |
| routeguard（Go 包） | **存在**，`client/internal/routeguard` 完整符号 | **未发现任何 routeguard/killswitch 包符号或源文件名**（strings 级证据，非反汇编，见 §11） |
| killswitch | pf 锚点 `com.apple/ffsb.routeguard` / `com.apple/ffsb.killswitch` | 未见对应机制；有 `BFE`、`WFPre`(WFP 片段)、`netsh`、`iphlpapi`、`FirewallRule(s)` proto 字段、`blockInbound/blockLanAccess/disableFirewall` 设置、"blocking inbound traffic." |
| 线路检查/状态机/UI 文案 | 全套 | **同一套**：`services.CheckClaude/CheckDNSHijack/CheckWAN/diagnoseInterference`、`ClaudeCheckResult/DNSHijackResult/WanInfo`、`routeGuard.recovered.*`、`RouteGuardToast`、`ffsb_route_guard_recovered`、`FFSB-Line-Check/1`、`proxyInterference/splitTunnelMode/splitTunnelApps`、"held back"/"line is back"/"line restored" |
| 结论 | pf 封锁"断线即断网" | 前端保留了 routeguard 恢复事件与文案，但守护进程侧未见 pf 等价物；Windows 的防泄漏语义（若有）更可能落在 WFP/BFE/防火墙规则层，**证据不足，待反汇编确认** |

注意：Windows 二进制里 routeguard 的**事件名和 UI 文案都在**，说明要么 Windows 版有另一套未以 `routeguard` 命名的实现，要么该功能在 Windows 上退化为"仅提示不阻断"。strings 无法区分这两者。

---

## 9. 端点、更新与遥测

| 类别 | 端点 |
|---|---|
| 下载/更新 | `ffsb.sg/downloads/`（+ `changelog.html`、`ffsb-doctor.sh`、`ffsb-doctor.ps1`）；`link.fufeishangban.com/{signing-keys, downloads/version, downloads/ffsb_%version_darwin_%arch.pkg}`；`github.com/athom/ffsb-link/releases/latest` |
| 账户 | `ffsb.sg/login`、`ffsb.sg/me`；`join.fufeishangban.com/api/{exit-ip, client/renewal, client/referral}` |
| 法务 | `join.fufeishangban.com/{privacy, terms}` |
| 网络诊断 | `wan.fufeishangban.com/api/wan-ip`（WAN 探测）；`api.ipify.org`、`checkip.amazonaws.com`（出口 IP） |
| 线路检查 | `api.anthropic.com`（UA `FFSB-Line-Check/1`） |
| 信令/管理（上游遗留） | `api.wiretrustee.com`；ACME `acme-v02.api.letsencrypt.org` |
| 其他 | `lk-1p21.fufeishangban.com`、`lk-zcmg.fufeishangban.com`、`lk-jcux.fufeishangban.com`（用途未明） |

MDM 层：`mdm.LoadPolicy` 定期拉取平台策略（ticker，间隔可配），支持 `autostart disabled by MDM policy` 等强制项——说明产品有企业/团队管控面。

配置面字段（daemon）：`blockInbound`、`blockLanAccess`、`disableFirewall`、`proxyInterference`、`splitTunnelMode`、`splitTunnelApps`、`rosenpassEnabled`、`wireguardPort`、`customDNSAddress`、`dnsLabels`、`dnsRouteInterval`、`disableDns`、`networksRevision`。其中 `splitTunnelMode/splitTunnelApps` 表明支持按应用分流（上游能力），`customDNSAddress/dnsLabels` 支持自定义 DNS。

未发现：任何向第三方分析/广告平台的上报端点；未发现读取浏览器数据、剪贴板、密钥链的代码路径。

---

## 10. 判定：VPN + 强制路由 + 防泄漏阻断，非劫持

综合证据链：

1. **无系统拦截点**：BOM 无 NE；Windows 无 LSP/WinDivert 类符号（仅 TUN/TAP + 防火墙规则）。
2. **无解密能力痕迹**：无 CA 安装、无私钥/证书操作、无 MITM 代理组件。
3. **域名列表是路由目标而非拦截目标**：`Kn` 列表交给 NetBird 的 domains 路由机制，作用是把匹配的流量**送进隧道**，而非在本机截获。
4. **`DNSHijack` 是检测不是实施**：类型名与诊断上下文（`CheckDNSHijack` 结果用于 UI 展示与 `diagnoseInterference`）表明它检测的是运营商/第三方 DNS 污染。
5. **断线行为是阻断不是回退**：routeguard 的语义（§7）+ i18n 文案证明：隧道断了宁可 Claude 不通，也不放行直连——这是账号安全/合规取向的设计（防止真实 IP 或非标出口触发 Anthropic 风控），不是窃听取向。

**残留不确定性**：出口节点服务端对 Claude 流量做了什么（是否记录、是否改写），静态分析不可知；客户端"不劫持"不等于服务端"不作为"。

---

## 11. 缺口与推断（开发前必读）

| # | 项 | 状态 |
|---|---|---|
| 1 | pkg `preinstall/postinstall` 脚本 | **未解压**（压缩流，strings 无效）。可能含 LaunchDaemon 安装细节，建议用 `xar -C ... --script` 或 cpio 解出后审查 |
| 2 | "Windows 无 routeguard" | **仅 strings 级证据**，未反汇编。Windows 主二进制 16.8MB 未做 IDA/Ghidra 分析；需反汇编确认是"无实现"还是"改名实现" |
| 3 | 厂商校验和 | `SHA256SUMS` 返回 AccessDenied，本报告哈希为实测下载值，无法与官方比对 |
| 4 | 服务端行为 | 完全未分析（出口节点对 Claude 流量的处理、账号/续费的 API 协议细节） |
| 5 | `lk-*.fufeishangban.com` 三域名 | 用途未明 |
| 6 | 硬编码 IP `t$` 列表 | 归属未验证（推测 AWS 出口） |
| 7 | 动态行为 | 全程未运行样本；路由安装、pf 规则实际内容、DNS 查询去向均未实测 |

---

## 12. 开发交接：若要构建同类产品

### 12.1 推荐架构（对齐 FFSB 已验证的设计）

```
[管理面/控制面]  账户、设备、策略（FFSB: NetBird management + MDM 层）
      │ 下发：网络路由（含 domains[]）、策略、更新
[守护进程]  WireGuard 隧道 + 域名解析/路由安装 + 防泄漏层 + 诊断
      │ Unix socket / localhost HTTP
[GUI]  线路开关、状态机展示、通知
```

关键决策点及 FFSB 给出的答案：

1. **隧道层**：直接用 WireGuard-go + 平台 TUN（macOS utun 手工创建 / Windows wintun 懒加载 DLL + TAP 回退）。不必自研。
2. **域名路由**：沿用"管理面下发 domains → 客户端解析 → 装路由"模型；域名集合要覆盖目标服务全链路（主 API、网页、静态资源、MCP、验证码、IP 自检），FFSB 的 `Kn` 列表是现成的覆盖范式。
3. **防泄漏层（差异化核心）**：
   - macOS：pf 锚点（独立锚点、rules 文件装卸、`pfctl -e`），语义 = "隧道断 → 阻断非回环出站直到恢复"；必须实现睡眠/唤醒状态机（Woke/SleepStarting）+ 唤醒持有上限 + 超时强制释放兜底（backstop），FFSB 的日志字符串就是完整状态机规格。
   - Windows：需自行设计（WFP callout / BFE 规则 / 防火墙规则），FFSB 在 Windows 上的方案未知——这是留给开发者的空白，也是风险点。
   - 降级路径要显式记录："engage failed, reconnect will be unprotected" 这种诚实降级 + 用户通知，优于静默失败。
4. **线路状态机**：四级 `off/syncing/degraded/primary`；"primary" 判定 = 最小域名集全部在选（FFSB 用 `{api.anthropic.com, claude.ai}`）。轮询：主 30s + 退避 [0,4s,15s] + 慢 60s。
5. **诊断三件套**：WAN 探测（对端 wan-ip）、DNS 污染检测（对照可信解析）、干扰检测（默认路由被 foreign TUN 抢占、系统代理）。UA 标识自己的探测请求。
6. **更新与签名**：独立更新域名 + 签名密钥分发 + doctor 脚本（sh/ps1 双份）。
7. **管控面**：MDM 策略拉取 + diff/apply + ticker；autostart 可被策略禁用。

### 12.2 可以直接复用的上游

NetBird（Apache-2.0）提供完整的管理面、信号面、客户端框架、rosenpass PQ 握手。FFSB 的增量（§5）就是全部自研工作量参考：routeguard ≈ 一个 pf 状态机包；其余是 UI/绑定层。

### 12.3 风险与合规提示（交接给开发 agent 时必须保留）

- **法律**：FFSB 的商业模式（"付费上班"、按工作邮箱登录）暗示面向企业采购场景；复刻时注意 NetBird Apache-2.0 的保留声明义务，以及品牌/商标（FFSB、"付费上班"）不可复用。
- **用户同意**：强制路由 + 断线阻断是强介入行为，同类产品必须给用户清晰开关与状态透明（FFSB 的 i18n 文案是可参考的透明度基线）。
- **不得实现的方向**：TLS 解密、CA 安装、无提示流量重定向——FFSB 自己都没做（§10），做了就是另一类产品（劫持），会引入重大法律与安全责任。
- **域名清单的时效性**：`Kn` 列表绑定特定 AI 服务生态，需要可远程更新（FFSB 由管理面下发，硬编码仅为 UI 默认值）。

---

## 附录 A：证据获取方法（可复现）

```bash
# macOS pkg
xar -xf FFSB-arm64.pkg -C pkg_extract
cd pkg_extract && cat Payload | gunzip | cpio -i    # 得到 FFSB.app
codesign -dvvv FFSB.app/Contents/MacOS/ffsb-service
go version -m ffsb-service
strings -n 4 ffsb-service | grep -E 'routeguard|killswitch|CheckClaude|...'

# Windows NSIS（无 7z 时的替代路径）
# 1. 定位 overlay: PE 节区结束偏移 → overlay 起点魔数 efbeadde "NullsoftInstT"
# 2. overlay+33 起为 LZMA-raw (FORMAT_RAW, FILTER_LZMA1) 流
python3 -I decompress.py nsis_payload.bin > payload.bin
# 3. 扫描内嵌 PE 头 (MZ) 提取 pe_0/1/2；对 pe_2_x64 做 strings 分析
```

工具注意：`go tool nm` 对这两个二进制只输出未定义 C 符号（Go 符号表被裁），需退回 strings 扫符号名区；`ugrep` 对复杂正则会报 complexity limit，用固定串或简化 alternation。

## 附录 B：原始工具结果

完整 strings/grep 输出持久化于原始分析会话 tool-results 目录（样本工作目录 `/tmp/ffsb/`，重启后失效，如需复现按附录 A 重新下载）。
