# FFSB → Tether 差距分析

> 参考对象：`docs/reference/ffsb-analysis.md`（竞品 FFSB v0.75.39-alpha 静态分析）。
> 本文只讨论**客户端**能力对齐，不改变 Tether 的架构前提：Tether 是 QUIC 隧道 + 本地兼容网关，
> 不是 WireGuard mesh，也**不做 TLS 解密、不装 CA、不做无提示流量重定向**——这与 FFSB 的定性一致
> （FFSB 用 pf 阻断而非 MITM，见参考报告 §10）。

## 1. 能力对照

| FFSB 能力 | Tether 现状（文件/函数） | 差距 | 优先级 | 本次实现 |
| --- | --- | --- | --- | --- |
| 强制路由域名全集（`Kn`：anthropic/claude/clau.de/MCP/OpenAI/验证码/IP 自检） | 原来仅有 `guard::DEFAULT_BLOCK_HOSTS` 的 7 条；现集中到 `crates/client/src/domains.rs`：`PROVIDER_HOSTS` / `PROVIDER_WILDCARDS` / `DIAGNOSTIC_HOSTS` / `MINIMAL_PRIMARY` | 域名覆盖不完整；无可配置追加/覆盖 | P0 | ✅ 已实现（`domains.rs` + `Guard::DEFAULT_BLOCK_HOSTS` 兼容别名 + `Config::block_hosts()`） |
| 最小主线路集 `{api.anthropic.com, claude.ai}` | `domains::MINIMAL_PRIMARY`；`is_minimal_primary()` | 原本没有"主线路"概念 | P0 | ✅ 已实现（语义层；探测仍按 provider 数据路径判定） |
| routeguard 断线阻断（Linux nftables / macOS pf / Windows netsh） | `guard.rs` 已有 nftables/pf/netsh 三个 backend 与 `engage`/`disengage` | 缺状态机、缺睡眠/唤醒、缺超时兜底、缺诚实降级状态 | P0 | ✅ 已实现（见 §2） |
| 睡眠/唤醒：`SleepStarting` / `Woke` + 唤醒持有上限 | 新增 `GuardPhase`（`Released/Engaged/Sleeping/Holding/Unprotected`）+ `sleep_starting()` / `woke()` / `check_backstop()` | 原实现完全无此语义 | P0 | ✅ 已实现（默认上限 120s，`TETHER_GUARD_HOLD_CAP_SECS` 可配） |
| 超时兜底 `force_release`（backstop） | `Guard::force_release()` + `check_backstop()`，由 `Monitor::probe()` 每次驱动 | 无 | P0 | ✅ 已实现 |
| 前缀/地址轮换部分释放 | `Guard::engage()` 比较新旧地址集，记录 `releasing N prefixes that did not come back (rotated)` | 无 | P0 | ✅ 已实现（nftables 整表重建天然生效） |
| 诚实降级 `engage failed, reconnect will be unprotected` | `GuardMode::Unprotected` + `GuardPhase::Unprotected` + WARN 日志 + `GuardStatus.unprotected` | 原来只有 `Advisory`，失败仅记 WARN，上层无法区分 | P0 | ✅ 已实现 |
| macOS pf / Windows netsh 后端契约 | `pf_install` / `netsh_install` 原来会静默忽略部分失败 | 与 Linux 后端契约不一致，失败可能被当成成功 | P0 | ✅ 已实现（显式检查工具存在性、部分安装报错、`pfctl -e`） |
| 线路状态机四级 `off/syncing/degraded/primary` | 原 `LinkState` 三级（`Unknown/Healthy/Down`）；新增 `health::LineStatus` + `LineStatus::from_health()` | 无展示层；relay 路径无法表达为 degraded | P1 | ✅ 已实现（`LinkState` 保留不动） |
| 轮询节拍 30s / 退避 [0,4,15] / 慢轮询 60s | 原来固定 15s；新增 `health::cadence` 常量与 `next_delay()` | 无自适应节拍 | P1 | ✅ 已实现（`TETHER_HEALTH_INTERVAL_SECS` 仍可固定覆盖） |
| 出口 IP 探测（`api.ipify.org` 等，自定义 UA） | 新增 `diagnostics::check_egress_ip()` | 无 | P1 | ✅ 已实现（UA `Tether-Line-Check/1`，5s 超时，多服务降级） |
| DNS 污染检测（对照可信 DNS） | 新增 `diagnostics::check_dns()`（系统解析 vs Cloudflare DoH JSON，A + AAAA；DoH 不可达时退回 UDP/53 并在报告里标注 `trusted_via`） | 无 | P1 | ✅ 已实现（只读，不修改） |
| 第三方 TUN / 系统代理干扰检测 | 新增 `diagnostics::check_interference()` | 无 | P1 | ✅ 已实现（Linux `/proc/net/route`、macOS `route -n get default`、Windows `Get-NetRoute`） |
| 诊断三件套 CLI | 新增 `tether doctor --json` / `tether line` / `tether guard status\|engage\|release` | 原 `doctor` 只查控制面/隧道/guard | P1 | ✅ 已实现 |
| doctor 脚本（sh/ps1） | 新增 `scripts/tether-doctor.sh` 与 `scripts/tether-doctor.ps1` | 无 | P2 | ✅ 已实现（sh 与 Windows PowerShell 各一份） |
| 线路开关与状态透明 | `tray.rs` 面板 + `/link` 接口已有开关 | 面板原先只显示三级状态 | P1 | ✅ 已实现（面板显示四级 `line` 与 `unprotected` 横幅） |
| MDM 企业策略层（`client/mdm`） | 无 | 产品形态不同：Tether 是自托管共享，不做企业 MDM | P2 | ❌ 不实现（见 §2） |
| 自更新 + 签名密钥分发 | 无 | 发布流程未定 | P2 | ❌ 未实现（见 §3） |
| 按应用分流 `splitTunnelApps` | 无 | 与 Tether 的网关模型不匹配（Tether 靠 base URL 接入，不做系统级分流） | P2 | ❌ 不实现 |
| 远程下发域名路由（`networks` + `domains[]`） | `tether_proto::policy` + `crates/server/src/api/guard_hosts.rs` + `crates/client/src/policy_sync.rs` | Tether 仍不做"网络路由包"，但**服务端可下发阻断域名清单**：管理员 `PUT /api/v1/admin/guard/hosts` 整体替换并递增 revision，客户端拉取后缓存并只做并集，控制面被攻破也无法缩小阻断集 | P2 | ✅ 已实现（`guard_hosts` 表 + `0003_guard_hosts.sql`，`tether guard sync\|hosts`，e2e 断言增量与越权拒绝） |
| 客户端品牌命名 | `brand.rs` 单点定义 `Tether` / `tether` / `tetherd` | 无 | P0 | ✅ 已实现（`PRODUCT` / `BIN` / `DAEMON` / `QUIT_DISCLAIMER`，全仓引用统一） |
| 默认后台常驻 | `daemon.rs`：`start()` 首次启动即安装 per-user autostart；`tetherd` 监督 gateway 并退避重启 | 原先 autostart 需手动 `daemon install` | P0 | ✅ 已实现（崩溃 `kill -9` 后约 1s 内恢复，已实测） |
| 退出需二次确认且"退出即生效" | `quit_gate()` 纯函数 + 输入 `quit`；确认退出后**禁用 autostart** 并先请服务管理器停 unit | 原先确认退出只杀进程，`Restart=always` 会立刻拉回，"退出"是假的 | P0 | ✅ 已实现（decline 不生效、accept 生效、autostart 显示 `installed but disabled`） |
| 客户端版本控制 / 延缓更新 | `versions.rs` 策略 + `PolicyCell` 热加载；`claude status` 读取本机已装 CLI 版本 | 原先"held"只写日志，用户看不到；策略改动需重启 gateway | P0 | ✅ 已实现（新版放行并记录、旧版/屏蔽版 400 带原因、`block`/`unblock` 即时生效，e2e 断言） |
| 真实网络身份不出本机 | `proto::is_identifying_header`；gateway 入口剥离，node 出口再剥离一次 | 原先会透传 `x-forwarded-for` 等 | P0 | ✅ 已实现（e2e 用真实请求断言上游收不到这些头） |
| 指纹动态 / 行为动态 / 高匿（伪装成多个不同客户端以规避风控） | 无 | **明确不实现**，见 §5 | — | ❌ 不实现（与 §2.7 同一性质：规避第三方安全控制） |

## 2. 不建议照搬的部分

1. **NetBird / WireGuard 隧道栈。** FFSB 的整个数据面是 NetBird fork（utun/wintun + WireGuard +
   rosenpass + management/signal 面）。Tether 已有自己的 QUIC 直连/反打/中继三段式，替换成
   WireGuard 等于重写数据面，且会丢掉现有的 E2E 封装与计费路径。**只借语义，不借栈。**
2. **MDM 企业管控层。** FFSB 面向企业采购（工作邮箱登录、`autostart disabled by MDM policy`）。
   Tether 是用户自托管的共享线路，没有租户管理员角色；引入 MDM 拉取/应用/diff 的 ticker
   只会增加攻击面和运维负担。
3. **厂商品牌与商业模型。** "付费上班 / FFSB" 是商标与商业模式，不可复用；域名清单、
   i18n 文案、更新端点都属于对方资产，只能作为行为参考。
4. **pf 特定实现细节。** `com.apple/ffsb.routeguard` 锚点名、`pfctl -e` 的全局开关语义、
   规则文件路径都是 macOS 专属且带厂商前缀。Tether 保留自己的 `tether` 锚点，不复制其锚点结构。
5. **全局"阻断非回环出站"（killswitch 全量模式）。** FFSB 的 killswitch 会阻断所有非回环出站，
   这会让整台机器断网。Tether 的 guard 只阻断**解析到的 provider 地址**，范围更小、副作用更低；
   保持现状，不引入全局断网。
6. **硬编码出口 IP 列表（`t$`）。** 那是 FFSB 自己出口节点的地址，与 Tether 的节点发现模型无关。
7. **TLS 解密 / CA 安装 / 无提示重定向。** FFSB 自己也没做（报告 §10 的阴性证据），
   做了就是另一类产品，法律与安全责任完全不同。**明确禁止。**

## 3. 后续待办

| 项 | 建议实现路径 | 优先级 |
| --- | --- | --- |
| Windows 真正的 WFP 后端 | ✅ 已实现：`guard_wfp.rs` 直接声明 `fwpuclnt` FFI，一个 sublayer + 每地址一条 `ALE_AUTH_CONNECT_V4/V6` 阻断过滤器，动态引擎会话，进程退出即消失；引擎打不开时退回 `netsh` 并在 `detail` 里说明用的是哪个后端 | P1 |
| 平台原生电源事件 | 已有跨平台的睡眠/唤醒检测（`power.rs`：墙钟 vs 单调钟对比，每次探测前触发；见 §4），不依赖 logind/IOKit/`WM_POWERBROADCAST`。若要更即时，可再接 `logind` `PrepareForSleep` / `IOKit` / `WM_POWERBROADCAST` 作为补充信号 | P2 |
| 服务端下发域名清单 | ✅ 已实现：`tether_proto::policy` 定义校验与合并规则，服务端 `GET /api/v1/guard/hosts`（任意登录用户）+ `PUT /api/v1/admin/guard/hosts`（管理员，事务内整体替换并递增 revision），客户端 `policy_sync` 拉取并缓存到状态文件，`Config::block_hosts` 只做并集，`tether guard sync\|hosts` 可手动刷新与查看 | P2 |
| 线路状态的持久化历史 | ✅ 已实现：`history.rs` 2880 条环形缓冲（30s 一次正好 24h），原子写盘、重启后仍在，`/line/history` 返回 15m/1h/6h/24h 四个窗口，面板按 48 个半小时柱子渲染 | P2 |
| 诊断结果的 UI 呈现 | ✅ 已实现：`/diagnostics` 复用 `tether doctor` 的同一套检查，面板 `<details>` 折叠区按需运行并渲染出口 IP、DNS 一致性、路由干扰三行 | P2 |

已完成、原先列在这里的项：

- **macOS pf 锚点持久化** —— 规则写入 `/etc/pf.anchors/tether`，并在 `/etc/pf.conf` 里补上
  `anchor "tether"`，重启后仍生效；写不进 `/etc` 时退回临时文件并记 WARN，不再静默丢失。
- **DNS 检测的 AAAA / UDP 兜底** —— 同时查 A 与 AAAA；DoH 不可达时退回 UDP/53，
  `DnsReport::trusted_via` 标注用的是哪条路径，不把弱证据当强证据。
- **`tether-doctor.ps1`** —— 已按 `tether-doctor.sh` 的检查项对齐。

## 4. 本次改动边界

- 只改 `crates/client`、`crates/proto`（仅新增判定函数）、`crates/node`（仅新增剥离）、
  `docs/`、`scripts/`；未改服务端契约。
- `guard::GuardMode` 新增 `Unprotected`、`GuardStatus` 新增 6 个字段、`Health` 新增 `line` 字段：
  均为**追加**，旧字段语义不变；反序列化方（面板 JS）用 `h.guard && ...` 做了空值兜底。
- `LinkState` 保持三级不变，`LineStatus` 是新增的展示层，二者不互相替代。
- `DnsReport` 新增 `trusted_via`：同样是追加字段，旧消费者忽略即可。
- 睡眠/唤醒由新增的 `power.rs` 驱动：每轮探测前比较墙钟与单调钟，差值超过
  `TETHER_SUSPEND_SLACK_SECS`（默认 15s）即判定刚发生挂起，**先 engage 再探测**，
  再交给原有的 `Holding` 上限兜底。手动的 `/link/sleep`、`/link/wake` 仍然保留。
- 健康监控里所有会阻塞的 guard 调用（DNS 解析、`nft`/`pfctl`/`netsh` 子进程）都移到了
  `spawn_blocking`，不再卡住异步运行时。

## 5. 明确不做：指纹/行为伪装（"高匿"）

需求中的"指纹动态、行为动态、高匿"，如果指的是**让同一个共享账号的流量看起来像许多不同的
客户端/机器**，以躲过提供方的滥用检测，那么本仓库不实现，理由与 §2.7 排除 TLS 解密、§2.5
排除全局断网一致：

1. **性质是规避第三方的安全控制**，不是隐私保护。真实 IP 已经由 QUIC 中继/直连路径隐藏（见
   §4 与 `is_identifying_header`），提供方看到的是共享节点的出口，这已经是线路能提供的、
   诚实的匿名度上限。
2. **对用户不利**：伪装只能延后被识别，不能避免；被识别后处罚通常更重，而账号、余额、数据
   都属于用户。
3. **与产品定位冲突**：Tether 的前提是"自托管的共享线路 + 断线即阻断"，透明可解释；伪装层会让
   故障排查、计费归因、版本兼容全部失去依据。

可以替代实现、且已在本次交付中的能力：

- 出口身份收敛（`is_identifying_header`，客户端与节点双重剥离）；
- 断线 fail-closed（guard + gateway 本地拒绝），让"意外直连"这个真正的风险点消失；
- 版本控制与"延缓更新"，让客户端漂移不再以"线路坏了"的形式出现。
