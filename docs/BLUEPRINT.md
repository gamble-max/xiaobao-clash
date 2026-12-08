# XiaobaoClash 架构与工程实施蓝图

> 定位为长期打磨的硬核底层系统工程：**Pure Rust + C 自研高性能代理内核（`xiaobao-core`）+ Flutter 跨端极简 UI**，首发死磕 **Android 真机**，随后同步扩展至 **Windows**，架构保持通用与干净边界，兼顾日常主力与开源社区发布。

---

## 1. 已对齐的核心产品与架构决策

| 维度 | 最终拍板方案 |
| :--- | :--- |
| **目标平台与顺序** | **Flutter 四端全覆盖（Android + Windows + macOS + Linux）**：Android 首发已真机稳定，桌面端同步扩展 Windows / macOS Universal / Linux 统一体验；iOS (`NEPacketTunnelProvider`) 规划于后续签名里程碑 |
| **产品定位** | 面向日常主力与开源社区打磨，**配置与协议全兼容标准 Clash/Mihomo YAML** |
| **内核路线** | **Rust + C 从零构建 `xiaobao-core`**（兼容性优先，允许按需掺入成熟 C/社区兼容模块降低维护风险） |
| **TUN 用户态协议栈** | 嵌入 **C 版 lwIP**（Rust FFI 封装，内存 ~2MB、高吞吐省电）+ **UDP 零拷贝快速路径**（直通 NAT 会话表，保 WebRTC/QUIC 低延迟） |
| **TLS / REALITY 指纹** | **抽象统一 `TlsProvider` 社区兼容接口**（C-ABI 隔离，跟踪上游 BoringSSL / 社区 uTLS 更新，Chrome 升级指纹时只需升级依赖，不改业务协议代码） |
| **Phase 1 协议清单** | 一次覆盖全主流机场协议：`Direct (ipv6-prefer)`、`Reject`、`VLESS (Vision/REALITY/TLS/WS/gRPC)`、`Hysteria2 (Brutal+端口跳跃)`、`Shadowsocks (AEAD/2022)`、`Trojan`、`VMess (AEAD)` |
| **进程隔离（Android）** | **独立前台 `VpnService` 进程**承载 `libxiaobao_core.so`（JNI 零拷贝接管 TUN fd，UI 被系统杀后台不断网），Flutter UI 经本地 UDS / WebSocket 控制面通信 |
| **智能选路机制** | **被动观测为主（0 偷跑流量）+ 异常时按需 1–2MB 轻量探针**验证真实吞吐、丢包与 UDP QoS，防抖切换 |
| **云同步架构** | 插件化同步接口：**WebDAV / 自建 HTTPS / GitHub Gist** 同步订阅、规则微调与节点偏好 |

---

## 2. 系统总体架构

```mermaid
flowchart TB
    subgraph UI["Flutter 跨端应用层 (Android / Windows)"]
        S1["极简场景视图 (自动隐藏底层组)"]
        S2["实时连接 / 吞吐 / 落地 IP 面板"]
        S3["内置网络体检 (AI解锁 / 绕路 / 丢包)"]
        S4["云同步中心 (WebDAV / HTTPS / Gist)"]
    end

    subgraph IPC["本地控制面 (UDS / HTTP + WebSocket)"]
        API["REST + Realtime Telemetry Stream"]
    end

    subgraph Core["独立后台服务进程: xiaobao-core (Rust + C)"]
        subgraph Inbound["入站与协议栈层"]
            TUN["Android VpnService / Windows Wintun"]
            LWIP["C lwIP TCP 栈 (FFI)"]
            UDPFP["Rust UDP 零拷贝 Fast-Path + FullCone NAT"]
            DNS["Fake-IP / DoH / DoT / Sniffer (TLS/HTTP/QUIC)"]
        end

        subgraph Brain["核心智能大脑 (Xiaobao 差异化壁垒)"]
            RULE["Clash YAML 兼容规则引擎 (Domain/CIDR/GeoIP/AND/OR/NOT)"]
            SMART["SmartSelector: 被动流遥测 + 按需 1-2MB 吞吐探针"]
            NETFSM["移动端抗断流状态机 (Wi-Fi/5G 切换平滑恢复)"]
            DIAG["内置诊断引擎 (解锁 / IPv6 绕路 / UDP 探测)"]
        end

        subgraph Outbound["协议与传输层"]
            TLSIF["社区可升级 TlsProvider (C-ABI: BoringSSL / uTLS / REALITY)"]
            PROTO["Direct(v6-prefer) | VLESS | Hy2(Quinn+Brutal+Hop) | SS | Trojan | VMess"]
        end
    end

    UI <--> IPC <--> Brain
    TUN --> LWIP --> DNS --> RULE
    TUN --> UDPFP --> DNS
    RULE --> SMART --> PROTO
    PROTO <--> TLSIF
    NETFSM -.-> Inbound
    NETFSM -.-> SMART
```

---

## 3. 四大杀手级差异化设计细节

### 3.1 `SmartSelector`：真正懂“下载速度 + 丢包 + UDP 限速”的选路引擎
传统 Clash 的 `url-test` 只测 TTFB，无法区分「延迟低但丢包 15% 吞吐 200KB/s」与「真满速节点」。`xiaobao-core` 在每个节点维护一个轻量 `NodeHealthSnapshot`：
- **被动遥测层（0 额外流量）**：直接从转发循环统计每个节点的实时 EWMA 吞吐、连接握手成功率、TCP 超时/重置率、UDP 丢包/回包超时、RTT 抖动；
- **异常触发器**：当主用节点在活跃传输期出现「连续慢速（如持续 < 1.5Mbps 且存在排队的下载流）」「握手失败率突增」或「UDP 连续无回包（疑似运营商 UDP QoS）」时，才对同组候选节点发起 **1–2MB 轻量并发吞吐探针**（单次冷却 ≥ 10 分钟，绝不后台偷跑流量）；
- **防抖滞回切换**：新节点必须显著优于当前节点（如吞吐 > 1.5x 或延迟优势 > 阈值）才切换，且仅对新连接生效（除非旧节点已死），避免 WebRTC/AI 长连接震荡断线。

### 3.2 社区可升级的 `TlsProvider` 兼容接口
为了避免陷入“每次 Chrome 升级 TLS 1.3 指纹（如 ML-KEM768 / GREASE / ALPS / ECH）都要全量手改内核”的泥潭：
- 在 `xiaobao-core` 内将 TLS 握手与 REALITY 认证抽象为纯 Trait + C-ABI 边界（`crates/xb-tls-abi`）；
- 上游指纹提供方以独立可热替换库接入（优先复用持续跟进 Chromium 上游的 BoringSSL / 社区 uTLS 实现），上层 `VLESS`、`Trojan`、`VMess`、`Hysteria2` 完全解耦，未来跟进社区新指纹只需更新单一模块。

### 3.3 Android 独立进程与移动端抗断流状态机
- Android 侧通过 `android:process=":core"` 将 `XiaoBaoVpnService` 与 Flutter UI 进程彻底隔离，UI 被系统回收时 VPN 零中断；
- Kotlin 层监听 `ConnectivityManager.NetworkCallback`（Wi-Fi ↔ 5G 切换、IPv4/IPv6 地址变化、Doze 唤醒），毫秒级通知 Rust 内核：
  - 主动清理底层失效的半开 socket；
  - 触发 Hy2 QUIC 连接迁移与 `SmartSelector` 快速连通性校验；
  - 保护本地直连 UDP（如原生 IPv6 P2P / WebRTC）不被僵死 NAT 条目卡住。

### 3.4 极简场景 UI + 完整 Clash YAML 兼容
- 完整解析标准 Clash/Mihomo 订阅（含 `hidden: true`、`ip-version: ipv6-prefer`、`ports`、`hop-interval`、`AND/OR/NOT` 复合规则、`fake-ip-filter`）；
- 默认展示极简场景视图（3 张干净卡片 + 当前落地/延迟徽标 + 一键体检），高级用户可一键展开底层自动组与实时连接明细。

---

## 4. 独立项目目录规划

```text
xiaobao-clash/
├── core/                       # Rust + C 内核 Workspace
│   ├── Cargo.toml
│   ├── crates/
│   │   ├── xb-core/            # 引擎总控、控制面 API、配置热重载
│   │   ├── xb-tun-lwip/        # C lwIP 绑定 + Rust UDP Fast-Path + FullCone NAT
│   │   ├── xb-dns/             # Fake-IP 池、DoH/DoT、Sniffer (TLS/HTTP/QUIC)
│   │   ├── xb-rules/           # Clash YAML 解析与规则匹配引擎 (含 MMDB)
│   │   ├── xb-smart/           # SmartSelector (被动遥测 + 按需探针) & 网络体检
│   │   ├── xb-tls-abi/         # 社区可升级 TLS / uTLS / REALITY 兼容接口层
│   │   ├── xb-proto/           # Direct(v6-prefer) / VLESS / Hy2 / SS / Trojan / VMess
│   │   └── xb-ffi/             # Android JNI (libxiaobao_core.so) + Windows C-ABI
│   └── third_party/            # lwIP 及上游 TLS/指纹兼容子模块
├── app/                        # Flutter 跨端 UI (Android + Windows)
│   ├── lib/
│   ├── android/                # Kotlin VpnService (:core 独立进程) + NetworkCallback
│   └── windows/                # Wintun 提权服务与托盘集成
└── docs/                       # 协议兼容测试矩阵与基准报告
```

---

## 5. 分阶段里程碑（M0 → M5）

| 阶段 | 里程碑目标 | 验收标准（实测为准） |
| :--- | :--- | :--- |
| **M0 · 骨架与构建链** | 初始化多 Crate Rust + Flutter 骨架、打通 `cargo-ndk`（arm64-v8a）+ C lwIP 编译 + Flutter Android 空壳 `:core` 独立进程 JNI 握手 | 编译出真机可安装 APK，点击开关成功拉起 `VpnService` 并把 TUN fd 传入 Rust 日志打印正常 |
| **M1 · 数据面闭环** | 跑通 `lwIP` TCP + Rust UDP Fast-Path + Fake-IP DNS + Clash YAML 规则引擎 + `Direct(ipv6-prefer)` | 手机开 VPN 后直连国内网站/IPv6、DNS 正常解析、内存占用 < 25MB、UI 强杀后后台持续不断网 |
| **M2 · 全主流协议栈** | 打通社区可升级 `TlsProvider` 接口 + `VLESS (Vision/REALITY/TLS/WS/gRPC)`、`Hysteria2 (Brutal+端口跳跃)`、`SS (AEAD/2022)`、`Trojan`、`VMess` | 兼容标准 Clash/Mihomo YAML 订阅，全协议真机可连、WebRTC/YouTube 4K 跑满 |
| **M3 · 智能大脑与抗断流** | 实现 `SmartSelector`（被动流监控 + 按需 1–2MB 吞吐探针）+ `ConnectivityManager` 切网恢复状态机 | 模拟晚高峰 TCP 丢包或 UDP 限速时自动切到真高速节点；Wi-Fi↔5G 切换 WebRTC/AI 秒级恢复 |
| **M4 · 极简 UI、体检与云同步** | 完成 Flutter 极简场景视图（原生支持 `hidden: true`）、内置网络体检、WebDAV/HTTPS/Gist 多端同步 | Android 真机日常主力无痛替代现有 Clash 客户端 |
| **M5 · Desktop 跨端扩展** | `xb-core` 内置跨平台 Mixed Proxy Inbound（HTTP + SOCKS5 TCP/UDP）与 token 鉴权 TCP IPC；独立 sidecar `xiaobao-core`（`xb-daemon`）联动 Flutter `DesktopCoreBridge` 与原生系统代理（Windows/macOS/Linux）及 GitHub Actions 全端构建 | Windows x64、macOS Universal、Linux x64 完整发行包均通过 CI 产出并共享核心策略与同步配置 |
