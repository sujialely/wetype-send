# wetype-send

> 面向 Windows 与 AI Agent 的 **微信输入法（WeType）原生跨设备发送工具** —— 支持跨设备发送**文字、图片与任意文件**，内置 **mTLS gRPC 局域网双模高速直连（客户端 + 服务端）** 与 **FlurryWXP2P 异网自动穿透兜底**。

---

## 1. 项目介绍

**`wetype-send`** 是一个轻量级 Windows 命令行工具与 AI Agent Skill，用来打通电脑终端 / AI 助手（如 Claude Code、Gemini CLI、Antigravity 等）与你名下所有已配对微信输入法设备（iPhone、Android 手机、Windows 电脑、车机等）之间的原生跨设备传输通道。

**为什么做这个项目？**

- 官方微信输入法桌面端没有提供 CLI 或开放 API，AI 助手无法直接把生成好的文档、代码包、APK 安装包或图片发到手机上。
- 现有的开源 CLI（`@mkdir700/wxc`）在文件传输上仅支持单向局域网 gRPC 客户端模式：当手机端未暴露局域网监听端口（例如连手机热点、或安卓/iOS 端不主动开端口）、或跨 4G/5G 外网时，会直接报错失败；且新版桌面端返回 `caps=4` 也会触发校验中断。
- 如果仅用 `FlurryWXP2P`（微信 VoIP RUDP 引擎），在同局域网下往往受限于中转策略，速度只有 `0.5 ~ 1 MB/s`。

**`wetype-send` 解决的核心问题**：将协议信令、mTLS gRPC 双向通道（客户端 + 服务端）与 `FlurryWXP2P` 原生穿透整合成**单次邀请、三层自适应**的统一 CLI，实现**同局域网/热点跑满高速、跨外网自动兜底必达**。

---

## 2. 项目依赖与涉及项目

本项目保持极简依赖，且**仓库内不分发任何闭源二进制文件或个人配对凭证**。

| 类别 | 项目 / 组件 | 作用说明 | 开源协议 / 来源 |
| :--- | :--- | :--- | :--- |
| **上游协议与 CLI** | [mkdir700/wx-ime-sdk](https://github.com/mkdir700/wx-ime-sdk)（`@mkdir700/wxc`） | 负责设备首次 6 位配对码绑定（身份存于 `%APPDATA%\wxc`）、云端文字剪贴板发送、云端 COS 图片发送；本项目文件传输的 `wetype.proto` / `flurry.proto` 信令与流式分片格式参考该开源项目实现 | 开源（Node/Rust/Go） |
| **本地官方运行库** | 微信输入法 Windows 版（`WeType\*\flurry.dll`） | 本机已安装的官方微信输入法组件（运行时自动定位加载）：用于调用 `Flurry::GenerateGrpcCredentials` 生成临时 mTLS 会话凭证，以及在跨网兜底时调用 `FlurryWXP2P` 穿透引擎 | 用户本机安装（本仓库不含） |
| **Python 第三方库** | [`grpcio`](https://pypi.org/project/grpcio/) | 实现 `/flurry.FileService/TransferFiles` 双向流式 mTLS gRPC 传输（HTTP/2，支持客户端与服务端双角色） | Apache-2.0 |
| **Python 第三方库** | [`blake3`](https://pypi.org/project/blake3/) | 计算文件 64 位十六进制 BLAKE3 摘要作为 WeType 原生文件传输 ID | CC0-1.0 / Apache-2.0 |
| **原生桥接编译器** | [MinGW-w64](https://www.mingw-w64.org/)（`g++`） | 将 `src/wxp2p_bridge.cpp` 编译为 `src/wxp2p_bridge.dll`，以兼容 MSVC ABI 的 C++ 虚表隔离 `flurry.dll` 异步回调线程，彻底避免 Python `ctypes` 回调 GIL 崩溃 | 仅编译期需要 |
| **Windows 系统库** | `bcrypt.dll`（Windows CNG） | 通过 Python 标准库 `ctypes` 调用系统 AES-256-ECB 加解密控制信令，无需安装 `cryptography` 等重型加密包 | Windows 内置 |
| **AI Agent 集成** | [`skill/SKILL.md`](skill/SKILL.md) | 标准 Agent Skill 规范文档，可直接接入 Claude Code、Gemini CLI、Antigravity 等 AI 助手 | MIT（本项目） |

---

## 3. 核心功能（跨设备能力详解）

### 3.1 跨设备组网与发现（`devices`）
- 直接复用 `@mkdir700/wxc` 的本地配对状态（`%APPDATA%\wxc`），内置纯 Python `secp128r1` ECDH 握手、Snappy 解压与 Protobuf 编解码，实时拉取同账号配对组内的全部在线/离线设备列表（支持 iOS、Android、Windows、车机等，按设备名模糊匹配或按 UIN 精确指定）。

### 3.2 跨设备文字同步（`text`）
- 走微信输入法云端剪贴板通道，**不限网络环境**（Wi-Fi / 4G / 5G 均可），发送后自动同步到组内所有配对设备的微信输入法剪贴板面板。

### 3.3 跨设备图片发送（`image`）
- 支持 PNG / JPEG（最大 16 MiB），走微信输入法云端 COS 加密上传通道，**不限网络环境**，接收端可直接在输入法面板查看与粘贴。

### 3.4 跨设备任意文件发送（`file` — 三层自适应双通道）
支持发送任意格式文件（APK、PDF、ZIP、Office 文档、视频等），发送时仅发起**一次** `cmd 77` 传输邀请（对端不弹重复确认窗），并按以下优先级自动选择最快通道：

```text
发起单次 cmd 77 邀请 & 轮询 cmd 75 获取对端证书/地址/dispatch_buf
  │
  ├─► [通道 1] grpc:LAN（gRPC 客户端模式）
  │     条件：对端广播了可达的局域网 ip:port（如 Windows 桌面端）
  │     方式：本机直连对端 mTLS gRPC/TCP（2 MiB 分片 + 区间 ACK + BLAKE3 校验）
  │     实测：本地 mTLS 闭环 60.21 MB 耗时 0.62s（96.50 MB/s）
  │
  ├─► [通道 2] grpc:LAN-server（gRPC 服务端监听模式 — 专为手机/热点优化）
  │     条件：对端未暴露局域网端口（如 Android、iPhone、或电脑连手机热点）
  │     方式：本机绑定 0.0.0.0 随机端口启动 mTLS gRPC 服务端，通过 cmd 74 上报
  │           本机局域网 IP:Port，由手机反向直连本机高速拉取
  │     实测：Android 手机热点 24.34 MB 耗时 1.18s（20.66 MB/s）
  │           iPhone 热点 24.34 MB 耗时 8.35s（2.92 MB/s）
  │
  └─► [通道 3] wxp2p（FlurryWXP2P 跨网自动兜底）
        条件：两端不在同一局域网（4G/5G 异网、跨公网、AP 隔离）或 TCP 不可达
        方式：复用同一次邀请的 dispatch_buf 桥接至 flurry.dll（LAN/WAN 打洞/Relay 中转）
        优化：大文件（>= 5 MB）在 Relay 建连后内置 6 秒直连升级等待窗口
```

**跨网结论**：两端设备**不需要必须在同一局域网**即可互传文件；在同局域网或手机热点下会自动走 gRPC/TCP 跑满高速，在异网下自动走 WXP2P 穿透确保送达。

---

## 4. 目录结构

```text
wetype-send/
├── src/
│   ├── wetype_send.py      # 核心 CLI：信令握手、mTLS gRPC 客户端/服务端双模、WXP2P 调度
│   └── wxp2p_bridge.cpp    # C++ 原生桥接源码（MSVC 虚表兼容层 + 线程安全回调）
├── scripts/
│   └── build_bridge.bat    # MinGW-w64 一键编译 src/wxp2p_bridge.dll 脚本
├── skill/
│   └── SKILL.md            # 开源通用 AI Agent Skill（Claude Code / Gemini CLI / Antigravity）
├── requirements.txt        # Python 依赖（grpcio, blake3）
├── .gitignore              # 忽略编译产物、缓存与个人私有配置
├── LICENSE                 # MIT License
└── README.md               # 项目说明文档
```

---

## 5. 快速开始

### 5.1 环境要求
- Windows 10 / 11（64 位）
- 已安装 [微信输入法 Windows 版](https://z.weixin.qq.com/)（用于提供 `flurry.dll`）
- Python 3.10+
- Node.js（用于安装 `@mkdir700/wxc` 完成配对及文字/图片发送）
- MinGW-w64 `g++`（用于编译 `src/wxp2p_bridge.dll`）

### 5.2 安装依赖与编译桥接 DLL

```powershell
# 1. 安装上游 wxc CLI 并完成一次设备配对（与手机微信输入法配对码绑定）
npm install -g @mkdir700/wxc
wxc pair --name my-pc-agent

# 2. 安装 Python 依赖
pip install -r requirements.txt

# 3. 编译原生 WXP2P 桥接库（生成 src/wxp2p_bridge.dll）
.\scripts\build_bridge.bat
```

### 5.3 命令行使用

```powershell
# 查看已配对设备列表（获取设备名与 UIN）
python src/wetype_send.py devices

# 发送文字到所有已配对设备（云端剪贴板）
python src/wetype_send.py text "这是一条来自终端的跨设备消息"

# 发送图片（PNG/JPEG <= 16 MiB，云端 COS）
python src/wetype_send.py image "C:\path\to\screenshot.png"

# 发送任意文件到指定设备（自动择优 gRPC 局域网直连 / WXP2P 跨网兜底）
python src/wetype_send.py file "C:\path\to\app.apk" --peer "我的手机"

# 调试模式（输出详细信令与通道日志）
python src/wetype_send.py file "C:\path\to\report.pdf" --peer "我的手机" --timeout 120 -v
```

### 5.4 接入 AI Agent（Skill）
将 [`skill/SKILL.md`](skill/SKILL.md) 中的 `<WETYPE_SEND_DIR>` 替换为你的本地仓库路径后，复制到对应目录即可让 AI 助手原生调用：
- **Claude Code**：`~/.claude/skills/wetype-send/SKILL.md`
- **Gemini CLI**：`~/.gemini/skills/wetype-send/SKILL.md`
- **Antigravity**：`~/.gemini/antigravity/global_skills/wetype-send/SKILL.md`

---

## 6. 致谢（Acknowledgements）

本项目的实现离不开以下优秀的开源项目与贡献者，在此致以诚挚感谢：

- **[mkdir700/wx-ime-sdk](https://github.com/mkdir700/wx-ime-sdk)**（作者 [@mkdir700](https://github.com/mkdir700)）：感谢其开源的 WeType 协议分析、`wetype.proto` / `flurry.proto` 协议定义以及 `@mkdir700/wxc` CLI 工具，为本项目奠定了配对认证、云端剪贴板/COS 传输与 gRPC 流式传输协议基础。
- **[gRPC](https://grpc.io/)（`grpcio`）**：提供稳定高效的 HTTP/2 双向流与 mTLS 双向认证能力。
- **[BLAKE3](https://github.com/BLAKE3-team/BLAKE3)**：提供极速且安全的文件摘要哈希实现，用于原生文件分片校验。
- **[MinGW-w64](https://www.mingw-w64.org/)**：提供 Windows 原生 C++ 编译环境，使 `wxp2p_bridge.dll` 可以脱离大型 IDE 轻量构建。
- **微信输入法（WeType）团队**：打造了流畅的跨设备剪贴板与文件互传生态。

---

## 7. 隐私与免责声明

- 本项目仅作为个人已配对设备间的跨设备效率工具与协议研究使用，不绕过任何身份认证，所有传输均依赖用户本机已授权的配对身份与端到端 mTLS 证书校验。
- 本仓库不包含任何个人设备 UIN、配对密钥或微信输入法闭源二进制文件。请勿将你的 `%APPDATA%\wxc` 状态目录提交至公开仓库。
- 微信输入法（WeType）相关商标与软件著作权归腾讯公司所有。

## 8. License

本项目基于 [MIT License](LICENSE) 开源。
