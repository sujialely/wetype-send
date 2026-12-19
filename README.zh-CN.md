<p align="right">
  <a href="./README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <img src="./assets/readme/zh-CN/hero.svg" width="100%" alt="wetype-send：面向 Windows 与 AI Agent 的微信输入法原生跨设备发送工具，热点实测 20.66 MB/s，跨外网 WXP2P 自动兜底。">
</p>

**`wetype-send`** 打通了 Windows 终端 / AI 编程助手（Claude Code、Gemini CLI、Antigravity 等）与 **微信输入法（WeType）** 原生跨设备通道，让你用一条命令就能把**文字、图片和任意文件**发给已配对的 iPhone、Android 手机、Windows 电脑与车机。

| 能力维度 | 上游 `@mkdir700/wxc` | 纯 `FlurryWXP2P` | **`wetype-send`** |
| :--- | :--- | :--- | :--- |
| 云端剪贴板发文字 / COS 发图 | 支持 | — | 支持 |
| 局域网桌面端 gRPC 直连（`grpc:LAN`） | 支持（仅限 `caps & 2`） | — | **支持**（兼容新版 `caps=4`，闭环实测 **96.5 MB/s**） |
| 手机 / 热点局域网高速直连 | 报错（`peer LAN endpoints`） | 约 0.5–1.0 MB/s | **支持**（`grpc:LAN-server`，安卓 **20.66 MB/s** / iPhone **2.92 MB/s**） |
| 跨外网 4G/5G 传任意文件 | 不支持（仅限局域网） | 支持 | **支持**（同一次邀请无缝回退 `FlurryWXP2P`） |
| AI Agent Skill（`SKILL.md`） | — | — | **开箱即用**（`skill/SKILL.md`） |

## 核心跨设备功能

- **跨设备组网发现（`devices`）**：复用 `%APPDATA%\wxc` 配对身份，纯 Python 实现 `secp128r1` ECDH、Windows CNG AES-256-ECB（`bcrypt.dll`）、Snappy 与 Protobuf，一键列出同组所有 iOS / Android / Windows / 车机设备。
- **跨设备文字同步（`text`）**：走微信输入法云端剪贴板，**不限网络**（Wi-Fi / 4G / 5G 均可），发完即同步到组内全部设备。
- **跨设备图片发送（`image`）**：支持 PNG / JPEG（最大 16 MiB），走云端 COS 加密上传通道，**不限网络**。
- **三层自适应任意文件发送（`file`）**：支持 APK、PDF、ZIP、Office 文档、视频等任意格式，仅发**一次 `cmd 77` 邀请**（手机不弹重复确认窗），按网络环境自动择优最快通道：

<p align="center">
  <img src="./assets/readme/zh-CN/architecture.svg" width="100%" alt="wetype-send 三层自适应跨设备文件传输架构：通道 1 gRPC LAN 客户端（96.5 MB/s）、通道 2 gRPC LAN 服务端热点直连（20.66 MB/s）、通道 3 FlurryWXP2P 异网自动兜底。">
</p>

> **两端设备必须要在同一个局域网吗？** 不需要。同 Wi-Fi 或连手机热点时，`wetype-send` 自动走高速 mTLS gRPC/TCP 直连（`grpc:LAN` 或 `grpc:LAN-server`）；当两端不在同一局域网（如电脑连 Wi-Fi、手机用 4G/5G）时，会自动无缝回退至微信输入法原生 `FlurryWXP2P`（WAN 打洞 / 腾讯中转 Relay），保证文件必达。

## 项目依赖与涉及项目

本项目保持极简依赖，且**仓库内不分发任何闭源二进制文件或个人配对凭证**。

| 类别 | 项目 / 组件 | 作用说明 | 协议 / 来源 |
| :--- | :--- | :--- | :--- |
| **上游协议与 CLI** | [mkdir700/wx-ime-sdk](https://github.com/mkdir700/wx-ime-sdk)（`@mkdir700/wxc`） | 6 位码首次配对（`%APPDATA%\wxc`）、云端文字/图片发送，以及开放的 `wetype.proto` / `flurry.proto` 协议规范 | Apache-2.0 |
| **本地官方运行库** | 微信输入法 Windows 版（`WeType\*\flurry.dll`） | 运行时从用户本机自动定位加载，用于生成临时 mTLS 凭证（`Flurry::GenerateGrpcCredentials`）与跨网 `FlurryWXP2P` 兜底 | 用户本机安装（仓库不含） |
| **Python 第三方库** | [`grpcio`](https://pypi.org/project/grpcio/)、[`blake3`](https://pypi.org/project/blake3/) | 实现 `/flurry.FileService/TransferFiles` 双向流式 mTLS gRPC 传输与 64 位 BLAKE3 文件 ID 校验 | Apache-2.0 / CC0-1.0 |
| **原生桥接编译器** | [MinGW-w64](https://www.mingw-w64.org/)（`g++`） | 将 `src/wxp2p_bridge.cpp` 编译为 `src/wxp2p_bridge.dll`，以兼容 MSVC ABI 的虚表隔离异步回调线程，避免 Python GIL 崩溃 | 仅编译期需要 |
| **Windows 系统库** | `bcrypt.dll`（Windows CNG） | 通过标准库 `ctypes` 完成 AES-256-ECB 信令加解密，免装重型加密库 | Windows 内置 |
| **AI Agent Skill** | [`skill/SKILL.md`](skill/SKILL.md) | 脱敏后的标准 Skill，可直接接入 Claude Code、Gemini CLI 与 Antigravity | MIT |

## 目录结构

```text
wetype-send/
├── src/
│   ├── wetype_send.py       # 核心 CLI：信令握手、mTLS gRPC 客户端/服务端双模、WXP2P 调度
│   └── wxp2p_bridge.cpp     # C++ 原生桥接源码（MSVC 虚表兼容层 + 线程安全回调）
├── scripts/
│   └── build_bridge.bat     # MinGW-w64 一键编译脚本 -> 生成 src/wxp2p_bridge.dll
├── skill/
│   └── SKILL.md             # 开源通用 AI Agent Skill（Claude Code / Gemini CLI / Antigravity）
├── assets/readme/           # 符合 GitHub 安全规范的中英双语 SVG 视觉资产
├── requirements.txt         # Python 依赖（grpcio, blake3）
├── LICENSE                  # MIT License
├── README.md                # 英文文档（默认主页）
└── README.zh-CN.md          # 简体中文文档
```

## 快速开始

### 环境要求
- Windows 10 / 11（64 位），已安装 [微信输入法 Windows 版](https://z.weixin.qq.com/)
- Python 3.10+、Node.js 22+、MinGW-w64 `g++`（已加入 `PATH`）

### 安装依赖与编译桥接

```powershell
# 1. 安装上游 wxc CLI 并完成一次 6 位码配对
npm install -g @mkdir700/wxc
wxc pair --name my-pc-agent

# 2. 安装 Python 依赖
pip install -r requirements.txt

# 3. 编译原生 WXP2P 兜底桥接库（生成 src/wxp2p_bridge.dll）
.\scripts\build_bridge.bat
```

### 命令行使用

```powershell
# 查看已配对设备列表（获取设备名与 UIN）
python src/wetype_send.py devices

# 发送文字到所有已配对设备（云端剪贴板）
python src/wetype_send.py text "这是一条来自终端的跨设备消息"

# 发送图片（PNG/JPEG <= 16 MiB，云端 COS）
python src/wetype_send.py image "C:\path\to\screenshot.png"

# 发送任意文件到指定设备（自动择优 gRPC 局域网直连 / WXP2P 异网兜底）
python src/wetype_send.py file "C:\path\to\app.apk" --peer "我的手机"

# 调试模式（输出详细信令与通道日志）
python src/wetype_send.py file "C:\path\to\report.pdf" --peer "我的手机" --timeout 120 -v
```

### 接入 AI Agent（Skill）

将 [`skill/SKILL.md`](skill/SKILL.md) 中的 `<WETYPE_SEND_DIR>` 替换为你的本地仓库路径后，复制到对应目录即可：
- **Claude Code**：`~/.claude/skills/wetype-send/SKILL.md`
- **Gemini CLI**：`~/.gemini/skills/wetype-send/SKILL.md`
- **Antigravity**：`~/.gemini/antigravity/global_skills/wetype-send/SKILL.md`

## 致谢（Acknowledgements）

本项目的实现离不开以下优秀的开源项目与社区，在此致以诚挚感谢：

- **[mkdir700/wx-ime-sdk](https://github.com/mkdir700/wx-ime-sdk)**（作者 [@mkdir700](https://github.com/mkdir700)）：感谢其开源的 WeType 协议分析、`wetype.proto` / `flurry.proto` 定义与 `@mkdir700/wxc` CLI 工具。
- **[oil-oil/beautify-github-readme](https://github.com/oil-oil/beautify-github-readme)**：感谢其提供的项目原生 README 视觉设计方法论与 GitHub 安全 SVG 规范。
- **[gRPC（`grpcio`）](https://grpc.io/)**、**[BLAKE3](https://github.com/BLAKE3-team/BLAKE3)** 与 **[MinGW-w64](https://www.mingw-w64.org/)**：提供高性能 HTTP/2 mTLS 流式传输、极速文件哈希校验与轻量级 Windows 原生编译能力。
- **微信输入法（WeType）团队**：打造了优秀的跨设备剪贴板与文件互传生态。

## 隐私与免责声明

- 本项目仅作为个人已配对设备间的跨设备效率工具与协议研究使用，不绕过任何身份认证，所有传输均依赖本机已授权的配对身份与端到端 mTLS 证书校验。
- 本仓库不包含任何个人设备 UIN、配对密钥或微信输入法闭源二进制文件；请勿将 `%APPDATA%\wxc` 状态目录提交至公开仓库。
- 微信输入法（WeType）相关商标归腾讯公司所有。

<p align="center">
  <a href="https://github.com/oil-oil/beautify-github-readme">
    <img src="./assets/readme/made-with-beautify.svg" width="300" alt="README made with beautify-github-readme">
  </a>
</p>

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
