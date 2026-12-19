<p align="right">
  <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <img src="./assets/readme/en/hero.svg" width="100%" alt="wetype-send: Native WeType cross-device CLI and AI Agent Skill for Windows sending text, images, and files at 20.66 MB/s over hotspot LAN with WXP2P WAN fallback.">
</p>

**`wetype-send`** bridges your Windows terminal and AI coding agents (Claude Code, Gemini CLI, Antigravity, etc.) directly into **WeType (微信输入法)** native cross-device channels—sending **text, images, and arbitrary files** to paired iPhones, Android phones, Windows PCs, and car head units with one unified CLI.

| Capability | Upstream `@mkdir700/wxc` | Pure `FlurryWXP2P` | **`wetype-send`** |
| :--- | :--- | :--- | :--- |
| Cloud clipboard text & COS images | Yes | — | Yes |
| LAN desktop-to-desktop gRPC (`grpc:LAN`) | Yes (`caps & 2` only) | — | **Yes** (supports newer `caps=4`, up to **96.5 MB/s**) |
| Mobile & phone hotspot high-speed LAN | Fails (`peer LAN endpoints`) | ~0.5–1.0 MB/s | **Yes** (`grpc:LAN-server`, **20.66 MB/s** Android / **2.92 MB/s** iPhone) |
| Cross-network 4G/5G / WAN file transfer | No (LAN-only) | Yes | **Yes** (seamless `FlurryWXP2P` auto-fallback, single invite) |
| AI Agent Skill (`SKILL.md`) | — | — | **Included** (`skill/SKILL.md`) |

## Core Cross-Device Features

- **Device Discovery (`devices`)**: Reuses the shared `%APPDATA%\wxc` paired identity with pure-Python `secp128r1` ECDH, Windows CNG AES-256-ECB (`bcrypt.dll`), Snappy, and Protobuf to list all paired iOS, Android, Windows, and automotive devices.
- **Cross-Device Text (`text`)**: Sends UTF-8 text via WeType's cloud clipboard—works across any network (Wi-Fi, 4G/5G).
- **Cross-Device Images (`image`)**: Uploads PNG/JPEG images (up to 16 MiB) via WeType's encrypted cloud COS channel—works across any network.
- **3-Tier Adaptive File Transfer (`file`)**: Sends any file type (APK, PDF, ZIP, Office docs, videos) using **one single `cmd 77` invite** (no duplicate popups on your phone) and automatically picks the fastest reachable path:

<p align="center">
  <img src="./assets/readme/en/architecture.svg" width="100%" alt="wetype-send 3-tier adaptive file transfer architecture: Tier 1 gRPC LAN client (96.5 MB/s), Tier 2 gRPC LAN server for mobile and hotspot (20.66 MB/s), and Tier 3 FlurryWXP2P WAN/Relay fallback.">
</p>

> **Do both devices need to be on the same LAN?** No. When devices share a Wi-Fi network or mobile hotspot, `wetype-send` automatically runs over high-speed mTLS gRPC/TCP (`grpc:LAN` or `grpc:LAN-server`). When devices are on different networks (e.g., PC on Wi-Fi and phone on 4G/5G), it automatically falls back to native `FlurryWXP2P` (WAN hole-punching / Tencent Relay) so files still arrive reliably.

## Dependencies & Involved Projects

This repository stays lightweight and **does not bundle any closed-source binaries or personal pairing credentials**.

| Category | Project / Component | Role | License / Source |
| :--- | :--- | :--- | :--- |
| **Upstream Protocol & CLI** | [mkdir700/wx-ime-sdk](https://github.com/mkdir700/wx-ime-sdk) (`@mkdir700/wxc`) | 6-digit pairing (`%APPDATA%\wxc`), cloud text clipboard, cloud COS images, and open `wetype.proto` / `flurry.proto` protocol definitions | Apache-2.0 |
| **Local Official Runtime** | WeType for Windows (`WeType\*\flurry.dll`) | Dynamically loaded from the user's local WeType installation for `Flurry::GenerateGrpcCredentials` (ephemeral mTLS certs) and `FlurryWXP2P` cross-network fallback | User-installed (not bundled) |
| **Python Libraries** | [`grpcio`](https://pypi.org/project/grpcio/), [`blake3`](https://pypi.org/project/blake3/) | Bidirectional streaming mTLS gRPC (`/flurry.FileService/TransferFiles`) and 64-char BLAKE3 file IDs | Apache-2.0 / CC0-1.0 |
| **Native Bridge Toolchain** | [MinGW-w64](https://www.mingw-w64.org/) (`g++`) | Compiles `src/wxp2p_bridge.cpp` into `src/wxp2p_bridge.dll` with MSVC-compatible vtables to isolate async `flurry.dll` callbacks from Python's GIL | Build-time only |
| **Windows System Library** | `bcrypt.dll` (Windows CNG) | AES-256-ECB control-channel encryption via standard-library `ctypes` (no heavy crypto packages needed) | Built-in Windows |
| **AI Agent Skill** | [`skill/SKILL.md`](skill/SKILL.md) | Ready-to-use Agent Skill for Claude Code, Gemini CLI, and Antigravity | MIT |

## Repository Structure

```text
wetype-send/
├── src/
│   ├── wetype_send.py       # Core CLI: signaling, mTLS gRPC client/server, WXP2P fallback
│   └── wxp2p_bridge.cpp     # Native C++ MSVC-ABI bridge for flurry.dll callbacks
├── scripts/
│   └── build_bridge.bat     # One-click MinGW-w64 build script -> src/wxp2p_bridge.dll
├── skill/
│   └── SKILL.md             # Sanitized AI Agent Skill for Claude Code / Gemini CLI / Antigravity
├── assets/readme/           # GitHub-safe bilingual SVG visuals
├── requirements.txt         # Python dependencies (grpcio, blake3)
├── LICENSE                  # MIT License
├── README.md                # English documentation
└── README.zh-CN.md          # Simplified Chinese documentation
```

## Quick Start

### Prerequisites
- Windows 10 / 11 (64-bit) with [WeType for Windows](https://z.weixin.qq.com/) installed
- Python 3.10+, Node.js 22+, and MinGW-w64 `g++` in `PATH`

### Install & Build

```powershell
# 1. Install @mkdir700/wxc and pair once with your WeType mobile/desktop app
npm install -g @mkdir700/wxc
wxc pair --name my-pc-agent

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Compile the native WXP2P fallback bridge (src/wxp2p_bridge.dll)
.\scripts\build_bridge.bat
```

### Usage

```powershell
# List all paired devices (names & UINs)
python src/wetype_send.py devices

# Send text to all paired devices (cloud clipboard)
python src/wetype_send.py text "Hello from Windows CLI!"

# Send an image (PNG/JPEG <= 16 MiB via cloud COS)
python src/wetype_send.py image "C:\path\to\screenshot.png"

# Send any file to a specific peer (auto-selects gRPC LAN client/server or WXP2P)
python src/wetype_send.py file "C:\path\to\app.apk" --peer "My Phone"

# Verbose diagnostics
python src/wetype_send.py file "C:\path\to\report.pdf" --peer "My Phone" --timeout 120 -v
```

### AI Agent Skill Setup

Replace `<WETYPE_SEND_DIR>` in [`skill/SKILL.md`](skill/SKILL.md) with your local clone path and copy it to your agent's skill directory:
- **Claude Code**: `~/.claude/skills/wetype-send/SKILL.md`
- **Gemini CLI**: `~/.gemini/skills/wetype-send/SKILL.md`
- **Antigravity**: `~/.gemini/antigravity/global_skills/wetype-send/SKILL.md`

## Acknowledgements

Special thanks to the open-source projects and communities that made `wetype-send` possible:

- **[mkdir700/wx-ime-sdk](https://github.com/mkdir700/wx-ime-sdk)** (by [@mkdir700](https://github.com/mkdir700)) — for pioneering the open-source WeType protocol documentation, `wetype.proto` / `flurry.proto` schemas, and the `@mkdir700/wxc` CLI.
- **[oil-oil/beautify-github-readme](https://github.com/oil-oil/beautify-github-readme)** — for the project-native README visual design methodology and GitHub-safe SVG production guidelines.
- **[gRPC (`grpcio`)](https://grpc.io/)**, **[BLAKE3](https://github.com/BLAKE3-team/BLAKE3)**, and **[MinGW-w64](https://www.mingw-w64.org/)** — for high-throughput mTLS streaming, fast file hashing, and lightweight native compilation on Windows.
- **Tencent WeType Team** — for building a great cross-device clipboard and file-transfer ecosystem.

## Privacy & Disclaimer

- This is an unofficial personal productivity and protocol-research tool for your own paired devices. All transfers rely on your locally authorized pairing identity and mutual TLS verification.
- No personal device UINs, pairing keys, or proprietary WeType binaries are included in this repository. Never commit your `%APPDATA%\wxc` directory to version control.
- WeType / 微信输入法 trademarks belong to Tencent.

<p align="center">
  <a href="https://github.com/oil-oil/beautify-github-readme">
    <img src="./assets/readme/made-with-beautify.svg" width="300" alt="README made with beautify-github-readme">
  </a>
</p>

## License

Released under the [MIT License](LICENSE).
