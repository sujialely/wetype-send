---
name: wetype-send
description: Send text, images, and arbitrary files from Windows to paired phones and computers via WeType (微信输入法) native cross-device channels (cloud clipboard, COS, mTLS gRPC LAN/Tailscale/IPv6 client/server, and FlurryWXP2P WAN/Relay fallback) or 123share.cn 4-digit pickup-code sharing (share / share-get). Sends an optional Bark push notification ONLY when using 123share (share) with WETYPE_BARK_URL configured; does NOT send Bark notifications for native WeType text, image, or file transfers. Use whenever the user asks to send text, images, or files to their phone, iPhone, Android, laptop, or desktop, or share/fetch via 123share pickup code (发给手机, 传到手机, 传到 iPhone, 隔空投送, 跨设备发送, 跨设备传输, 微信输入法发文件, 123share, 取件码, wxc).
---

# wetype-send

Send text, images, and arbitrary files from a Windows PC to any paired WeType (微信输入法) device (iOS, Android, Windows, etc.) across LAN/hotspot/Tailscale/IPv6 (high-speed mTLS gRPC client/server) or WAN/cellular (`FlurryWXP2P` fallback), or share/receive files (<= 100 MB) and text via `123share.cn` 4-digit pickup codes using `src/wetype_send.py`.

## Prerequisites

Before first use, ensure the repository is set up locally at `<WETYPE_SEND_DIR>`:

1. `@mkdir700/wxc` is installed globally (`npm install -g @mkdir700/wxc`) and paired once via `wxc pair --name <agent-name>` (identity stored in `%APPDATA%\wxc`).
2. Python dependencies are installed (`pip install -r <WETYPE_SEND_DIR>\requirements.txt`).
3. Official WeType for Windows is installed (`C:\Program Files\Tencent\WeType\*\flurry.dll`).
4. Native fallback bridge is compiled (`<WETYPE_SEND_DIR>\scripts\build_bridge.bat` -> `src\wxp2p_bridge.dll`).
5. *(Optional)* Set environment variable `WETYPE_BARK_URL` (e.g. `https://api.day.app/<YOUR_KEY>`) to automatically push `123share` pickup codes to iOS via Bark.

## Capabilities

| Type | Command | Channel | Bark Notification |
| :--- | :--- | :--- | :--- |
| List devices | `python <WETYPE_SEND_DIR>\src\wetype_send.py devices` | WeType Group API | No |
| Text (any) | `python <WETYPE_SEND_DIR>\src\wetype_send.py text "内容"` | Cloud clipboard (`wxc`) | No |
| Image (PNG/JPEG <= 16 MiB) | `python <WETYPE_SEND_DIR>\src\wetype_send.py image "<PATH>"` | Cloud COS AES (`wxc`) | No |
| File (any type) | `python <WETYPE_SEND_DIR>\src\wetype_send.py file "<PATH>" --peer "<设备名或UIN>" --timeout 240` | 3-tier adaptive: `grpc:LAN` -> `grpc:LAN-server` -> `wxp2p` | No |
| 123share Upload (<= 100 MB / text) | `python <WETYPE_SEND_DIR>\src\wetype_send.py share "<路径或文本>" [--text] [--burn]` | `123share.cn` (4-digit code, 2h TTL) | **Yes (auto Bark push with pickup code when `WETYPE_BARK_URL` is set)** |
| 123share Receive | `python <WETYPE_SEND_DIR>\src\wetype_send.py share-get "<4位取件码>" [--out "<路径>"]` | `123share.cn` download | No |

## Workflow

### 1. Discover Target Device

Run `devices` first whenever the target device name or UIN is not yet confirmed:

```powershell
python <WETYPE_SEND_DIR>\src\wetype_send.py devices
```

Never send a file to the local agent's own UIN (`local.uin` in the JSON output).

### 2. Send or Share Content

Run the matching subcommand:

```powershell
# Text (syncs to all paired devices' WeType clipboard)
python <WETYPE_SEND_DIR>\src\wetype_send.py text "要发送的文字"

# Image (PNG/JPEG <= 16 MiB)
python <WETYPE_SEND_DIR>\src\wetype_send.py image "C:\path\to\photo.png"

# File (auto-selects fastest channel: mTLS gRPC LAN/Tailscale/IPv6 client/server, or FlurryWXP2P fallback)
python <WETYPE_SEND_DIR>\src\wetype_send.py file "C:\path\to\file.apk" --peer "<设备名或UIN>" --timeout 240

# 123share upload (file <= 100 MB or --text, optional --burn)
python <WETYPE_SEND_DIR>\src\wetype_send.py share "C:\path\to\file.zip"

# 123share receive by 4-digit code
python <WETYPE_SEND_DIR>\src\wetype_send.py share-get "1234" --out "C:\path\to\dir"
```

Pass `-v` after `file` when verbose signaling or transport diagnostics are needed. For large files (> 20 MB), pass `--timeout 300` (or run in background) to avoid command timeouts.

### 3. Bark Notification Policy

- **ONLY** send a Bark notification when using `123share` (`wetype_send.py share`). When `WETYPE_BARK_URL` is configured, `wetype_send.py share` automatically sends a UTF-8 Time-Sensitive Bark notification containing the 4-digit pickup code, one-tap link, and auto-copy code (pass `--no-bark` to disable).
- **DO NOT** send Bark notifications for native WeType `text`, `image`, or `file` transfers by default.

### 4. Verify and Report Result

- **Text / Image**: JSON `"status": "server_accepted"` confirms the WeType server accepted the clipboard item.
- **File**: JSON `"ok": true` confirms full delivery. Report the transport `"mode"` (`grpc:LAN`, `grpc:LAN-server`, or `wxp2p:LAN`/`WAN`/`Relay`), `"elapsed_sec"`, and `"speed_mbps"`.
- **123share**: JSON `"ok": true` confirms upload/download. Report `"code"`, `"share_url"` (and `"download_url"` / `"elapsed_sec"` / `"speed_mbps"`).

## Troubleshooting & Guardrails

- **Never run `wxc pair --reset`** after pairing — it creates a duplicate device entry in the WeType group.
- **Do not auto-retry in a loop** — WeType servers enforce rate limits; ask the user before retrying.
- **Only one process** (`wxc` or `wetype_send.py`) should use `%APPDATA%\wxc` at a time.
- **`Peer rejected (state=2)`**: Usually means the target device has an unclosed/stale WeType transfer popup or busy session. Ask the user to dismiss it (or reopen WeType on the phone) and retry once.
- **Mobile hotspot / same Wi-Fi / Tailscale**: `grpc:LAN-server` binds a dual-stack `[::]:0` mTLS gRPC port on Windows and lets Android/iOS connect directly at high speed; ensure Windows Firewall allows inbound connections for `python.exe`.
- **Large files over cross-network WAN/Relay**: Pass `--timeout 300` (or run in background) because `wxp2p` fallback transfers at ~0.5–2 MB/s.
- **Rebuild native bridge**: Run `<WETYPE_SEND_DIR>\scripts\build_bridge.bat` after modifying `src\wxp2p_bridge.cpp` (outputs `src\wxp2p_bridge.dll`).
