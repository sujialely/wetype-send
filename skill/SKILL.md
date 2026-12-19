---
name: wetype-send
description: Send text, images, and arbitrary files from Windows to paired phones and computers via WeType (微信输入法) native cross-device channels (cloud clipboard, COS, mTLS gRPC LAN client/server, and FlurryWXP2P WAN/Relay fallback). Use whenever the user asks to send text, images, or files to their phone, iPhone, Android, laptop, or desktop (发给手机, 传到手机, 传到 iPhone, 隔空投送, 跨设备发送, 跨设备传输, 微信输入法发文件).
---

# wetype-send

Send text, images, and arbitrary files from a Windows PC to any paired WeType (微信输入法) device (iOS, Android, Windows, etc.) using `src/wetype_send.py`.

## Prerequisites

Before first use, ensure the repository is set up locally at `<WETYPE_SEND_DIR>`:

1. `@mkdir700/wxc` is installed globally (`npm install -g @mkdir700/wxc`) and paired once via `wxc pair --name <agent-name>` (identity stored in `%APPDATA%\wxc`).
2. Python dependencies are installed (`pip install -r <WETYPE_SEND_DIR>\requirements.txt`).
3. Official WeType for Windows is installed (`C:\Program Files\Tencent\WeType\*\flurry.dll`).
4. Native fallback bridge is compiled (`<WETYPE_SEND_DIR>\scripts\build_bridge.bat` -> `src\wxp2p_bridge.dll`).

## Capabilities

| Type | Command | Channel | Network |
| :--- | :--- | :--- | :--- |
| List devices | `python <WETYPE_SEND_DIR>\src\wetype_send.py devices` | WeType Group API | Any network |
| Text (any) | `python <WETYPE_SEND_DIR>\src\wetype_send.py text "内容"` | Cloud clipboard (`wxc`) | Any network |
| Image (PNG/JPEG <= 16 MiB) | `python <WETYPE_SEND_DIR>\src\wetype_send.py image "<PATH>"` | Cloud COS (`wxc`) | Any network |
| File (any type) | `python <WETYPE_SEND_DIR>\src\wetype_send.py file "<PATH>" --peer "<NAME_OR_UIN>"` | 3-tier adaptive: `grpc:LAN` -> `grpc:LAN-server` -> `wxp2p` | LAN/Hotspot high-speed; WAN auto-fallback |

## Workflow

### 1. Discover Target Device

Run `devices` first whenever the target device name or UIN is not yet confirmed:

```powershell
python <WETYPE_SEND_DIR>\src\wetype_send.py devices
```

Never send a file to the local agent's own UIN (`local.uin` in the JSON output).

### 2. Send Content

Run the matching subcommand:

```powershell
# Text (syncs to all paired devices' WeType clipboard)
python <WETYPE_SEND_DIR>\src\wetype_send.py text "要发送的文字"

# Image (PNG/JPEG <= 16 MiB)
python <WETYPE_SEND_DIR>\src\wetype_send.py image "C:\path\to\photo.png"

# File (auto-selects fastest channel: mTLS gRPC LAN client/server, or FlurryWXP2P fallback)
python <WETYPE_SEND_DIR>\src\wetype_send.py file "C:\path\to\file.apk" --peer "<设备名或UIN>"
```

Pass `-v` after `file` when verbose signaling or transport diagnostics are needed.

### 3. Verify and Report Result

- **Text / Image**: JSON `"status": "server_accepted"` confirms the WeType server accepted the clipboard item.
- **File**: JSON `"ok": true` confirms full delivery. Report the transport `"mode"` (`grpc:LAN`, `grpc:LAN-server`, or `wxp2p:LAN`/`WAN`/`Relay`), `"elapsed_sec"`, and `"speed_mbps"`.

## Troubleshooting & Guardrails

- **Never run `wxc pair --reset`** after pairing — it creates a duplicate device entry in the WeType group.
- **Do not auto-retry in a loop** — WeType servers enforce rate limits; ask the user before retrying.
- **Only one process** (`wxc` or `wetype_send.py`) should use `%APPDATA%\wxc` at a time.
- **`Peer rejected (state=2)`**: Usually means the target device has an unclosed/stale WeType transfer popup or busy session. Ask the user to dismiss it (or reopen WeType on the phone) and retry once.
- **Mobile hotspot / same Wi-Fi**: `grpc:LAN-server` binds a local mTLS gRPC port on Windows and lets Android/iOS connect directly at high speed; ensure Windows Firewall allows inbound connections for `python.exe`.
- **Large files over cross-network WAN/Relay**: Pass `--timeout 300` (or run in background) because `wxp2p` fallback transfers at ~0.5–2 MB/s.
