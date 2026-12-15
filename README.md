# DuoLane: Resilient Hybrid L4 Transport And Encrypted Streaming Protocol

**DuoLane** is a Python 3.11+ hybrid Layer-4 network engine built for Computer Networks coursework. It demonstrates explicit binary framing (`struct`), ephemeral ECDHE + HKDF-SHA256 key derivation + AES-256-GCM authenticated encryption (`cryptography`), session-level resumable file transfers (64 KB chunks + SHA-256 bitmaps), real-time fragmented UDP video streaming (`opencv-python`), PyQt6 server/client GUIs, and live packet inspection with a custom Wireshark Lua dissector.

## Project Structure

```text
├── pyproject.toml
├── requirements.txt
├── common/
│   ├── protocol.py       # 16-byte big-endian >HBBIII framing & TypeFlag enum
│   ├── crypto.py         # X25519 ECDHE, HKDF-SHA256, AES-256-GCM, ReplayWindow
│   └── transfer.py       # 64 KB chunking, SHA-256, persistent resume bitmap
├── server/
│   ├── core.py           # ConnectionRegistry, SessionState, rate limiter
│   ├── net.py            # asyncio TCP (:8888) + UDP (:8889) + 5s heartbeat
│   └── ui/               # PyQt6 server operations dashboard (.ui + QSS)
├── client/
│   ├── net.py            # Async client, MediaReassembler, Packet Inspector log
│   ├── capture.py        # OpenCV 640x480 JPEG webcam capture (15-20 FPS)
│   └── ui/               # PyQt6 client UI (.ui + QSS)
├── wireshark/
│   ├── duolane.lua      # Wireshark protocol dissector (TCP 8888 / UDP 8889)
│   └── sample_capture.pcapng
├── scripts/
│   └── generate_sample_pcapng.py
├── docs/
│   ├── protocol-spec.md  # Wire protocol specification
│   ├── threat-model.md   # Security analysis & no-PKI limitation
│   └── report.md         # Architecture, sequence diagram & design report
└── tests/
    └── ...               # pytest unit + loopback integration + resilience suite
```

## Required Ports

| Channel | Protocol | Port |
| :--- | :--- | :--- |
| Control, Chat, File Transfer, Heartbeat | TCP | `8888` |
| Real-Time Webcam Video Frames | UDP | `8889` |

## Setup & Installation

```bash
python -m pip install -e .
# or:
pip install -r requirements.txt
```

## Running the Demo

### 1. Start the Server (PyQt6 Operations Dashboard)
```bash
python -m server
```
For a headless CLI server:
```bash
python -m server --headless --host 0.0.0.0 --tcp-port 8888 --udp-port 8889
```

### 2. Start Two or More Clients
In separate terminals:
```bash
python -m client --nick alice
python -m client --nick bob
```
In each client window:
1. Click **Connect** and observe the stepper transition `Disconnected → Handshaking → Secure 🔒 → Registered`.
2. Exchange **Broadcast** or **Direct** chat messages.
3. Drag & drop a file (or click **Choose File...**), then click **Kill TCP (Demo Resume)** mid-transfer, reconnect, and click **Resume** to watch transfer resume from chunk $K$ rather than restarting at `0`.
4. Click **Start Video** (check **Synthetic Test Feed** if running two clients on a single machine with one or zero physical webcams) to stream 640×480 JPEG frames over UDP `8889`.
5. Click **Show Packet Inspector** to inspect decoded 16-byte headers live.
6. Watch the telemetry cards under the connection bar: **round-trip time**, **throughput (KB/s)**, **UDP packet loss (%)** and **video frames dropped**. The server dashboard also lists RTT and UDP loss for every connected client.

### Two laptops on one LAN
The server listens on `0.0.0.0` by default, so other machines can reach it. The server status bar prints the address to use (for example `clients connect to 192.168.1.20`). On the second laptop, type that address into the client's **Server** box. Allow Python through the firewall for **TCP 8888** and **UDP 8889**.

## Wireshark Dissector & Sample Capture

1. Copy `wireshark/duolane.lua` into your Wireshark Personal Lua Plugins folder (in Wireshark: **Help → About Wireshark → Folders → Personal Lua Plugins**).
2. Restart Wireshark or press **Ctrl+Shift+L** to reload Lua plugins.
3. Open `wireshark/sample_capture.pcapng` (or capture live on Loopback filtering `tcp.port == 8888 || udp.port == 8889`, or simply type `duolane` in the display filter).
4. Note: Handshake frames (`0x01`) show cleartext X25519 JSON; encrypted frames (`0x02–0x06`) display parsed 16-byte headers while payloads remain opaque AES-256-GCM ciphertext + 16-byte tag (expected security behavior since session keys never traverse the wire).

## Running Tests

```bash
pytest -v
```
