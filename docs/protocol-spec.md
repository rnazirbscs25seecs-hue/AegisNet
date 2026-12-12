# AegisNet Wire Protocol Specification (v1)

## 1. Transport Channels

| Channel | Transport | Default Port | Purpose |
| :--- | :--- | :--- | :--- |
| Control & Files | TCP | `8888` | Handshake (`0x01`), registration & chat (`0x02`), resumable 64 KB file chunks (`0x03`), 5-second heartbeats (`0x05`), control ACKs/NACKs (`0x06`) |
| Real-Time Media | UDP | `8889` | Fragmented 640×480 JPEG webcam frames (`0x04`) |

Splitting control/file traffic onto TCP and live video onto UDP prevents **head-of-line blocking**: a multi-megabyte file transfer on TCP never stalls real-time video frames on UDP.

---

## 2. Common 16-Byte Binary Header (`>HBBIII`)

Every TCP segment payload and every UDP datagram begins with a fixed **16-byte big-endian (network byte order)** header packed with Python `struct.pack(">HBBIII", ...)`:

| Offset | Field | Type | Size | Value / Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00–0x01` | Magic Bytes | `uint16` | 2 B | `0x414E` (ASCII `"AN"`). Any other value is rejected immediately. |
| `0x02` | Version | `uint8` | 1 B | `0x01` (`PROTOCOL_VERSION`). |
| `0x03` | Type Flag | `uint8` | 1 B | `0x01` Handshake · `0x02` Msg · `0x03` FileChunk · `0x04` MediaFrame · `0x05` Heartbeat/Ping · `0x06` ACK/NACK |
| `0x04–0x07` | Sequence ID | `uint32` | 4 B | Monotonically increasing per-channel/per-direction frame counter (`>= 1` post-handshake). |
| `0x08–0x0B` | Payload Length | `uint32` | 4 B | Byte length `N` of the following payload (capped at `MAX_PAYLOAD_LENGTH = 10 MiB`). |
| `0x0C–0x0F` | CRC32 Checksum | `uint32` | 4 B | IEEE CRC32 computed over the wire payload bytes (`zlib.crc32(payload) & 0xFFFFFFFF`). Corruption check only, **not** cryptographic integrity. |
| `0x10–(16+N)` | Payload | `bytes[N]` | `N` B | Cleartext JSON for `0x01` Handshake; AES-256-GCM ciphertext + 16-byte GCM authentication tag for `0x02–0x06`. |

### Framing Note (TCP Stream vs. UDP Datagrams)
- **TCP** is an unframed byte stream. `Payload Length (N)` enables `asyncio.StreamReader.readexactly(16)` followed by `readexactly(N)` so the receiver extracts exact frame boundaries without string delimiters.
- **UDP** datagrams are already message-bounded by the OS kernel. The same 16-byte header is retained for parser uniformity and dissector compatibility, and `len(datagram) == 16 + N` is enforced as a sanity check.

### Strict Receive Parse Order
1. Read 16-byte header (`readexactly(16)` on TCP; length check `>= 16` on UDP).
2. Verify **Magic Bytes** (`0x414E`).
3. Verify **Version** (`0x01`).
4. Validate **Type Flag** (`0x01..0x06`) and check **Payload Length** `<= 10 MiB` **before** allocating payload buffers.
5. Read exact `N` payload bytes (`readexactly(N)` on TCP; verify `len(datagram) == 16 + N` on UDP).
6. Verify **CRC32 Checksum** over the received payload bytes.
7. For `0x02–0x06`: check **Replay Window** (`is_acceptable(seq_id)`), run **AES-256-GCM decrypt + tag verify** with 12-byte header AAD (`>HBBII`), and only upon success call `ReplayWindow.accept(seq_id)`.
8. Dispatch decrypted plaintext by **Type Flag**.

Any failure at stages 2–7 drops the frame cleanly and logs internally without crashing or returning decryption error details to the peer.

---

## 3. Payload Sub-Formats

### `0x01` Handshake (Cleartext)
- `ClientHello`: `{"kind":"ClientHello","pub":"<b64 32B X25519>","client_nonce":"<b64 16B>"}`
- `ServerHello`: `{"kind":"ServerHello","session_id":"<id>","pub":"<b64 32B X25519>","server_nonce":"<b64 16B>"}`

### `0x02` Msg (Encrypted JSON)
- Registration: `{"kind":"register","nickname":"...","udp_port":<int>}` / `{"kind":"registered","client_id":"...","session_id":"...","peers":[...]}`
- Chat: `{"kind":"chat","target":"all|<client_id>","text":"..."}`
- Peer updates: `{"kind":"peer_list","peers":[...]}`

### `0x03` FileChunk (Encrypted Binary + Control)
Byte 0 is `FileSubType`:
- `0x01 START` + JSON (`file_id`, `filename`, `file_size`, `chunk_size=65536`, `total_chunks`, `root_hash`, `file_sha256`, `sender_id`, `target_id`)
- `0x02 DATA` + binary header `>B36sI32s` (`subtype`, 36-char ASCII `file_id`, `uint32 chunk_index`, 32-byte `chunk_sha256`) + up to 64 KB raw chunk bytes
- `0x03 RESUME_QUERY` + JSON (`file_id`)
- `0x04 RESUME_RESPONSE` + JSON (`file_id`, `found`, `missing_chunks`, `total_chunks`)
- `0x05 COMPLETE` + JSON (`file_id`, `filename`, `root_hash`, `file_sha256`)
- `0x06 CANCEL` + JSON (`file_id`)

### `0x04` MediaFrame (Encrypted UDP Fragment)
24-byte sub-header `>IHH16s` (`uint32 frame_id`, `uint16 frag_index`, `uint16 total_frags`, 16-byte UTF-8 `sender_id`) + up to `1150` bytes of JPEG payload. Keeping fragments `<= 1150` bytes keeps the total UDP datagram under ~1210 bytes (safely below the 1500-byte Ethernet MTU). Incomplete frames are dropped after `150 ms` without retransmission.

### `0x05` Heartbeat & `0x06` ACK/NACK (Encrypted JSON)
- Server emits `0x05` `{"kind":"ping","ts":...}` every 5 seconds; clients reply with `0x06` `{"kind":"heartbeat_ack","ts":...}`. Missing 3 consecutive heartbeats (~15 seconds) triggers disconnection and session cleanup.
