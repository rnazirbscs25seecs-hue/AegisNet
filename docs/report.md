# DuoLane — Technical Architecture & Design Report

## 1. System Overview & Hybrid Transport Architecture

**DuoLane** is a hybrid TCP/UDP application-layer network engine written in Python 3.11+ (`asyncio`, `cryptography`, `opencv-python`, `PyQt6`). It decouples reliable control/file traffic from time-sensitive media traffic across two independent Layer-4 channels:

- **TCP Port 8888 (Reliable Control & File Channel)**: Handles connection setup, ephemeral X25519 ECDHE key exchange, client registration, direct/broadcast chat, 5-second heartbeats, and resumable 64 KB chunked file transfers.
- **UDP Port 8889 (Real-Time Media Channel)**: Carries 640×480 JPEG webcam frames at 15–20 FPS, fragmented below Ethernet MTU (`<= 1150` bytes per fragment payload) and reassembled with a short drop timeout (`150 ms`).

```mermaid
flowchart LR
    subgraph ClientA["Client Node A (PyQt6 + OpenCV)"]
        CA_NET["client/net.py (asyncio)"]
        CA_VID["client/capture.py (640x480 JPEG)"]
    end

    subgraph Server["DuoLane Server (asyncio)"]
        S_TCP["TCP Listener :8888"]
        S_UDP["UDP DatagramProtocol :8889"]
        S_REG["server/core.py (Session Registry + File Staging)"]
        S_UI["server/ui/ (PyQt6 Dashboard)"]
        S_TCP --> S_REG
        S_UDP --> S_REG
        S_REG --> S_UI
    end

    subgraph ClientB["Client Node B (PyQt6 + OpenCV)"]
        CB_NET["client/net.py (asyncio)"]
    end

    CA_NET <-->|"TCP :8888 (0x01 Handshake, 0x02 Msg, 0x03 FileChunk, 0x05/0x06 Heartbeat)"| S_TCP
    CA_VID --> CA_NET
    CA_NET <-->|"UDP :8889 (0x04 Encrypted JPEG Fragments)"| S_UDP
    S_TCP <-->|"TCP :8888 (AES-256-GCM)"| CB_NET
    S_UDP <-->|"UDP :8889 (AES-256-GCM)"| CB_NET
```

### Why Two Transport Channels?
If video frames and 64 KB file chunks shared a single TCP socket, a large file transfer (or a single retransmitted TCP segment) would fill the socket send buffer and stall all subsequent video frames (**head-of-line blocking**). Splitting TCP and UDP allows the OS kernel to schedule reliable TCP delivery independently of low-latency, drop-tolerant UDP datagrams.

---

## 2. Ephemeral X25519 Handshake Sequence

Every new TCP connection begins with a cleartext `0x01 Handshake` before any encrypted `0x02–0x06` traffic is accepted on TCP or UDP:

```mermaid
sequenceDiagram
    participant C as Client Node
    participant S as DuoLane Server (:8888 / :8889)

    Note over C,S: TCP Connection Established (State: Handshaking)
    C->>C: Generate ephemeral X25519 keypair + 16B client_nonce
    C->>S: [0x01 Handshake] ClientHello(pub_C, client_nonce)
    S->>S: Generate ephemeral X25519 keypair + 16B server_nonce
    S->>S: shared = X25519(priv_S, pub_C)
    S->>S: key, salt = HKDF-SHA256(shared, client_nonce || server_nonce)
    S->>C: [0x01 Handshake] ServerHello(session_id, pub_S, server_nonce)
    C->>C: shared = X25519(priv_C, pub_S)
    C->>C: key, salt = HKDF-SHA256(shared, client_nonce || server_nonce)
    Note over C,S: State: Secure (AES-256-GCM Active on TCP & UDP)
    C->>S: [0x02 Msg · AES-GCM] register(nickname, local_udp_port)
    S->>C: [0x02 Msg · AES-GCM] registered(client_id, peers)
    Note over C,S: State: Registered — Chat, FileTransfer, Heartbeat, UDP Video
```

---

## 3. Why Session-Level Resumability (Not Packet-Level Go-Back-N Over TCP)

TCP already provides in-order, reliable byte-stream delivery **within a single socket connection** via sequence numbers, cumulative/selective ACKs, and kernel retransmission buffers. Reimplementing Go-Back-N or Selective-ACK per packet inside an application running over TCP would duplicate work the OS TCP stack already performs.

What TCP **cannot** survive is a **connection-level failure** (Wi-Fi drop, NAT timeout, laptop sleep, or process restart), which destroys the TCP socket state. Therefore, DuoLane implements resumability at the **application session level**:

1. Files are split into fixed **64 KB chunks**, each carrying a `SHA-256` digest, accompanied by a whole-file **root hash** (`SHA-256` over concatenated chunk digests) in `FileTransferStart`.
2. The receiver maintains a persistent chunk verification **bitmap** (`bytearray`) and writes verified chunks into `.staging/<file_id>.part`.
3. When a dropped TCP connection is re-established, the sender issues `FileResumeQuery{file_id}`.
4. The server inspects its bitmap and returns `FileResumeResponse{missing_chunks}`, allowing the sender to resume cleanly from chunk $K$ instead of restarting at chunk $0$. In protocol terms this is a **selective-repeat** recovery (only the missing chunks are resent) performed across connections, which is the one place TCP cannot help.
5. Only once every bit in the bitmap is set does the receiver verify the whole-file root hash and promote the file into `received_files/`.

---

## 4. Security Summary & Stated Scope Limitation

- **Confidentiality & Integrity**: All post-handshake TCP and UDP frames use `AES-256-GCM` (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`) with unique 96-bit nonces (`session_salt || channel_domain || seq_id`) and header metadata bound as AAD.
- **Replay & DoS Hardening**: 128-packet sliding replay windows (updated only after GCM tag success), pre-allocation `MAX_PAYLOAD_LENGTH = 10 MiB` cap, silent drops on tag failure, per-IP connection rate limiting, and path-traversal sanitization (`received_files/`).
- **Documented Limitation (No PKI / Mutual Auth)**: As detailed in [threat-model.md](threat-model.md), the `0x01` handshake does not verify X.509 certificates or pre-shared public keys. An active on-path MITM could proxy the ECDHE exchange. Adding mutual TLS-style identity verification or server key pinning is left as future work.

---

## 4. Live Telemetry

| Metric | How it is measured |
| :--- | :--- |
| **Round-trip time (RTT)** | The server's 5-second heartbeat ping carries a timestamp. The client echoes it inside its ACK; the server subtracts to get the RTT, shows it in the client table, and sends the latest value back to the client in the next ping. |
| **Throughput (KB/s)** | Client: wire bytes (16-byte header + payload, both directions, TCP and UDP) per second. Server: separate TCP and UDP bytes/sec chart. |
| **UDP packet loss (%)** | Every UDP datagram carries a per-direction sequence ID that starts at 1. Loss = (highest sequence seen - datagrams received) / highest sequence seen. Reordered datagrams are not counted as lost. |
| **Video frames dropped** | Frames the client discarded because a fragment was missing when the 150 ms timeout expired. |
