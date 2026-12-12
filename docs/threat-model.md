# AegisNet Security Architecture & Threat Model

## 1. Cryptographic Primitives (`cryptography` library only)

All cryptographic operations use Python's vetted `cryptography` package (`hazmat`), with zero hand-rolled modular arithmetic, AES, or GCM code in the runtime path:

| Mechanism | Primitive | Details |
| :--- | :--- | :--- |
| Key Exchange | Ephemeral ECDHE (`x25519.X25519PrivateKey`) | Fresh ephemeral keypair generated per TCP connection (Forward Secrecy). |
| Key Derivation | `HKDF(SHA256)` | Derives 32-byte AES-256 key + 7-byte session nonce salt using `client_nonce || server_nonce` as HKDF salt. Raw X25519 shared secret is never used directly as an AES key. |
| AEAD Encryption | `AESGCM` (AES-256-GCM) | Encrypts all post-handshake `0x02–0x06` frames on both TCP and UDP, producing ciphertext + 16-byte authentication tag. |
| Header Binding (AAD) | `>HBBII` | Magic, Version, TypeFlag, Sequence ID, and Payload Length are passed as Associated Authenticated Data to prevent frame-type confusion or sequence tampering. |

## 2. Nonce/IV Uniqueness Guarantee

Every AES-GCM encryption uses a 96-bit (12-byte) nonce constructed deterministically without reuse:

```
nonce (12B) = session_salt (7B) || channel_domain (1B) || seq_id (4B big-endian uint32)
```

- `session_salt` (56 bits) is freshly derived per session via HKDF over ephemeral X25519 + 32 bytes of random client/server nonces.
- `channel_domain` separates all four `(direction, transport)` streams:
  - `0x01`: Client → Server TCP
  - `0x02`: Server → Client TCP
  - `0x03`: Client → Server UDP
  - `0x04`: Server → Client UDP
- `seq_id` is strictly monotonically increasing per stream, starting at `1` and bounded at `2^32 - 1`.

## 3. Hardening Controls Implemented

1. **Pre-Allocation Bounds Checking**: `Payload Length` is validated against `MAX_PAYLOAD_LENGTH` (10 MiB) *before* reading payload bytes or allocating buffers.
2. **Fail-Closed & Silent on Auth Failure**: Invalid GCM tags (`InvalidTag`) or replay rejections (`ReplayError`) drop the frame immediately and log locally without ever telling the peer *why* verification failed (preventing decryption/padding oracles).
3. **Authenticated Sliding-Window Replay Protection**: `ReplayWindow` maintains a 128-packet bitmask per inbound channel. `is_acceptable(seq_id)` is checked pre-decryption, and `accept(seq_id)` mutates the window **only after** AES-GCM tag verification succeeds—blocking unauthenticated window-advancement DoS attacks.
4. **CRC32 vs. GCM Distinction**: CRC32 is treated strictly as an accidental bit-error check, never as security. Only AES-GCM tag verification proves authenticity and integrity.
5. **Path-Traversal Prevention**: File-transfer metadata filenames are sanitized via `sanitize_filename()` + `safe_output_path()`, stripping path separators/`..` and asserting `resolved.is_relative_to(received_files)`.
6. **Connection Rate Limiting & Heartbeat Eviction**: `ConnectionRateLimiter` limits per-IP TCP attempts and max concurrent sessions; clients missing 3 consecutive 5-second heartbeats are evicted.
7. **Zero Key/Plaintext Logging**: Session keys and plaintexts are never logged. A dev-only keylog hook exists solely when `AEGISNET_DEBUG_KEYLOG` is explicitly set by a developer for local Wireshark debugging.

## 4. Documented Scope Boundary: No PKI / Mutual Authentication

**Known Limitation**: AegisNet does **not** include X.509 certificates, a Certificate Authority (PKI), or pre-shared identity keys to authenticate the server or clients during the `0x01` Handshake.

- **Security consequence**: While confidentiality, integrity, and forward secrecy hold against passive eavesdroppers and off-path attackers, an active on-path attacker (**Man-in-the-Middle / MITM**) could intercept `ClientHello` and `ServerHello` and establish independent X25519 sessions with both sides.
- **Scope rationale**: Implementing an academic transport & framing engine over LAN/loopback intentionally treats PKI/identity management as an orthogonal layer.
- **Future work**: Pin server Ed25519 public keys or wrap the `0x01` handshake with signed X.509 certificates (mutual TLS-style authentication) so peers verify identity before deriving session keys.
