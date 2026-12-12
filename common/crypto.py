"""AegisNet cryptographic handshake, key derivation, AES-GCM engine, and replay guard.

Security design summary:
- Handshake (Type 0x01): Ephemeral X25519 ECDHE key exchange via
  ``cryptography.hazmat.primitives.asymmetric.x25519`` followed by HKDF-SHA256
  to derive a 256-bit AES-GCM session key and a 56-bit per-session nonce salt.
  Raw ECDHE shared secrets are NEVER used directly as AES keys.
- Authenticated Encryption: AES-256-GCM via
  ``cryptography.hazmat.primitives.ciphers.aead.AESGCM`` on every post-handshake
  TCP and UDP frame.
- Nonce/IV Uniqueness (96 bits):
      nonce = session_salt (7B) || channel_domain (1B) || seq_id (4B big-endian)
  Because each direction (client->server vs server->client) and transport
  (TCP vs UDP) has a distinct ``ChannelDomain`` byte and its own monotonically
  increasing ``uint32`` Sequence ID, no ``(key, nonce)`` pair is ever reused.
- Replay Protection: Sliding bitmask window per inbound channel, updated ONLY
  after AES-GCM tag verification succeeds so unauthenticated packets cannot
  advance the window.
- No Decryption Oracle: Callers must silently drop frames on ``InvalidTag`` or
  ``ReplayError`` without notifying the remote peer why verification failed.
"""

from __future__ import annotations

import base64
import logging
import os
import secrets
import struct
import uuid
from dataclasses import dataclass, field
from enum import IntEnum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from common.protocol import (
    FrameHeader,
    MalformedFrameError,
    TypeFlag,
    build_frame_aad,
    decode_json_payload,
    encode_json_payload,
    pack_frame,
)

logger = logging.getLogger(__name__)

SESSION_KEY_SIZE: int = 32  # 256-bit AES-GCM key
SESSION_SALT_SIZE: int = 7  # 56-bit per-session salt + 1B domain + 4B seq_id = 96-bit IV
NONCE_SIZE: int = 12
HANDSHAKE_NONCE_SIZE: int = 16
HKDF_INFO: bytes = b"aegisnet-v1-session-key-and-salt"
DEFAULT_REPLAY_WINDOW: int = 128


class CryptoError(Exception):
    """Base error for handshake or key-derivation failures."""


class ReplayError(CryptoError):
    """Raised when a frame Sequence ID falls outside or repeats inside the replay window."""


class SequenceExhaustedError(CryptoError):
    """Raised if a uint32 Sequence ID counter reaches 2^32 - 1."""


class ChannelDomain(IntEnum):
    """Domain-separation byte embedded in every 96-bit AES-GCM nonce."""

    C2S_TCP = 0x01
    S2C_TCP = 0x02
    C2S_UDP = 0x03
    S2C_UDP = 0x04


class ReplayWindow:
    """Sliding-window replay detector over monotonically increasing uint32 Sequence IDs.

    Maintains ``highest_seq`` and a bitmask covering ``[highest_seq - window_size + 1, highest_seq]``.
    Supports out-of-order delivery (needed for UDP) while rejecting duplicates and
    stale packets older than ``window_size``.
    """

    def __init__(self, window_size: int = DEFAULT_REPLAY_WINDOW) -> None:
        if window_size <= 0:
            raise ValueError("window_size must be positive")
        self.window_size: int = window_size
        self.highest_seq: int = 0
        self._bitmap: int = 0
        self._mask: int = (1 << window_size) - 1

    def is_acceptable(self, seq_id: int) -> bool:
        """Read-only check whether ``seq_id`` is fresh (not replayed or too old).

        Call this BEFORE AES-GCM decryption, and call ``accept(seq_id)`` ONLY
        after AES-GCM authentication succeeds.
        """
        if seq_id <= 0 or seq_id > 0xFFFFFFFF:
            return False
        if seq_id > self.highest_seq:
            return True
        diff = self.highest_seq - seq_id
        if diff >= self.window_size:
            return False
        return ((self._bitmap >> diff) & 1) == 0

    def accept(self, seq_id: int) -> None:
        """Record an authenticated ``seq_id`` into the sliding window."""
        if not self.is_acceptable(seq_id):
            raise ReplayError(f"Rejected replayed/stale seq_id={seq_id}")
        if seq_id > self.highest_seq:
            shift = seq_id - self.highest_seq
            if shift >= self.window_size:
                self._bitmap = 1
            else:
                self._bitmap = ((self._bitmap << shift) | 1) & self._mask
            self.highest_seq = seq_id
        else:
            diff = self.highest_seq - seq_id
            self._bitmap |= 1 << diff

    def check_and_accept(self, seq_id: int) -> bool:
        """Atomically check and update the window (useful in unit tests)."""
        if not self.is_acceptable(seq_id):
            return False
        self.accept(seq_id)
        return True


def _maybe_write_debug_keylog(
    session_id: str, session_key: bytes, session_salt: bytes
) -> None:
    """Dev-only keylog hook strictly gated behind AEGISNET_DEBUG_KEYLOG.

    Never active unless the developer explicitly sets AEGISNET_DEBUG_KEYLOG to a
    local file path for Wireshark classroom debugging.
    """
    keylog_path = os.environ.get("AEGISNET_DEBUG_KEYLOG", "").strip()
    if not keylog_path:
        return
    logger.warning(
        "AEGISNET_DEBUG_KEYLOG is active (dev-only mode); writing session key for %s",
        session_id,
    )
    line = f"AEGISNET_SESSION {session_id} {session_key.hex()} {session_salt.hex()}\n"
    with open(keylog_path, "a", encoding="utf-8") as fh:
        fh.write(line)


def derive_session_material(
    shared_secret: bytes,
    client_nonce: bytes,
    server_nonce: bytes,
) -> tuple[bytes, bytes]:
    """Derive (256-bit AES key, 7-byte nonce salt) via HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=SESSION_KEY_SIZE + SESSION_SALT_SIZE,
        salt=client_nonce + server_nonce,
        info=HKDF_INFO,
    )
    material = hkdf.derive(shared_secret)
    return material[:SESSION_KEY_SIZE], material[SESSION_KEY_SIZE:]


@dataclass
class SessionCrypto:
    """Per-session AES-256-GCM encryption/decryption engine with replay protection."""

    session_id: str
    role: str  # "client" or "server"
    _session_key: bytes = field(repr=False)
    _session_salt: bytes = field(repr=False)
    _aesgcm: AESGCM = field(init=False, repr=False)
    _tx_seq: dict[ChannelDomain, int] = field(init=False, repr=False)
    _rx_windows: dict[ChannelDomain, ReplayWindow] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if len(self._session_key) != SESSION_KEY_SIZE:
            raise ValueError("Session key must be 32 bytes (AES-256)")
        if len(self._session_salt) != SESSION_SALT_SIZE:
            raise ValueError(f"Session salt must be {SESSION_SALT_SIZE} bytes")
        if self.role not in ("client", "server"):
            raise ValueError("role must be 'client' or 'server'")
        self._aesgcm = AESGCM(self._session_key)
        self._tx_seq = {
            ChannelDomain.C2S_TCP: 0,
            ChannelDomain.S2C_TCP: 0,
            ChannelDomain.C2S_UDP: 0,
            ChannelDomain.S2C_UDP: 0,
        }
        self._rx_windows = {
            ChannelDomain.C2S_TCP: ReplayWindow(),
            ChannelDomain.S2C_TCP: ReplayWindow(),
            ChannelDomain.C2S_UDP: ReplayWindow(),
            ChannelDomain.S2C_UDP: ReplayWindow(),
        }

    def tx_channel(self, is_udp: bool = False) -> ChannelDomain:
        """Return outbound ChannelDomain for this endpoint role."""
        if self.role == "client":
            return ChannelDomain.C2S_UDP if is_udp else ChannelDomain.C2S_TCP
        return ChannelDomain.S2C_UDP if is_udp else ChannelDomain.S2C_TCP

    def rx_channel(self, is_udp: bool = False) -> ChannelDomain:
        """Return inbound ChannelDomain for this endpoint role."""
        if self.role == "client":
            return ChannelDomain.S2C_UDP if is_udp else ChannelDomain.S2C_TCP
        return ChannelDomain.C2S_UDP if is_udp else ChannelDomain.C2S_TCP

    def next_seq_id(self, channel: ChannelDomain) -> int:
        """Allocate the next monotonically increasing uint32 Sequence ID."""
        nxt = self._tx_seq[channel] + 1
        if nxt > 0xFFFFFFFF:
            raise SequenceExhaustedError(
                f"Sequence space exhausted on channel {channel.name}; re-key required"
            )
        self._tx_seq[channel] = nxt
        return nxt

    def build_nonce(self, channel: ChannelDomain, seq_id: int) -> bytes:
        """Construct unique 96-bit IV from session salt, channel domain, and seq_id."""
        if not (0 <= seq_id <= 0xFFFFFFFF):
            raise ValueError(f"seq_id out of uint32 range: {seq_id}")
        return self._session_salt + bytes([int(channel)]) + struct.pack(">I", seq_id)

    def encrypt_payload(
        self,
        channel: ChannelDomain,
        seq_id: int,
        plaintext: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Encrypt plaintext with AES-256-GCM (returns ciphertext + 16-byte tag)."""
        nonce = self.build_nonce(channel, seq_id)
        return self._aesgcm.encrypt(nonce, plaintext, aad or None)

    def decrypt_payload(
        self,
        channel: ChannelDomain,
        seq_id: int,
        ciphertext: bytes,
        aad: bytes = b"",
        check_replay: bool = True,
    ) -> bytes:
        """Verify replay window, decrypt + verify AES-GCM tag, then advance window.

        Raises ``ReplayError`` on duplicate/stale Sequence ID and
        ``cryptography.exceptions.InvalidTag`` on ciphertext/tag/AAD tampering.
        """
        window = self._rx_windows[channel]
        if check_replay and not window.is_acceptable(seq_id):
            raise ReplayError(
                f"Replay/out-of-window frame seq_id={seq_id} on {channel.name}"
            )
        nonce = self.build_nonce(channel, seq_id)
        plaintext = self._aesgcm.decrypt(nonce, ciphertext, aad or None)
        if check_replay:
            window.accept(seq_id)
        return plaintext

    def pack_encrypted_frame(
        self,
        msg_type: TypeFlag,
        plaintext: bytes,
        is_udp: bool = False,
    ) -> tuple[int, bytes]:
        """Encrypt ``plaintext`` and serialize a complete 16B-header AegisNet frame."""
        if msg_type == TypeFlag.HANDSHAKE:
            raise ValueError("Handshake frames are sent before session key establishment")
        channel = self.tx_channel(is_udp=is_udp)
        seq_id = self.next_seq_id(channel)
        expected_cipher_len = len(plaintext) + 16
        aad = build_frame_aad(msg_type=msg_type, seq_id=seq_id, payload_length=expected_cipher_len)
        ciphertext = self.encrypt_payload(channel, seq_id, plaintext, aad=aad)
        wire_bytes = pack_frame(msg_type=msg_type, seq_id=seq_id, payload=ciphertext)
        return seq_id, wire_bytes

    def decrypt_frame(
        self,
        header: FrameHeader,
        payload: bytes,
        is_udp: bool = False,
    ) -> bytes:
        """Authenticate and decrypt a parsed AegisNet frame."""
        channel = self.rx_channel(is_udp=is_udp)
        return self.decrypt_payload(
            channel=channel,
            seq_id=header.seq_id,
            ciphertext=payload,
            aad=header.aad_bytes(),
            check_replay=True,
        )


class HandshakeSession:
    """Manages one ephemeral X25519 ECDHE + HKDF-SHA256 handshake."""

    def __init__(self, role: str) -> None:
        if role not in ("client", "server"):
            raise ValueError("role must be 'client' or 'server'")
        self.role = role
        self._private_key = x25519.X25519PrivateKey.generate()
        self._client_nonce: bytes | None = None
        self._server_nonce: bytes | None = None

    def public_bytes(self) -> bytes:
        """Return 32-byte raw X25519 public key."""
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def create_client_hello(self) -> bytes:
        """Build cleartext ClientHello JSON payload for TypeFlag.HANDSHAKE."""
        if self.role != "client":
            raise CryptoError("Only client can create ClientHello")
        self._client_nonce = secrets.token_bytes(HANDSHAKE_NONCE_SIZE)
        return encode_json_payload(
            {
                "kind": "ClientHello",
                "pub": base64.b64encode(self.public_bytes()).decode("ascii"),
                "client_nonce": base64.b64encode(self._client_nonce).decode("ascii"),
            }
        )

    def process_client_hello_and_build_server_hello(
        self, client_hello_payload: bytes, session_id: str | None = None
    ) -> tuple[bytes, SessionCrypto]:
        """Server-side step: parse ClientHello, derive SessionCrypto, build ServerHello."""
        if self.role != "server":
            raise CryptoError("Only server can process ClientHello")
        msg = decode_json_payload(client_hello_payload)
        if msg.get("kind") != "ClientHello":
            raise CryptoError("Expected ClientHello")
        try:
            peer_pub_raw = base64.b64decode(msg["pub"], validate=True)
            client_nonce = base64.b64decode(msg["client_nonce"], validate=True)
        except Exception as exc:
            raise MalformedFrameError("Malformed ClientHello key/nonce") from exc

        if len(peer_pub_raw) != 32 or len(client_nonce) != HANDSHAKE_NONCE_SIZE:
            raise CryptoError("Invalid ClientHello key or nonce length")

        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_raw)
        shared_secret = self._private_key.exchange(peer_pub)
        server_nonce = secrets.token_bytes(HANDSHAKE_NONCE_SIZE)
        sid = session_id or uuid.uuid4().hex[:16]

        session_key, session_salt = derive_session_material(
            shared_secret=shared_secret,
            client_nonce=client_nonce,
            server_nonce=server_nonce,
        )
        _maybe_write_debug_keylog(sid, session_key, session_salt)

        server_hello = encode_json_payload(
            {
                "kind": "ServerHello",
                "session_id": sid,
                "pub": base64.b64encode(self.public_bytes()).decode("ascii"),
                "server_nonce": base64.b64encode(server_nonce).decode("ascii"),
            }
        )
        crypto = SessionCrypto(
            session_id=sid,
            role="server",
            _session_key=session_key,
            _session_salt=session_salt,
        )
        return server_hello, crypto

    def process_server_hello(self, server_hello_payload: bytes) -> SessionCrypto:
        """Client-side step: parse ServerHello and derive SessionCrypto."""
        if self.role != "client" or self._client_nonce is None:
            raise CryptoError("ClientHello must be created before processing ServerHello")
        msg = decode_json_payload(server_hello_payload)
        if msg.get("kind") != "ServerHello":
            raise CryptoError("Expected ServerHello")
        try:
            peer_pub_raw = base64.b64decode(msg["pub"], validate=True)
            server_nonce = base64.b64decode(msg["server_nonce"], validate=True)
            sid = str(msg["session_id"])
        except Exception as exc:
            raise MalformedFrameError("Malformed ServerHello key/nonce") from exc

        if len(peer_pub_raw) != 32 or len(server_nonce) != HANDSHAKE_NONCE_SIZE or not sid:
            raise CryptoError("Invalid ServerHello parameters")

        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_raw)
        shared_secret = self._private_key.exchange(peer_pub)
        session_key, session_salt = derive_session_material(
            shared_secret=shared_secret,
            client_nonce=self._client_nonce,
            server_nonce=server_nonce,
        )
        _maybe_write_debug_keylog(sid, session_key, session_salt)

        return SessionCrypto(
            session_id=sid,
            role="client",
            _session_key=session_key,
            _session_salt=session_salt,
        )


__all__ = [
    "ChannelDomain",
    "CryptoError",
    "HandshakeSession",
    "InvalidTag",
    "NONCE_SIZE",
    "ReplayError",
    "ReplayWindow",
    "SESSION_KEY_SIZE",
    "SequenceExhaustedError",
    "SessionCrypto",
    "derive_session_material",
]
