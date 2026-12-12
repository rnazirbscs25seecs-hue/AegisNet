"""AegisNet wire protocol framing, header codec, and sub-message formats.

All frames sent over both TCP (control/chat/files/heartbeat) and UDP (media)
use a fixed 16-byte big-endian header packed with ``struct`` format
``>HBBIII``:

    Offset  Field           Type    Description
    0x00    Magic Bytes     uint16  0x414E ("AN")
    0x02    Version         uint8   0x01
    0x03    Type Flag       uint8   0x01..0x06 (see TypeFlag)
    0x04    Sequence ID     uint32  Monotonically increasing frame counter
    0x08    Payload Length  uint32  Byte length N of the encrypted payload
    0x0C    CRC32 Checksum  uint32  IEEE CRC32 over the payload bytes
    0x10..  Payload         bytes   Ciphertext + 16-byte GCM tag (or cleartext
                                    for 0x01 Handshake only)

Framing note:
    TCP is an unframed byte stream, so ``Payload Length`` tells the
    ``asyncio.StreamReader`` how many bytes to read via ``readexactly(N)`` to
    delimit each frame. UDP datagrams are already message-bounded by the OS,
    so the same 16-byte header provides uniform parsing and a sanity check
    against the received datagram length.
"""

from __future__ import annotations

import asyncio
import json
import struct
import zlib
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

MAGIC_BYTES: int = 0x414E  # ASCII "AN"
PROTOCOL_VERSION: int = 0x01
HEADER_FORMAT: str = ">HBBIII"
HEADER_SIZE: int = struct.calcsize(HEADER_FORMAT)  # 16 bytes
MAX_PAYLOAD_LENGTH: int = 10 * 1024 * 1024  # 10 MiB hard memory cap

# Sub-header for UDP MediaFrame payloads: frame_id (uint32), frag_index (uint16),
# total_frags (uint16), sender_id (16-byte UTF-8 fixed field).
MEDIA_SUBHEADER_FORMAT: str = ">IHH16s"
MEDIA_SUBHEADER_SIZE: int = struct.calcsize(MEDIA_SUBHEADER_FORMAT)  # 24 bytes
MAX_UDP_FRAGMENT_DATA: int = 1150  # Keeps total UDP datagram well under 1500B MTU

# Sub-header for FileChunk DATA payloads: subtype (1B), file_id (36B UUID ASCII),
# chunk_index (uint32), chunk_sha256 (32B raw digest).
FILE_DATA_HEADER_FORMAT: str = ">B36sI32s"
FILE_DATA_HEADER_SIZE: int = struct.calcsize(FILE_DATA_HEADER_FORMAT)  # 73 bytes

DEFAULT_TCP_PORT: int = 8888
DEFAULT_UDP_PORT: int = 8889


class TypeFlag(IntEnum):
    """Wire-level frame type identifier (offset 0x03)."""

    HANDSHAKE = 0x01
    MSG = 0x02
    FILE_CHUNK = 0x03
    MEDIA_FRAME = 0x04
    HEARTBEAT = 0x05
    ACK_NACK = 0x06

    @property
    def label(self) -> str:
        """Human-readable name matching the Wireshark dissector."""
        labels = {
            TypeFlag.HANDSHAKE: "Handshake",
            TypeFlag.MSG: "Msg",
            TypeFlag.FILE_CHUNK: "FileChunk",
            TypeFlag.MEDIA_FRAME: "MediaFrame",
            TypeFlag.HEARTBEAT: "Heartbeat/Ping",
            TypeFlag.ACK_NACK: "ACK/NACK",
        }
        return labels[self]


class FileSubType(IntEnum):
    """Sub-message discriminators carried inside TypeFlag.FILE_CHUNK payloads."""

    START = 0x01
    DATA = 0x02
    RESUME_QUERY = 0x03
    RESUME_RESPONSE = 0x04
    COMPLETE = 0x05
    CANCEL = 0x06


class ProtocolError(Exception):
    """Base class for framing and wire-format validation errors."""


class InvalidMagicError(ProtocolError):
    """Raised when the leading 2 bytes do not equal 0x414E ('AN')."""


class UnsupportedVersionError(ProtocolError):
    """Raised when the protocol version byte is not supported."""


class PayloadTooLargeError(ProtocolError):
    """Raised when Payload Length exceeds MAX_PAYLOAD_LENGTH before allocation."""


class CRC32MismatchError(ProtocolError):
    """Raised when the payload CRC32 does not match the header checksum."""


class MalformedFrameError(ProtocolError):
    """Raised on truncated headers, unknown flags, or invalid sub-payloads."""


@dataclass(frozen=True, slots=True)
class FrameHeader:
    """Decoded 16-byte AegisNet frame header."""

    magic: int
    version: int
    msg_type: TypeFlag
    seq_id: int
    payload_length: int
    crc32: int

    def to_bytes(self) -> bytes:
        """Serialize this header back to its 16-byte big-endian wire form."""
        return struct.pack(
            HEADER_FORMAT,
            self.magic,
            self.version,
            int(self.msg_type),
            self.seq_id,
            self.payload_length,
            self.crc32,
        )

    def aad_bytes(self) -> bytes:
        """Return immutable header metadata bound as AES-GCM AAD.

        Binding magic, version, type flag, sequence ID, and payload length
        prevents header field tampering (such as frame-type confusion).
        """
        return build_frame_aad(
            msg_type=self.msg_type,
            seq_id=self.seq_id,
            payload_length=self.payload_length,
            version=self.version,
        )


def build_frame_aad(
    msg_type: TypeFlag,
    seq_id: int,
    payload_length: int,
    version: int = PROTOCOL_VERSION,
) -> bytes:
    """Construct canonical 12-byte Associated Authenticated Data for AES-GCM."""
    return struct.pack(
        ">HBBII",
        MAGIC_BYTES,
        version,
        int(msg_type),
        seq_id,
        payload_length,
    )


def compute_crc32(data: bytes) -> int:
    """Compute unsigned 32-bit IEEE CRC32 over ``data``."""
    return zlib.crc32(data) & 0xFFFFFFFF


def pack_header(
    msg_type: TypeFlag,
    seq_id: int,
    payload: bytes,
    version: int = PROTOCOL_VERSION,
) -> bytes:
    """Build the 16-byte big-endian header for ``payload``.

    Validates ``seq_id`` range and ``MAX_PAYLOAD_LENGTH`` before packing.
    """
    payload_len = len(payload)
    if payload_len > MAX_PAYLOAD_LENGTH:
        raise PayloadTooLargeError(
            f"Payload size {payload_len} exceeds limit {MAX_PAYLOAD_LENGTH}"
        )
    if not (0 <= seq_id <= 0xFFFFFFFF):
        raise MalformedFrameError(f"Sequence ID out of uint32 range: {seq_id}")
    crc = compute_crc32(payload)
    return struct.pack(
        HEADER_FORMAT,
        MAGIC_BYTES,
        version,
        int(msg_type),
        seq_id,
        payload_len,
        crc,
    )


def pack_frame(
    msg_type: TypeFlag,
    seq_id: int,
    payload: bytes,
    version: int = PROTOCOL_VERSION,
) -> bytes:
    """Serialize a complete AegisNet frame (16-byte header + payload)."""
    return pack_header(msg_type, seq_id, payload, version=version) + payload


def unpack_header(
    raw_header: bytes,
    max_payload_length: int = MAX_PAYLOAD_LENGTH,
) -> FrameHeader:
    """Validate and decode a 16-byte AegisNet header.

    Parse order strictly follows the specification:
    1. Exact 16-byte header length check
    2. Magic Bytes == 0x414E ("AN")
    3. Version == PROTOCOL_VERSION (0x01)
    4. Known TypeFlag enum
    5. Payload Length <= max_payload_length (enforced BEFORE buffer allocation)
    """
    if len(raw_header) != HEADER_SIZE:
        raise MalformedFrameError(
            f"Expected {HEADER_SIZE}-byte header, got {len(raw_header)}"
        )

    magic, version, raw_type, seq_id, payload_len, crc32 = struct.unpack(
        HEADER_FORMAT, raw_header
    )

    if magic != MAGIC_BYTES:
        raise InvalidMagicError(f"Invalid magic bytes: 0x{magic:04X}")

    if version != PROTOCOL_VERSION:
        raise UnsupportedVersionError(f"Unsupported protocol version: 0x{version:02X}")

    try:
        msg_type = TypeFlag(raw_type)
    except ValueError as exc:
        raise MalformedFrameError(f"Unknown TypeFlag: 0x{raw_type:02X}") from exc

    if payload_len > max_payload_length:
        raise PayloadTooLargeError(
            f"Payload length {payload_len} exceeds max {max_payload_length}"
        )

    return FrameHeader(
        magic=magic,
        version=version,
        msg_type=msg_type,
        seq_id=seq_id,
        payload_length=payload_len,
        crc32=crc32,
    )


def verify_payload_crc32(header: FrameHeader, payload: bytes) -> None:
    """Verify exact payload length and CRC32 over the received payload bytes."""
    if len(payload) != header.payload_length:
        raise MalformedFrameError(
            f"Payload length mismatch: header={header.payload_length}, actual={len(payload)}"
        )
    actual_crc = compute_crc32(payload)
    if actual_crc != header.crc32:
        raise CRC32MismatchError(
            f"CRC32 mismatch: expected=0x{header.crc32:08X}, actual=0x{actual_crc:08X}"
        )


async def read_tcp_frame(
    reader: asyncio.StreamReader,
    max_payload_length: int = MAX_PAYLOAD_LENGTH,
) -> tuple[FrameHeader, bytes]:
    """Read and validate one framed message from an ``asyncio.StreamReader``.

    Order of operations:
        readexactly(16) -> check Magic -> check Version -> check TypeFlag &
        Payload Length cap -> readexactly(N) -> verify CRC32.
    """
    raw_header = await reader.readexactly(HEADER_SIZE)
    header = unpack_header(raw_header, max_payload_length=max_payload_length)
    payload = await reader.readexactly(header.payload_length)
    verify_payload_crc32(header, payload)
    return header, payload


def decode_udp_datagram(
    datagram: bytes,
    max_payload_length: int = MAX_PAYLOAD_LENGTH,
) -> tuple[FrameHeader, bytes]:
    """Validate and decode a single UDP datagram carrying an AegisNet frame.

    Enforces Magic -> Version -> TypeFlag -> Payload Length cap + datagram size
    equality -> CRC32.
    """
    if len(datagram) < HEADER_SIZE:
        raise MalformedFrameError(
            f"Truncated UDP datagram ({len(datagram)} bytes < {HEADER_SIZE})"
        )
    header = unpack_header(
        datagram[:HEADER_SIZE], max_payload_length=max_payload_length
    )
    expected_total = HEADER_SIZE + header.payload_length
    if len(datagram) != expected_total:
        raise MalformedFrameError(
            f"UDP datagram size {len(datagram)} != expected {expected_total}"
        )
    payload = datagram[HEADER_SIZE:]
    verify_payload_crc32(header, payload)
    return header, payload


def encode_json_payload(obj: dict[str, Any]) -> bytes:
    """Encode a control/chat/metadata dictionary into compact UTF-8 JSON."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def decode_json_payload(payload: bytes) -> dict[str, Any]:
    """Decode a UTF-8 JSON control payload, raising MalformedFrameError if invalid."""
    try:
        parsed = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedFrameError("Invalid JSON control payload") from exc
    if not isinstance(parsed, dict):
        raise MalformedFrameError("JSON control payload must be an object")
    return parsed


def pack_file_control_payload(subtype: FileSubType, data: dict[str, Any]) -> bytes:
    """Encode a JSON-backed FileChunk control message (START, RESUME_*, etc.)."""
    if subtype == FileSubType.DATA:
        raise ValueError("Use pack_file_data_payload for binary chunk data")
    return bytes([int(subtype)]) + encode_json_payload(data)


def pack_file_data_payload(
    file_id: str,
    chunk_index: int,
    chunk_sha256_raw: bytes,
    chunk_bytes: bytes,
) -> bytes:
    """Encode a binary FileChunk DATA payload without base64 expansion."""
    file_id_bytes = file_id.encode("ascii")
    if len(file_id_bytes) != 36:
        raise ValueError(f"file_id must be a 36-char UUID string, got {len(file_id_bytes)}")
    if len(chunk_sha256_raw) != 32:
        raise ValueError("chunk_sha256_raw must be 32 bytes")
    sub_header = struct.pack(
        FILE_DATA_HEADER_FORMAT,
        int(FileSubType.DATA),
        file_id_bytes,
        chunk_index,
        chunk_sha256_raw,
    )
    return sub_header + chunk_bytes


def unpack_file_payload(payload: bytes) -> tuple[FileSubType, dict[str, Any]]:
    """Decode any TypeFlag.FILE_CHUNK payload into (subtype, fields)."""
    if not payload:
        raise MalformedFrameError("Empty FileChunk payload")
    try:
        subtype = FileSubType(payload[0])
    except ValueError as exc:
        raise MalformedFrameError(f"Unknown FileSubType: 0x{payload[0]:02X}") from exc

    if subtype == FileSubType.DATA:
        if len(payload) < FILE_DATA_HEADER_SIZE:
            raise MalformedFrameError("Truncated FileChunk DATA header")
        _, raw_id, chunk_index, chunk_sha256_raw = struct.unpack(
            FILE_DATA_HEADER_FORMAT, payload[:FILE_DATA_HEADER_SIZE]
        )
        try:
            file_id = raw_id.decode("ascii")
        except UnicodeDecodeError as exc:
            raise MalformedFrameError("Invalid ASCII file_id in FileChunk DATA") from exc
        return subtype, {
            "file_id": file_id,
            "chunk_index": chunk_index,
            "chunk_sha256_raw": chunk_sha256_raw,
            "data": payload[FILE_DATA_HEADER_SIZE:],
        }

    return subtype, decode_json_payload(payload[1:])


def pack_media_fragment(
    frame_id: int,
    frag_index: int,
    total_frags: int,
    sender_id: str,
    fragment_data: bytes,
) -> bytes:
    """Pack a fragmented JPEG video payload for UDP TypeFlag.MEDIA_FRAME."""
    if total_frags <= 0 or frag_index >= total_frags:
        raise ValueError(
            f"Invalid fragment indices: {frag_index}/{total_frags}"
        )
    sender_bytes = sender_id.encode("utf-8")[:16].ljust(16, b"\x00")
    sub_header = struct.pack(
        MEDIA_SUBHEADER_FORMAT,
        frame_id,
        frag_index,
        total_frags,
        sender_bytes,
    )
    return sub_header + fragment_data


def unpack_media_fragment(payload: bytes) -> tuple[int, int, int, str, bytes]:
    """Unpack a UDP MediaFrame payload into (frame_id, frag_idx, total, sender_id, data)."""
    if len(payload) < MEDIA_SUBHEADER_SIZE:
        raise MalformedFrameError("Truncated MediaFrame sub-header")
    frame_id, frag_index, total_frags, raw_sender = struct.unpack(
        MEDIA_SUBHEADER_FORMAT, payload[:MEDIA_SUBHEADER_SIZE]
    )
    if total_frags == 0 or frag_index >= total_frags:
        raise MalformedFrameError(
            f"Invalid MediaFrame fragment index {frag_index}/{total_frags}"
        )
    sender_id = raw_sender.rstrip(b"\x00").decode("utf-8", errors="replace")
    return frame_id, frag_index, total_frags, sender_id, payload[MEDIA_SUBHEADER_SIZE:]
