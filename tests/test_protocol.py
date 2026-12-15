"""Unit tests for common/protocol.py wire framing and header validation."""

from __future__ import annotations

import asyncio
import struct

import pytest

from common.protocol import (
    HEADER_FORMAT,
    HEADER_SIZE,
    MAGIC_BYTES,
    MAX_PAYLOAD_LENGTH,
    PROTOCOL_VERSION,
    CRC32MismatchError,
    FileSubType,
    InvalidMagicError,
    MalformedFrameError,
    PayloadTooLargeError,
    TypeFlag,
    UnsupportedVersionError,
    decode_udp_datagram,
    pack_file_control_payload,
    pack_file_data_payload,
    pack_frame,
    pack_header,
    pack_media_fragment,
    read_tcp_frame,
    unpack_file_payload,
    unpack_header,
    unpack_media_fragment,
    verify_payload_crc32,
)


def test_header_struct_round_trip() -> None:
    payload = b"\xde\xad\xbe\xef" * 8
    for msg_type in TypeFlag:
        raw_hdr = pack_header(msg_type=msg_type, seq_id=42, payload=payload)
        assert len(raw_hdr) == HEADER_SIZE == 16
        hdr = unpack_header(raw_hdr)
        assert hdr.magic == MAGIC_BYTES
        assert hdr.version == PROTOCOL_VERSION
        assert hdr.msg_type == msg_type
        assert hdr.seq_id == 42
        assert hdr.payload_length == len(payload)
        verify_payload_crc32(hdr, payload)
        assert hdr.to_bytes() == raw_hdr


def test_reject_invalid_magic() -> None:
    bad_hdr = struct.pack(HEADER_FORMAT, 0xBEEF, PROTOCOL_VERSION, int(TypeFlag.MSG), 1, 0, 0)
    with pytest.raises(InvalidMagicError):
        unpack_header(bad_hdr)


def test_reject_unsupported_version() -> None:
    bad_hdr = struct.pack(HEADER_FORMAT, MAGIC_BYTES, 0x99, int(TypeFlag.MSG), 1, 0, 0)
    with pytest.raises(UnsupportedVersionError):
        unpack_header(bad_hdr)


def test_reject_oversized_payload_before_allocation() -> None:
    oversized = MAX_PAYLOAD_LENGTH + 1
    bad_hdr = struct.pack(HEADER_FORMAT, MAGIC_BYTES, PROTOCOL_VERSION, int(TypeFlag.MSG), 1, oversized, 0)
    with pytest.raises(PayloadTooLargeError):
        unpack_header(bad_hdr)


def test_reject_crc32_mismatch() -> None:
    frame = bytearray(pack_frame(TypeFlag.MSG, 7, b"hello world"))
    frame[-1] ^= 0xFF  # Corrupt payload byte
    hdr = unpack_header(bytes(frame[:HEADER_SIZE]))
    with pytest.raises(CRC32MismatchError):
        verify_payload_crc32(hdr, bytes(frame[HEADER_SIZE:]))


def test_tcp_stream_reader_coalesced_and_fragmented() -> None:
    async def _run() -> None:
        reader = asyncio.StreamReader()
        f1 = pack_frame(TypeFlag.MSG, 1, b"first-message")
        f2 = pack_frame(TypeFlag.HEARTBEAT, 2, b"ping")
        combined = f1 + f2

        # Feed in awkward small chunks to simulate arbitrary TCP segmentation.
        for i in range(0, len(combined), 5):
            reader.feed_data(combined[i : i + 5])
        reader.feed_eof()

        h1, p1 = await read_tcp_frame(reader)
        h2, p2 = await read_tcp_frame(reader)
        assert (h1.msg_type, h1.seq_id, p1) == (TypeFlag.MSG, 1, b"first-message")
        assert (h2.msg_type, h2.seq_id, p2) == (TypeFlag.HEARTBEAT, 2, b"ping")

    asyncio.run(_run())


def test_udp_datagram_length_sanity_check() -> None:
    dgram = pack_frame(TypeFlag.MEDIA_FRAME, 10, b"jpeg-bytes")
    hdr, payload = decode_udp_datagram(dgram)
    assert hdr.seq_id == 10
    assert payload == b"jpeg-bytes"

    with pytest.raises(MalformedFrameError):
        decode_udp_datagram(dgram + b"\x00")


def test_sub_payload_codecs() -> None:
    fid = "12345678-1234-5678-1234-567812345678"
    ctrl = pack_file_control_payload(FileSubType.RESUME_QUERY, {"file_id": fid})
    st, fields = unpack_file_payload(ctrl)
    assert st == FileSubType.RESUME_QUERY
    assert fields["file_id"] == fid

    data_p = pack_file_data_payload(fid, 3, b"\xaa" * 32, b"chunk-body")
    st2, fields2 = unpack_file_payload(data_p)
    assert st2 == FileSubType.DATA
    assert fields2["chunk_index"] == 3
    assert fields2["data"] == b"chunk-body"

    frag = pack_media_fragment(99, 1, 4, "alice", b"part1")
    f_id, idx, total, sender, body = unpack_media_fragment(frag)
    assert (f_id, idx, total, sender, body) == (99, 1, 4, "alice", b"part1")
