"""Unit tests for common/transfer.py: 64 KB chunking, SHA-256, bitmap resume, sanitization."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from common.transfer import (
    CHUNK_SIZE,
    FileReceiver,
    FileSender,
    TransferError,
    safe_output_path,
    sanitize_filename,
)


def test_filename_sanitization_blocks_path_traversal(tmp_path: Path) -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename(r"C:\Windows\System32\evil.exe") == "evil.exe"
    assert sanitize_filename("..") == "unnamed_file"

    dest = safe_output_path(tmp_path, "../../secret/report.pdf")
    assert dest.parent == tmp_path.resolve()
    assert dest.name == "report.pdf"


def test_chunking_bitmap_resume_and_root_hash(tmp_path: Path) -> None:
    src = tmp_path / "source.bin"
    payload = (b"AegisNetChunkData" * 12000)[: CHUNK_SIZE * 3 + 1234]  # 4 chunks
    src.write_bytes(payload)

    sender = FileSender(src, sender_id="alice", target_id="server")
    assert sender.metadata.total_chunks == 4

    out_dir = tmp_path / "received"
    receiver = FileReceiver(sender.metadata, output_dir=out_dir)

    # Deliver chunks 0 and 2 first, simulating partial progress before drop.
    for idx in (0, 2):
        data, digest = sender.read_chunk(idx)
        receiver.accept_chunk(idx, data, digest)

    assert receiver.missing_chunks() == [1, 3]

    # Reload from staging to simulate session reconnect.
    reloaded = FileReceiver.load_from_staging(sender.file_id, output_dir=out_dir)
    assert reloaded is not None
    assert reloaded.resumed is True
    assert reloaded.missing_chunks() == [1, 3]

    # Corrupt chunk 1 must be rejected.
    bad_data, bad_digest = sender.read_chunk(1)
    with pytest.raises(TransferError):
        reloaded.accept_chunk(1, b"\x00" * len(bad_data), bad_digest)
    assert reloaded.missing_chunks() == [1, 3]

    # Deliver missing chunks and finalize.
    for idx, data, digest in sender.iter_chunks(reloaded.missing_chunks()):
        reloaded.accept_chunk(idx, data, digest)

    final_path = reloaded.finalize()
    assert final_path.read_bytes() == payload
    assert hashlib.sha256(final_path.read_bytes()).hexdigest() == sender.metadata.file_sha256
