"""Resumable 64 KB chunked file transfer engine with SHA-256 verification.

Design rationale (TCP vs Application-Level Resumability):
    TCP already provides ordered, reliable delivery *within a single socket
    connection*, so reimplementing Go-Back-N or Selective-ACK per packet over
    TCP would duplicate the kernel's transport layer without benefit.

    Instead, AegisNet implements resumability at the *session* level:
    - Files are split into fixed 64 KB chunks; each chunk carries a SHA-256
      digest, and the sender computes a whole-file root hash (SHA-256 over the
      concatenated ordered chunk digests) plus full-file SHA-256.
    - The receiver maintains a persistent chunk bitmap (``bytearray``) and
      writes verified chunks to a staging ``.part`` file.
    - If the TCP connection drops mid-transfer, upon reconnect the sender issues
      ``FileResumeQuery{file_id}``; the receiver inspects its bitmap and replies
      with the exact list of missing/unverified chunk indices; the sender
      retransmits only those chunks in order, resuming from chunk K rather than
      restarting from chunk 0.
    - Only once all chunks are marked verified does the receiver verify the
      whole-file root hash and promote the file into ``received_files/``.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Iterator

CHUNK_SIZE: int = 64 * 1024  # 64 KB fixed chunk size
DEFAULT_RECEIVED_DIR: Path = Path("received_files")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


class TransferError(Exception):
    """Raised on file-transfer validation, hash verification, or path errors."""


def sanitize_filename(raw_name: str) -> str:
    """Strip directory components and unsafe characters from an untrusted wire filename."""
    # Handle both POSIX and Windows separators regardless of host OS.
    normalized = raw_name.replace("\\", "/")
    base = os.path.basename(normalized).strip()
    base = base.replace("\x00", "")
    base = _SAFE_NAME_RE.sub("_", base).strip(". ")
    if not base or base in {".", ".."}:
        return "unnamed_file"
    return base[:180]


def safe_output_path(base_dir: Path, raw_name: str) -> Path:
    """Resolve a sanitized destination path strictly inside ``base_dir``."""
    base_resolved = base_dir.resolve()
    base_resolved.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(raw_name)
    candidate = (base_resolved / safe_name).resolve()
    if not candidate.is_relative_to(base_resolved):
        raise TransferError(f"Path traversal blocked for filename: {raw_name!r}")
    if not candidate.exists():
        return candidate

    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while True:
        alt = (base_resolved / f"{stem}_{counter}{suffix}").resolve()
        if not alt.is_relative_to(base_resolved):
            raise TransferError("Path traversal blocked during collision rename")
        if not alt.exists():
            return alt
        counter += 1


@dataclass(frozen=True, slots=True)
class TransferMetadata:
    """Metadata exchanged in FileTransferStart."""

    file_id: str
    filename: str
    file_size: int
    chunk_size: int
    total_chunks: int
    root_hash: str
    file_sha256: str
    sender_id: str = ""
    target_id: str = "server"

    def to_dict(self) -> dict[str, object]:
        return {
            "file_id": self.file_id,
            "filename": self.filename,
            "file_size": self.file_size,
            "chunk_size": self.chunk_size,
            "total_chunks": self.total_chunks,
            "root_hash": self.root_hash,
            "file_sha256": self.file_sha256,
            "sender_id": self.sender_id,
            "target_id": self.target_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> TransferMetadata:
        try:
            file_id = str(data["file_id"])
            uuid.UUID(file_id)
            filename = sanitize_filename(str(data["filename"]))
            file_size = int(data["file_size"])
            chunk_size = int(data.get("chunk_size", CHUNK_SIZE))
            total_chunks = int(data["total_chunks"])
            root_hash = str(data["root_hash"])
            file_sha256 = str(data["file_sha256"])
            sender_id = str(data.get("sender_id", ""))
            target_id = str(data.get("target_id", "server"))
        except Exception as exc:
            raise TransferError(f"Invalid TransferMetadata: {exc}") from exc

        if file_size < 0 or chunk_size <= 0 or total_chunks < 0:
            raise TransferError("Negative or zero dimensions in TransferMetadata")
        expected_chunks = max(1, math.ceil(file_size / chunk_size)) if file_size > 0 else 1
        if total_chunks != expected_chunks:
            raise TransferError(
                f"total_chunks={total_chunks} does not match file_size={file_size}"
            )
        if len(root_hash) != 64 or len(file_sha256) != 64:
            raise TransferError("Invalid SHA-256 hex digest length")
        return cls(
            file_id=file_id,
            filename=filename,
            file_size=file_size,
            chunk_size=chunk_size,
            total_chunks=total_chunks,
            root_hash=root_hash,
            file_sha256=file_sha256,
            sender_id=sender_id,
            target_id=target_id,
        )


def compute_file_hashes(
    file_path: Path, chunk_size: int = CHUNK_SIZE
) -> tuple[int, int, str, str, list[bytes]]:
    """Compute file size, total chunks, Merkle-like root hash, file SHA-256, and chunk hashes."""
    file_size = file_path.stat().st_size
    full_hasher = hashlib.sha256()
    root_hasher = hashlib.sha256()
    chunk_digests: list[bytes] = []

    with open(file_path, "rb") as fh:
        if file_size == 0:
            empty_digest = hashlib.sha256(b"").digest()
            chunk_digests.append(empty_digest)
            root_hasher.update(empty_digest)
        else:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                full_hasher.update(chunk)
                digest = hashlib.sha256(chunk).digest()
                chunk_digests.append(digest)
                root_hasher.update(digest)

    total_chunks = len(chunk_digests)
    return (
        file_size,
        total_chunks,
        root_hasher.hexdigest(),
        full_hasher.hexdigest(),
        chunk_digests,
    )


class FileSender:
    """Reads fixed 64 KB chunks from disk and supports resuming from missing chunk lists."""

    def __init__(
        self,
        file_path: Path,
        sender_id: str = "",
        target_id: str = "server",
        file_id: str | None = None,
        chunk_size: int = CHUNK_SIZE,
    ) -> None:
        self.file_path = Path(file_path)
        if not self.file_path.is_file():
            raise FileNotFoundError(f"Cannot send missing file: {self.file_path}")
        self.chunk_size = chunk_size
        self.file_id = file_id or str(uuid.uuid4())
        file_size, total_chunks, root_hash, file_sha256, chunk_digests = compute_file_hashes(
            self.file_path, chunk_size=chunk_size
        )
        self.chunk_digests = chunk_digests
        self.metadata = TransferMetadata(
            file_id=self.file_id,
            filename=sanitize_filename(self.file_path.name),
            file_size=file_size,
            chunk_size=chunk_size,
            total_chunks=total_chunks,
            root_hash=root_hash,
            file_sha256=file_sha256,
            sender_id=sender_id,
            target_id=target_id,
        )

    def read_chunk(self, chunk_index: int) -> tuple[bytes, bytes]:
        """Read ``(chunk_bytes, chunk_sha256_raw)`` for a single chunk index."""
        if not (0 <= chunk_index < self.metadata.total_chunks):
            raise IndexError(f"Chunk index out of range: {chunk_index}")
        with open(self.file_path, "rb") as fh:
            fh.seek(chunk_index * self.chunk_size)
            data = fh.read(self.chunk_size)
        return data, self.chunk_digests[chunk_index]

    def iter_chunks(
        self, indices: list[int] | None = None
    ) -> Iterator[tuple[int, bytes, bytes]]:
        """Yield ``(chunk_index, chunk_bytes, chunk_sha256_raw)`` for requested indices."""
        target_indices = (
            range(self.metadata.total_chunks) if indices is None else sorted(indices)
        )
        with open(self.file_path, "rb") as fh:
            for idx in target_indices:
                if not (0 <= idx < self.metadata.total_chunks):
                    continue
                fh.seek(idx * self.chunk_size)
                data = fh.read(self.chunk_size)
                yield idx, data, self.chunk_digests[idx]


@dataclass
class FileReceiver:
    """Receives, SHA-256 verifies, and persists chunked files with bitmap resumability."""

    metadata: TransferMetadata
    output_dir: Path = DEFAULT_RECEIVED_DIR
    staging_dir: Path | None = None
    bitmap: bytearray = field(init=False)
    resumed: bool = False
    completed_path: Path | None = None

    def __post_init__(self) -> None:
        self.output_dir = Path(self.output_dir)
        self.staging_dir = Path(self.staging_dir) if self.staging_dir else (self.output_dir / ".staging")
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self._part_path = self.staging_dir / f"{self.metadata.file_id}.part"
        self._meta_path = self.staging_dir / f"{self.metadata.file_id}.meta.json"

        if self._meta_path.exists() and self._part_path.exists():
            self._load_existing_state()
        else:
            self.bitmap = bytearray(self.metadata.total_chunks)
            with open(self._part_path, "wb") as fh:
                if self.metadata.file_size > 0:
                    fh.truncate(self.metadata.file_size)
            self._persist_state()

    def _load_existing_state(self) -> None:
        raw = json.loads(self._meta_path.read_text(encoding="utf-8"))
        if raw.get("root_hash") != self.metadata.root_hash:
            raise TransferError("Existing staging state root_hash mismatch")
        saved_bitmap = bytearray(raw["bitmap"])
        if len(saved_bitmap) != self.metadata.total_chunks:
            raise TransferError("Existing staging bitmap length mismatch")
        self.bitmap = saved_bitmap
        self.resumed = any(b == 1 for b in self.bitmap)

    def _persist_state(self) -> None:
        payload = {
            "metadata": self.metadata.to_dict(),
            "root_hash": self.metadata.root_hash,
            "bitmap": list(self.bitmap),
        }
        self._meta_path.write_text(json.dumps(payload), encoding="utf-8")

    @classmethod
    def load_from_staging(
        cls, file_id: str, output_dir: Path = DEFAULT_RECEIVED_DIR, staging_dir: Path | None = None
    ) -> FileReceiver | None:
        """Reload an in-progress transfer by ``file_id`` after reconnect or restart."""
        uuid.UUID(file_id)  # Validate UUID syntax before touching filesystem
        out = Path(output_dir)
        stg = Path(staging_dir) if staging_dir else (out / ".staging")
        meta_path = stg / f"{file_id}.meta.json"
        if not meta_path.exists():
            return None
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
        metadata = TransferMetadata.from_dict(raw["metadata"])
        receiver = cls(metadata=metadata, output_dir=out, staging_dir=stg)
        receiver.resumed = True
        return receiver

    @property
    def received_count(self) -> int:
        return sum(self.bitmap)

    @property
    def progress_fraction(self) -> float:
        if self.metadata.total_chunks == 0:
            return 1.0
        return self.received_count / self.metadata.total_chunks

    def is_complete(self) -> bool:
        return all(b == 1 for b in self.bitmap)

    def missing_chunks(self) -> list[int]:
        """Return ordered list of chunk indices not yet SHA-256 verified."""
        return [idx for idx, present in enumerate(self.bitmap) if present == 0]

    def expected_chunk_size(self, chunk_index: int) -> int:
        if chunk_index < 0 or chunk_index >= self.metadata.total_chunks:
            raise TransferError(f"Chunk index out of range: {chunk_index}")
        if self.metadata.file_size == 0:
            return 0
        if chunk_index < self.metadata.total_chunks - 1:
            return self.metadata.chunk_size
        remainder = self.metadata.file_size % self.metadata.chunk_size
        return remainder if remainder != 0 else self.metadata.chunk_size

    def accept_chunk(
        self,
        chunk_index: int,
        chunk_bytes: bytes,
        expected_sha256_raw: bytes,
    ) -> bool:
        """Verify chunk length and SHA-256, write at offset, and mark bitmap."""
        expected_len = self.expected_chunk_size(chunk_index)
        if len(chunk_bytes) != expected_len:
            raise TransferError(
                f"Chunk {chunk_index} size {len(chunk_bytes)} != expected {expected_len}"
            )
        actual_digest = hashlib.sha256(chunk_bytes).digest()
        if actual_digest != expected_sha256_raw:
            raise TransferError(f"Chunk {chunk_index} SHA-256 mismatch")

        offset = chunk_index * self.metadata.chunk_size
        with open(self._part_path, "r+b") as fh:
            fh.seek(offset)
            fh.write(chunk_bytes)
            fh.flush()

        self.bitmap[chunk_index] = 1
        self._persist_state()
        return True

    def read_verified_chunk(self, chunk_index: int) -> tuple[bytes, bytes]:
        """Read a verified chunk + its SHA-256 digest from staging (for server relay)."""
        if not (0 <= chunk_index < self.metadata.total_chunks) or self.bitmap[chunk_index] == 0:
            raise TransferError(f"Chunk {chunk_index} not yet verified in staging")
        offset = chunk_index * self.metadata.chunk_size
        expected_len = self.expected_chunk_size(chunk_index)
        with open(self._part_path, "rb") as fh:
            fh.seek(offset)
            data = fh.read(expected_len)
        return data, hashlib.sha256(data).digest()

    def finalize(self) -> Path:
        """Verify whole-file root hash + full SHA-256 and move into ``received_files/``."""
        if not self.is_complete():
            raise TransferError(
                f"Cannot finalize with missing chunks: {self.missing_chunks()[:10]}"
            )

        root_hasher = hashlib.sha256()
        full_hasher = hashlib.sha256()
        with open(self._part_path, "rb") as fh:
            for idx in range(self.metadata.total_chunks):
                expected_len = self.expected_chunk_size(idx)
                chunk = fh.read(expected_len)
                if len(chunk) != expected_len:
                    raise TransferError(f"Truncated staging file at chunk {idx}")
                full_hasher.update(chunk)
                root_hasher.update(hashlib.sha256(chunk).digest())

        actual_root = root_hasher.hexdigest()
        actual_full = full_hasher.hexdigest()
        if actual_root != self.metadata.root_hash or actual_full != self.metadata.file_sha256:
            raise TransferError(
                f"Whole-file root hash verification failed "
                f"(root={actual_root[:12]} vs {self.metadata.root_hash[:12]})"
            )

        dest_path = safe_output_path(self.output_dir, self.metadata.filename)
        shutil.move(str(self._part_path), str(dest_path))
        if self._meta_path.exists():
            self._meta_path.unlink()
        self.completed_path = dest_path
        return dest_path

    def cleanup(self) -> None:
        """Delete temporary staging artifacts on cancel."""
        for p in (self._part_path, self._meta_path):
            if p.exists():
                p.unlink()


__all__ = [
    "CHUNK_SIZE",
    "DEFAULT_RECEIVED_DIR",
    "FileReceiver",
    "FileSender",
    "TransferError",
    "TransferMetadata",
    "compute_file_hashes",
    "safe_output_path",
    "sanitize_filename",
]
