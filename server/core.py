"""DuoLane server core: session registry, rate limiting, and transfer state."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
from collections.abc import Callable

from common.crypto import SessionCrypto
from common.protocol import TypeFlag
from common.transfer import DEFAULT_RECEIVED_DIR, FileReceiver


class SessionState(str, Enum):
    """Lifecycle states of a connected client session."""

    HANDSHAKING = "Handshaking"
    SECURE = "Secure"
    REGISTERED = "Registered"
    IDLE = "Idle"
    DISCONNECTED = "Disconnected"


@dataclass
class ClientSession:
    """In-memory connection table row for one active client."""

    client_id: str
    peer_ip: str
    peer_port: int
    writer: asyncio.StreamWriter
    state: SessionState = SessionState.HANDSHAKING
    display_name: str = ""
    udp_addr: tuple[str, int] | None = None
    crypto: SessionCrypto | None = None
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    last_heartbeat_ack: float = field(default_factory=time.time)
    rtt_ms: float | None = None  # latest heartbeat round-trip time
    udp_rx_count: int = 0       # authenticated UDP datagrams received from this client
    udp_highest_seq: int = 0    # highest UDP sequence ID seen from this client
    missed_heartbeats: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    malformed_strikes: int = 0

    @property
    def udp_loss_pct(self) -> float:
        """UDP datagrams missing between sequence 1 and the highest one seen."""
        if self.udp_highest_seq <= 0:
            return 0.0
        lost = max(0, self.udp_highest_seq - self.udp_rx_count)
        return 100.0 * lost / self.udp_highest_seq

    @property
    def tcp_endpoint(self) -> str:
        return f"{self.peer_ip}:{self.peer_port}"

    @property
    def udp_endpoint(self) -> str:
        if self.udp_addr is None:
            return "-"
        return f"{self.udp_addr[0]}:{self.udp_addr[1]}"

    def touch(self) -> None:
        self.last_seen = time.time()
        self.missed_heartbeats = 0
        if self.state == SessionState.IDLE:
            self.state = SessionState.REGISTERED


@dataclass
class TransferRecord:
    """Dashboard-observable state for an active or resumed file transfer."""

    file_id: str
    filename: str
    sender_id: str
    target_id: str
    total_chunks: int
    file_size: int
    receiver: FileReceiver
    resumed: bool = False
    resumed_from_chunk: int = 0
    status: str = "Transferring"
    updated_at: float = field(default_factory=time.time)

    @property
    def chunks_done(self) -> int:
        return self.receiver.received_count

    @property
    def progress_pct(self) -> float:
        return self.receiver.progress_fraction * 100.0


class ConnectionRateLimiter:
    """Sliding-window per-IP connection rate limiter to blunt connection floods."""

    def __init__(
        self,
        max_attempts: int = 20,
        window_seconds: float = 10.0,
        max_concurrent: int = 100,
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_concurrent = max_concurrent
        self._attempts: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, ip: str, current_connections: int) -> bool:
        if current_connections >= self.max_concurrent:
            return False
        now = time.monotonic()
        bucket = self._attempts[ip]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_attempts:
            return False
        bucket.append(now)
        return True


class ConnectionRegistry:
    """Central server registry mapping client IDs, UDP endpoints, and file transfers."""

    def __init__(self, received_dir: Path = DEFAULT_RECEIVED_DIR) -> None:
        self.received_dir = Path(received_dir)
        self.received_dir.mkdir(parents=True, exist_ok=True)
        self.clients: dict[str, ClientSession] = {}
        self.udp_index: dict[tuple[str, int], str] = {}
        self.transfers: dict[str, TransferRecord] = {}
        self.rate_limiter = ConnectionRateLimiter()
        self._id_counter: int = 0

        # Rolling byte totals for throughput calculation
        self.total_tcp_bytes: int = 0
        self.total_udp_bytes: int = 0

        # Optional observer callbacks (used by PyQt6 dashboard or test harnesses)
        self.on_clients_changed: Callable[[], None] | None = None
        self.on_transfer_changed: Callable[[TransferRecord], None] | None = None
        self.on_log_frame: Callable[[str, str, int, str, bool], None] | None = None
        self.on_throughput_sample: Callable[[float, float], None] | None = None

    def allocate_temp_id(self) -> str:
        self._id_counter += 1
        return f"pending-{self._id_counter}"

    def allocate_client_id(self, requested: str = "") -> str:
        clean = "".join(
            ch for ch in requested.strip() if ch.isalnum() or ch in ("-", "_")
        )[:14]
        if not clean:
            self._id_counter += 1
            clean = f"client-{self._id_counter}"
        candidate = clean
        suffix = 2
        while candidate in self.clients:
            candidate = f"{clean[:11]}-{suffix}"
            suffix += 1
        return candidate

    def add_pending(self, session: ClientSession) -> None:
        self.clients[session.client_id] = session
        self._notify_clients()

    def promote_client(
        self, old_id: str, new_id: str, display_name: str, udp_port: int | None
    ) -> ClientSession:
        session = self.clients.pop(old_id)
        if session.udp_addr in self.udp_index:
            self.udp_index.pop(session.udp_addr, None)
        session.client_id = new_id
        session.display_name = display_name or new_id
        session.state = SessionState.REGISTERED
        if udp_port and udp_port > 0:
            session.udp_addr = (session.peer_ip, int(udp_port))
            self.udp_index[session.udp_addr] = new_id
        self.clients[new_id] = session
        self._notify_clients()
        return session

    def remove_client(self, client_id: str) -> ClientSession | None:
        session = self.clients.pop(client_id, None)
        if session is not None:
            session.state = SessionState.DISCONNECTED
            if session.udp_addr is not None:
                self.udp_index.pop(session.udp_addr, None)
            self._notify_clients()
        return session

    def get_by_udp_addr(self, addr: tuple[str, int]) -> ClientSession | None:
        cid = self.udp_index.get(addr)
        if cid is None:
            return None
        return self.clients.get(cid)

    def registered_clients(self) -> list[ClientSession]:
        return [
            s
            for s in self.clients.values()
            if s.state in (SessionState.REGISTERED, SessionState.IDLE)
        ]

    def peer_snapshot(self) -> list[dict[str, Any]]:
        return [
            {
                "client_id": s.client_id,
                "display_name": s.display_name or s.client_id,
                "state": s.state.value,
            }
            for s in self.registered_clients()
        ]

    def record_tcp_bytes(self, session: ClientSession, sent: int = 0, recv: int = 0) -> None:
        session.bytes_sent += sent
        session.bytes_recv += recv
        self.total_tcp_bytes += sent + recv

    def record_udp_bytes(self, session: ClientSession, sent: int = 0, recv: int = 0) -> None:
        session.bytes_sent += sent
        session.bytes_recv += recv
        self.total_udp_bytes += sent + recv

    def emit_log(
        self,
        client_id: str,
        msg_type: TypeFlag | str,
        seq_id: int,
        message: str,
        is_error: bool = False,
    ) -> None:
        if self.on_log_frame is not None:
            type_label = msg_type.label if isinstance(msg_type, TypeFlag) else str(msg_type)
            self.on_log_frame(client_id, type_label, seq_id, message, is_error)

    def notify_transfer(self, record: TransferRecord) -> None:
        record.updated_at = time.time()
        if self.on_transfer_changed is not None:
            self.on_transfer_changed(record)

    def _notify_clients(self) -> None:
        if self.on_clients_changed is not None:
            self.on_clients_changed()
