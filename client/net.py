"""DuoLane client networking: X25519 handshake, TCP control/files, UDP media reassembly."""

from __future__ import annotations

import asyncio
import logging
import math
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
from collections.abc import Callable

from cryptography.exceptions import InvalidTag

from common.crypto import HandshakeSession, ReplayError, SessionCrypto
from common.protocol import (
    DEFAULT_TCP_PORT,
    DEFAULT_UDP_PORT,
    MAX_UDP_FRAGMENT_DATA,
    FileSubType,
    FrameHeader,
    ProtocolError,
    TypeFlag,
    decode_json_payload,
    decode_udp_datagram,
    encode_json_payload,
    pack_file_control_payload,
    pack_file_data_payload,
    pack_frame,
    pack_media_fragment,
    read_tcp_frame,
    unpack_file_payload,
    unpack_header,
    unpack_media_fragment,
)
from common.transfer import (
    DEFAULT_RECEIVED_DIR,
    FileReceiver,
    FileSender,
    TransferMetadata,
)

logger = logging.getLogger(__name__)


class ClientState(str, Enum):
    """Client connection lifecycle displayed in the UI stepper."""

    DISCONNECTED = "Disconnected"
    HANDSHAKING = "Handshaking"
    SECURE = "Secure"
    REGISTERED = "Registered"


@dataclass(frozen=True, slots=True)
class PacketRecord:
    """Decoded header metadata recorded for the client's real-time Packet Inspector."""

    timestamp: float
    direction: str  # "TX" or "RX"
    channel: str    # "TCP" or "UDP"
    msg_type: str
    seq_id: int
    payload_len: int
    crc32: int


@dataclass
class _FrameAssembly:
    total_frags: int
    created_at: float
    fragments: dict[int, bytes] = field(default_factory=dict)


class MediaReassembler:
    """Reassembles fragmented UDP JPEG frames by frame_id with a short drop timeout.

    If any fragment is missing when ``frame_timeout`` expires (or a newer frame
    completes), the entire incomplete frame is dropped immediately rather than
    requesting retransmission or stalling playback.
    """

    def __init__(self, frame_timeout: float = 0.15) -> None:
        self.frame_timeout = frame_timeout
        self._pending: dict[tuple[str, int], _FrameAssembly] = {}
        self.frames_completed: int = 0
        self.frames_dropped: int = 0
        self.fragments_received: int = 0

    def push_fragment(
        self,
        sender_id: str,
        frame_id: int,
        frag_index: int,
        total_frags: int,
        fragment_data: bytes,
        now: float | None = None,
    ) -> tuple[bytes, int] | None:
        cur = time.monotonic() if now is None else now
        self.fragments_received += 1
        self.purge_expired(now=cur)

        key = (sender_id, frame_id)
        entry = self._pending.get(key)
        if entry is None:
            entry = _FrameAssembly(total_frags=total_frags, created_at=cur)
            self._pending[key] = entry

        entry.fragments[frag_index] = fragment_data
        if len(entry.fragments) == entry.total_frags:
            ordered = [entry.fragments.get(i) for i in range(entry.total_frags)]
            del self._pending[key]
            if any(part is None for part in ordered):
                self.frames_dropped += 1
                return None
            # Drop any older incomplete frames for the same sender so video stays real-time.
            stale_keys = [
                k for k in self._pending if k[0] == sender_id and k[1] < frame_id
            ]
            for sk in stale_keys:
                del self._pending[sk]
                self.frames_dropped += 1
            self.frames_completed += 1
            return b"".join(ordered), frame_id  # type: ignore[arg-type]
        return None

    def purge_expired(self, now: float | None = None) -> int:
        cur = time.monotonic() if now is None else now
        expired = [
            k
            for k, v in self._pending.items()
            if (cur - v.created_at) > self.frame_timeout
        ]
        for k in expired:
            del self._pending[k]
            self.frames_dropped += 1
        return len(expired)


@dataclass
class OutgoingTransfer:
    """Tracks an outbound resumable file transfer on the client."""

    sender: FileSender
    target_id: str
    pause_event: asyncio.Event = field(default_factory=asyncio.Event)
    resume_query_event: asyncio.Event = field(default_factory=asyncio.Event)
    resume_missing: list[int] = field(default_factory=list)
    chunks_sent: int = 0
    paused: bool = False
    cancelled: bool = False
    completed: bool = False
    resumed: bool = False
    resumed_from_chunk: int = 0
    status: str = "Queued"
    task: asyncio.Task[None] | None = None

    def __post_init__(self) -> None:
        self.pause_event.set()


class _ClientUDPProtocol(asyncio.DatagramProtocol):
    """Asyncio DatagramProtocol for sending/receiving encrypted UDP MediaFrames."""

    def __init__(self, client: DuoLaneClient) -> None:
        self.client = client
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.client._handle_udp_datagram(data)

    def error_received(self, exc: Exception) -> None:
        logger.debug("Client UDP error: %s", exc)


class DuoLaneClient:
    """Asyncio hybrid TCP/UDP DuoLane client."""

    def __init__(
        self,
        received_dir: Path = DEFAULT_RECEIVED_DIR,
        frame_timeout: float = 0.15,
    ) -> None:
        self.received_dir = Path(received_dir)
        self.received_dir.mkdir(parents=True, exist_ok=True)
        self.state: ClientState = ClientState.DISCONNECTED
        self.client_id: str = ""
        self.nickname: str = "client"
        self.session_id: str = ""
        self.server_host: str = "127.0.0.1"
        self.server_tcp_port: int = DEFAULT_TCP_PORT
        self.server_udp_port: int = DEFAULT_UDP_PORT

        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._udp_transport: asyncio.DatagramTransport | None = None
        self._udp_protocol: _ClientUDPProtocol | None = None
        self.crypto: SessionCrypto | None = None

        self._read_task: asyncio.Task[None] | None = None
        self._registered_event = asyncio.Event()
        self._video_frame_counter: int = 0
        self.reassembler = MediaReassembler(frame_timeout=frame_timeout)

        self.outgoing_transfers: dict[str, OutgoingTransfer] = {}
        self.incoming_transfers: dict[str, FileReceiver] = {}
        self.packet_history: deque[PacketRecord] = deque(maxlen=150)

        # Live telemetry (read by the GUI)
        self.rtt_ms: float | None = None
        self.wire_bytes_total: int = 0
        # Seconds to wait after each file chunk. 0 = full speed. A small value makes a
        # transfer last long enough to demonstrate pause / kill / resume on loopback.
        self.chunk_delay: float = 0.0
        self.udp_rx_count: int = 0
        self.udp_highest_seq: int = 0

        # Event callbacks (used by PyQt6 UI and integration tests)
        self.on_state_changed: Callable[[ClientState], None] | None = None
        self.on_chat_received: Callable[[str, str, str, float], None] | None = None
        self.on_peers_updated: Callable[[list[dict[str, Any]]], None] | None = None
        self.on_transfer_updated: Callable[[dict[str, Any]], None] | None = None
        self.on_video_frame: Callable[[str, bytes, int], None] | None = None
        self.on_packet_inspected: Callable[[PacketRecord], None] | None = None
        self.on_log: Callable[[str], None] | None = None

    @property
    def udp_loss_pct(self) -> float:
        """Share of UDP datagrams addressed to us that never arrived (sequence gaps)."""
        if self.udp_highest_seq <= 0:
            return 0.0
        lost = max(0, self.udp_highest_seq - self.udp_rx_count)
        return 100.0 * lost / self.udp_highest_seq

    @property
    def local_udp_port(self) -> int:
        if self._udp_transport is not None:
            sockname = self._udp_transport.get_extra_info("sockname")
            if sockname:
                return int(sockname[1])
        return 0

    def _set_state(self, state: ClientState) -> None:
        self.state = state
        if self.on_state_changed is not None:
            self.on_state_changed(state)

    def _log(self, msg: str) -> None:
        logger.info("[%s] %s", self.client_id or self.nickname, msg)
        if self.on_log is not None:
            self.on_log(msg)

    def _record_wire_packet(
        self, direction: str, channel: str, header: FrameHeader
    ) -> None:
        rec = PacketRecord(
            timestamp=time.time(),
            direction=direction,
            channel=channel,
            msg_type=header.msg_type.label,
            seq_id=header.seq_id,
            payload_len=header.payload_length,
            crc32=header.crc32,
        )
        self.packet_history.append(rec)
        self.wire_bytes_total += 16 + header.payload_length
        if self.on_packet_inspected is not None:
            self.on_packet_inspected(rec)

    async def connect(
        self,
        host: str = "127.0.0.1",
        tcp_port: int = DEFAULT_TCP_PORT,
        udp_port: int = DEFAULT_UDP_PORT,
        nickname: str = "peer",
        timeout: float = 10.0,
    ) -> str:
        """Connect TCP+UDP, run X25519 handshake, and register with the server."""
        if self.state != ClientState.DISCONNECTED:
            await self.disconnect()

        self.server_host = host
        self.server_tcp_port = tcp_port
        self.server_udp_port = udp_port
        self.nickname = nickname
        self._registered_event.clear()
        # New session => sequence counters restart, so telemetry restarts too.
        self.rtt_ms = None
        self.udp_rx_count = 0
        self.udp_highest_seq = 0
        self.wire_bytes_total = 0

        self._set_state(ClientState.HANDSHAKING)
        self._log(f"Connecting to {host}:{tcp_port} (UDP {udp_port})...")

        loop = asyncio.get_running_loop()
        self._reader, self._writer = await asyncio.wait_for(
            asyncio.open_connection(host, tcp_port), timeout=timeout
        )

        # Bind UDP socket to matching local interface so peer_ip matches TCP peername.
        local_bind_ip = "127.0.0.1" if host in ("127.0.0.1", "localhost") else "0.0.0.0"
        self._udp_transport, self._udp_protocol = await loop.create_datagram_endpoint(
            lambda: _ClientUDPProtocol(self),
            local_addr=(local_bind_ip, 0),
        )

        # X25519 ECDHE Handshake (Type 0x01)
        hs = HandshakeSession(role="client")
        client_hello = hs.create_client_hello()
        hello_frame = pack_frame(TypeFlag.HANDSHAKE, 1, client_hello)
        self._record_wire_packet("TX", "TCP", unpack_header(hello_frame[:16]))
        self._writer.write(hello_frame)
        await self._writer.drain()

        header, payload = await asyncio.wait_for(
            read_tcp_frame(self._reader), timeout=timeout
        )
        self._record_wire_packet("RX", "TCP", header)
        if header.msg_type != TypeFlag.HANDSHAKE:
            raise ProtocolError("Server did not respond with Handshake (0x01)")

        self.crypto = hs.process_server_hello(payload)
        self.session_id = self.crypto.session_id
        self._set_state(ClientState.SECURE)
        self._log(f"Handshake complete; AES-256-GCM active (session={self.session_id})")

        # Start reader loop and register
        self._read_task = asyncio.create_task(self._tcp_read_loop())
        reg_payload = encode_json_payload(
            {
                "kind": "register",
                "nickname": nickname,
                "udp_port": self.local_udp_port,
            }
        )
        await self._send_encrypted_tcp(TypeFlag.MSG, reg_payload)
        await asyncio.wait_for(self._registered_event.wait(), timeout=timeout)
        return self.client_id

    async def disconnect(self) -> None:
        """Cleanly close TCP and UDP sockets."""
        for transfer in self.outgoing_transfers.values():
            if transfer.task and not transfer.task.done():
                transfer.task.cancel()
        await self._close_transports()
        self._set_state(ClientState.DISCONNECTED)
        self._log("Disconnected")

    async def kill_connection_mid_transfer(self) -> None:
        """Abruptly drop the TCP connection (for resume testing/demo) without cancelling transfers."""
        self._log("Simulating abrupt TCP drop mid-transfer!")
        for tr in self.outgoing_transfers.values():
            if not tr.completed and not tr.cancelled:
                if tr.task and not tr.task.done():
                    tr.task.cancel()
                    try:
                        await tr.task
                    except asyncio.CancelledError:
                        pass
                tr.paused = True
                tr.status = "Interrupted"
                self._emit_outgoing_transfer(tr)
        await self._close_transports()
        self._set_state(ClientState.DISCONNECTED)

    async def _close_transports(self) -> None:
        if self._read_task is not None:
            self._read_task.cancel()
            try:
                await self._read_task
            except asyncio.CancelledError:
                pass
            self._read_task = None
        if self._writer is not None:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = None
        self._reader = None
        if self._udp_transport is not None:
            self._udp_transport.close()
            self._udp_transport = None
        self.crypto = None

    async def _send_encrypted_tcp(self, msg_type: TypeFlag, plaintext: bytes) -> int:
        if self._writer is None or self.crypto is None:
            raise ConnectionError("Not connected")
        seq_id, frame = self.crypto.pack_encrypted_frame(
            msg_type=msg_type, plaintext=plaintext, is_udp=False
        )
        self._record_wire_packet("TX", "TCP", unpack_header(frame[:16]))
        self._writer.write(frame)
        await self._writer.drain()
        return seq_id

    async def send_chat(self, text: str, target: str = "all") -> None:
        """Send an encrypted direct or broadcast chat message."""
        payload = encode_json_payload(
            {"kind": "chat", "target": target, "text": text}
        )
        await self._send_encrypted_tcp(TypeFlag.MSG, payload)

    def start_file_transfer(
        self, file_path: Path, target_id: str = "server"
    ) -> OutgoingTransfer:
        """Begin a resumable chunked file transfer in a background asyncio task."""
        sender = FileSender(
            file_path=Path(file_path),
            sender_id=self.client_id,
            target_id=target_id,
        )
        transfer = OutgoingTransfer(sender=sender, target_id=target_id, status="Starting")
        self.outgoing_transfers[sender.file_id] = transfer
        self._emit_outgoing_transfer(transfer)
        transfer.task = asyncio.create_task(self._run_file_transfer(transfer))
        return transfer

    async def send_file_and_wait(
        self, file_path: Path, target_id: str = "server"
    ) -> OutgoingTransfer:
        """Start a file transfer and await its completion."""
        transfer = self.start_file_transfer(file_path, target_id=target_id)
        if transfer.task is not None:
            await transfer.task
        return transfer

    def pause_transfer(self, file_id: str) -> None:
        tr = self.outgoing_transfers.get(file_id)
        if tr and not tr.completed and not tr.cancelled:
            tr.paused = True
            tr.pause_event.clear()
            tr.status = "Paused"
            self._emit_outgoing_transfer(tr)

    async def resume_transfer(self, file_id: str) -> OutgoingTransfer | None:
        """Resume an interrupted or paused transfer using FileResumeQuery{file_id}."""
        tr = self.outgoing_transfers.get(file_id)
        if tr is None or tr.completed or tr.cancelled:
            return tr
        if self.state != ClientState.REGISTERED:
            raise ConnectionError("Reconnect before resuming transfer")

        was_interrupted = tr.status.startswith("Interrupted") or tr.status.startswith("Paused/Error")
        tr.resumed = True
        tr.paused = False
        tr.pause_event.set()
        if tr.task is None or tr.task.done() or was_interrupted:
            if tr.task and not tr.task.done():
                tr.task.cancel()
            tr.task = asyncio.create_task(
                self._run_file_transfer(tr, query_resume=True)
            )
        return tr

    async def cancel_transfer(self, file_id: str) -> None:
        tr = self.outgoing_transfers.get(file_id)
        if tr is not None:
            tr.cancelled = True
            tr.pause_event.set()
            tr.status = "Cancelled"
            self._emit_outgoing_transfer(tr)
            if self.state == ClientState.REGISTERED:
                ctrl = pack_file_control_payload(
                    FileSubType.CANCEL, {"file_id": file_id}
                )
                await self._send_encrypted_tcp(TypeFlag.FILE_CHUNK, ctrl)

    async def _run_file_transfer(
        self, transfer: OutgoingTransfer, query_resume: bool = False
    ) -> None:
        sender = transfer.sender
        meta = sender.metadata
        try:
            if query_resume:
                transfer.resume_query_event.clear()
                q = pack_file_control_payload(
                    FileSubType.RESUME_QUERY, {"file_id": meta.file_id}
                )
                await self._send_encrypted_tcp(TypeFlag.FILE_CHUNK, q)
                await asyncio.wait_for(transfer.resume_query_event.wait(), timeout=10.0)
                indices = sorted(transfer.resume_missing)
                transfer.resumed_from_chunk = indices[0] if indices else meta.total_chunks
                transfer.chunks_sent = meta.total_chunks - len(indices)
                transfer.status = f"Resuming @{transfer.resumed_from_chunk}"
                self._log(
                    f"Resuming {meta.filename} from chunk {transfer.resumed_from_chunk} "
                    f"({len(indices)}/{meta.total_chunks} remaining)"
                )
            else:
                start_payload = pack_file_control_payload(
                    FileSubType.START, meta.to_dict()
                )
                await self._send_encrypted_tcp(TypeFlag.FILE_CHUNK, start_payload)
                indices = list(range(meta.total_chunks))
                transfer.status = "Transferring"

            self._emit_outgoing_transfer(transfer)

            for idx, chunk_bytes, chunk_sha in sender.iter_chunks(indices):
                await transfer.pause_event.wait()
                if transfer.cancelled:
                    return
                if self.state != ClientState.REGISTERED:
                    transfer.status = "Interrupted"
                    self._emit_outgoing_transfer(transfer)
                    return

                data_payload = pack_file_data_payload(
                    file_id=meta.file_id,
                    chunk_index=idx,
                    chunk_sha256_raw=chunk_sha,
                    chunk_bytes=chunk_bytes,
                )
                await self._send_encrypted_tcp(TypeFlag.FILE_CHUNK, data_payload)
                transfer.chunks_sent += 1
                transfer.status = "Transferring"
                self._emit_outgoing_transfer(transfer)
                await asyncio.sleep(self.chunk_delay)  # 0 still yields so heartbeats/video never stall

            transfer.completed = True
            transfer.status = "Sent (Verifying)"
            self._emit_outgoing_transfer(transfer)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            transfer.status = f"Paused/Error ({type(exc).__name__})"
            self._emit_outgoing_transfer(transfer)
            self._log(f"Transfer {meta.filename} interrupted: {exc}")

    def send_video_frame(self, jpeg_bytes: bytes) -> None:
        """Fragment and send an encrypted JPEG frame over UDP 8889."""
        if (
            self.state != ClientState.REGISTERED
            or self._udp_transport is None
            or self.crypto is None
        ):
            return
        self._video_frame_counter = (self._video_frame_counter + 1) & 0xFFFFFFFF
        frame_id = self._video_frame_counter
        total_len = len(jpeg_bytes)
        total_frags = max(1, math.ceil(total_len / MAX_UDP_FRAGMENT_DATA))

        for frag_idx in range(total_frags):
            start = frag_idx * MAX_UDP_FRAGMENT_DATA
            frag_data = jpeg_bytes[start : start + MAX_UDP_FRAGMENT_DATA]
            plain = pack_media_fragment(
                frame_id=frame_id,
                frag_index=frag_idx,
                total_frags=total_frags,
                sender_id=self.client_id,
                fragment_data=frag_data,
            )
            _, datagram = self.crypto.pack_encrypted_frame(
                TypeFlag.MEDIA_FRAME, plain, is_udp=True
            )
            self._record_wire_packet("TX", "UDP", unpack_header(datagram[:16]))
            self._udp_transport.sendto(
                datagram, (self.server_host, self.server_udp_port)
            )

    def _handle_udp_datagram(self, data: bytes) -> None:
        if self.crypto is None:
            return
        try:
            header, payload = decode_udp_datagram(data)
        except ProtocolError:
            return
        self._record_wire_packet("RX", "UDP", header)
        if header.msg_type != TypeFlag.MEDIA_FRAME:
            return
        try:
            plaintext = self.crypto.decrypt_frame(header, payload, is_udp=True)
            frame_id, frag_idx, total_frags, sender_id, frag_data = unpack_media_fragment(
                plaintext
            )
        except (InvalidTag, ReplayError, ProtocolError):
            return

        self.udp_rx_count += 1
        self.udp_highest_seq = max(self.udp_highest_seq, header.seq_id)
        result = self.reassembler.push_fragment(
            sender_id=sender_id,
            frame_id=frame_id,
            frag_index=frag_idx,
            total_frags=total_frags,
            fragment_data=frag_data,
        )
        if result is not None and self.on_video_frame is not None:
            jpeg_bytes, completed_id = result
            self.on_video_frame(sender_id, jpeg_bytes, completed_id)

    async def _tcp_read_loop(self) -> None:
        assert self._reader is not None
        try:
            while self._reader is not None:
                try:
                    header, payload = await read_tcp_frame(self._reader)
                except asyncio.IncompleteReadError:
                    break
                except ProtocolError as exc:
                    self._log(f"Dropped malformed TCP frame: {exc}")
                    continue

                self._record_wire_packet("RX", "TCP", header)
                if self.crypto is None:
                    break
                try:
                    plaintext = self.crypto.decrypt_frame(header, payload, is_udp=False)
                except (InvalidTag, ReplayError) as exc:
                    self._log(f"Silently dropped unauthenticated/replayed frame: {type(exc).__name__}")
                    continue

                await self._dispatch_tcp(header, plaintext)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            self._log(f"TCP loop ended: {exc}")
        finally:
            if self.state != ClientState.DISCONNECTED:
                for tr in self.outgoing_transfers.values():
                    if not tr.completed and not tr.cancelled:
                        tr.paused = True
                        tr.pause_event.clear()
                        tr.status = "Interrupted"
                        self._emit_outgoing_transfer(tr)
                self._set_state(ClientState.DISCONNECTED)

    async def _dispatch_tcp(self, header: FrameHeader, plaintext: bytes) -> None:
        if header.msg_type == TypeFlag.HEARTBEAT:
            try:
                ping = decode_json_payload(plaintext)
            except ProtocolError:
                ping = {}
            ack = encode_json_payload(
                {"kind": "heartbeat_ack", "ts": time.time(), "echo": ping.get("ts")}
            )
            await self._send_encrypted_tcp(TypeFlag.ACK_NACK, ack)
            return

        if header.msg_type == TypeFlag.MSG:
            msg = decode_json_payload(plaintext)
            kind = msg.get("kind")
            if kind == "registered":
                self.client_id = str(msg["client_id"])
                self._set_state(ClientState.REGISTERED)
                self._registered_event.set()
                self._log(f"Registered as '{self.client_id}'")
                if self.on_peers_updated is not None:
                    self.on_peers_updated(list(msg.get("peers", [])))
            elif kind == "peer_list":
                if self.on_peers_updated is not None:
                    self.on_peers_updated(list(msg.get("peers", [])))
            elif kind == "chat":
                if self.on_chat_received is not None:
                    self.on_chat_received(
                        str(msg.get("from", "")),
                        str(msg.get("target", "all")),
                        str(msg.get("text", "")),
                        float(msg.get("ts", time.time())),
                    )
            return

        if header.msg_type == TypeFlag.FILE_CHUNK:
            subtype, fields = unpack_file_payload(plaintext)
            if subtype == FileSubType.START:
                meta = TransferMetadata.from_dict(fields)
                recv = FileReceiver(metadata=meta, output_dir=self.received_dir)
                self.incoming_transfers[meta.file_id] = recv
                self._emit_incoming_transfer(recv, "Receiving")
            elif subtype == FileSubType.DATA:
                fid = str(fields["file_id"])
                recv = self.incoming_transfers.get(fid)
                if recv is None:
                    return
                recv.accept_chunk(
                    int(fields["chunk_index"]),
                    bytes(fields["data"]),
                    bytes(fields["chunk_sha256_raw"]),
                )
                self._emit_incoming_transfer(recv, "Receiving")
                if recv.is_complete():
                    out_path = recv.finalize()
                    self._emit_incoming_transfer(recv, f"Verified ({out_path.name})")
                    self._log(f"Received & verified file: {out_path}")
            elif subtype == FileSubType.RESUME_RESPONSE:
                fid = str(fields["file_id"])
                tr = self.outgoing_transfers.get(fid)
                if tr is not None:
                    tr.resume_missing = list(fields.get("missing_chunks", []))
                    tr.resume_query_event.set()
            elif subtype == FileSubType.COMPLETE:
                fid = str(fields.get("file_id", ""))
                tr = self.outgoing_transfers.get(fid)
                if tr is not None:
                    tr.completed = True
                    tr.status = "Verified"
                    self._emit_outgoing_transfer(tr)
            return

        if header.msg_type == TypeFlag.ACK_NACK:
            msg = decode_json_payload(plaintext)
            if msg.get("kind") == "rtt_report" and isinstance(msg.get("rtt_ms"), (int, float)):
                self.rtt_ms = float(msg["rtt_ms"])  # server-measured heartbeat RTT
            elif msg.get("kind") == "file_nack":
                self._log(f"Received NACK for file={msg.get('file_id')} chunk={msg.get('chunk_index')}")

    def _emit_outgoing_transfer(self, tr: OutgoingTransfer) -> None:
        if self.on_transfer_updated is None:
            return
        total = tr.sender.metadata.total_chunks
        pct = int((tr.chunks_sent / total) * 100) if total else 100
        self.on_transfer_updated(
            {
                "direction": "Outbound",
                "file_id": tr.sender.file_id,
                "filename": tr.sender.metadata.filename,
                "size": tr.sender.metadata.file_size,
                "progress": min(100, pct),
                "chunks": f"{tr.chunks_sent}/{total}",
                "status": tr.status,
                "resumed_from": tr.resumed_from_chunk if tr.resumed else None,
            }
        )

    def _emit_incoming_transfer(self, recv: FileReceiver, status: str) -> None:
        if self.on_transfer_updated is None:
            return
        self.on_transfer_updated(
            {
                "direction": "Inbound",
                "file_id": recv.metadata.file_id,
                "filename": recv.metadata.filename,
                "size": recv.metadata.file_size,
                "progress": int(recv.progress_fraction * 100),
                "chunks": f"{recv.received_count}/{recv.metadata.total_chunks}",
                "status": status,
                "resumed_from": None,
            }
        )
