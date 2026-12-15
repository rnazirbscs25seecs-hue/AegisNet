"""DuoLane asyncio hybrid TCP (port 8888) and UDP (port 8889) server engine."""

from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag

from common.crypto import CryptoError, HandshakeSession, ReplayError
from common.protocol import (
    DEFAULT_TCP_PORT,
    DEFAULT_UDP_PORT,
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
    unpack_media_fragment,
)
from common.transfer import (
    DEFAULT_RECEIVED_DIR,
    FileReceiver,
    TransferError,
    TransferMetadata,
)
from server.core import (
    ClientSession,
    ConnectionRegistry,
    SessionState,
    TransferRecord,
)

logger = logging.getLogger(__name__)

HEARTBEAT_INTERVAL_SEC: float = 5.0
MAX_MISSED_HEARTBEATS: int = 3
HANDSHAKE_TIMEOUT_SEC: float = 10.0
MAX_MALFORMED_STRIKES: int = 15


class _ServerUDPProtocol(asyncio.DatagramProtocol):
    """Asyncio DatagramProtocol listening on UDP 8889 for encrypted MediaFrames."""

    def __init__(self, server: DuoLaneServer) -> None:
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.server._handle_udp_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        logger.debug("UDP socket error: %s", exc)


class DuoLaneServer:
    """Asyncio hybrid TCP/UDP DuoLane server."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        tcp_port: int = DEFAULT_TCP_PORT,
        udp_port: int = DEFAULT_UDP_PORT,
        received_dir: Path = DEFAULT_RECEIVED_DIR,
        heartbeat_interval: float = HEARTBEAT_INTERVAL_SEC,
        max_missed_heartbeats: int = MAX_MISSED_HEARTBEATS,
    ) -> None:
        self.host = host
        self.tcp_port = tcp_port
        self.udp_port = udp_port
        self.heartbeat_interval = heartbeat_interval
        self.max_missed_heartbeats = max_missed_heartbeats

        self.registry = ConnectionRegistry(received_dir=received_dir)
        self._tcp_server: asyncio.AbstractServer | None = None
        self._udp_transport: asyncio.DatagramTransport | None = None
        self._udp_protocol: _ServerUDPProtocol | None = None
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._throughput_task: asyncio.Task[None] | None = None
        self._client_tasks: set[asyncio.Task[None]] = set()
        self._running = False

    @property
    def bound_tcp_port(self) -> int:
        if self._tcp_server and self._tcp_server.sockets:
            return int(self._tcp_server.sockets[0].getsockname()[1])
        return self.tcp_port

    @property
    def bound_udp_port(self) -> int:
        if self._udp_transport is not None:
            sockname = self._udp_transport.get_extra_info("sockname")
            if sockname:
                return int(sockname[1])
        return self.udp_port

    async def start(self) -> None:
        """Start TCP listener, UDP datagram endpoint, heartbeat, and throughput loops."""
        if self._running:
            return
        loop = asyncio.get_running_loop()

        self._tcp_server = await asyncio.start_server(
            self._accept_tcp_client, self.host, self.tcp_port
        )
        self._udp_transport, self._udp_protocol = await loop.create_datagram_endpoint(
            lambda: _ServerUDPProtocol(self),
            local_addr=(self.host, self.udp_port),
        )
        self._running = True
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())
        self._throughput_task = asyncio.create_task(self._throughput_loop())
        logger.info(
            "DuoLaneServer started on TCP %s:%d and UDP %s:%d",
            self.host,
            self.bound_tcp_port,
            self.host,
            self.bound_udp_port,
        )
        self.registry.emit_log(
            "server",
            "System",
            0,
            f"Listening on TCP {self.host}:{self.bound_tcp_port} / UDP {self.host}:{self.bound_udp_port}",
        )

    async def stop(self) -> None:
        """Gracefully shut down listeners, background tasks, and all client sessions."""
        self._running = False
        for task in (self._heartbeat_task, self._throughput_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        self._heartbeat_task = None
        self._throughput_task = None

        for cid in list(self.registry.clients.keys()):
            await self.kick_client(cid, reason="Server shutting down")

        for task in list(self._client_tasks):
            task.cancel()
        if self._client_tasks:
            await asyncio.gather(*self._client_tasks, return_exceptions=True)
        self._client_tasks.clear()

        if self._tcp_server is not None:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._tcp_server = None
        if self._udp_transport is not None:
            self._udp_transport.close()
            self._udp_transport = None
        logger.info("DuoLaneServer stopped")

    async def kick_client(self, client_id: str, reason: str = "Kicked by operator") -> bool:
        """Forcibly disconnect a client and remove it from the connection table."""
        session = self.registry.remove_client(client_id)
        if session is None:
            return False
        self.registry.emit_log(client_id, "System", 0, f"Disconnected: {reason}", is_error=True)
        try:
            session.writer.close()
            await session.writer.wait_closed()
        except Exception:
            pass
        await self._broadcast_peer_list()
        return True

    def _accept_tcp_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.create_task(self._handle_tcp_client(reader, writer))
        self._client_tasks.add(task)
        task.add_done_callback(self._client_tasks.discard)

    async def _handle_tcp_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        peer_ip, peer_port = str(peer[0]), int(peer[1])

        if not self.registry.rate_limiter.allow(peer_ip, len(self.registry.clients)):
            logger.warning("Rate-limited connection from %s:%d", peer_ip, peer_port)
            self.registry.emit_log(
                f"{peer_ip}:{peer_port}", "System", 0, "Rate limit exceeded; dropped", is_error=True
            )
            writer.close()
            return

        temp_id = self.registry.allocate_temp_id()
        session = ClientSession(
            client_id=temp_id,
            peer_ip=peer_ip,
            peer_port=peer_port,
            writer=writer,
            state=SessionState.HANDSHAKING,
        )
        self.registry.add_pending(session)
        self.registry.emit_log(
            session.client_id,
            TypeFlag.HANDSHAKE,
            0,
            f"TCP connection from {peer_ip}:{peer_port}; awaiting ClientHello",
        )

        try:
            # Step 1: Mandatory cleartext X25519 ECDHE handshake before any encrypted traffic.
            header, payload = await asyncio.wait_for(
                read_tcp_frame(reader), timeout=HANDSHAKE_TIMEOUT_SEC
            )
            self.registry.record_tcp_bytes(session, recv=16 + len(payload))
            if header.msg_type != TypeFlag.HANDSHAKE:
                raise ProtocolError("First frame must be Handshake (0x01)")

            hs = HandshakeSession(role="server")
            server_hello_bytes, session_crypto = hs.process_client_hello_and_build_server_hello(
                payload
            )
            session.crypto = session_crypto
            session.state = SessionState.SECURE
            session.touch()

            hello_frame = pack_frame(TypeFlag.HANDSHAKE, 1, server_hello_bytes)
            writer.write(hello_frame)
            await writer.drain()
            self.registry.record_tcp_bytes(session, sent=len(hello_frame))
            self.registry.emit_log(
                session.client_id,
                TypeFlag.HANDSHAKE,
                header.seq_id,
                f"X25519+HKDF-SHA256 complete (session={session_crypto.session_id})",
            )
            self.registry._notify_clients()

            # Step 2: Encrypted TCP frame loop.
            while self._running:
                try:
                    header, payload = await read_tcp_frame(reader)
                except asyncio.IncompleteReadError:
                    break
                except ProtocolError as exc:
                    session.malformed_strikes += 1
                    logger.warning(
                        "Malformed TCP frame from %s (%s)", session.client_id, exc
                    )
                    self.registry.emit_log(
                        session.client_id, "Error", 0, f"Malformed frame dropped: {exc}", is_error=True
                    )
                    if session.malformed_strikes >= MAX_MALFORMED_STRIKES:
                        break
                    continue

                self.registry.record_tcp_bytes(session, recv=16 + len(payload))

                if header.msg_type == TypeFlag.HANDSHAKE:
                    # Handshake only allowed once per connection.
                    continue

                try:
                    plaintext = session.crypto.decrypt_frame(header, payload, is_udp=False)
                except (InvalidTag, ReplayError) as exc:
                    # Fail closed and silent: never tell peer why decrypt/replay failed.
                    session.malformed_strikes += 1
                    logger.warning(
                        "Silent drop on TCP auth/replay failure from %s (seq=%d): %s",
                        session.client_id,
                        header.seq_id,
                        type(exc).__name__,
                    )
                    self.registry.emit_log(
                        session.client_id,
                        header.msg_type,
                        header.seq_id,
                        f"Dropped frame ({type(exc).__name__})",
                        is_error=True,
                    )
                    if session.malformed_strikes >= MAX_MALFORMED_STRIKES:
                        break
                    continue

                session.touch()
                await self._dispatch_tcp_frame(session, header, plaintext)

        except (TimeoutError, ProtocolError, CryptoError, ConnectionError) as exc:
            logger.info("Client %s closed during setup/loop: %s", session.client_id, exc)
            self.registry.emit_log(
                session.client_id, "System", 0, f"Connection ended: {exc}", is_error=True
            )
        finally:
            removed = self.registry.remove_client(session.client_id)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            if removed is not None and removed.state != SessionState.HANDSHAKING:
                await self._broadcast_peer_list()

    async def _send_encrypted_tcp(
        self, session: ClientSession, msg_type: TypeFlag, plaintext: bytes
    ) -> None:
        if session.crypto is None or session.state == SessionState.DISCONNECTED:
            return
        try:
            _, frame = session.crypto.pack_encrypted_frame(
                msg_type=msg_type, plaintext=plaintext, is_udp=False
            )
            session.writer.write(frame)
            await session.writer.drain()
            self.registry.record_tcp_bytes(session, sent=len(frame))
        except Exception as exc:
            logger.debug("Failed sending TCP frame to %s: %s", session.client_id, exc)

    async def _dispatch_tcp_frame(
        self, session: ClientSession, header: FrameHeader, plaintext: bytes
    ) -> None:
        if header.msg_type == TypeFlag.MSG:
            await self._handle_msg(session, header.seq_id, plaintext)
        elif header.msg_type == TypeFlag.FILE_CHUNK:
            await self._handle_file_chunk(session, header.seq_id, plaintext)
        elif header.msg_type == TypeFlag.HEARTBEAT:
            self.registry.emit_log(
                session.client_id, TypeFlag.HEARTBEAT, header.seq_id, "Heartbeat ping received"
            )
            ack = encode_json_payload({"kind": "heartbeat_ack", "ts": time.time()})
            await self._send_encrypted_tcp(session, TypeFlag.ACK_NACK, ack)
        elif header.msg_type == TypeFlag.ACK_NACK:
            session.last_heartbeat_ack = time.time()
            try:
                ack_msg = decode_json_payload(plaintext)
            except ProtocolError:
                ack_msg = {}
            echo = ack_msg.get("echo")
            if ack_msg.get("kind") == "heartbeat_ack" and isinstance(echo, (int, float)):
                rtt = (time.time() - float(echo)) * 1000.0
                if 0.0 <= rtt < 60_000.0:
                    session.rtt_ms = rtt
                    report = encode_json_payload({"kind": "rtt_report", "rtt_ms": rtt})
                    await self._send_encrypted_tcp(session, TypeFlag.ACK_NACK, report)
            self.registry.emit_log(
                session.client_id, TypeFlag.ACK_NACK, header.seq_id, "Heartbeat/control ACK"
            )

    async def _handle_msg(
        self, session: ClientSession, seq_id: int, plaintext: bytes
    ) -> None:
        msg = decode_json_payload(plaintext)
        kind = msg.get("kind")

        if kind == "register":
            requested_name = str(msg.get("nickname", "") or msg.get("client_id", ""))
            udp_port = int(msg.get("udp_port", 0) or 0)
            new_id = self.registry.allocate_client_id(requested_name)
            old_id = session.client_id
            self.registry.promote_client(old_id, new_id, requested_name or new_id, udp_port)
            self.registry.emit_log(
                new_id,
                TypeFlag.MSG,
                seq_id,
                f"Registered (udp={session.udp_endpoint})",
            )
            reply = encode_json_payload(
                {
                    "kind": "registered",
                    "client_id": new_id,
                    "session_id": session.crypto.session_id if session.crypto else "",
                    "peers": self.registry.peer_snapshot(),
                }
            )
            await self._send_encrypted_tcp(session, TypeFlag.MSG, reply)
            await self._broadcast_peer_list(exclude_id=new_id)
            return

        if session.state != SessionState.REGISTERED:
            return

        if kind == "chat":
            target = str(msg.get("target", "all"))
            text = str(msg.get("text", ""))
            outbound = encode_json_payload(
                {
                    "kind": "chat",
                    "from": session.client_id,
                    "target": target,
                    "text": text,
                    "ts": time.time(),
                }
            )
            self.registry.emit_log(
                session.client_id,
                TypeFlag.MSG,
                seq_id,
                f"Chat -> {target} ({len(text)} chars)",
            )
            if target == "all":
                for peer in self.registry.registered_clients():
                    await self._send_encrypted_tcp(peer, TypeFlag.MSG, outbound)
            else:
                dest = self.registry.clients.get(target)
                if dest is not None:
                    await self._send_encrypted_tcp(dest, TypeFlag.MSG, outbound)
                    if dest.client_id != session.client_id:
                        await self._send_encrypted_tcp(session, TypeFlag.MSG, outbound)

        elif kind == "update_udp_port":
            udp_port = int(msg.get("udp_port", 0) or 0)
            if udp_port > 0:
                if session.udp_addr:
                    self.registry.udp_index.pop(session.udp_addr, None)
                session.udp_addr = (session.peer_ip, udp_port)
                self.registry.udp_index[session.udp_addr] = session.client_id
                self.registry._notify_clients()

    async def _broadcast_peer_list(self, exclude_id: str | None = None) -> None:
        payload = encode_json_payload(
            {"kind": "peer_list", "peers": self.registry.peer_snapshot()}
        )
        for peer in self.registry.registered_clients():
            if peer.client_id != exclude_id:
                await self._send_encrypted_tcp(peer, TypeFlag.MSG, payload)

    async def _handle_file_chunk(
        self, session: ClientSession, seq_id: int, plaintext: bytes
    ) -> None:
        if session.state != SessionState.REGISTERED:
            return
        subtype, fields = unpack_file_payload(plaintext)

        if subtype == FileSubType.START:
            fields["sender_id"] = session.client_id
            meta = TransferMetadata.from_dict(fields)
            receiver = FileReceiver(metadata=meta, output_dir=self.registry.received_dir)
            record = TransferRecord(
                file_id=meta.file_id,
                filename=meta.filename,
                sender_id=session.client_id,
                target_id=meta.target_id,
                total_chunks=meta.total_chunks,
                file_size=meta.file_size,
                receiver=receiver,
                resumed=receiver.resumed,
                resumed_from_chunk=(
                    receiver.missing_chunks()[0]
                    if receiver.resumed and receiver.missing_chunks()
                    else 0
                ),
            )
            self.registry.transfers[meta.file_id] = record
            self.registry.notify_transfer(record)
            self.registry.emit_log(
                session.client_id,
                TypeFlag.FILE_CHUNK,
                seq_id,
                f"FileStart {meta.filename} ({meta.total_chunks} chunks -> {meta.target_id})",
            )

            # Forward START to target client if peer-to-peer relay.
            if meta.target_id not in ("server", ""):
                target_peer = self.registry.clients.get(meta.target_id)
                if target_peer is not None:
                    fwd = pack_file_control_payload(FileSubType.START, meta.to_dict())
                    await self._send_encrypted_tcp(target_peer, TypeFlag.FILE_CHUNK, fwd)

            ack = encode_json_payload(
                {
                    "kind": "file_start_ack",
                    "file_id": meta.file_id,
                    "missing_chunks": receiver.missing_chunks(),
                }
            )
            await self._send_encrypted_tcp(session, TypeFlag.ACK_NACK, ack)

        elif subtype == FileSubType.DATA:
            file_id = str(fields["file_id"])
            chunk_index = int(fields["chunk_index"])
            chunk_sha = bytes(fields["chunk_sha256_raw"])
            chunk_data = bytes(fields["data"])

            record = self.registry.transfers.get(file_id)
            if record is None:
                receiver = FileReceiver.load_from_staging(
                    file_id, output_dir=self.registry.received_dir
                )
                if receiver is None:
                    return
                record = TransferRecord(
                    file_id=file_id,
                    filename=receiver.metadata.filename,
                    sender_id=session.client_id,
                    target_id=receiver.metadata.target_id,
                    total_chunks=receiver.metadata.total_chunks,
                    file_size=receiver.metadata.file_size,
                    receiver=receiver,
                    resumed=True,
                )
                self.registry.transfers[file_id] = record

            try:
                record.receiver.accept_chunk(chunk_index, chunk_data, chunk_sha)
            except TransferError as exc:
                self.registry.emit_log(
                    session.client_id,
                    TypeFlag.FILE_CHUNK,
                    seq_id,
                    f"Chunk {chunk_index} rejected: {exc}",
                    is_error=True,
                )
                nack = encode_json_payload(
                    {
                        "kind": "file_nack",
                        "file_id": file_id,
                        "chunk_index": chunk_index,
                    }
                )
                await self._send_encrypted_tcp(session, TypeFlag.ACK_NACK, nack)
                return

            record.status = "Transferring"
            self.registry.notify_transfer(record)
            self.registry.emit_log(
                session.client_id,
                TypeFlag.FILE_CHUNK,
                seq_id,
                f"Chunk {chunk_index + 1}/{record.total_chunks} verified ({record.filename})",
            )

            # Relay chunk to target peer if online.
            target_id = record.target_id
            if target_id not in ("server", ""):
                target_peer = self.registry.clients.get(target_id)
                if target_peer is not None:
                    fwd_chunk = pack_file_data_payload(
                        file_id, chunk_index, chunk_sha, chunk_data
                    )
                    await self._send_encrypted_tcp(
                        target_peer, TypeFlag.FILE_CHUNK, fwd_chunk
                    )

            if record.receiver.is_complete():
                try:
                    out_path = record.receiver.finalize()
                    record.status = "Verified"
                    self.registry.notify_transfer(record)
                    self.registry.emit_log(
                        session.client_id,
                        TypeFlag.FILE_CHUNK,
                        seq_id,
                        f"File verified & saved: {out_path.name}",
                    )
                    complete_msg = pack_file_control_payload(
                        FileSubType.COMPLETE,
                        {
                            "file_id": file_id,
                            "filename": record.filename,
                            "root_hash": record.receiver.metadata.root_hash,
                            "file_sha256": record.receiver.metadata.file_sha256,
                        },
                    )
                    await self._send_encrypted_tcp(
                        session, TypeFlag.FILE_CHUNK, complete_msg
                    )
                    if target_id not in ("server", ""):
                        target_peer = self.registry.clients.get(target_id)
                        if target_peer is not None:
                            await self._send_encrypted_tcp(
                                target_peer, TypeFlag.FILE_CHUNK, complete_msg
                            )
                except TransferError as exc:
                    record.status = "Hash Error"
                    self.registry.notify_transfer(record)
                    self.registry.emit_log(
                        session.client_id,
                        TypeFlag.FILE_CHUNK,
                        seq_id,
                        f"Root hash failure: {exc}",
                        is_error=True,
                    )

        elif subtype == FileSubType.RESUME_QUERY:
            file_id = str(fields.get("file_id", ""))
            record = self.registry.transfers.get(file_id)
            if record is None:
                receiver = FileReceiver.load_from_staging(
                    file_id, output_dir=self.registry.received_dir
                )
                if receiver is not None:
                    record = TransferRecord(
                        file_id=file_id,
                        filename=receiver.metadata.filename,
                        sender_id=session.client_id,
                        target_id=receiver.metadata.target_id,
                        total_chunks=receiver.metadata.total_chunks,
                        file_size=receiver.metadata.file_size,
                        receiver=receiver,
                        resumed=True,
                    )
                    self.registry.transfers[file_id] = record

            if record is None:
                resp = pack_file_control_payload(
                    FileSubType.RESUME_RESPONSE,
                    {"file_id": file_id, "found": False, "missing_chunks": []},
                )
                await self._send_encrypted_tcp(session, TypeFlag.FILE_CHUNK, resp)
                return

            missing = record.receiver.missing_chunks()
            record.resumed = True
            record.resumed_from_chunk = missing[0] if missing else record.total_chunks
            record.status = f"Resumed @{record.resumed_from_chunk}"
            self.registry.notify_transfer(record)
            self.registry.emit_log(
                session.client_id,
                TypeFlag.FILE_CHUNK,
                seq_id,
                f"FileResumeQuery {file_id[:8]} -> {len(missing)} missing (from #{record.resumed_from_chunk})",
            )
            resp = pack_file_control_payload(
                FileSubType.RESUME_RESPONSE,
                {
                    "file_id": file_id,
                    "found": True,
                    "missing_chunks": missing,
                    "total_chunks": record.total_chunks,
                },
            )
            await self._send_encrypted_tcp(session, TypeFlag.FILE_CHUNK, resp)

        elif subtype == FileSubType.CANCEL:
            file_id = str(fields.get("file_id", ""))
            record = self.registry.transfers.get(file_id)
            if record is not None:
                record.status = "Cancelled"
                record.receiver.cleanup()
                self.registry.notify_transfer(record)

    def _handle_udp_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        """Validate, decrypt, and relay an incoming UDP MediaFrame datagram."""
        try:
            header, payload = decode_udp_datagram(data)
        except ProtocolError:
            return

        if header.msg_type != TypeFlag.MEDIA_FRAME:
            return

        session = self.registry.get_by_udp_addr(addr)
        if session is None or session.crypto is None:
            return

        self.registry.record_udp_bytes(session, recv=len(data))
        try:
            plaintext = session.crypto.decrypt_frame(header, payload, is_udp=True)
            frame_id, frag_idx, total_frags, _, frag_data = unpack_media_fragment(
                plaintext
            )
        except (InvalidTag, ReplayError, ProtocolError):
            # Silent drop on tag/replay/format error.
            return

        session.udp_rx_count += 1
        session.udp_highest_seq = max(session.udp_highest_seq, header.seq_id)
        session.touch()
        if frag_idx == 0:
            self.registry.emit_log(
                session.client_id,
                TypeFlag.MEDIA_FRAME,
                header.seq_id,
                f"UDP Video frame #{frame_id} ({total_frags} frags)",
            )

        # Re-encrypt per destination session and relay over UDP 8889.
        if self._udp_transport is None:
            return
        relay_plain = pack_media_fragment(
            frame_id=frame_id,
            frag_index=frag_idx,
            total_frags=total_frags,
            sender_id=session.client_id,
            fragment_data=frag_data,
        )
        for peer in self.registry.registered_clients():
            if peer.client_id == session.client_id:
                continue
            if peer.udp_addr is None or peer.crypto is None:
                continue
            _, out_datagram = peer.crypto.pack_encrypted_frame(
                TypeFlag.MEDIA_FRAME, relay_plain, is_udp=True
            )
            self._udp_transport.sendto(out_datagram, peer.udp_addr)
            self.registry.record_udp_bytes(peer, sent=len(out_datagram))

    async def _heartbeat_loop(self) -> None:
        """Send 0x05 Heartbeat every 5s and drop peers missing N=3 consecutive cycles."""
        try:
            while self._running:
                await asyncio.sleep(self.heartbeat_interval)
                now = time.time()
                to_kick: list[str] = []
                for cid, session in list(self.registry.clients.items()):
                    if session.crypto is None or session.state == SessionState.DISCONNECTED:
                        continue
                    age = now - session.last_seen
                    if age >= self.heartbeat_interval:
                        session.missed_heartbeats += 1
                    else:
                        session.missed_heartbeats = 0

                    if session.missed_heartbeats >= self.max_missed_heartbeats:
                        to_kick.append(cid)
                        continue

                    if age >= self.heartbeat_interval * 1.5 and session.state == SessionState.REGISTERED:
                        session.state = SessionState.IDLE

                    ping = encode_json_payload({"kind": "ping", "ts": now})
                    await self._send_encrypted_tcp(session, TypeFlag.HEARTBEAT, ping)

                for cid in to_kick:
                    await self.kick_client(
                        cid,
                        reason=f"Missed {self.max_missed_heartbeats} consecutive heartbeats",
                    )
                self.registry._notify_clients()
        except asyncio.CancelledError:
            return

    async def _throughput_loop(self) -> None:
        """Sample TCP vs UDP bytes/sec every 1 second for the dashboard chart."""
        last_tcp = self.registry.total_tcp_bytes
        last_udp = self.registry.total_udp_bytes
        last_t = time.monotonic()
        try:
            while self._running:
                await asyncio.sleep(1.0)
                now_t = time.monotonic()
                dt = max(0.1, now_t - last_t)
                cur_tcp = self.registry.total_tcp_bytes
                cur_udp = self.registry.total_udp_bytes
                tcp_bps = (cur_tcp - last_tcp) / dt
                udp_bps = (cur_udp - last_udp) / dt
                last_tcp, last_udp, last_t = cur_tcp, cur_udp, now_t
                if self.registry.on_throughput_sample is not None:
                    self.registry.on_throughput_sample(tcp_bps, udp_bps)
        except asyncio.CancelledError:
            return
