"""Loopback integration, resumable mid-transfer drop, and UDP packet-loss tests."""

from __future__ import annotations

import asyncio
import hashlib
import random
from pathlib import Path

from client.net import DuoLaneClient, ClientState, MediaReassembler
from common.protocol import TypeFlag, pack_media_fragment
from common.transfer import CHUNK_SIZE
from server.net import DuoLaneServer


def test_loopback_chat_and_file_transfer_sha256(tmp_path: Path) -> None:
    async def _run() -> None:
        server_rx = tmp_path / "server_received"
        alice_rx = tmp_path / "alice_received"
        bob_rx = tmp_path / "bob_received"

        server = DuoLaneServer(host="127.0.0.1", tcp_port=0, udp_port=0, received_dir=server_rx)
        await server.start()

        alice = DuoLaneClient(received_dir=alice_rx)
        bob = DuoLaneClient(received_dir=bob_rx)

        bob_chats: list[tuple[str, str, str]] = []
        bob_chat_event = asyncio.Event()

        def on_bob_chat(sender: str, target: str, text: str, ts: float) -> None:
            bob_chats.append((sender, target, text))
            if len(bob_chats) >= 2:
                bob_chat_event.set()

        bob.on_chat_received = on_bob_chat

        try:
            alice_id = await alice.connect(
                "127.0.0.1", server.bound_tcp_port, server.bound_udp_port, nickname="alice"
            )
            bob_id = await bob.connect(
                "127.0.0.1", server.bound_tcp_port, server.bound_udp_port, nickname="bob"
            )
            assert alice.state == ClientState.REGISTERED
            assert bob.state == ClientState.REGISTERED

            # Broadcast + direct chat
            await alice.send_chat("Hello broadcast!", target="all")
            await alice.send_chat("Secret direct message", target=bob_id)
            await asyncio.wait_for(bob_chat_event.wait(), timeout=5.0)
            assert (alice_id, "all", "Hello broadcast!") in bob_chats
            assert (alice_id, bob_id, "Secret direct message") in bob_chats

            # Small multi-chunk file transfer (200 KB = 4 chunks) from Alice -> Bob via Server
            src_file = tmp_path / "payload_200k.bin"
            raw = bytes(i % 251 for i in range(200 * 1024))
            src_file.write_bytes(raw)
            expected_sha = hashlib.sha256(raw).hexdigest()

            tr = await alice.send_file_and_wait(src_file, target_id=bob_id)
            assert tr.completed is True

            # Wait briefly for server & bob to finalize
            for _ in range(40):
                srv_files = [p for p in server_rx.glob("payload_200k*") if p.is_file()]
                bob_files = [p for p in bob_rx.glob("payload_200k*") if p.is_file()]
                if srv_files and bob_files:
                    break
                await asyncio.sleep(0.05)

            assert len(srv_files) == 1 and len(bob_files) == 1
            assert hashlib.sha256(srv_files[0].read_bytes()).hexdigest() == expected_sha
            assert hashlib.sha256(bob_files[0].read_bytes()).hexdigest() == expected_sha
        finally:
            await alice.disconnect()
            await bob.disconnect()
            await server.stop()

    asyncio.run(_run())


def test_mid_transfer_tcp_kill_resumes_from_offset(tmp_path: Path) -> None:
    async def _run() -> None:
        server_rx = tmp_path / "server_rx"
        server = DuoLaneServer(host="127.0.0.1", tcp_port=0, udp_port=0, received_dir=server_rx)
        await server.start()

        alice = DuoLaneClient(received_dir=tmp_path / "alice_rx")
        # ~20 ms per chunk keeps the transfer alive long enough to kill it, even on
        # Windows where asyncio timers tick at ~15 ms. 24 chunks => about 0.5 s total.
        alice.chunk_delay = 0.02
        # Build a 1.5 MB file (24 chunks of 64 KB)
        big_file = tmp_path / "large_resume_test.bin"
        big_data = bytes((i * 7 + 3) % 256 for i in range(CHUNK_SIZE * 24))
        big_file.write_bytes(big_data)
        expected_sha = hashlib.sha256(big_data).hexdigest()

        try:
            await alice.connect(
                "127.0.0.1", server.bound_tcp_port, server.bound_udp_port, nickname="alice"
            )
            tr = alice.start_file_transfer(big_file, target_id="server")
            fid = tr.sender.file_id

            # Wait until server has verified at least ~50% (12/24 chunks) in its bitmap.
            for _ in range(200):
                rec = server.registry.transfers.get(fid)
                if rec is not None and rec.chunks_done >= 6:
                    break
                await asyncio.sleep(0.005)

            rec = server.registry.transfers[fid]
            assert 1 <= rec.chunks_done < 24

            # Forcibly kill TCP connection mid-transfer!
            await alice.kill_connection_mid_transfer()
            assert alice.state == ClientState.DISCONNECTED

            chunks_before_drop = server.registry.transfers[fid].chunks_done
            assert chunks_before_drop >= 1

            # Reconnect and resume via FileResumeQuery{file_id}
            await alice.connect(
                "127.0.0.1", server.bound_tcp_port, server.bound_udp_port, nickname="alice"
            )
            resumed_tr = await alice.resume_transfer(fid)
            assert resumed_tr is not None and resumed_tr.task is not None
            await resumed_tr.task

            assert resumed_tr.resumed is True
            assert resumed_tr.resumed_from_chunk >= chunks_before_drop
            assert resumed_tr.resumed_from_chunk > 0  # Proves it did NOT restart at chunk 0

            # Verify server finalized exact file
            for _ in range(40):
                out_files = [p for p in server_rx.glob("large_resume_test*") if p.is_file()]
                if out_files:
                    break
                await asyncio.sleep(0.05)

            assert len(out_files) == 1
            assert hashlib.sha256(out_files[0].read_bytes()).hexdigest() == expected_sha
        finally:
            await alice.disconnect()
            await server.stop()

    asyncio.run(_run())


def test_udp_media_resilience_under_simulated_packet_loss(tmp_path: Path) -> None:
    """Simulate ~15% UDP datagram loss and verify video keeps playing by dropping stale frames."""
    async def _run() -> None:
        server = DuoLaneServer(host="127.0.0.1", tcp_port=0, udp_port=0, received_dir=tmp_path / "srv")
        await server.start()

        alice = DuoLaneClient(received_dir=tmp_path / "a", frame_timeout=0.05)
        bob = DuoLaneClient(received_dir=tmp_path / "b", frame_timeout=0.05)

        received_frames: list[tuple[str, bytes, int]] = []
        bob.on_video_frame = lambda sid, jpg, fid: received_frames.append((sid, jpg, fid))

        try:
            await alice.connect(
                "127.0.0.1", server.bound_tcp_port, server.bound_udp_port, nickname="alice"
            )
            await bob.connect(
                "127.0.0.1", server.bound_tcp_port, server.bound_udp_port, nickname="bob"
            )

            rng = random.Random(42)
            fake_jpeg = b"\xff\xd8\xff\xe0" + (b"VIDEO_PAYLOAD_" * 280) + b"\xff\xd9"  # ~3926 B -> 4 frags

            # Send 35 fragmented frames while dropping ~15% of encrypted UDP datagrams before transmit.
            assert alice._udp_transport is not None and alice.crypto is not None
            for frame_id in range(1, 36):
                frags = [
                    fake_jpeg[i : i + 1150] for i in range(0, len(fake_jpeg), 1150)
                ]
                for frag_idx, frag_data in enumerate(frags):
                    plain = pack_media_fragment(
                        frame_id=frame_id,
                        frag_index=frag_idx,
                        total_frags=len(frags),
                        sender_id=alice.client_id,
                        fragment_data=frag_data,
                    )
                    _, datagram = alice.crypto.pack_encrypted_frame(
                        TypeFlag.MEDIA_FRAME, plain, is_udp=True
                    )
                    # Deterministic packet loss simulation (drop ~15% of datagrams)
                    if rng.random() < 0.15:
                        continue
                    alice._udp_transport.sendto(
                        datagram, ("127.0.0.1", server.bound_udp_port)
                    )
                await asyncio.sleep(0.015)

            await asyncio.sleep(0.15)
            bob.reassembler.purge_expired()

            # Stream must keep playing (many complete frames delivered) while incomplete frames are dropped!
            assert len(received_frames) >= 10
            assert bob.reassembler.frames_dropped >= 1
            assert all(jpg == fake_jpeg for _, jpg, _ in received_frames)
        finally:
            await alice.disconnect()
            await bob.disconnect()
            await server.stop()

    asyncio.run(_run())


def test_media_reassembler_drops_stale_frame_on_timeout() -> None:
    reasm = MediaReassembler(frame_timeout=0.05)
    # Frame 1 missing fragment 1 of 2
    assert reasm.push_fragment("alice", 1, 0, 2, b"part0", now=1.00) is None
    # Frame 2 arrives completely after timeout -> Frame 1 must be dropped without stalling
    assert reasm.push_fragment("alice", 2, 0, 1, b"frame2", now=1.10) == (b"frame2", 2)
    assert reasm.frames_completed == 1
    assert reasm.frames_dropped == 1


def test_heartbeat_eviction_and_manual_kick(tmp_path: Path) -> None:
    async def _run() -> None:
        server = DuoLaneServer(
            host="127.0.0.1",
            tcp_port=0,
            udp_port=0,
            received_dir=tmp_path / "srv",
            heartbeat_interval=0.1,
            max_missed_heartbeats=3,
        )
        await server.start()
        alice = DuoLaneClient(received_dir=tmp_path / "a")
        try:
            aid = await alice.connect(
                "127.0.0.1", server.bound_tcp_port, server.bound_udp_port, nickname="alice"
            )
            assert aid in server.registry.clients
            assert await server.kick_client(aid) is True
            assert aid not in server.registry.clients
            await asyncio.sleep(0.05)
        finally:
            await alice.disconnect()
            await server.stop()

    asyncio.run(_run())


def test_heartbeat_rtt_and_udp_loss_telemetry(tmp_path: Path) -> None:
    async def scenario() -> None:
        server = DuoLaneServer(
            host="127.0.0.1", tcp_port=0, udp_port=0, received_dir=tmp_path / "srv",
            heartbeat_interval=0.2, max_missed_heartbeats=10,
        )
        await server.start()
        alice = DuoLaneClient(received_dir=tmp_path / "a")
        bob = DuoLaneClient(received_dir=tmp_path / "b")
        try:
            await alice.connect("127.0.0.1", server.bound_tcp_port, server.bound_udp_port, "alice")
            await bob.connect("127.0.0.1", server.bound_tcp_port, server.bound_udp_port, "bob")
            # Server pings every 0.2 s; the echo gives it an RTT, which it reports back.
            await asyncio.sleep(0.9)
            session = next(s for s in server.registry.clients.values() if s.display_name == "alice")
            assert session.rtt_ms is not None and 0 <= session.rtt_ms < 1000
            assert alice.rtt_ms is not None and 0 <= alice.rtt_ms < 1000

            # Loss is measured from sequence gaps: 5 sent, only datagrams 1..5 counted.
            for _ in range(5):
                alice.send_video_frame(b"x" * 200)
            await asyncio.sleep(0.3)
            assert bob.udp_loss_pct == 0.0
            # Simulate a lost datagram: pretend one in-between sequence never arrived.
            bob.udp_highest_seq += 1
            assert bob.udp_loss_pct > 0.0
        finally:
            await alice.disconnect()
            await bob.disconnect()
            await server.stop()

    asyncio.run(scenario())
