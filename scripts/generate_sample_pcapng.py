"""Generate a real AegisNet sample capture (`wireshark/sample_capture.pcapng`).

Builds authentic AegisNet frames using ``common.protocol`` and ``common.crypto``
(Handshake ClientHello/ServerHello, encrypted Msg, FileChunk, Heartbeat, ACK,
and UDP MediaFrame) encapsulated in Ethernet + IPv4 + TCP(8888) / UDP(8889)
packets inside a valid PCAPNG file for Wireshark inspection.
"""

from __future__ import annotations

import hashlib
import socket
import struct
import sys
import time
import uuid
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from common.crypto import HandshakeSession
from common.protocol import (
    DEFAULT_TCP_PORT,
    DEFAULT_UDP_PORT,
    FileSubType,
    TypeFlag,
    encode_json_payload,
    pack_file_control_payload,
    pack_file_data_payload,
    pack_frame,
    pack_media_fragment,
)


def _ip_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _transport_checksum(src_ip: bytes, dst_ip: bytes, proto: int, segment: bytes) -> int:
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, proto, len(segment))
    return _ip_checksum(pseudo + segment)


def _build_eth_ipv4_tcp(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
) -> bytes:
    eth = dst_mac + src_mac + b"\x08\x00"
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    tcp_no_cksum = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        (5 << 4),
        flags,
        65535,
        0,
        0,
    ) + payload
    tcp_cksum = _transport_checksum(src_b, dst_b, 6, tcp_no_cksum)
    tcp = (
        struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            seq,
            ack,
            (5 << 4),
            flags,
            65535,
            tcp_cksum,
            0,
        )
        + payload
    )
    total_len = 20 + len(tcp)
    ip_no_cksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0x4000,
        64,
        6,
        0,
        src_b,
        dst_b,
    )
    ip_cksum = _ip_checksum(ip_no_cksum)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0x4000,
        64,
        6,
        ip_cksum,
        src_b,
        dst_b,
    )
    return eth + ip + tcp


def _build_eth_ipv4_udp(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    eth = dst_mac + src_mac + b"\x08\x00"
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    udp_len = 8 + len(payload)
    udp_no_cksum = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload
    udp_cksum = _transport_checksum(src_b, dst_b, 17, udp_no_cksum)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, udp_cksum) + payload
    total_len = 20 + len(udp)
    ip_no_cksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        2,
        0x4000,
        64,
        17,
        0,
        src_b,
        dst_b,
    )
    ip_cksum = _ip_checksum(ip_no_cksum)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        2,
        0x4000,
        64,
        17,
        ip_cksum,
        src_b,
        dst_b,
    )
    return eth + ip + udp


def _pcapng_block(block_type: int, body: bytes) -> bytes:
    pad_len = (-len(body)) % 4
    padded = body + (b"\x00" * pad_len)
    total_len = 12 + len(padded)
    return struct.pack("<II", block_type, total_len) + padded + struct.pack("<I", total_len)


def generate_sample_pcapng(output_path: Path) -> Path:
    client_hs = HandshakeSession("client")
    server_hs = HandshakeSession("server")

    ch_bytes = client_hs.create_client_hello()
    sh_bytes, server_crypto = server_hs.process_client_hello_and_build_server_hello(ch_bytes)
    client_crypto = client_hs.process_server_hello(sh_bytes)

    frames: list[tuple[str, bytes]] = []
    # 1. Handshake (cleartext ECDHE)
    frames.append(("c2s_tcp", pack_frame(TypeFlag.HANDSHAKE, 1, ch_bytes)))
    frames.append(("s2c_tcp", pack_frame(TypeFlag.HANDSHAKE, 1, sh_bytes)))

    # 2. Encrypted Register & Chat Msg
    _, reg = client_crypto.pack_encrypted_frame(
        TypeFlag.MSG,
        encode_json_payload({"kind": "register", "nickname": "alice", "udp_port": 51000}),
    )
    frames.append(("c2s_tcp", reg))
    _, chat = client_crypto.pack_encrypted_frame(
        TypeFlag.MSG,
        encode_json_payload({"kind": "chat", "target": "all", "text": "Hello AegisNet!"}),
    )
    frames.append(("c2s_tcp", chat))

    # 3. Encrypted FileChunk START + DATA
    fid = str(uuid.uuid4())
    chunk = b"AegisNet academic demo file chunk payload." * 10
    chunk_sha = hashlib.sha256(chunk).digest()
    root_sha = hashlib.sha256(chunk_sha).hexdigest()
    _, fstart = client_crypto.pack_encrypted_frame(
        TypeFlag.FILE_CHUNK,
        pack_file_control_payload(
            FileSubType.START,
            {
                "file_id": fid,
                "filename": "demo.txt",
                "file_size": len(chunk),
                "chunk_size": 65536,
                "total_chunks": 1,
                "root_hash": root_sha,
                "file_sha256": hashlib.sha256(chunk).hexdigest(),
                "sender_id": "alice",
                "target_id": "server",
            },
        ),
    )
    frames.append(("c2s_tcp", fstart))
    _, fdata = client_crypto.pack_encrypted_frame(
        TypeFlag.FILE_CHUNK,
        pack_file_data_payload(fid, 0, chunk_sha, chunk),
    )
    frames.append(("c2s_tcp", fdata))

    # 4. Encrypted Heartbeat + ACK
    _, hb = server_crypto.pack_encrypted_frame(
        TypeFlag.HEARTBEAT, encode_json_payload({"kind": "ping", "ts": 1700000000.0})
    )
    frames.append(("s2c_tcp", hb))
    _, ack = client_crypto.pack_encrypted_frame(
        TypeFlag.ACK_NACK, encode_json_payload({"kind": "heartbeat_ack", "ts": 1700000000.1})
    )
    frames.append(("c2s_tcp", ack))

    # 5. Encrypted UDP MediaFrame
    _, media1 = client_crypto.pack_encrypted_frame(
        TypeFlag.MEDIA_FRAME,
        pack_media_fragment(1, 0, 2, "alice", b"\xff\xd8\xff\xe0FAKE_JPEG_FRAG_0"),
        is_udp=True,
    )
    _, media2 = client_crypto.pack_encrypted_frame(
        TypeFlag.MEDIA_FRAME,
        pack_media_fragment(1, 1, 2, "alice", b"FAKE_JPEG_FRAG_1\xff\xd9"),
        is_udp=True,
    )
    frames.append(("c2s_udp", media1))
    frames.append(("c2s_udp", media2))

    # Wrap into Ethernet/IPv4/TCP+UDP packets
    c_mac = b"\x02\x00\x00\x00\x00\x01"
    s_mac = b"\x02\x00\x00\x00\x00\x02"
    c_ip = "10.0.0.10"
    s_ip = "10.0.0.20"
    c_tcp_port = 54321
    c_udp_port = 51000
    c_seq = 1000
    s_seq = 5000

    packets: list[bytes] = []
    for direction, wire in frames:
        if direction == "c2s_tcp":
            pkt = _build_eth_ipv4_tcp(
                c_mac, s_mac, c_ip, s_ip, c_tcp_port, DEFAULT_TCP_PORT, c_seq, s_seq, 0x18, wire
            )
            c_seq += len(wire)
        elif direction == "s2c_tcp":
            pkt = _build_eth_ipv4_tcp(
                s_mac, c_mac, s_ip, c_ip, DEFAULT_TCP_PORT, c_tcp_port, s_seq, c_seq, 0x18, wire
            )
            s_seq += len(wire)
        else:
            pkt = _build_eth_ipv4_udp(
                c_mac, s_mac, c_ip, s_ip, c_udp_port, DEFAULT_UDP_PORT, wire
            )
        packets.append(pkt)

    # Assemble PCAPNG: SHB (0x0A0D0D0A), IDB (0x00000001), EPBs (0x00000006)
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    idb_body = struct.pack("<HHI", 1, 0, 65535)  # LinkType=1 (Ethernet)
    out = bytearray()
    out += _pcapng_block(0x0A0D0D0A, shb_body)
    out += _pcapng_block(0x00000001, idb_body)

    base_us = int(time.time() * 1_000_000)
    for idx, pkt in enumerate(packets):
        ts_us = base_us + idx * 10_000
        ts_hi = (ts_us >> 32) & 0xFFFFFFFF
        ts_lo = ts_us & 0xFFFFFFFF
        epb_head = struct.pack("<IIIII", 0, ts_hi, ts_lo, len(pkt), len(pkt))
        out += _pcapng_block(0x00000006, epb_head + pkt)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(bytes(out))
    return output_path


if __name__ == "__main__":
    dest = generate_sample_pcapng(PROJECT_ROOT / "wireshark" / "sample_capture.pcapng")
    print(f"Generated {dest} ({dest.stat().st_size} bytes)")
