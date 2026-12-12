"""Unit tests for common/crypto.py: X25519 handshake, HKDF, AES-GCM, and replay guard."""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from common.crypto import (
    ChannelDomain,
    HandshakeSession,
    ReplayError,
    ReplayWindow,
)
from common.protocol import TypeFlag, decode_udp_datagram, pack_frame, unpack_header


def _establish_pair():
    c_hs = HandshakeSession(role="client")
    s_hs = HandshakeSession(role="server")
    ch = c_hs.create_client_hello()
    sh, s_crypto = s_hs.process_client_hello_and_build_server_hello(ch)
    c_crypto = c_hs.process_server_hello(sh)
    return c_crypto, s_crypto


def test_handshake_derives_matching_ephemeral_keys() -> None:
    c1, s1 = _establish_pair()
    c2, s2 = _establish_pair()
    assert c1._session_key == s1._session_key
    assert c1._session_salt == s1._session_salt
    # Ephemeral keys must differ across sessions
    assert c1._session_key != c2._session_key


def test_aes_gcm_round_trip_and_ciphertext_tamper_raises_invalid_tag() -> None:
    c_crypto, s_crypto = _establish_pair()
    plaintext = b"Confidential computer networks payload"

    ciphertext = c_crypto.encrypt_payload(ChannelDomain.C2S_TCP, 1, plaintext)
    assert ciphertext != plaintext
    assert s_crypto.decrypt_payload(ChannelDomain.C2S_TCP, 1, ciphertext) == plaintext

    # Flip one byte in the ciphertext and verify InvalidTag is raised.
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(InvalidTag):
        s_crypto.decrypt_payload(ChannelDomain.C2S_TCP, 2, bytes(tampered), check_replay=False)


def test_wire_frame_aad_tamper_raises_invalid_tag() -> None:
    c_crypto, s_crypto = _establish_pair()
    _, wire = c_crypto.pack_encrypted_frame(TypeFlag.MSG, b'{"kind":"chat"}', is_udp=False)

    # Flip TypeFlag in the header (0x02 -> 0x05) and recompute header CRC32 so it
    # passes CRC32 check and reaches AES-GCM AAD verification.
    hdr = unpack_header(wire[:16])
    payload = wire[16:]
    forged_wire = pack_frame(TypeFlag.HEARTBEAT, hdr.seq_id, payload)
    forged_hdr, forged_payload = decode_udp_datagram(forged_wire)

    with pytest.raises(InvalidTag):
        s_crypto.decrypt_frame(forged_hdr, forged_payload, is_udp=False)


def test_nonce_uniqueness_across_channels_and_directions() -> None:
    c_crypto, _ = _establish_pair()
    nonces = {
        c_crypto.build_nonce(domain, 1)
        for domain in (
            ChannelDomain.C2S_TCP,
            ChannelDomain.S2C_TCP,
            ChannelDomain.C2S_UDP,
            ChannelDomain.S2C_UDP,
        )
    }
    assert len(nonces) == 4
    assert all(len(n) == 12 for n in nonces)


def test_replay_window_blocks_duplicates_and_unauthenticated_advancement() -> None:
    rw = ReplayWindow(window_size=8)
    assert rw.check_and_accept(1) is True
    assert rw.check_and_accept(1) is False  # Replay
    assert rw.check_and_accept(5) is True
    assert rw.check_and_accept(3) is True   # Out-of-order within window
    assert rw.check_and_accept(3) is False  # Replay of out-of-order
    assert rw.check_and_accept(20) is True
    assert rw.check_and_accept(2) is False  # Outside window

    # Ensure tampered high seq_id packet does NOT advance server's ReplayWindow!
    c_crypto, s_crypto = _establish_pair()
    _, legit_wire = c_crypto.pack_encrypted_frame(TypeFlag.MSG, b"legit", is_udp=False)
    forged_payload = b"\x00" * 32
    forged_frame = pack_frame(TypeFlag.MSG, 99999, forged_payload)
    forged_hdr = unpack_header(forged_frame[:16])

    with pytest.raises(InvalidTag):
        s_crypto.decrypt_frame(forged_hdr, forged_payload, is_udp=False)

    # Legit seq_id=1 must still be accepted because tampered seq=99999 did not advance window.
    legit_hdr = unpack_header(legit_wire[:16])
    assert s_crypto.decrypt_frame(legit_hdr, legit_wire[16:], is_udp=False) == b"legit"

    # Replaying legit_wire again must raise ReplayError.
    with pytest.raises(ReplayError):
        s_crypto.decrypt_frame(legit_hdr, legit_wire[16:], is_udp=False)
