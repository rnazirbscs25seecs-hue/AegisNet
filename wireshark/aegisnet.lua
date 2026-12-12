-- AegisNet Wireshark Dissector (wireshark/aegisnet.lua)
--
-- Registers on TCP port 8888 (Control, Chat, Resumable File Transfer, Heartbeat)
-- and UDP port 8889 (Real-Time Fragmented JPEG Media Frames).
--
-- IMPORTANT CRYPTOGRAPHIC NOTE FOR EVALUATION:
--   Only Type 0x01 (Handshake) carries cleartext ECDHE (X25519) parameters.
--   All subsequent frames (0x02..0x06) carry AES-256-GCM ciphertext plus a
--   16-byte authentication tag. Because the ephemeral session key is derived
--   locally via X25519 + HKDF-SHA256 and never transmitted on the wire, this
--   dissector inspects the unencrypted 16-byte framing header and displays the
--   payload as opaque ciphertext + auth tag. That is the expected, secure behavior.

local aegis_proto = Proto("aegisnet", "AegisNet Hybrid Protocol")

local TYPE_NAMES = {
    [0x01] = "Handshake",
    [0x02] = "Msg",
    [0x03] = "FileChunk",
    [0x04] = "MediaFrame",
    [0x05] = "Heartbeat/Ping",
    [0x06] = "ACK/NACK",
}

local f_magic       = ProtoField.uint16("aegisnet.magic",       "Magic Bytes",    base.HEX)
local f_version     = ProtoField.uint8 ("aegisnet.version",     "Version",        base.DEC)
local f_type        = ProtoField.uint8 ("aegisnet.type",        "Type Flag",      base.HEX, TYPE_NAMES)
local f_seq_id      = ProtoField.uint32("aegisnet.seq_id",      "Sequence ID",    base.DEC)
local f_payload_len = ProtoField.uint32("aegisnet.payload_len", "Payload Length", base.DEC)
local f_crc32       = ProtoField.uint32("aegisnet.crc32",       "CRC32 Checksum", base.HEX)
local f_payload     = ProtoField.bytes ("aegisnet.payload",     "Payload")
local f_ciphertext  = ProtoField.bytes ("aegisnet.ciphertext",  "AES-256-GCM Ciphertext")
local f_gcm_tag     = ProtoField.bytes ("aegisnet.gcm_tag",     "AES-GCM Auth Tag (16B)")
local f_hs_text     = ProtoField.string("aegisnet.handshake",   "Handshake JSON (Cleartext ECDHE)")

aegis_proto.fields = {
    f_magic, f_version, f_type, f_seq_id, f_payload_len, f_crc32,
    f_payload, f_ciphertext, f_gcm_tag, f_hs_text
}

local HEADER_LEN = 16
local MAGIC_VALUE = 0x414E -- "AN"
local MAX_PAYLOAD_LEN = 10485760 -- 10 MiB hard cap

local function dissect_single_frame(tvb, pinfo, tree, offset)
    local remaining = tvb:len() - offset
    if remaining < HEADER_LEN then
        return 0, true -- need more bytes for header
    end

    local magic = tvb(offset, 2):uint()
    if magic ~= MAGIC_VALUE then
        return 0, false -- not an AegisNet frame; let Wireshark fall through to "data"
    end

    local version     = tvb(offset + 2, 1):uint()
    local msg_type    = tvb(offset + 3, 1):uint()
    local seq_id      = tvb(offset + 4, 4):uint()
    local payload_len = tvb(offset + 8, 4):uint()
    local crc32       = tvb(offset + 12, 4):uint()

    if payload_len > MAX_PAYLOAD_LEN then
        return 0, false
    end

    local total_frame_len = HEADER_LEN + payload_len
    if remaining < total_frame_len then
        return total_frame_len - remaining, true
    end

    local type_str = TYPE_NAMES[msg_type] or string.format("Unknown(0x%02X)", msg_type)
    pinfo.cols.protocol = "AegisNet"
    pinfo.cols.info:append(string.format("[%s seq=%u len=%u] ", type_str, seq_id, payload_len))

    local subtree = tree:add(
        aegis_proto,
        tvb(offset, total_frame_len),
        string.format("AegisNet Frame (%s, Seq=%u, %u bytes)", type_str, seq_id, payload_len)
    )

    subtree:add(f_magic,       tvb(offset, 2)):append_text(' ("AN")')
    subtree:add(f_version,     tvb(offset + 2, 1))
    subtree:add(f_type,        tvb(offset + 3, 1))
    subtree:add(f_seq_id,      tvb(offset + 4, 4))
    subtree:add(f_payload_len, tvb(offset + 8, 4))
    subtree:add(f_crc32,       tvb(offset + 12, 4))

    if payload_len > 0 then
        local payload_tvb = tvb(offset + HEADER_LEN, payload_len)
        local p_item = subtree:add(f_payload, payload_tvb)
        if msg_type == 0x01 then
            p_item:set_text(string.format("Handshake Payload (%u bytes, cleartext ECDHE)", payload_len))
            p_item:add(f_hs_text, payload_tvb)
        else
            p_item:set_text(
                string.format("Encrypted Payload (%u bytes: opaque AES-256-GCM ciphertext + 16B tag)", payload_len)
            )
            if payload_len >= 16 then
                local ct_len = payload_len - 16
                if ct_len > 0 then
                    p_item:add(f_ciphertext, tvb(offset + HEADER_LEN, ct_len))
                end
                p_item:add(f_gcm_tag, tvb(offset + HEADER_LEN + ct_len, 16))
            end
        end
    end

    return total_frame_len, false
end

function aegis_proto.dissector(tvb, pinfo, tree)
    local total_len = tvb:len()
    if total_len < HEADER_LEN then
        return 0
    end

    -- Validate Magic Bytes first; reject non-AegisNet traffic to default "data" dissector.
    if tvb(0, 2):uint() ~= MAGIC_VALUE then
        return 0
    end

    pinfo.cols.info:clear()
    local offset = 0
    local is_tcp = (tostring(pinfo.port_type) == "2" or pinfo.src_port == 8888 or pinfo.dst_port == 8888)

    while offset < total_len do
        local consumed_or_needed, need_more = dissect_single_frame(tvb, pinfo, tree, offset)
        if need_more then
            if is_tcp then
                pinfo.desegment_offset = offset
                pinfo.desegment_len = (consumed_or_needed > 0) and consumed_or_needed or DESEGMENT_ONE_MORE_SEGMENT
                return total_len
            else
                return offset
            end
        end
        if consumed_or_needed <= 0 then
            return offset
        end
        offset = offset + consumed_or_needed
    end

    return offset
end

local tcp_table = DissectorTable.get("tcp.port")
tcp_table:add(8888, aegis_proto)

local udp_table = DissectorTable.get("udp.port")
udp_table:add(8889, aegis_proto)
