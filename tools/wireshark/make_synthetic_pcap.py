"""Write a small synthetic pcap that exercises the TSW dissector's framing paths (no game data in it).

One TCP stream per case (tcp.stream index = case order below); server 10.0.0.1:7000, client 10.0.0.2:<port>.
Frames are built from the layer-1 layout the dissector reads: u32 BE frame_len (excl. itself), u32 BE CRC-32
(IEEE, over the bytes from offset 8 to the frame end), u32 BE RpcHeader length, RpcHeader, payload.
Control packets: 0x80000005, u32 BE CRC-32 of the opcode byte, opcode (1 byte).

Cases (opus-derived tool cases, HISTORY.md line 1330 points):
  0 s1  complete frame, valid CRC (baseline)
  1 s2  control ping (opcode 1) and control pong (opcode 2), one segment each       -> point (1)
  2 s3  complete frame with a wrong CRC                                             -> point (3) CRC expert
  3 s4  2 bytes of a frame header | rest of the frame                               -> point (2), line 6070
  4 s5  complete frame + 2 header bytes of the next frame | rest of that frame       -> point (2), line 5842
  5 s6  10 bytes of an 18-byte frame | remaining 8 bytes                            -> point (8)
  6 s7  complete frame + 6 bytes that are not a frame header                        -> point (3) lost framing
  7 s8  S->C: control opcode 0 + zlib(frame + first 5 bytes of a ping) | zlib(last 4 ping bytes + frame) -> point (6)
  8 s9  6 bytes that are not TSW framing at the start of a segment                  -> point (3) not TSW framing
Added for item 147 points (7), (9) and the short zlib segment (HISTORY.md line 1331 notes):
  9 s10 S->C: control opcode 0 + zlib(frame) | (segment zlib(frame) missing) | zlib(frame) -> point (7) gap
 10 s11a S->C on client port 50010: SYN, control opcode 0 + zlib(frame), FIN           -> point (9), first session
 11 s11b same ports again: SYN, then one plain (uncompressed) frame S->C                -> point (9), second session
 12 s12 S->C: control opcode 0 + zlib(frame) | 2 bytes of zlib(frame) | the rest       -> short zlib segment
Added for the chat path (port 7001, IRC text zlib-compressed from the first byte; protocol/PROTOCOL.md):
 13 s13 C->S chat from the SYN: zlib("PASS x\\r\\nNICK y\\r\\n") | zlib("USER a b c :d\\r\\nJOIN #c") | zlib("h\\r\\n")
 14 s14 C->S chat begun before the capture: 12 bytes that are no zlib header
 15 s15 S->C chat from the SYN: zlib(":srv 001 n :hi\\r\\n:srv PI") | zlib("NG :x\\r\\n")

Usage: python -I make_synthetic_pcap.py OUT.pcap
"""
import struct
import sys
import zlib

SERVER_IP = bytes([10, 0, 0, 1])
CLIENT_IP = bytes([10, 0, 0, 2])
SERVER_PORT = 7000


def rpc_frame(method_id, payload, corrupt_crc=False):
    rpc_header = bytes([0x20, method_id])  # protobuf field 4 (method), varint
    body = struct.pack(">I", len(rpc_header)) + rpc_header + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0xFFFFFFFF
    frame_len = 4 + len(body)
    return struct.pack(">II", frame_len, crc) + body


def control_packet(opcode):
    opcode_byte = bytes([opcode])
    return struct.pack(">II", 0x80000005, zlib.crc32(opcode_byte) & 0xFFFFFFFF) + opcode_byte


def ip_checksum(header):
    total = 0
    for index in range(0, len(header), 2):
        total += (header[index] << 8) + header[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def packet(src_ip, dst_ip, src_port, dst_port, seq, payload, flags=0x18, ack=1):
    tcp = struct.pack(">HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 65535, 0, 0)
    total_length = 20 + len(tcp) + len(payload)
    ip = bytearray(struct.pack(">BBHHHBBH4s4s", 0x45, 0, total_length, 0, 0x4000, 64, 6, 0, src_ip, dst_ip))
    struct.pack_into(">H", ip, 10, ip_checksum(bytes(ip)))
    ethernet = bytes.fromhex("020000000001") + bytes.fromhex("020000000002") + b"\x08\x00"
    return ethernet + bytes(ip) + tcp + payload


def build_cases():
    frame_a = rpc_frame(99, b"\x00\x00\x00\x2a")
    frame_b = rpc_frame(98, b"\x00\x00\x00\x2b")
    assert len(frame_a) == 18 and len(frame_b) == 18
    ping = control_packet(1)

    compressor = zlib.compressobj()
    zlib_part_1 = compressor.compress(frame_a + ping[:5]) + compressor.flush(zlib.Z_SYNC_FLUSH)
    zlib_part_2 = compressor.compress(ping[5:] + frame_b) + compressor.flush(zlib.Z_SYNC_FLUSH)
    assert zlib_part_2[:4] != bytes.fromhex("80000005")

    # (direction, segments); direction "c2s" = client to server port 7000, "s2c" = server to client
    return [
        ("c2s", [frame_a]),
        ("c2s", [control_packet(1), control_packet(2)]),
        ("c2s", [rpc_frame(99, b"\x00\x00\x00\x2a", corrupt_crc=True)]),
        ("c2s", [frame_a[:2], frame_a[2:]]),
        ("c2s", [frame_a + frame_b[:2], frame_b[2:]]),
        ("c2s", [frame_a[:10], frame_a[10:]]),
        ("c2s", [frame_a + b"\xff" * 6]),
        ("s2c", [control_packet(0) + zlib_part_1, zlib_part_2]),
        ("c2s", [b"HELLO!"]),
    ]


def zlib_parts(*plain_parts):
    compressor = zlib.compressobj()
    return [compressor.compress(part) + compressor.flush(zlib.Z_SYNC_FLUSH) for part in plain_parts]


def build_added_cases():
    """Cases s10-s12 as (client_port, events); an event is ("data", bytes), ("skip", n), ("syn",) or ("fin",).
    All data runs S->C (server port 7000 to the client port)."""
    frame_a = rpc_frame(99, b"\x00\x00\x00\x2a")
    frame_b = rpc_frame(98, b"\x00\x00\x00\x2b")
    gap_1, gap_2, gap_3 = zlib_parts(frame_a, frame_b, frame_a)
    reuse_1, = zlib_parts(frame_a)
    short_1, short_2 = zlib_parts(frame_a, frame_b)
    assert gap_3[:4] != bytes.fromhex("80000005") and short_2[2:6] != bytes.fromhex("80000005")
    return [
        (50009, [("data", control_packet(0) + gap_1), ("skip", len(gap_2)), ("data", gap_3)]),
        (50010, [("syn",), ("data", control_packet(0) + reuse_1), ("fin",)]),
        (50010, [("syn",), ("data", frame_a)]),
        (50012, [("data", control_packet(0) + short_1), ("data", short_2[:2]), ("data", short_2[2:])]),
    ]


def build_chat_cases():
    """Cases s13-s15 on server port 7001 as (client_port, events); ("c2s", bytes) / ("s2c", bytes) data events."""
    client_1, client_2, client_3 = zlib_parts(b"PASS x\r\nNICK y\r\n", b"USER a b c :d\r\nJOIN #c", b"h\r\n")
    server_1, server_2 = zlib_parts(b":srv 001 n :hi\r\n:srv PI", b"NG :x\r\n")
    no_header = bytes.fromhex("12345678 9abcdef0 13579bdf")
    assert (no_header[0] & 0x0F) != 8
    return [
        (50013, [("syn",), ("c2s", client_1), ("c2s", client_2), ("c2s", client_3)]),
        (50014, [("c2s", no_header)]),
        (50015, [("syn",), ("s2c", server_1), ("s2c", server_2)]),
    ]


def chat_records(timestamp):
    records = []
    chat_port = 7001
    for client_port, events in build_chat_cases():
        server_seq, client_seq = 5000, 9000
        for event in events:
            frames = []
            if event[0] == "syn":
                frames.append(packet(CLIENT_IP, SERVER_IP, client_port, chat_port, client_seq, b"", 0x02, 0))
                frames.append(packet(SERVER_IP, CLIENT_IP, chat_port, client_port, server_seq, b"", 0x12,
                                     client_seq + 1))
                frames.append(packet(CLIENT_IP, SERVER_IP, client_port, chat_port, client_seq + 1, b"", 0x10,
                                     server_seq + 1))
                server_seq, client_seq = server_seq + 1, client_seq + 1
            elif event[0] == "c2s":
                frames.append(packet(CLIENT_IP, SERVER_IP, client_port, chat_port, client_seq, event[1], 0x18,
                                     server_seq))
                client_seq += len(event[1])
            else:
                frames.append(packet(SERVER_IP, CLIENT_IP, chat_port, client_port, server_seq, event[1], 0x18,
                                     client_seq))
                server_seq += len(event[1])
            for frame in frames:
                timestamp += 1
                records.append(struct.pack("<IIII", timestamp, 0, len(frame), len(frame)) + frame)
    return records


def added_records(timestamp):
    records = []
    for client_port, events in build_added_cases():
        server_seq, client_seq = 5000, 9000
        for event in events:
            frames = []
            if event[0] == "syn":
                frames.append(packet(CLIENT_IP, SERVER_IP, client_port, SERVER_PORT, client_seq, b"", 0x02, 0))
                frames.append(packet(SERVER_IP, CLIENT_IP, SERVER_PORT, client_port, server_seq, b"", 0x12,
                                     client_seq + 1))
                frames.append(packet(CLIENT_IP, SERVER_IP, client_port, SERVER_PORT, client_seq + 1, b"", 0x10,
                                     server_seq + 1))
                server_seq, client_seq = server_seq + 1, client_seq + 1
            elif event[0] == "fin":
                frames.append(packet(SERVER_IP, CLIENT_IP, SERVER_PORT, client_port, server_seq, b"", 0x11,
                                     client_seq))
                frames.append(packet(CLIENT_IP, SERVER_IP, client_port, SERVER_PORT, client_seq, b"", 0x11,
                                     server_seq + 1))
                frames.append(packet(SERVER_IP, CLIENT_IP, SERVER_PORT, client_port, server_seq + 1, b"", 0x10,
                                     client_seq + 1))
            elif event[0] == "skip":
                server_seq += event[1]
            else:
                frames.append(packet(SERVER_IP, CLIENT_IP, SERVER_PORT, client_port, server_seq, event[1], 0x18,
                                     client_seq))
                server_seq += len(event[1])
            for frame in frames:
                timestamp += 1
                records.append(struct.pack("<IIII", timestamp, 0, len(frame), len(frame)) + frame)
    return records


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: make_synthetic_pcap.py OUT.pcap")
    records = []
    timestamp = 1_700_000_000
    for case_index, (direction, segments) in enumerate(build_cases()):
        client_port = 50000 + case_index
        seq = 1000
        for segment in segments:
            if direction == "c2s":
                frame = packet(CLIENT_IP, SERVER_IP, client_port, SERVER_PORT, seq, segment)
            else:
                frame = packet(SERVER_IP, CLIENT_IP, SERVER_PORT, client_port, seq, segment)
            seq += len(segment)
            timestamp += 1
            records.append(struct.pack("<IIII", timestamp, 0, len(frame), len(frame)) + frame)
    records += added_records(timestamp)
    records += chat_records(timestamp + 1000)
    with open(sys.argv[1], "wb") as output:
        output.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for record in records:
            output.write(record)
    print(f"wrote {sys.argv[1]}: {len(records)} packets")


if __name__ == "__main__":
    main()
