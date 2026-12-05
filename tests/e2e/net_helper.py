"""Small network helpers executed inside the test network namespace.

This file is invoked by ``xdp_e2e.py`` through ``ip netns exec`` (for the
sender side) or directly (for the receiving side). Keeping the traffic
generation and inspection in a separate process makes "the original traffic
still reached the peer" an independent observation from the probe's pcapng.
"""

import argparse
import json
import os
import socket
import struct
import sys
import time

MARKER = b"NSMB"
MARKED_MARKER = b"NSMBT"
ETH_P_ALL = 0x0003
ETH_P_8021Q = 0x8100


def write_json(path, payload):
    temporary = "{}.tmp.{}".format(path, os.getpid())
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, path)


def payload_for(sequence, length):
    if length < 8:
        raise ValueError("payload length must be at least 8 bytes")
    filler = bytes(((sequence + index) & 0xFF) for index in range(length - 8))
    return MARKER + struct.pack(">I", sequence) + filler


def parse_payload(data):
    if len(data) < 8 or data[:4] != MARKER:
        return None
    sequence = struct.unpack(">I", data[4:8])[0]
    if data != payload_for(sequence, len(data)):
        return None
    return sequence


def force_socket_buffer(sock, option_name, fallback_number, size):
    option = getattr(socket, option_name, fallback_number)
    try:
        sock.setsockopt(socket.SOL_SOCKET, option, size)
    except OSError:
        pass


def receive_udp(args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # The receiver must not drop datagrams because of a small default socket
    # buffer; those drops would be a test artifact, not an XDP result.
    force_socket_buffer(sock, "SO_RCVBUFFORCE", 33, 8 * 1024 * 1024)
    sock.bind((args.bind, args.port))
    sock.settimeout(1.0)
    write_json(
        args.ready_file,
        {"pid": os.getpid(), "bind": args.bind, "port": args.port},
    )

    sequences = []
    seen = set()
    invalid = []
    duplicates = 0
    out_of_order = 0
    last_sequence = -1
    deadline = time.monotonic() + args.timeout

    while len(sequences) < args.count and time.monotonic() < deadline:
        try:
            data, _address = sock.recvfrom(65535)
        except socket.timeout:
            continue
        sequence = parse_payload(data)
        if sequence is None:
            invalid.append(len(data))
            continue
        if sequence in seen:
            duplicates += 1
        if sequence < last_sequence:
            out_of_order += 1
        sequences.append(sequence)
        seen.add(sequence)
        last_sequence = sequence

    expected = list(range(args.count))
    result = {
        "received": len(sequences),
        "expected": args.count,
        "invalid_lengths": invalid,
        "duplicates": duplicates,
        "out_of_order": out_of_order,
        "sequences": sequences,
        "complete": sequences == expected and not invalid and duplicates == 0,
    }
    write_json(args.out, result)

    if result["complete"]:
        print("recv-udp received={} ordered=yes".format(len(sequences)))
        return 0

    print(
        "recv-udp FAILED received={} expected={} invalid={} duplicates={} "
        "out_of_order={} first_sequences={}".format(
            len(sequences),
            args.count,
            invalid,
            duplicates,
            out_of_order,
            sequences[:16],
        )
    )
    return 1


def send_udp(args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    force_socket_buffer(sock, "SO_SNDBUFFORCE", 32, 8 * 1024 * 1024)
    sock.bind((args.src, 0))
    for sequence in range(args.count):
        payload = payload_for(sequence, args.payload_len)
        sent = sock.sendto(payload, (args.dst, args.port))
        if sent != len(payload):
            raise RuntimeError(
                "short UDP send for sequence {}: {} of {}".format(
                    sequence, sent, len(payload)
                )
            )
    print("send-udp sent={} dst={}:{}".format(args.count, args.dst, args.port))
    return 0


def send_raw(args):
    with open(args.frame_file, "rb") as handle:
        frame = handle.read()
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((args.iface, 0))
    for sequence in range(args.count):
        sent = sock.send(frame)
        if sent != len(frame):
            raise RuntimeError(
                "short raw send on {} (frame {} of {}): {} of {} bytes".format(
                    args.iface, sequence + 1, args.count, sent, len(frame)
                )
            )
        if args.interval:
            time.sleep(args.interval)
    print(
        "send-raw sent={} frames of {} bytes on {}".format(
            args.count, len(frame), args.iface
        )
    )
    return 0


def frame_ethertype(frame):
    if len(frame) < 14:
        return None
    outer = struct.unpack(">H", frame[12:14])[0]
    if outer == ETH_P_8021Q and len(frame) >= 18:
        return struct.unpack(">H", frame[16:18])[0]
    return outer


def receive_raw(args):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    force_socket_buffer(sock, "SO_RCVBUFFORCE", 33, 8 * 1024 * 1024)
    sock.bind((args.iface, 0))
    sock.settimeout(1.0)
    write_json(args.ready_file, {"pid": os.getpid(), "iface": args.iface})

    matches = []
    deadline = time.monotonic() + args.timeout
    while len(matches) < args.count and time.monotonic() < deadline:
        try:
            frame, address = sock.recvfrom(65535)
        except socket.timeout:
            continue
        if address[2] == socket.PACKET_OUTGOING:
            continue
        if frame_ethertype(frame) == args.ethertype:
            matches.append(len(frame))

    result = {
        "received": len(matches),
        "expected": args.count,
        "frame_lengths": matches,
    }
    write_json(args.out, result)

    if len(matches) == args.count:
        print(
            "recv-raw received={} ethertype=0x{:04x} lengths={}".format(
                len(matches), args.ethertype, matches
            )
        )
        return 0

    print(
        "recv-raw FAILED received={} expected={} lengths={}".format(
            len(matches), args.count, matches
        )
    )
    return 1


def send_frames(args):
    """Send every ``*.bin`` frame in a directory exactly once, in name order."""
    names = sorted(
        name for name in os.listdir(args.frame_dir) if name.endswith(".bin")
    )
    if not names:
        raise RuntimeError(
            "no .bin frame files in {}".format(args.frame_dir)
        )
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((args.iface, 0))
    total = 0
    for name in names:
        with open(os.path.join(args.frame_dir, name), "rb") as handle:
            frame = handle.read()
        sent = sock.send(frame)
        if sent != len(frame):
            raise RuntimeError(
                "short raw send on {} ({}): {} of {} bytes".format(
                    args.iface, name, sent, len(frame)
                )
            )
        total += 1
        if args.interval:
            time.sleep(args.interval)
    print(
        "send-frames sent={} frames from {} on {}".format(
            total, args.frame_dir, args.iface
        )
    )
    return 0


def recv_marked(args):
    """Count frames carrying ``MARKED_MARKER + 4-byte id`` and report missing ids.

    The receiver is an independent observation of XDP_PASS: it reads the
    interface after XDP and does not import any probe code. Only frames whose
    marker id is in the expected set are counted; background traffic is
    ignored.
    """
    expected = sorted(
        {int(value) for value in args.ids.split(",") if value.strip()}
    )
    if not expected:
        raise RuntimeError("--ids must contain at least one integer id")
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    force_socket_buffer(sock, "SO_RCVBUFFORCE", 33, 8 * 1024 * 1024)
    sock.bind((args.iface, 0))
    sock.settimeout(1.0)
    write_json(args.ready_file, {"pid": os.getpid(), "iface": args.iface})

    wanted = set(expected)
    seen = set()
    deadline = time.monotonic() + args.timeout
    while len(seen) < len(wanted) and time.monotonic() < deadline:
        try:
            frame, address = sock.recvfrom(65535)
        except socket.timeout:
            continue
        if address[2] == socket.PACKET_OUTGOING:
            continue
        marker_at = frame.find(MARKED_MARKER)
        if marker_at < 0 or marker_at + len(MARKED_MARKER) + 4 > len(frame):
            continue
        identifier = struct.unpack(
            ">I",
            frame[
                marker_at + len(MARKED_MARKER) : marker_at + len(MARKED_MARKER) + 4
            ],
        )[0]
        if identifier in wanted:
            seen.add(identifier)

    missing = sorted(wanted - seen)
    result = {
        "expected_ids": expected,
        "received_ids": sorted(seen),
        "missing_ids": missing,
    }
    write_json(args.out, result)

    if not missing:
        print(
            "recv-marked received={} ids={}".format(len(seen), sorted(seen))
        )
        return 0

    print(
        "recv-marked FAILED received={} missing={}".format(
            len(seen), missing
        )
    )
    return 1


def build_parser():
    parser = argparse.ArgumentParser(description="nsmBit e2e traffic helper")
    subparsers = parser.add_subparsers(dest="command", required=True)

    recv_udp = subparsers.add_parser("recv-udp")
    recv_udp.add_argument("--bind", required=True)
    recv_udp.add_argument("--port", type=int, required=True)
    recv_udp.add_argument("--count", type=int, required=True)
    recv_udp.add_argument("--timeout", type=float, required=True)
    recv_udp.add_argument("--out", required=True)
    recv_udp.add_argument("--ready-file", required=True)
    recv_udp.set_defaults(func=receive_udp)

    send = subparsers.add_parser("send-udp")
    send.add_argument("--src", required=True)
    send.add_argument("--dst", required=True)
    send.add_argument("--port", type=int, required=True)
    send.add_argument("--count", type=int, required=True)
    send.add_argument("--payload-len", type=int, default=64)
    send.set_defaults(func=send_udp)

    raw_send = subparsers.add_parser("send-raw")
    raw_send.add_argument("--iface", required=True)
    raw_send.add_argument("--frame-file", required=True)
    raw_send.add_argument("--count", type=int, default=1)
    raw_send.add_argument("--interval", type=float, default=0.0)
    raw_send.set_defaults(func=send_raw)

    raw_recv = subparsers.add_parser("recv-raw")
    raw_recv.add_argument("--iface", required=True)
    raw_recv.add_argument("--ethertype", required=True, type=lambda value: int(value, 0))
    raw_recv.add_argument("--count", type=int, required=True)
    raw_recv.add_argument("--timeout", type=float, required=True)
    raw_recv.add_argument("--out", required=True)
    raw_recv.add_argument("--ready-file", required=True)
    raw_recv.set_defaults(func=receive_raw)

    raw_frames = subparsers.add_parser("send-frames")
    raw_frames.add_argument("--iface", required=True)
    raw_frames.add_argument("--frame-dir", required=True)
    raw_frames.add_argument("--interval", type=float, default=0.0)
    raw_frames.set_defaults(func=send_frames)

    marked_recv = subparsers.add_parser("recv-marked")
    marked_recv.add_argument("--iface", required=True)
    marked_recv.add_argument("--ids", required=True)
    marked_recv.add_argument("--timeout", type=float, required=True)
    marked_recv.add_argument("--out", required=True)
    marked_recv.add_argument("--ready-file", required=True)
    marked_recv.set_defaults(func=recv_marked)

    return parser


def main():
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
