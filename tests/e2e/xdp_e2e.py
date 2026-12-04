#!/usr/bin/env python3
"""veth/netns end-to-end tests for the stage-0 probe.

The script runs as root on a GitHub-hosted Ubuntu runner. Every scenario
creates its own veth pair and network namespace, drives real packets, and
checks the probe's pcapng output with an independent reader. XDP attach mode is
read from the probe's startup line and reported verbatim; generic is never
presented as native.

Scenarios:
  capture    1000 numbered UDP datagrams: all captured in order, no drops, and
             the peer still receives all 1000 (XDP_PASS).
  vlan       one 802.1Q frame: the tag must survive into the pcapng.
  jumbo      one ~9000-byte frame with MTU 9000: must be captured intact.
  promisc    a frame addressed to a foreign MAC: captured with promisc on,
             must NOT be captured with --no-promisc.
  selfcheck  the self-check JSON is complete and truthful; promisc restored.

There is no skip path. A scenario that cannot run on the platform fails the
job and leaves its logs, pcapng and JSON in the artifacts directory.
"""

import argparse
import json
import os
import platform
import re
import resource
import shutil
import struct
import subprocess
import sys
import time
import traceback

try:
    from pcapng import PcapNgError, parse_pcapng
except ImportError as error:  # pragma: no cover - import wiring guard
    raise SystemExit("cannot import the local pcapng reader: {}".format(error))

HERE = os.path.dirname(os.path.abspath(__file__))
NET_HELPER = os.path.join(HERE, "net_helper.py")

HOST_MAC = "02:6e:73:6d:00:01"
NS_MAC = "02:6e:73:6d:00:02"
FOREIGN_MAC = "02:6e:73:6d:00:99"

HOST_IP = "10.200.0.1"
NS_IP = "10.200.0.2"
PREFIX = 24
UDP_PORT = 40123

UDP_COUNT = 1000
UDP_PAYLOAD_LEN = 64
UDP_FRAME_LEN = 14 + 20 + 8 + UDP_PAYLOAD_LEN

VLAN_ETHERTYPE = 0x88B5
MARKER = b"NSMB"


class Failure(Exception):
    """A test expectation failed with a message suitable for CI logs."""


def check(condition, message):
    if not condition:
        raise Failure(message)


def parse_fields(line):
    return dict(re.findall(r"(\w+)=(\S+)", line))


def write_json(path, payload):
    temporary = "{}.tmp.{}".format(path, os.getpid())
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, path)


def write_bytes(path, payload):
    with open(path, "wb") as handle:
        handle.write(payload)


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except FileNotFoundError:
        return ""


def run(command, check=True):
    print("+ {}".format(" ".join(command)), flush=True)
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if check and result.returncode != 0:
        raise Failure(
            "command failed with exit code {}: {}\n{}".format(
                result.returncode, " ".join(command), result.stdout
            )
        )
    return result


def run_quiet(command):
    return subprocess.run(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )


def wait_until(predicate, timeout, description, interval=0.05):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise Failure(
                "timed out after {:.1f}s waiting for {}".format(timeout, description)
            )
        time.sleep(interval)


def mac_bytes(text):
    parts = text.split(":")
    if len(parts) != 6:
        raise ValueError("invalid MAC address {!r}".format(text))
    return bytes(int(part, 16) for part in parts)


def ethernet_frame(destination, source, ethertype, payload, vlan_tci=None):
    frame = mac_bytes(destination) + mac_bytes(source)
    if vlan_tci is not None:
        frame += struct.pack(">H", 0x8100) + struct.pack(">H", vlan_tci)
    frame += struct.pack(">H", ethertype) + payload
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def parse_udp_frame(frame):
    if len(frame) < 14 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    if len(ip) < 20 or (ip[0] >> 4) != 4:
        return None
    header_len = (ip[0] & 0x0F) * 4
    if header_len < 20 or len(ip) < header_len + 8 or ip[9] != 17:
        return None
    udp = ip[header_len:]
    source_port, destination_port, udp_len = struct.unpack_from(">HHH", udp, 0)
    if udp_len < 8 or udp_len > len(udp):
        return None
    return source_port, destination_port, udp[8:udp_len]


def payload_for(sequence, length):
    filler = bytes(((sequence + index) & 0xFF) for index in range(length - 8))
    return MARKER + struct.pack(">I", sequence) + filler


class Context:
    def __init__(self, args):
        self.probe = os.path.abspath(args.probe)
        self.probe_style = args.probe_style
        self.artifacts = os.path.abspath(args.artifacts)
        self.os_label = args.os_label
        self.suffix = "{:04x}".format(os.getpid() & 0xFFFF)

    def art(self, name):
        return os.path.join(self.artifacts, name)


class VethTopology:
    """One isolated veth pair with the peer end inside a fresh netns."""

    def __init__(self, context, tag, mtu):
        self.context = context
        self.ns = "nsmbit-{}-{}".format(tag, context.suffix)
        self.host_if = "h{}{}".format(tag, context.suffix)
        self.ns_if = "n{}{}".format(tag, context.suffix)
        self.mtu = mtu
        self.created = False

    def _ns(self, *command):
        return ["ip", "netns", "exec", self.ns] + list(command)

    def create(self):
        run(["ip", "netns", "add", self.ns])
        self.created = True
        run(
            [
                "ip",
                "link",
                "add",
                self.host_if,
                "type",
                "veth",
                "peer",
                "name",
                self.ns_if,
            ]
        )
        run(["ip", "link", "set", self.ns_if, "netns", self.ns])

        run(["ip", "link", "set", "dev", self.host_if, "address", HOST_MAC])
        run(["ip", "link", "set", "dev", self.host_if, "mtu", str(self.mtu)])
        run(self._ns("ip", "link", "set", "dev", self.ns_if, "address", NS_MAC))
        run(self._ns("ip", "link", "set", "dev", self.ns_if, "mtu", str(self.mtu)))

        # No IPv6, so DAD/MLD cannot pollute the capture while it is running.
        run(["sysctl", "-w", "net.ipv6.conf.{}.disable_ipv6=1".format(self.host_if)])
        run(self._ns("sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=1"))
        run(self._ns("sysctl", "-w", "net.ipv6.conf.default.disable_ipv6=1"))
        run(
            self._ns(
                "sysctl",
                "-w",
                "net.ipv6.conf.{}.disable_ipv6=1".format(self.ns_if),
            )
        )

        run(
            [
                "ip",
                "addr",
                "add",
                "{}/{}".format(HOST_IP, PREFIX),
                "dev",
                self.host_if,
            ]
        )
        run(
            self._ns(
                "ip",
                "addr",
                "add",
                "{}/{}".format(NS_IP, PREFIX),
                "dev",
                self.ns_if,
            )
        )

        run(["ip", "link", "set", self.host_if, "up"])
        run(self._ns("ip", "link", "set", self.ns_if, "up"))
        run(self._ns("ip", "link", "set", "lo", "up"))

        # Permanent neighbours remove ARP from the capture; no sleep is used
        # to hide a race.
        run(
            [
                "ip",
                "neigh",
                "replace",
                NS_IP,
                "lladdr",
                NS_MAC,
                "dev",
                self.host_if,
                "nud",
                "permanent",
            ]
        )
        run(
            self._ns(
                "ip",
                "neigh",
                "replace",
                HOST_IP,
                "lladdr",
                HOST_MAC,
                "dev",
                self.ns_if,
                "nud",
                "permanent",
            )
        )

    def destroy(self):
        if not self.created:
            return
        run_quiet(["ip", "link", "set", self.host_if, "promisc", "off"])
        run_quiet(["ip", "netns", "del", self.ns])
        run_quiet(["ip", "link", "del", self.host_if])
        self.created = False


class CaptureProcess:
    """The probe under test, with its output written to a log file."""

    def __init__(self, context, arguments, log_path):
        command = [context.probe]
        if context.probe_style == "subcommand":
            command.append("capture")
        command.extend(arguments)
        print("+ {}".format(" ".join(command)), flush=True)
        self.log_path = log_path
        self.handle = open(log_path, "w", encoding="utf-8")
        self.process = subprocess.Popen(
            command, stdout=self.handle, stderr=subprocess.STDOUT
        )

    def log(self):
        return read_text(self.log_path)

    def wait_startup(self, timeout):
        def find_startup():
            for line in self.log().splitlines():
                if "backend=" in line and "mode=" in line:
                    return line
            if self.process.poll() is not None:
                raise Failure(
                    "probe exited with code {} before printing a startup line:\n{}".format(
                        self.process.returncode, self.log()
                    )
                )
            return None

        return wait_until(find_startup, timeout, "probe startup line")

    def wait(self, timeout):
        try:
            code = self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise Failure(
                "probe did not exit within {:.1f}s; log:\n{}".format(timeout, self.log())
            )
        finally:
            if not self.handle.closed:
                self.handle.close()
        return code

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        if not self.handle.closed:
            self.handle.close()


class HelperProcess:
    """net_helper.py running as a separate process (host or netns)."""

    def __init__(self, context, arguments, log_path):
        command = [sys.executable, NET_HELPER] + arguments
        print("+ {}".format(" ".join(command)), flush=True)
        self.log_path = log_path
        self.handle = open(log_path, "w", encoding="utf-8")
        self.process = subprocess.Popen(
            command, stdout=self.handle, stderr=subprocess.STDOUT
        )

    def log(self):
        return read_text(self.log_path)

    def wait_ready(self, ready_path, timeout):
        def ready():
            if os.path.exists(ready_path):
                return True
            if self.process.poll() is not None:
                raise Failure(
                    "helper exited with code {} before becoming ready:\n{}".format(
                        self.process.returncode, self.log()
                    )
                )
            return False

        wait_until(ready, timeout, "helper readiness ({})".format(ready_path))

    def wait(self, timeout):
        try:
            code = self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise Failure(
                "helper did not exit within {:.1f}s; log:\n{}".format(
                    timeout, self.log()
                )
            )
        finally:
            if not self.handle.closed:
                self.handle.close()
        return code

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        if not self.handle.closed:
            self.handle.close()


def summary_from_log(log):
    for line in log.splitlines():
        if line.startswith("capture_complete "):
            return parse_fields(line)
    return None


def tcpdump_open_check(path, expected_packets):
    executable = shutil.which("tcpdump")
    check(
        executable is not None,
        "tcpdump is required for the independent pcapng open check but is not installed",
    )
    result = subprocess.run(
        [executable, "-r", path, "-nn", "-t", "-q"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    check(
        result.returncode == 0,
        "tcpdump could not read {}: {}".format(path, result.stderr),
    )
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    check(
        len(lines) == expected_packets,
        "tcpdump decoded {} packets from {}, expected {}; stderr: {}".format(
            len(lines), path, expected_packets, result.stderr.strip()
        ),
    )
    lowered = result.stderr.lower()
    for needle in ("truncated", "corrupt", "invalid"):
        check(
            needle not in lowered,
            "tcpdump reported {} while reading {}: {}".format(
                needle, path, result.stderr.strip()
            ),
        )


def verify_udp_capture(path, expected_count):
    try:
        info = parse_pcapng(path)
    except PcapNgError as error:
        raise Failure("pcapng is not structurally valid: {}".format(error))

    check(info["has_shb"], "pcapng has no section header block")
    check(
        info["interfaces"] and info["interfaces"][0]["link_type"] == 1,
        "pcapng does not describe an Ethernet interface: {}".format(
            info["interfaces"]
        ),
    )
    packets = info["packets"]
    check(
        len(packets) == expected_count,
        "pcapng contains {} packets, expected {}".format(len(packets), expected_count),
    )

    sequences = []
    previous_timestamp = -1
    for index, packet in enumerate(packets):
        frame = packet["data"]
        check(
            packet["captured_len"] == len(frame),
            "record {} captured_len {} does not match frame length {}".format(
                index, packet["captured_len"], len(frame)
            ),
        )
        check(
            packet["timestamp_us"] >= previous_timestamp,
            "record {} timestamp went backwards".format(index),
        )
        previous_timestamp = packet["timestamp_us"]

        parsed = parse_udp_frame(frame)
        check(
            parsed is not None,
            "record {} is not a well-formed IPv4/UDP frame: {}".format(
                index, frame[:32].hex()
            ),
        )
        _source_port, destination_port, payload = parsed
        check(
            destination_port == UDP_PORT,
            "record {} has destination port {}, expected {}".format(
                index, destination_port, UDP_PORT
            ),
        )
        check(
            len(frame) == UDP_FRAME_LEN,
            "record {} has frame length {}, expected {}".format(
                index, len(frame), UDP_FRAME_LEN
            ),
        )
        check(
            packet["original_len"] == UDP_FRAME_LEN,
            "record {} original_len is {}, expected {}".format(
                index, packet["original_len"], UDP_FRAME_LEN
            ),
        )
        check(
            len(payload) == UDP_PAYLOAD_LEN and payload[:4] == MARKER,
            "record {} does not carry the expected UDP payload".format(index),
        )
        sequence = struct.unpack(">I", payload[4:8])[0]
        check(
            payload == payload_for(sequence, UDP_PAYLOAD_LEN),
            "record {} payload does not match its sequence number {}".format(
                index, sequence
            ),
        )
        sequences.append(sequence)

    expected_sequences = list(range(expected_count))
    check(
        sequences == expected_sequences,
        "captured UDP sequence numbers are not 0..{} in order; first divergence: {}".format(
            expected_count - 1, first_divergence(expected_sequences, sequences)
        ),
    )
    return {"packets": len(packets), "sequences": "0..{}".format(expected_count - 1)}


def first_divergence(expected, actual):
    for index, (left, right) in enumerate(zip(expected, actual)):
        if left != right:
            return "index {}: expected {}, got {}".format(index, left, right)
    if len(actual) != len(expected):
        return "length {} instead of {}".format(len(actual), len(expected))
    return "none"


def disable_vlan_offload(context, topology):
    ends = [
        ([], topology.host_if),
        (["ip", "netns", "exec", topology.ns], topology.ns_if),
    ]
    for prefix, iface in ends:
        for feature in ("txvlan", "rxvlan"):
            run(prefix + ["ethtool", "-K", iface, feature, "off"])
        output = run(prefix + ["ethtool", "-k", iface]).stdout
        features = {}
        for line in output.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                features[key.strip()] = value.strip()
        for key in ("tx-vlan-offload", "rx-vlan-offload"):
            value = features.get(key)
            check(
                value is not None and value.startswith("off"),
                "{}: {} is {!r} after disabling; VLAN tags would be moved out of the XDP frame".format(
                    iface, key, value
                ),
            )


def send_raw_in_namespace(context, topology, frame_path):
    return run(
        [
            "ip",
            "netns",
            "exec",
            topology.ns,
            sys.executable,
            NET_HELPER,
            "send-raw",
            "--iface",
            topology.ns_if,
            "--frame-file",
            frame_path,
        ]
    )


def scenario_capture(context):
    topology = VethTopology(context, "c1", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()
        output = context.art("capture-1000.pcapng")
        receiver_json = context.art("capture-1000.receiver.json")
        ready = context.art("capture-1000.receiver.ready")

        receiver = HelperProcess(
            context,
            [
                "recv-udp",
                "--bind",
                HOST_IP,
                "--port",
                str(UDP_PORT),
                "--count",
                str(UDP_COUNT),
                "--timeout",
                "60",
                "--out",
                receiver_json,
                "--ready-file",
                ready,
            ],
            context.art("capture-1000.receiver.log"),
        )
        receiver.wait_ready(ready, 20)

        capture = CaptureProcess(
            context,
            [
                "--iface",
                topology.host_if,
                "--output",
                output,
                "--count",
                str(UDP_COUNT),
                "--timeout",
                "60",
                "--snaplen",
                "9000",
            ],
            context.art("capture-1000.log"),
        )
        startup = capture.wait_startup(30)
        fields = parse_fields(startup)
        mode = fields.get("mode")
        check(
            mode in ("native", "generic"),
            "capture reported XDP mode {!r}, expected native or generic; log:\n{}".format(
                mode, capture.log()
            ),
        )
        check(
            fields.get("promisc") == "on",
            "capture did not enable promisc (promisc={!r}); startup line: {}".format(
                fields.get("promisc"), startup
            ),
        )

        run(
            [
                "ip",
                "netns",
                "exec",
                topology.ns,
                sys.executable,
                NET_HELPER,
                "send-udp",
                "--src",
                NS_IP,
                "--dst",
                HOST_IP,
                "--port",
                str(UDP_PORT),
                "--count",
                str(UDP_COUNT),
                "--payload-len",
                str(UDP_PAYLOAD_LEN),
            ]
        )

        code = capture.wait(90)
        log = capture.log()
        check(code == 0, "capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(
            summary is not None,
            "capture did not print capture_complete:\n{}".format(log),
        )
        check(
            summary.get("packets") == str(UDP_COUNT),
            "capture wrote {} packets, expected {}:\n{}".format(
                summary.get("packets"), UDP_COUNT, log
            ),
        )
        check(
            summary.get("drops") == "0",
            "capture reported drops={}, expected 0:\n{}".format(
                summary.get("drops"), log
            ),
        )
        check(
            summary.get("reason") == "count",
            "capture stopped for reason {!r}, expected count:\n{}".format(
                summary.get("reason"), log
            ),
        )

        receiver_code = receiver.wait(90)
        check(
            receiver_code == 0,
            "peer did not receive all UDP datagrams (exit {}); log:\n{}".format(
                receiver_code, receiver.log()
            ),
        )

        capture_result = verify_udp_capture(output, UDP_COUNT)
        tcpdump_open_check(output, UDP_COUNT)

        return {
            "mode": mode,
            "packets": UDP_COUNT,
            "drops": 0,
            "receiver": UDP_COUNT,
            "pcapng_bytes": os.path.getsize(output),
            "tcpdump_packets": UDP_COUNT,
            "sequences": capture_result["sequences"],
        }
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_vlan(context):
    topology = VethTopology(context, "v1", mtu=1500)
    receiver = None
    capture = None
    try:
        topology.create()
        disable_vlan_offload(context, topology)

        payload = b"NSMBVLAN" + bytes(index & 0xFF for index in range(64))
        frame = ethernet_frame(
            HOST_MAC, NS_MAC, VLAN_ETHERTYPE, payload, vlan_tci=100
        )
        frame_path = context.art("vlan.frame.bin")
        write_bytes(frame_path, frame)

        output = context.art("vlan.pcapng")
        receiver_json = context.art("vlan.receiver.json")
        ready = context.art("vlan.receiver.ready")

        receiver = HelperProcess(
            context,
            [
                "recv-raw",
                "--iface",
                topology.host_if,
                "--ethertype",
                hex(VLAN_ETHERTYPE),
                "--count",
                "1",
                "--timeout",
                "40",
                "--out",
                receiver_json,
                "--ready-file",
                ready,
            ],
            context.art("vlan.receiver.log"),
        )
        receiver.wait_ready(ready, 20)

        capture = CaptureProcess(
            context,
            [
                "--iface",
                topology.host_if,
                "--output",
                output,
                "--count",
                "1",
                "--timeout",
                "40",
                "--snaplen",
                "9000",
            ],
            context.art("vlan.log"),
        )
        startup = capture.wait_startup(30)
        fields = parse_fields(startup)
        check(
            fields.get("promisc") == "on",
            "VLAN capture did not enable promisc: {}".format(startup),
        )

        send_raw_in_namespace(context, topology, frame_path)

        code = capture.wait(60)
        log = capture.log()
        check(code == 0, "VLAN capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(summary is not None, "VLAN capture has no summary:\n{}".format(log))
        check(
            summary.get("packets") == "1",
            "VLAN capture wrote {} packets, expected 1:\n{}".format(
                summary.get("packets"), log
            ),
        )

        receiver_code = receiver.wait(60)
        check(
            receiver_code == 0,
            "the VLAN frame did not reach the peer stack (exit {}); XDP must PASS; log:\n{}".format(
                receiver_code, receiver.log()
            ),
        )

        try:
            info = parse_pcapng(output)
        except PcapNgError as error:
            raise Failure("VLAN pcapng is not structurally valid: {}".format(error))
        check(
            len(info["packets"]) == 1,
            "VLAN capture contains {} packets, expected 1".format(
                len(info["packets"])
            ),
        )
        packet = info["packets"][0]
        captured = packet["data"]
        check(
            captured == frame,
            "VLAN tag was not preserved. Sent {} bytes, captured {} bytes.\n"
            "sent:     {}\ncaptured: {}".format(
                len(frame), len(captured), frame.hex(), captured.hex()
            ),
        )
        check(
            packet["original_len"] == len(frame),
            "VLAN original_len is {}, expected {}".format(
                packet["original_len"], len(frame)
            ),
        )
        tcpdump_open_check(output, 1)
        return {
            "mode": fields.get("mode"),
            "frame_bytes": len(frame),
            "vlan_tci": 100,
            "tag_preserved": True,
        }
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_jumbo(context):
    topology = VethTopology(context, "j1", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()

        payload = b"NSMBJUMBO" + bytes(index & 0xFF for index in range(9000 - 14 - 9))
        frame = ethernet_frame(HOST_MAC, NS_MAC, VLAN_ETHERTYPE, payload)
        check(
            len(frame) == 9000,
            "internal error: jumbo frame is {} bytes, expected 9000".format(
                len(frame)
            ),
        )
        frame_path = context.art("jumbo.frame.bin")
        write_bytes(frame_path, frame)

        output = context.art("jumbo.pcapng")
        receiver_json = context.art("jumbo.receiver.json")
        ready = context.art("jumbo.receiver.ready")

        receiver = HelperProcess(
            context,
            [
                "recv-raw",
                "--iface",
                topology.host_if,
                "--ethertype",
                hex(VLAN_ETHERTYPE),
                "--count",
                "1",
                "--timeout",
                "40",
                "--out",
                receiver_json,
                "--ready-file",
                ready,
            ],
            context.art("jumbo.receiver.log"),
        )
        receiver.wait_ready(ready, 20)

        capture = CaptureProcess(
            context,
            [
                "--iface",
                topology.host_if,
                "--output",
                output,
                "--count",
                "1",
                "--timeout",
                "40",
                "--snaplen",
                "9000",
            ],
            context.art("jumbo.log"),
        )
        startup = capture.wait_startup(30)
        fields = parse_fields(startup)
        check(
            fields.get("promisc") == "on",
            "jumbo capture did not enable promisc: {}".format(startup),
        )

        try:
            send_raw_in_namespace(context, topology, frame_path)
        except Failure as error:
            raise Failure(
                "the ~9000-byte frame could not be transmitted on the veth pair; "
                "MTU/jumbo-frame support is required for FP-0.2: {}".format(error)
            )

        code = capture.wait(60)
        log = capture.log()
        check(code == 0, "jumbo capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(summary is not None, "jumbo capture has no summary:\n{}".format(log))
        check(
            summary.get("packets") == "1",
            "jumbo capture wrote {} packets, expected 1:\n{}".format(
                summary.get("packets"), log
            ),
        )

        receiver_code = receiver.wait(60)
        check(
            receiver_code == 0,
            "the jumbo frame did not reach the peer stack (exit {}); XDP must PASS; log:\n{}".format(
                receiver_code, receiver.log()
            ),
        )

        try:
            info = parse_pcapng(output)
        except PcapNgError as error:
            raise Failure("jumbo pcapng is not structurally valid: {}".format(error))
        check(
            len(info["packets"]) == 1,
            "jumbo capture contains {} packets, expected 1".format(
                len(info["packets"])
            ),
        )
        packet = info["packets"][0]
        check(
            len(packet["data"]) == 9000,
            "jumbo frame was truncated to {} bytes".format(len(packet["data"])),
        )
        check(
            packet["captured_len"] == 9000,
            "jumbo captured_len is {}, expected 9000".format(
                packet["captured_len"]
            ),
        )
        check(
            packet["original_len"] == 9000,
            "jumbo original_len is {}, expected 9000".format(
                packet["original_len"]
            ),
        )
        check(
            packet["data"] == frame,
            "jumbo frame content differs from the transmitted frame",
        )
        tcpdump_open_check(output, 1)
        return {
            "mode": fields.get("mode"),
            "frame_bytes": len(frame),
            "captured_bytes": 9000,
            "truncated": False,
        }
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_promisc(context):
    topology = VethTopology(context, "p1", mtu=1500)
    capture = None
    try:
        topology.create()

        payload = b"NSMBFOREIGN" + bytes(index & 0xFF for index in range(50))
        frame = ethernet_frame(FOREIGN_MAC, NS_MAC, VLAN_ETHERTYPE, payload)
        frame_path = context.art("promisc.frame.bin")
        write_bytes(frame_path, frame)

        # Case 1: promiscuous mode on (the probe default) must capture a frame
        # that is not addressed to the capture port.
        output_on = context.art("promisc-on.pcapng")
        capture = CaptureProcess(
            context,
            [
                "--iface",
                topology.host_if,
                "--output",
                output_on,
                "--count",
                "1",
                "--timeout",
                "40",
                "--snaplen",
                "9000",
            ],
            context.art("promisc-on.log"),
        )
        startup = capture.wait_startup(30)
        fields = parse_fields(startup)
        mode = fields.get("mode")
        check(
            fields.get("promisc") == "on",
            "promisc-on capture did not enable promisc: {}".format(startup),
        )
        send_raw_in_namespace(context, topology, frame_path)
        code = capture.wait(60)
        log = capture.log()
        check(
            code == 0,
            "promisc-on capture exited with code {}:\n{}".format(code, log),
        )
        summary = summary_from_log(log)
        check(summary is not None, "promisc-on capture has no summary:\n{}".format(log))
        check(
            summary.get("packets") == "1",
            "promisc-on capture wrote {} packets, expected 1:\n{}".format(
                summary.get("packets"), log
            ),
        )
        try:
            info = parse_pcapng(output_on)
        except PcapNgError as error:
            raise Failure("promisc-on pcapng is invalid: {}".format(error))
        check(
            len(info["packets"]) == 1,
            "promisc-on capture contains {} packets, expected 1".format(
                len(info["packets"])
            ),
        )
        check(
            info["packets"][0]["data"] == frame,
            "promisc-on captured a different frame than the one sent",
        )

        # A normal exit must restore the original interface flags.
        link_output = run(["ip", "-o", "link", "show", topology.host_if]).stdout
        check(
            "PROMISC" not in link_output.upper(),
            "promisc was not restored after a normal capture exit: {}".format(
                link_output.strip()
            ),
        )

        # Case 2: --no-promisc must not capture a foreign-MAC frame. This is
        # a hard assertion; the script has no skip path.
        output_off = context.art("promisc-off.pcapng")
        capture = CaptureProcess(
            context,
            [
                "--iface",
                topology.host_if,
                "--output",
                output_off,
                "--count",
                "1",
                "--timeout",
                "5",
                "--snaplen",
                "9000",
                "--no-promisc",
            ],
            context.art("promisc-off.log"),
        )
        startup = capture.wait_startup(30)
        fields = parse_fields(startup)
        check(
            fields.get("promisc") == "off",
            "--no-promisc capture did not report promisc=off: {}".format(startup),
        )
        send_raw_in_namespace(context, topology, frame_path)
        code = capture.wait(30)
        log = capture.log()
        check(
            code == 0,
            "promisc-off capture exited with code {}:\n{}".format(code, log),
        )
        summary = summary_from_log(log)
        check(summary is not None, "promisc-off capture has no summary:\n{}".format(log))
        try:
            info = parse_pcapng(output_off)
        except PcapNgError as error:
            raise Failure("promisc-off pcapng is invalid: {}".format(error))
        captured_off = len(info["packets"])
        if captured_off != 0:
            raise Failure(
                "promisc-off still captured {} foreign-MAC frame(s) (mode={}). "
                "Linux veth does not filter by destination MAC before XDP, so the "
                "GitHub-hosted runner cannot validate the negative promisc assertion. "
                "This must be treated as a platform limitation (evidence: {}); it is "
                "not skipped and not reported as a pass.".format(
                    captured_off, mode, output_off
                )
            )
        check(
            summary.get("packets") == "0",
            "promisc-off summary reports {} packets, expected 0:\n{}".format(
                summary.get("packets"), log
            ),
        )

        return {
            "mode": mode,
            "promisc_on_captured": 1,
            "promisc_off_captured": 0,
            "flags_restored": True,
        }
    finally:
        if capture is not None:
            capture.stop()
        topology.destroy()


def scenario_selfcheck(context):
    topology = VethTopology(context, "s1", mtu=9000)
    try:
        topology.create()
        report_path = context.art("selfcheck.json")
        run(
            [
                context.probe,
                "selfcheck",
                "--iface",
                topology.host_if,
                "--json",
                report_path,
            ]
        )

        with open(report_path, "r", encoding="utf-8") as handle:
            report = json.load(handle)

        check(
            report.get("schema_version") == "0.1-poc",
            "unexpected schema_version {}".format(report.get("schema_version")),
        )
        kernel_release = run(["uname", "-r"]).stdout.strip()
        check(
            report.get("kernel") == kernel_release,
            "selfcheck kernel {} does not match uname -r {}".format(
                report.get("kernel"), kernel_release
            ),
        )
        check(
            report.get("iface") == topology.host_if,
            "selfcheck iface {} does not match {}".format(
                report.get("iface"), topology.host_if
            ),
        )
        check(
            report.get("driver") == "veth",
            "selfcheck driver is {!r}, expected 'veth'".format(report.get("driver")),
        )
        check(
            report.get("mtu") == 9000,
            "selfcheck mtu is {!r}, expected 9000".format(report.get("mtu")),
        )
        check(
            report.get("snaplen_recommendation") == 9018,
            "selfcheck snaplen_recommendation is {!r}, expected 9018 for MTU 9000".format(
                report.get("snaplen_recommendation")
            ),
        )
        ring_buffer = report.get("ring_buffer", {})
        check(
            ring_buffer.get("size_bytes") == 8 * 1024 * 1024,
            "selfcheck ring_buffer.size_bytes is {!r}".format(
                ring_buffer.get("size_bytes")
            ),
        )
        check(
            ring_buffer.get("drops_on_full") is True,
            "selfcheck ring_buffer.drops_on_full must be true",
        )

        promisc = report.get("promisc_details", {})
        check(
            report.get("promisc") is True and promisc.get("supported") is True,
            "selfcheck did not verify promiscuous mode: {!r}".format(promisc),
        )
        check(
            promisc.get("enabled") is True and promisc.get("restored") is True,
            "selfcheck did not enable and restore promiscuous mode: {!r}".format(
                promisc
            ),
        )

        vlan = report.get("vlan_offload", {})
        check(
            vlan.get("status") in ("queried", "unknown"),
            "selfcheck vlan_offload.status is {!r}".format(vlan.get("status")),
        )
        if vlan.get("status") == "unknown":
            check(
                bool(vlan.get("reason")),
                "unknown VLAN offload state must carry a reason",
            )

        xdp_mode = report.get("xdp_mode")
        check(
            xdp_mode in ("native", "generic", "unsupported", "unknown"),
            "selfcheck xdp_mode is {!r}".format(xdp_mode),
        )
        xdp_details = report.get("xdp_details", {})
        if xdp_mode in ("native", "generic"):
            check(
                xdp_details.get("attach_succeeded") is True,
                "selfcheck claims xdp_mode={} but attach_succeeded is not true".format(
                    xdp_mode
                ),
            )
            check(
                xdp_details.get("attached_and_detached") is True,
                "selfcheck did not detach the XDP program cleanly",
            )
        else:
            check(
                xdp_details.get("attach_succeeded") is False,
                "selfcheck reports xdp_mode={} but attach_succeeded is true".format(
                    xdp_mode
                ),
            )
            check(
                bool(xdp_details.get("reason")),
                "unsupported/unknown XDP mode must carry a truthful reason",
            )
            print(
                "selfcheck truthfully reported xdp_mode={}: {}".format(
                    xdp_mode, xdp_details.get("reason")
                )
            )

        check(
            isinstance(report.get("limitations"), list),
            "selfcheck limitations must be a list",
        )
        check(
            report.get("iface_index") is not None,
            "selfcheck iface_index must be present for an existing interface",
        )

        link_output = run(["ip", "-o", "link", "show", topology.host_if]).stdout
        check(
            "PROMISC" not in link_output.upper(),
            "selfcheck left promiscuous mode enabled: {}".format(
                link_output.strip()
            ),
        )

        return {
            "xdp_mode": xdp_mode,
            "driver": report.get("driver"),
            "mtu": report.get("mtu"),
            "ring_buffer_bytes": ring_buffer.get("size_bytes"),
            "promisc_restored": True,
        }
    finally:
        topology.destroy()


SCENARIOS = {
    "capture": scenario_capture,
    "vlan": scenario_vlan,
    "jumbo": scenario_jumbo,
    "promisc": scenario_promisc,
    "selfcheck": scenario_selfcheck,
}


def prepare_host():
    try:
        resource.setrlimit(
            resource.RLIMIT_MEMLOCK, (resource.RLIM_INFINITY, resource.RLIM_INFINITY)
        )
    except (ValueError, OSError) as error:
        print("warning: could not raise RLIMIT_MEMLOCK: {}".format(error))
    for key in ("net.core.rmem_max", "net.core.wmem_max"):
        run(["sysctl", "-w", "{}=16777216".format(key)])


def build_parser():
    parser = argparse.ArgumentParser(description="nsmBit veth/netns end-to-end tests")
    parser.add_argument("--probe", required=True, help="path to the probe binary")
    parser.add_argument(
        "--probe-style",
        choices=("subcommand", "flattened"),
        default="subcommand",
        help="'subcommand' for nsmbit-probe, 'flattened' for the poc-* binaries",
    )
    parser.add_argument("--artifacts", required=True, help="artifact directory")
    parser.add_argument(
        "--scenario",
        action="append",
        choices=sorted(SCENARIOS),
        dest="scenarios",
        help="scenario to run (repeatable); defaults to all",
    )
    parser.add_argument(
        "--os-label",
        default=platform.platform(),
        help="label recorded in summary.json",
    )
    return parser


def main():
    args = build_parser().parse_args()
    if os.geteuid() != 0:
        print("error: this test creates netns/veth and needs root", file=sys.stderr)
        return 2
    if not os.path.isfile(args.probe) or not os.access(args.probe, os.X_OK):
        print(
            "error: probe binary is missing or not executable: {}".format(args.probe),
            file=sys.stderr,
        )
        return 2

    scenarios = args.scenarios or ["capture", "vlan", "jumbo", "selfcheck", "promisc"]
    os.makedirs(args.artifacts, exist_ok=True)
    context = Context(args)
    prepare_host()

    results = []
    for name in scenarios:
        try:
            details = SCENARIOS[name](context)
            results.append({"scenario": name, "status": "pass", "details": details})
            print(
                "[PASS] {}: {}".format(name, json.dumps(details, sort_keys=True)),
                flush=True,
            )
        except Exception as error:  # noqa: BLE001 - every failure must be recorded
            results.append(
                {
                    "scenario": name,
                    "status": "fail",
                    "error": str(error),
                    "traceback": traceback.format_exc(),
                }
            )
            print("[FAIL] {}: {}".format(name, error), flush=True)

    summary = {
        "os_label": args.os_label,
        "kernel": run(["uname", "-r"]).stdout.strip(),
        "probe": context.probe,
        "probe_style": context.probe_style,
        "scenarios": [
            {"scenario": item["scenario"], "status": item["status"]}
            for item in results
        ],
        "failures": [
            item["scenario"] for item in results if item["status"] != "pass"
        ],
    }
    write_json(os.path.join(args.artifacts, "results.json"), results)
    write_json(os.path.join(args.artifacts, "summary.json"), summary)

    failures = [item for item in results if item["status"] != "pass"]
    print(
        "e2e summary: {} scenario(s), {} failure(s)".format(
            len(results), len(failures)
        )
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
