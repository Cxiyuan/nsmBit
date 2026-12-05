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
  promisc    cloud acceptance for promiscuous mode (D-008 / user decision A):
             a frame addressed to a foreign MAC is captured with the default
             promisc on; interface flags are restored after exit; --no-promisc
             truthfully reports promisc=off. Linux veth runs XDP before the
             destination-MAC filter, so the same frame may still reach XDP
             with promisc off; that platform behavior is asserted for
             consistency and recorded, not judged as the real-NIC negative.
  selfcheck  the self-check JSON is complete and truthful; promisc restored.
  permissions
             probe-written pcapng, selfcheck JSON and logs are exactly 0600.
  signals    SIGINT and SIGTERM finalise the pcapng, report reason=signal,
             exit 0, restore promisc and detach XDP; the peer still receives
             every frame (XDP_PASS).
  snaplen    `--snaplen 64` truncates the captured bytes; `--snaplen 65535`
             with a 20,000-byte frame proves the value reached the eBPF config
             map (a missing write would fall back to the 9000-byte default).
  ring-overflow
             SIGSTOP the userspace consumer, send 300 jumbo frames, resume and
             stop: drops must be counted, captured + kernel_drops must equal
             300, and the peer must receive all 300 originals (XDP_PASS).
  selfcheck-internal
             a CI-generated fixture with a missing map/program in the embedded
             eBPF object must be reported as unknown with the real reason, never
             as unsupported.
  selfcheck-package
             extract the CI-built FP-0.3 package, verify its contents, modes,
             SHA256SUMS and archive mode, then run the documented
             scripts/selfcheck/run-selfcheck.sh wrapper on a veth pair and check
             the JSON, pcapng, logs, summary and tar archive it produces.
  promisc-real-hw
             manual-only negative assertion on a real NIC: with promisc off, a
             foreign-MAC frame must NOT be captured. Requires
             NSMBIT_REAL_HW=1 plus --real-hw-iface/--real-hw-inject-iface and
             is never selected by cloud CI. Status: 未验证（缺实机入口） /
             unverified (missing real hardware entry; D-008).

There is no skip path. A scenario that cannot run on the platform fails the
job and leaves its logs, pcapng and JSON in the artifacts directory. Every
probe-written evidence file is asserted to be mode 0600 by the scenario and by
the upload composite action; the e2e runner chowns root-owned files to the
runner user before upload without widening any mode. The cloud `promisc`
scenario deliberately does not assert the real-NIC negative result; that
assertion lives in `promisc-real-hw` and is marked unverified until it is run
on real hardware.

Promisc platform acceptance matrix (D-008; user decision A, 2026-12-05):
  GitHub-hosted KVM/veth:
    - verified by scenario_promisc: default promisc capture works, the
      promisc=off startup line is truthful, and original interface flags are
      restored after exit;
    - verified by scenario_selfcheck: `selfcheck` reports promisc and xdp_mode
      truthfully and restores promisc;
    - foreign-MAC delivery with promisc off is recorded as veth behavior
      (XDP runs before the MAC filter); it is not a product pass/fail.
  Real NIC (physical / VM with a MAC-filtering NIC):
    - negative assertion implemented in scenario_promisc_real_hw, manual-only;
    - status: 未验证（缺实机入口） / unverified (missing real hardware entry).
      Do not report it as passed or as "already adapted" until it runs on
      real hardware.
  Other platforms (ESXi / real KVM / cloud host / 1G mirror port):
    - unverified (missing real hardware entry; see D-006/D-007).
"""

import argparse
import hashlib
import json
import os
import platform
import re
import resource
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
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

# Manual real-hardware switch. Cloud CI must leave this unset; the
# promisc-real-hw scenario refuses to run without it (D-008).
REAL_HW_ENV = "NSMBIT_REAL_HW"


class Failure(Exception):
    """A test expectation failed with a message suitable for CI logs."""


def check(condition, message):
    if not condition:
        raise Failure(message)


def parse_fields(line):
    return dict(re.findall(r"(\w+)=(\S+)", line))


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


def write_bytes(path, payload):
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(descriptor, "wb") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(payload)


def assert_file_mode(path, expected, label):
    check(os.path.exists(path), "{} does not exist: {}".format(label, path))
    mode = stat.S_IMODE(os.stat(path).st_mode)
    check(
        mode == expected,
        "{} {} has mode 0o{:o}, expected 0o{:o}; evidence must not be widened".format(
            label, path, mode, expected
        ),
    )


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def open_private_log(path):
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    os.fchmod(descriptor, 0o600)
    return os.fdopen(descriptor, "w", encoding="utf-8")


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


def promisc_enabled(iface):
    """Return True when IFF_PROMISC is set, parsed from the ip link flags."""
    output = run(["ip", "-o", "link", "show", iface]).stdout
    match = re.search(r"<([^>]*)>", output)
    check(
        match is not None,
        "could not parse the link flags of {} from: {}".format(iface, output),
    )
    return "PROMISC" in match.group(1).split(",")


def sysfs_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()
    except FileNotFoundError:
        return None


def interface_mac(iface):
    address = sysfs_text("/sys/class/net/{}/address".format(iface))
    check(
        address is not None and len(address.split(":")) == 6,
        "could not read a MAC address for {}".format(iface),
    )
    return address


def ensure_real_nic(iface, role):
    """Fail closed when a manual real-hardware run points at a virtual NIC."""
    check(
        os.path.isdir("/sys/class/net/{}".format(iface)),
        "{} interface {!r} does not exist".format(role, iface),
    )
    driver_link = "/sys/class/net/{}/driver".format(iface)
    check(
        os.path.islink(driver_link),
        "{} interface {!r} has no {}; a real NIC is required for "
        "promisc-real-hw (D-008)".format(role, iface, driver_link),
    )
    driver = os.path.basename(os.readlink(driver_link))
    check(
        driver != "veth",
        "{} interface {!r} uses driver veth; promisc-real-hw is the real-NIC "
        "negative assertion and must not be pointed at the cloud veth "
        "topology".format(role, iface),
    )
    check(
        os.path.isdir("/sys/class/net/{}/device".format(iface)),
        "{} interface {!r} has no /sys/class/net/{}/device; a real NIC is "
        "required for promisc-real-hw (D-008)".format(role, iface, iface),
    )
    return driver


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
        self.selfcheck_probe = os.path.abspath(args.selfcheck_probe or args.probe)
        self.probe_style = args.probe_style
        self.artifacts = os.path.abspath(args.artifacts)
        self.os_label = args.os_label
        self.suffix = "{:04x}".format(os.getpid() & 0xFFFF)
        self.package_tar = args.package_tar
        self.package_sha256 = args.package_sha256
        self.real_hw_iface = args.real_hw_iface
        self.real_hw_inject_iface = args.real_hw_inject_iface
        self.real_hw_timeout = args.real_hw_timeout
        self.real_hw_interval = args.real_hw_interval
        self.real_hw_frames = args.real_hw_frames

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

    def __init__(self, context, arguments, log_path, env=None):
        command = [context.probe]
        if context.probe_style == "subcommand":
            command.append("capture")
        command.extend(arguments)
        print("+ {}".format(" ".join(command)), flush=True)
        self.log_path = log_path
        self.handle = open_private_log(log_path)
        self.process = subprocess.Popen(
            command, stdout=self.handle, stderr=subprocess.STDOUT, env=env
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

    def send_signal(self, signum):
        check(
            self.process.poll() is None,
            "cannot send signal {}: probe already exited".format(signum),
        )
        self.process.send_signal(signum)

    @property
    def pid(self):
        return self.process.pid


class HelperProcess:
    """net_helper.py running as a separate process (host or netns)."""

    def __init__(self, context, arguments, log_path):
        command = [sys.executable, NET_HELPER] + arguments
        print("+ {}".format(" ".join(command)), flush=True)
        self.log_path = log_path
        self.handle = open_private_log(log_path)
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


def process_state(pid):
    """Return the kernel state letter from /proc/<pid>/status (T is stopped)."""
    text = read_text("/proc/{}/status".format(pid))
    for line in text.splitlines():
        if line.startswith("State:"):
            return line.split()[1]
    return None


def wait_process_state(pid, expected, timeout, description):
    return wait_until(
        lambda: process_state(pid) == expected,
        timeout,
        "{} (state {})".format(description, expected),
    )


def xdp_program_attached(iface):
    """Return (attached, ip output) using iproute2's XDP flag reporting."""
    output = run(["ip", "-o", "link", "show", "dev", iface]).stdout
    return "prog/xdp" in output, output


def assert_xdp_detached(iface, label):
    attached, output = xdp_program_attached(iface)
    check(
        not attached,
        "{}: an XDP program is still attached to {} after the probe exited:\n{}".format(
            label, iface, output
        ),
    )


def assert_evidence_modes(paths):
    for label, path in paths:
        assert_file_mode(path, 0o600, label)


def send_raw_burst(context, topology, frame_path, count, interval=0.0):
    arguments = [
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
        "--count",
        str(count),
    ]
    if interval:
        arguments.extend(["--interval", "{:.4f}".format(interval)])
    return run(arguments)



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
        assert_file_mode(output, 0o600, "capture pcapng")
        assert_file_mode(context.art("capture-1000.log"), 0o600, "capture log")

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
        assert_file_mode(output, 0o600, "frame pcapng")
        assert_file_mode(context.art("vlan.log"), 0o600, "VLAN capture log")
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
        assert_file_mode(output, 0o600, "frame pcapng")
        assert_file_mode(context.art("jumbo.log"), 0o600, "jumbo capture log")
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
    """Cloud acceptance for promiscuous mode (D-008 / user decision A).

    The GitHub-hosted runner is a KVM guest with veth pairs. Linux veth runs
    XDP before the destination-MAC filter, so a foreign-MAC frame can reach
    XDP even when IFF_PROMISC is off. The cloud criterion is therefore:

      1. default promisc on: the foreign-MAC frame is captured;
      2. --no-promisc: the startup line truthfully reports promisc=off;
      3. the interface flags are restored to their original state after exit;
      4. if veth still delivers the foreign frame to XDP with promisc off, the
         captured bytes must be the exact frame sent, and the observed
         behavior is recorded in results.json. It is not reported as a pass
         for real-NIC MAC filtering.

    The real-NIC negative assertion (zero foreign-MAC frames with promisc off)
    lives in scenario_promisc_real_hw behind NSMBIT_REAL_HW=1 and is
    unverified until real hardware is available. This is an acceptance-scope
    adjustment recorded in D-008, not a weakened assertion.
    """
    topology = VethTopology(context, "p1", mtu=1500)
    capture = None
    try:
        topology.create()
        check(
            not promisc_enabled(topology.host_if),
            "fresh veth {} unexpectedly starts with PROMISC; the restore check "
            "would not prove anything".format(topology.host_if),
        )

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
            mode in ("native", "generic"),
            "promisc-on capture reported XDP mode {!r}, expected native or "
            "generic: {}".format(mode, startup),
        )
        check(
            fields.get("promisc") == "on",
            "promisc-on capture did not enable promisc: {}".format(startup),
        )
        check(
            promisc_enabled(topology.host_if),
            "promisc-on startup reports promisc=on but IFF_PROMISC is not set "
            "on {}".format(topology.host_if),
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

        # A normal exit must restore the original interface flags (fresh veth:
        # promisc off).
        check(
            not promisc_enabled(topology.host_if),
            "promisc was not restored after a normal capture exit on {}".format(
                topology.host_if
            ),
        )

        # Case 2: --no-promisc must truthfully report promisc=off. The cloud
        # criterion stops there: veth has no destination-MAC filter before XDP,
        # so whether the frame reaches XDP is platform behavior to record.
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
        check(
            not promisc_enabled(topology.host_if),
            "--no-promisc startup set IFF_PROMISC on {}".format(topology.host_if),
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
        check(
            summary.get("reason") in ("count", "timeout"),
            "promisc-off capture stopped for reason {!r}, expected count or "
            "timeout:\n{}".format(summary.get("reason"), log),
        )
        try:
            info = parse_pcapng(output_off)
        except PcapNgError as error:
            raise Failure("promisc-off pcapng is invalid: {}".format(error))
        captured_off = len(info["packets"])
        check(
            captured_off <= 1,
            "promisc-off capture contains {} packets, but only one foreign-MAC "
            "frame was sent".format(captured_off),
        )
        check(
            summary.get("packets") == str(captured_off),
            "promisc-off summary reports {} packets but the pcapng contains "
            "{}:\n{}".format(summary.get("packets"), captured_off, log),
        )
        if captured_off == 1:
            packet = info["packets"][0]
            check(
                packet["data"] == frame,
                "promisc-off captured a different frame than the foreign-MAC "
                "frame sent",
            )
            check(
                packet["captured_len"] == len(frame)
                and packet["original_len"] == len(frame),
                "promisc-off captured_len/original_len do not match the frame "
                "length {}".format(len(frame)),
            )
            veth_behavior = "captured_after_xdp_before_mac_filter"
            print(
                "[INFO] promisc: veth delivered the foreign-MAC frame to XDP "
                "with promisc=off (mode={}). Linux veth runs XDP before the "
                "destination-MAC filter, so this is the documented veth "
                "behavior, not a real-NIC negative result. Real-NIC negative "
                "assertion: unverified (missing real hardware entry; D-008).".format(
                    mode
                ),
                flush=True,
            )
        else:
            veth_behavior = "not_delivered_to_xdp"
            print(
                "[INFO] promisc: veth did not deliver the foreign-MAC frame to "
                "XDP with promisc=off. The cloud criterion only requires the "
                "promisc flag to be truthful; the real-NIC negative assertion "
                "remains unverified (missing real hardware entry; D-008).",
                flush=True,
            )

        check(
            not promisc_enabled(topology.host_if),
            "promisc was not restored after the --no-promisc capture exit on "
            "{}".format(topology.host_if),
        )
        assert_evidence_modes(
            [
                ("promisc-on pcapng", output_on),
                ("promisc-off pcapng", output_off),
                ("promisc-on log", context.art("promisc-on.log")),
                ("promisc-off log", context.art("promisc-off.log")),
            ]
        )

        return {
            "mode": mode,
            "promisc_on_captured": 1,
            "promisc_off_observed_captured": captured_off,
            "veth_behavior": veth_behavior,
            "flags_restored": True,
            "promisc_off_is_a_product_assertion": False,
            "real_nic_negative_assertion": (
                "未验证（缺实机入口）; unverified (missing real hardware "
                "entry; D-008)"
            ),
        }
    finally:
        if capture is not None:
            capture.stop()
        topology.destroy()


def scenario_promisc_real_hw(context):
    """Manual real-NIC negative assertion (D-008; unverified in cloud CI).

    Setup requirements (manual, outside GitHub-hosted runners):
      - a real capture NIC on an isolated L2 segment or mirror port;
      - a second real NIC on the same L2 segment for injection;
      - both NICs must not be veth; the capture NIC must start with promisc off.

    Run as root with the explicit switch, for example:
      sudo --preserve-env=PATH,NSMBIT_REAL_HW NSMBIT_REAL_HW=1 \
        python3 tests/e2e/xdp_e2e.py \
        --probe target/debug/nsmbit-probe --probe-style subcommand \
        --artifacts artifacts-promisc-real \
        --scenario promisc-real-hw \
        --real-hw-iface eth1 --real-hw-inject-iface eth2

    With promisc on, at least one injected foreign-MAC frame must be captured
    (positive control, also proves the L2 path). With --no-promisc, zero
    injected foreign-MAC frames may be captured (the negative assertion).
    """
    check(
        os.environ.get(REAL_HW_ENV) == "1",
        "promisc-real-hw is manual-only and must not run in cloud CI; set "
        "{} = 1 and provide --real-hw-iface/--real-hw-inject-iface on a real "
        "NIC (D-008)".format(REAL_HW_ENV),
    )
    check(
        bool(context.real_hw_iface) and bool(context.real_hw_inject_iface),
        "promisc-real-hw requires --real-hw-iface (capture NIC) and "
        "--real-hw-inject-iface (peer NIC on the same L2 segment)",
    )
    check(
        context.real_hw_timeout > 0,
        "--real-hw-timeout must be greater than zero",
    )
    check(
        context.real_hw_frames > 0,
        "--real-hw-frames must be greater than zero",
    )
    check(
        context.real_hw_interval >= 0,
        "--real-hw-interval must not be negative",
    )
    check(
        context.real_hw_frames * context.real_hw_interval
        < context.real_hw_timeout,
        "test configuration would send frames after the capture exits: "
        "{} frames * {:.3f}s must be shorter than the {:.3f}s timeout".format(
            context.real_hw_frames,
            context.real_hw_interval,
            context.real_hw_timeout,
        ),
    )

    capture_driver = ensure_real_nic(context.real_hw_iface, "capture")
    inject_driver = ensure_real_nic(context.real_hw_inject_iface, "inject")
    source_mac = interface_mac(context.real_hw_inject_iface)
    check(
        not promisc_enabled(context.real_hw_iface),
        "promisc-real-hw requires the capture interface to start with promisc "
        "off; turn it off explicitly before the run so the negative assertion "
        "is meaningful",
    )

    frame_paths = []
    frames = []
    for sequence in range(context.real_hw_frames):
        payload = (
            b"NSMBREAL"
            + struct.pack(">I", sequence)
            + bytes(index & 0xFF for index in range(48))
        )
        frame = ethernet_frame(FOREIGN_MAC, source_mac, VLAN_ETHERTYPE, payload)
        frame_path = context.art(
            "promisc-real-hw-{:04d}.frame.bin".format(sequence)
        )
        write_bytes(frame_path, frame)
        frame_paths.append(frame_path)
        frames.append(frame)
    frame_set = set(frames)

    def is_injected(frame):
        """Match an injected frame, tolerating one 802.1Q tag from the L2 path."""
        if frame in frame_set:
            return True
        if len(frame) >= 18 and frame[12:14] == b"\x81\x00":
            return frame[:12] + frame[16:] in frame_set
        return False

    def run_capture(tag, promisc):
        output = context.art("promisc-real-hw-{}.pcapng".format(tag))
        arguments = [
            "--iface",
            context.real_hw_iface,
            "--output",
            output,
            "--timeout",
            "{:.1f}".format(context.real_hw_timeout),
            "--snaplen",
            "128",
        ]
        if not promisc:
            arguments.append("--no-promisc")
        capture = CaptureProcess(
            context, arguments, context.art("promisc-real-hw-{}.log".format(tag))
        )
        try:
            startup = capture.wait_startup(30)
            fields = parse_fields(startup)
            check(
                fields.get("promisc") == ("on" if promisc else "off"),
                "promisc-real-hw {} capture reported promisc={!r}, expected "
                "{!r}: {}".format(
                    tag,
                    fields.get("promisc"),
                    "on" if promisc else "off",
                    startup,
                ),
            )
            check(
                fields.get("mode") in ("native", "generic"),
                "promisc-real-hw {} capture reported XDP mode {!r}, expected "
                "native or generic: {}".format(tag, fields.get("mode"), startup),
            )
            observed_promisc = promisc_enabled(context.real_hw_iface)
            check(
                observed_promisc == promisc,
                "promisc-real-hw {} reports promisc={} but IFF_PROMISC is {} "
                "on {}".format(
                    tag,
                    "on" if promisc else "off",
                    "set" if observed_promisc else "clear",
                    context.real_hw_iface,
                ),
            )
            send_started = time.monotonic()
            for frame_path in frame_paths:
                run(
                    [
                        sys.executable,
                        NET_HELPER,
                        "send-raw",
                        "--iface",
                        context.real_hw_inject_iface,
                        "--frame-file",
                        frame_path,
                    ]
                )
                if context.real_hw_interval:
                    time.sleep(context.real_hw_interval)
            send_elapsed = time.monotonic() - send_started
            check(
                send_elapsed < context.real_hw_timeout,
                "promisc-real-hw {} injected frames for {:.2f}s, which is not "
                "shorter than the {:.2f}s capture timeout; increase "
                "--real-hw-timeout so every frame is sent while the capture "
                "is running".format(
                    tag, send_elapsed, context.real_hw_timeout
                ),
            )
            code = capture.wait(context.real_hw_timeout + 30)
            log = capture.log()
            check(
                code == 0,
                "promisc-real-hw {} capture exited with code {}:\n{}".format(
                    tag, code, log
                ),
            )
            summary = summary_from_log(log)
            check(
                summary is not None,
                "promisc-real-hw {} capture has no summary:\n{}".format(tag, log),
            )
            check(
                summary.get("reason") == "timeout",
                "promisc-real-hw {} capture stopped for reason {!r}, expected "
                "timeout:\n{}".format(tag, summary.get("reason"), log),
            )
            try:
                info = parse_pcapng(output)
            except PcapNgError as error:
                raise Failure(
                    "promisc-real-hw {} pcapng is invalid: {}".format(tag, error)
                )
            check(
                summary.get("packets") == str(len(info["packets"])),
                "promisc-real-hw {} summary reports {} packets but the pcapng "
                "contains {}:\n{}".format(
                    tag,
                    summary.get("packets"),
                    len(info["packets"]),
                    log,
                ),
            )
            matched = [
                packet["data"]
                for packet in info["packets"]
                if is_injected(packet["data"])
            ]
            return {
                "tag": tag,
                "mode": fields.get("mode"),
                "sent": len(frames),
                "captured_packets": len(info["packets"]),
                "matched_frames": len(matched),
                "drops": summary.get("drops"),
                "pcapng": output,
            }
        finally:
            capture.stop()

    positive = run_capture("on", promisc=True)
    check(
        positive["matched_frames"] >= 1,
        "promisc-real-hw positive control failed: promisc on captured none of "
        "the {} injected foreign-MAC frames. Verify the L2 path/port mirroring "
        "and that the inject NIC is on the same segment".format(len(frames)),
    )
    check(
        not promisc_enabled(context.real_hw_iface),
        "promisc was not restored to off after the positive-control capture",
    )

    negative = run_capture("off", promisc=False)
    check(
        negative["matched_frames"] == 0,
        "real-NIC negative assertion failed: promisc off captured {} of {} "
        "foreign-MAC frame(s). A real NIC is expected to filter by "
        "destination MAC before XDP; this must be investigated, not "
        "reported as passed".format(negative["matched_frames"], len(frames)),
    )
    check(
        not promisc_enabled(context.real_hw_iface),
        "promisc state changed after the negative capture",
    )

    return {
        "capture_iface": context.real_hw_iface,
        "capture_driver": capture_driver,
        "inject_iface": context.real_hw_inject_iface,
        "inject_driver": inject_driver,
        "positive_control": positive,
        "negative": negative,
        "real_nic_negative_assertion": "passed",
    }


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
        assert_file_mode(report_path, 0o600, "selfcheck JSON")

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
        check(
            promisc.get("was_enabled_before") is False,
            "selfcheck reported was_enabled_before={!r} on a fresh veth; the "
            "truthful value is False".format(promisc.get("was_enabled_before")),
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


def run_selfcheck_report(context, iface, report_path, log_path=None):
    command = [
        context.selfcheck_probe,
        "selfcheck",
        "--iface",
        iface,
        "--json",
        report_path,
    ]
    if log_path is None:
        run(command)
    else:
        handle = open_private_log(log_path)
        try:
            result = subprocess.run(
                command, stdout=handle, stderr=subprocess.STDOUT, text=True
            )
        finally:
            handle.close()
        check(
            result.returncode == 0,
            "selfcheck exited with code {}; log:\n{}".format(
                result.returncode, read_text(log_path)
            ),
        )
    with open(report_path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def assert_selfcheck_attach_roundtrip(context, iface, report_path, label):
    """Prove no stale XDP program remains by attaching/detaching again."""
    report = run_selfcheck_report(context, iface, report_path)
    details = report.get("xdp_details", {})
    check(
        details.get("attach_succeeded") is True,
        "{}: selfcheck could not attach a fresh XDP program; an earlier probe "
        "may have left one attached: mode={!r} reason={!r}".format(
            label, report.get("xdp_mode"), details.get("reason")
        ),
    )
    check(
        details.get("attached_and_detached") is True,
        "{}: selfcheck could not detach its fresh XDP program: {!r}".format(
            label, details
        ),
    )
    assert_file_mode(report_path, 0o600, "{} selfcheck JSON".format(label))
    return report


def scenario_permissions(context):
    """Stat every probe-written evidence file: modes must be exactly 0600."""
    topology = VethTopology(context, "pm", mtu=1500)
    capture = None
    try:
        topology.create()
        output = context.art("permissions.pcapng")
        capture_log = context.art("permissions.log")
        capture = CaptureProcess(
            context,
            [
                "--iface",
                topology.host_if,
                "--output",
                output,
                "--count",
                "0",
                "--timeout",
                "1",
                "--snaplen",
                "9000",
            ],
            capture_log,
        )
        capture.wait_startup(30)
        code = capture.wait(30)
        check(code == 0, "permissions capture exited with code {}".format(code))
        summary = summary_from_log(capture.log())
        check(
            summary is not None and summary.get("reason") == "timeout",
            "permissions capture did not finish by timeout:\n{}".format(
                capture.log()
            ),
        )
        info = parse_pcapng(output)
        check(info["has_shb"] and len(info["packets"]) == 0, "permissions pcapng is not valid")

        selfcheck_json = context.art("permissions-selfcheck.json")
        selfcheck_log = context.art("permissions-selfcheck.log")
        report = run_selfcheck_report(
            context, topology.host_if, selfcheck_json, selfcheck_log
        )
        check(
            report.get("xdp_mode") in ("native", "generic"),
            "permissions selfcheck did not attach XDP: {!r}".format(
                report.get("xdp_mode")
            ),
        )

        assert_evidence_modes(
            [
                ("pcapng", output),
                ("capture log", capture_log),
                ("selfcheck JSON", selfcheck_json),
                ("selfcheck log", selfcheck_log),
            ]
        )
        return {
            "pcapng_mode": "0600",
            "selfcheck_json_mode": "0600",
            "capture_log_mode": "0600",
            "selfcheck_log_mode": "0600",
            "packets": 0,
            "xdp_mode": report.get("xdp_mode"),
        }
    finally:
        if capture is not None:
            capture.stop()
        topology.destroy()


def scenario_signals(context):
    """SIGINT/SIGTERM: finalise pcapng, reason=signal, exit 0, clean up flags."""
    topology = VethTopology(context, "sg", mtu=1500)
    receiver = None
    capture = None
    try:
        topology.create()
        frame = ethernet_frame(
            HOST_MAC,
            NS_MAC,
            VLAN_ETHERTYPE,
            b"NSMBSIGNAL" + bytes(index & 0xFF for index in range(80)),
        )
        frame_path = context.art("signals.frame.bin")
        write_bytes(frame_path, frame)
        results = {}

        for tag, signum in (("sigint", signal.SIGINT), ("sigterm", signal.SIGTERM)):
            output = context.art("signals-{}.pcapng".format(tag))
            capture_log = context.art("signals-{}.log".format(tag))
            receiver_json = context.art("signals-{}.receiver.json".format(tag))
            ready = context.art("signals-{}.receiver.ready".format(tag))

            receiver = HelperProcess(
                context,
                [
                    "recv-raw",
                    "--iface",
                    topology.host_if,
                    "--ethertype",
                    hex(VLAN_ETHERTYPE),
                    "--count",
                    "5",
                    "--timeout",
                    "30",
                    "--out",
                    receiver_json,
                    "--ready-file",
                    ready,
                ],
                context.art("signals-{}.receiver.log".format(tag)),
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
                    "1000",
                    "--timeout",
                    "60",
                    "--snaplen",
                    "9000",
                ],
                capture_log,
            )
            startup = capture.wait_startup(30)
            fields = parse_fields(startup)
            check(
                fields.get("mode") in ("native", "generic"),
                "{} startup reported mode {!r}: {}".format(
                    tag, fields.get("mode"), startup
                ),
            )
            check(
                fields.get("promisc") == "on",
                "{} capture did not enable promisc: {}".format(tag, startup),
            )

            send_raw_burst(context, topology, frame_path, 5)
            receiver_code = receiver.wait(30)
            check(
                receiver_code == 0,
                "{}: the peer did not receive all 5 frames before the signal; "
                "XDP must PASS:\n{}".format(tag, receiver.log()),
            )

            capture.send_signal(signum)
            code = capture.wait(30)
            log = capture.log()
            check(code == 0, "{} capture exited with code {}:\n{}".format(tag, code, log))
            summary = summary_from_log(log)
            check(summary is not None, "{} has no capture_complete:\n{}".format(tag, log))
            check(
                summary.get("reason") == "signal",
                "{} stopped for reason {!r}, expected signal:\n{}".format(
                    tag, summary.get("reason"), log
                ),
            )
            check(
                summary.get("packets") == "5",
                "{} wrote {} packets, expected 5:\n{}".format(
                    tag, summary.get("packets"), log
                ),
            )
            check(
                summary.get("drops") == "0",
                "{} reported drops={}, expected 0:\n{}".format(
                    tag, summary.get("drops"), log
                ),
            )

            info = parse_pcapng(output)
            check(
                len(info["packets"]) == 5,
                "{} pcapng contains {} packets, expected 5".format(
                    tag, len(info["packets"])
                ),
            )
            for index, packet in enumerate(info["packets"]):
                check(
                    packet["data"] == frame,
                    "{} pcapng record {} differs from the sent frame".format(tag, index),
                )
                check(
                    packet["captured_len"] == len(frame)
                    and packet["original_len"] == len(frame),
                    "{} pcapng record {} lengths differ from {}".format(
                        tag, index, len(frame)
                    ),
                )
            tcpdump_open_check(output, 5)

            check(
                not promisc_enabled(topology.host_if),
                "{}: promisc was not restored after the signal exit".format(tag),
            )
            assert_xdp_detached(topology.host_if, tag)
            assert_selfcheck_attach_roundtrip(
                context,
                topology.host_if,
                context.art("signals-{}-after-selfcheck.json".format(tag)),
                tag,
            )
            assert_evidence_modes(
                [
                    ("{} pcapng".format(tag), output),
                    ("{} capture log".format(tag), capture_log),
                ]
            )
            results[tag] = {
                "signal": signum,
                "reason": summary.get("reason"),
                "packets": 5,
                "exit_code": code,
                "promisc_restored": True,
                "xdp_detached": True,
            }
            capture = None
            receiver = None

        return results
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_snaplen(context):
    """`--snaplen 64` truncates; `65535` proves the config map reached eBPF.

    With a 20,000-byte frame and `--snaplen 65535`, a missing config-map write
    would fall back to the eBPF default (9000) and the pcapng capture length
    would be 9000. Seeing 20000 therefore proves the userspace value reached
    the eBPF `config` map, not just the pcapng interface metadata.
    """
    topology = VethTopology(context, "sn", mtu=21000)
    receiver = None
    capture = None
    try:
        topology.create()
        cases = [
            {"tag": "64", "snaplen": 64, "frame_len": 9000, "captured": 64},
            {
                "tag": "65535",
                "snaplen": 65535,
                "frame_len": 20000,
                "captured": 20000,
            },
        ]
        results = []
        for case in cases:
            tag = case["tag"]
            frame_len = case["frame_len"]
            payload = b"NSMBSNAP" + bytes(
                (index & 0xFF) for index in range(frame_len - 14 - 8)
            )
            frame = ethernet_frame(HOST_MAC, NS_MAC, VLAN_ETHERTYPE, payload)
            check(
                len(frame) == frame_len,
                "internal error: snaplen frame is {} bytes, expected {}".format(
                    len(frame), frame_len
                ),
            )
            frame_path = context.art("snaplen-{}.frame.bin".format(tag))
            write_bytes(frame_path, frame)

            output = context.art("snaplen-{}.pcapng".format(tag))
            capture_log = context.art("snaplen-{}.log".format(tag))
            receiver_json = context.art("snaplen-{}.receiver.json".format(tag))
            ready = context.art("snaplen-{}.receiver.ready".format(tag))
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
                    "60",
                    "--out",
                    receiver_json,
                    "--ready-file",
                    ready,
                ],
                context.art("snaplen-{}.receiver.log".format(tag)),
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
                    "60",
                    "--snaplen",
                    str(case["snaplen"]),
                ],
                capture_log,
            )
            startup = capture.wait_startup(30)
            check(
                "snaplen={}".format(case["snaplen"]) in startup,
                "snaplen {} startup line does not report the requested value: "
                "{}".format(case["snaplen"], startup),
            )
            send_raw_in_namespace(context, topology, frame_path)
            code = capture.wait(60)
            log = capture.log()
            check(
                code == 0,
                "snaplen {} capture exited with code {}:\n{}".format(tag, code, log),
            )
            receiver_code = receiver.wait(60)
            check(
                receiver_code == 0,
                "snaplen {} frame did not reach the peer; XDP must PASS:\n{}".format(
                    tag, receiver.log()
                ),
            )
            summary = summary_from_log(log)
            check(
                summary is not None and summary.get("packets") == "1",
                "snaplen {} summary is not packets=1:\n{}".format(tag, log),
            )
            info = parse_pcapng(output)
            check(
                info["interfaces"][0]["snaplen"] == case["snaplen"],
                "snaplen {} pcapng IDB reports {}, expected {}".format(
                    tag, info["interfaces"][0]["snaplen"], case["snaplen"]
                ),
            )
            check(
                len(info["packets"]) == 1,
                "snaplen {} pcapng contains {} packets, expected 1".format(
                    tag, len(info["packets"])
                ),
            )
            packet = info["packets"][0]
            check(
                packet["captured_len"] == case["captured"],
                "snaplen {} captured_len is {}, expected {}".format(
                    tag, packet["captured_len"], case["captured"]
                ),
            )
            check(
                packet["original_len"] == frame_len,
                "snaplen {} original_len is {}, expected {}".format(
                    tag, packet["original_len"], frame_len
                ),
            )
            check(
                packet["data"] == frame[: case["captured"]],
                "snaplen {} captured bytes differ from the transmitted frame".format(
                    tag
                ),
            )
            tcpdump_open_check(output, 1)
            assert_evidence_modes(
                [
                    ("snaplen {} pcapng".format(tag), output),
                    ("snaplen {} capture log".format(tag), capture_log),
                ]
            )
            results.append(
                {
                    "snaplen": case["snaplen"],
                    "frame_bytes": frame_len,
                    "captured_len": packet["captured_len"],
                    "original_len": packet["original_len"],
                    "config_map_proved": case["snaplen"] == 65535,
                }
            )
            capture = None
            receiver = None
        return {"cases": results}
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_ring_overflow(context):
    """Stop userspace with SIGSTOP, fill the ring, then verify honest drops.

    The eBPF program keeps running while the userspace process is stopped.
    Jumbo frames use the 65551-byte ring slot, so 300 frames overflow the 8 MiB
    ring deterministically. Every original frame must still reach the peer
    (XDP_PASS), the pcapng must contain exactly the records that were copied,
    and `captured + kernel_drops` must equal the number of frames sent.
    """
    sent_count = 300
    topology = VethTopology(context, "ro", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()
        payload = b"NSMBRING" + bytes(index & 0xFF for index in range(9000 - 14 - 8))
        frame = ethernet_frame(HOST_MAC, NS_MAC, VLAN_ETHERTYPE, payload)
        check(len(frame) == 9000, "internal error: ring frame is {} bytes".format(len(frame)))
        frame_path = context.art("ring-overflow.frame.bin")
        write_bytes(frame_path, frame)

        output = context.art("ring-overflow.pcapng")
        capture_log = context.art("ring-overflow.log")
        receiver_json = context.art("ring-overflow.receiver.json")
        ready = context.art("ring-overflow.receiver.ready")

        receiver = HelperProcess(
            context,
            [
                "recv-raw",
                "--iface",
                topology.host_if,
                "--ethertype",
                hex(VLAN_ETHERTYPE),
                "--count",
                str(sent_count),
                "--timeout",
                "60",
                "--out",
                receiver_json,
                "--ready-file",
                ready,
            ],
            context.art("ring-overflow.receiver.log"),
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
                "1000000",
                "--timeout",
                "60",
                "--snaplen",
                "9000",
            ],
            capture_log,
        )
        capture.wait_startup(30)

        # Stop the userspace consumer without touching the kernel XDP program.
        capture.send_signal(signal.SIGSTOP)
        wait_process_state(capture.pid, "T", 10, "probe to stop for overflow")
        send_raw_burst(context, topology, frame_path, sent_count)

        receiver_code = receiver.wait(60)
        check(
            receiver_code == 0,
            "ring overflow: the peer did not receive all {} original frames; "
            "XDP must PASS:\n{}".format(sent_count, receiver.log()),
        )

        capture.send_signal(signal.SIGCONT)
        wait_until(
            lambda: process_state(capture.pid) != "T",
            10,
            "probe to resume after overflow",
        )
        capture.send_signal(signal.SIGINT)
        code = capture.wait(60)
        log = capture.log()
        check(code == 0, "ring-overflow capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(summary is not None, "ring-overflow has no capture_complete:\n{}".format(log))
        check(
            summary.get("reason") == "signal",
            "ring-overflow reason is {!r}, expected signal:\n{}".format(
                summary.get("reason"), log
            ),
        )
        check(
            summary.get("user_drops") == "0",
            "ring-overflow reported user_drops={}, expected 0:\n{}".format(
                summary.get("user_drops"), log
            ),
        )
        kernel_drops = int(summary.get("kernel_drops", "-1"))
        captured = int(summary.get("packets", "-1"))
        check(
            kernel_drops > 0,
            "ring-overflow produced kernel_drops={}, expected > 0; the ring did "
            "not overflow:\n{}".format(kernel_drops, log),
        )
        check(
            captured + kernel_drops == sent_count,
            "ring-overflow accounting is inconsistent: captured {} + kernel_drops "
            "{} != sent {}:\n{}".format(captured, kernel_drops, sent_count, log),
        )
        check(
            summary.get("drops") == str(kernel_drops),
            "ring-overflow summary drops={} does not equal kernel_drops={}:\n{}".format(
                summary.get("drops"), kernel_drops, log
            ),
        )

        info = parse_pcapng(output)
        check(
            len(info["packets"]) == captured,
            "ring-overflow pcapng contains {} packets but summary reports {}:\n{}".format(
                len(info["packets"]), captured, log
            ),
        )
        for index, packet in enumerate(info["packets"]):
            check(
                packet["data"] == frame,
                "ring-overflow pcapng record {} differs from the sent frame".format(
                    index
                ),
            )
            check(
                packet["captured_len"] == 9000 and packet["original_len"] == 9000,
                "ring-overflow record {} lengths are {}/{}".format(
                    index, packet["captured_len"], packet["original_len"]
                ),
            )
        tcpdump_open_check(output, captured)
        check(
            not promisc_enabled(topology.host_if),
            "ring-overflow: promisc was not restored after the signal exit",
        )
        assert_xdp_detached(topology.host_if, "ring-overflow")
        assert_selfcheck_attach_roundtrip(
            context,
            topology.host_if,
            context.art("ring-overflow-after-selfcheck.json"),
            "ring-overflow",
        )
        assert_evidence_modes(
            [
                ("ring-overflow pcapng", output),
                ("ring-overflow capture log", capture_log),
            ]
        )
        return {
            "sent": sent_count,
            "captured": captured,
            "kernel_drops": kernel_drops,
            "receiver": sent_count,
            "xdp_pass": True,
            "reason": summary.get("reason"),
        }
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


EM_BPF = 0xF7
ELF_MAGIC = b"\x7fELF"


def embedded_ebpf_object_bounds(data):
    """Locate the single relocatable eBPF object embedded in the probe binary."""
    candidates = []
    offset = 0
    while True:
        start = data.find(ELF_MAGIC, offset)
        if start < 0:
            break
        if start + 64 <= len(data):
            e_type = int.from_bytes(data[start + 16 : start + 18], "little")
            e_machine = int.from_bytes(data[start + 18 : start + 20], "little")
            if e_type == 1 and e_machine == EM_BPF:
                section_offset = int.from_bytes(
                    data[start + 0x28 : start + 0x30], "little"
                )
                section_entry_size = int.from_bytes(
                    data[start + 0x3A : start + 0x3C], "little"
                )
                section_count = int.from_bytes(
                    data[start + 0x3C : start + 0x3E], "little"
                )
                end = start + section_offset + section_entry_size * section_count
                check(
                    end <= len(data),
                    "embedded eBPF object at {} ends past the binary ({} > {})".format(
                        start, end, len(data)
                    ),
                )
                candidates.append((start, end))
        offset = start + 1
    check(
        len(candidates) == 1,
        "expected exactly one embedded eBPF object, found {}".format(
            len(candidates)
        ),
    )
    return candidates[0]


def patch_embedded_object(source, destination, replacements, fixture_dir):
    with open(source, "rb") as handle:
        data = bytearray(handle.read())
    start, end = embedded_ebpf_object_bounds(data)
    region = bytes(data[start:end])
    for old, new in replacements:
        check(
            len(old) == len(new),
            "fixture replacement must keep BTF/string offsets stable: {!r} -> {!r}".format(
                old, new
            ),
        )
        count = region.count(old)
        check(
            count > 0,
            "fixture target {!r} does not occur in the embedded eBPF object".format(
                old
            ),
        )
        region = region.replace(old, new)
    data[start:end] = region
    os.makedirs(fixture_dir, exist_ok=True)
    os.chmod(fixture_dir, 0o700)
    target = os.path.join(fixture_dir, os.path.basename(destination))
    write_bytes(target, bytes(data))
    os.chmod(target, 0o700)
    check(
        os.access(target, os.X_OK),
        "patched probe fixture is not executable: {}".format(target),
    )
    return target


def scenario_selfcheck_internal(context):
    """Missing map/program inside the embedded object must be `unknown`.

    The fixture is the real CI-built binary with a same-length rename inside
    the embedded eBPF ELF string/BTF tables. No source file and no environment
    hook is used; the probe's own `Internal` classification must win over an
    `unsupported` platform claim, and the real reason must survive into JSON.
    """
    topology = VethTopology(context, "in", mtu=1500)
    fixture_dir = tempfile.mkdtemp(prefix="nsmbit-internal-")
    try:
        topology.create()
        cases = [
            {
                "tag": "missing-config-map",
                "replacements": [(b"config", b"confix")],
                "reason_needles": ("config", "missing"),
            },
            {
                "tag": "missing-program",
                "replacements": [(b"xdp_capture", b"xdp_capturX")],
                "reason_needles": ("xdp_capture", "missing"),
            },
        ]
        results = []
        for case in cases:
            tag = case["tag"]
            binary = patch_embedded_object(
                context.probe,
                "nsmbit-probe-{}".format(tag),
                case["replacements"],
                fixture_dir,
            )
            report_path = context.art("selfcheck-internal-{}.json".format(tag))
            report_log = context.art("selfcheck-internal-{}.log".format(tag))
            handle = open_private_log(report_log)
            try:
                result = subprocess.run(
                    [
                        binary,
                        "selfcheck",
                        "--iface",
                        topology.host_if,
                        "--json",
                        report_path,
                    ],
                    stdout=handle,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
            finally:
                handle.close()
            log = read_text(report_log)
            check(
                result.returncode == 0,
                "{}: selfcheck exited with code {} (an existing iface with an "
                "internal object error must still write JSON):\n{}".format(
                    tag, result.returncode, log
                ),
            )
            with open(report_path, "r", encoding="utf-8") as stream:
                report = json.load(stream)
            mode = report.get("xdp_mode")
            check(
                mode == "unknown",
                "{}: xdp_mode is {!r}, expected 'unknown' for an internal eBPF "
                "object error; 'unsupported' would blame the platform:\n{}".format(
                    tag, mode, log
                ),
            )
            details = report.get("xdp_details", {})
            reason = details.get("reason") or ""
            for needle in case["reason_needles"]:
                check(
                    needle in reason,
                    "{}: xdp_details.reason {!r} does not contain {!r}\n{}".format(
                        tag, reason, needle, log
                    ),
                )
            check(
                details.get("attach_succeeded") is False,
                "{}: attach_succeeded must be false: {!r}".format(tag, details),
            )
            assert_file_mode(report_path, 0o600, "{} selfcheck JSON".format(tag))
            assert_file_mode(report_log, 0o600, "{} selfcheck log".format(tag))
            results.append(
                {
                    "case": tag,
                    "xdp_mode": mode,
                    "reason": reason,
                    "segment": "internal",
                }
            )
        return {"cases": results}
    finally:
        shutil.rmtree(fixture_dir, ignore_errors=True)
        topology.destroy()


def read_sha256_file(path, label):
    text = read_text(path).strip()
    fields = text.split()
    check(bool(fields), "{} is empty: {}".format(label, path))
    value = fields[0]
    check(
        re.fullmatch(r"[0-9a-fA-F]{64}", value) is not None,
        "{} does not start with a SHA256 hex digest: {!r}".format(label, text),
    )
    return value.lower()


def check_package_members(tar_path):
    expected_modes = {
        "nsmbit-probe": 0o755,
        "scripts/selfcheck/run-selfcheck.sh": 0o755,
        "scripts/selfcheck/USAGE.md": 0o644,
        "SHA256SUMS": 0o644,
    }
    with tarfile.open(tar_path, "r:gz") as archive:
        members = archive.getmembers()
        check(bool(members), "self-check package archive is empty")
        top = members[0].name.split("/", 1)[0]
        check(
            all(member.name == top or member.name.startswith(top + "/") for member in members),
            "self-check package members escape the top-level directory {}".format(top),
        )
        by_name = {}
        for member in members:
            relative = member.name[len(top) :].lstrip("/")
            by_name[relative] = member
        check(
            "" in by_name and by_name[""].isdir(),
            "self-check package is missing the top-level directory {}: {}".format(
                top, sorted(by_name)
            ),
        )
        expected_dirs = {"scripts", "scripts/selfcheck"}
        expected_files = set(expected_modes)
        check(
            set(by_name) == {""} | expected_dirs | expected_files,
            "self-check package contents are {!r}, expected exactly {!r}".format(
                sorted(by_name), sorted({""} | expected_dirs | expected_files)
            ),
        )
        for directory in expected_dirs:
            check(
                by_name[directory].isdir(),
                "self-check package member {} must be a directory".format(directory),
            )
        for name, expected_mode in expected_modes.items():
            member = by_name[name]
            check(
                member.isfile(),
                "self-check package member {} must be a regular file".format(name),
            )
            actual = member.mode & 0o777
            check(
                actual == expected_mode,
                "self-check package member {} has mode 0o{:o}, expected 0o{:o}".format(
                    name, actual, expected_mode
                ),
            )
        return top, {name: by_name[name].mode & 0o777 for name in expected_modes}


def xdp_attached_quiet(iface):
    """Poll `ip link` without printing every command into the CI log."""
    result = subprocess.run(
        ["ip", "-o", "link", "show", "dev", iface],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return result.returncode == 0 and "prog/xdp" in result.stdout


def wait_for_packaged_capture_attach(outdir, iface, process, log_path, timeout):
    """Wait for the wrapper's selfcheck to finish, then for capture XDP attach.

    The startup line is not used as the readiness signal because stdout goes
    through tee and buffering must not decide when traffic starts. The
    selfcheck JSON is written only after selfcheck's own attach/detach and
    promisc restore; polling IFF/XDP after that distinguishes the long-lived
    capture attach from the short selfcheck attach.
    """
    report_path = os.path.join(outdir, "selfcheck.json")

    def selfcheck_finished():
        if os.path.exists(report_path):
            return True
        if process.poll() is not None:
            raise Failure(
                "run-selfcheck.sh exited with code {} before writing {}:\n{}".format(
                    process.returncode, report_path, read_text(log_path)
                )
            )
        return False

    wait_until(selfcheck_finished, timeout, "run-selfcheck selfcheck.json")

    def capture_attached():
        if process.poll() is not None:
            raise Failure(
                "run-selfcheck.sh exited with code {} before the capture XDP "
                "attach:\n{}".format(process.returncode, read_text(log_path))
            )
        if xdp_attached_quiet(iface):
            return True
        # Fallback: the capture startup line is printed after attach. This
        # covers iproute2 builds that do not expose prog/xdp on `ip -o link`.
        for name in os.listdir(outdir):
            if name.startswith(".capture.log."):
                text = read_text(os.path.join(outdir, name))
                if "backend=" in text and "mode=" in text:
                    return True
        return False

    wait_until(capture_attached, timeout, "run-selfcheck capture XDP attach")


def scenario_selfcheck_package(context):
    """Run the delivered package through its documented wrapper on a veth."""
    check(
        bool(context.package_tar),
        "selfcheck-package requires --package-tar from the CI packaging job",
    )
    check(
        bool(context.package_sha256),
        "selfcheck-package requires --package-sha256 from the CI packaging job",
    )
    package_tar = os.path.abspath(context.package_tar)
    package_sha = os.path.abspath(context.package_sha256)
    check(os.path.isfile(package_tar), "package archive is missing: {}".format(package_tar))
    check(os.path.isfile(package_sha), "package SHA256 file is missing: {}".format(package_sha))

    expected_tar_sha = read_sha256_file(package_sha, "package SHA256 file")
    actual_tar_sha = sha256_file(package_tar)
    check(
        actual_tar_sha == expected_tar_sha,
        "package archive SHA256 {} does not match published {}".format(
            actual_tar_sha, expected_tar_sha
        ),
    )
    top, package_modes = check_package_members(package_tar)

    extract_dir = context.art("package-extracted")
    os.makedirs(extract_dir, mode=0o700, exist_ok=True)
    os.chmod(extract_dir, 0o700)
    with tarfile.open(package_tar, "r:gz") as archive:
        archive.extractall(extract_dir)
    package_dir = os.path.join(extract_dir, top)
    # The checksum file is relative to the package root.
    result = subprocess.run(
        ["sha256sum", "-c", "SHA256SUMS"],
        cwd=package_dir,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    check(
        result.returncode == 0,
        "package SHA256SUMS verification failed:\n{}".format(result.stdout),
    )
    wrapper = os.path.join(package_dir, "scripts", "selfcheck", "run-selfcheck.sh")
    assert_file_mode(wrapper, 0o755, "packaged run-selfcheck.sh")
    assert_file_mode(os.path.join(package_dir, "nsmbit-probe"), 0o755, "packaged probe")

    topology = VethTopology(context, "pk", mtu=9000)
    receiver = None
    wrapper_process = None
    try:
        topology.create()
        frame = ethernet_frame(
            HOST_MAC,
            NS_MAC,
            VLAN_ETHERTYPE,
            b"NSMBPKG" + bytes(index & 0xFF for index in range(80)),
        )
        frame_path = context.art("selfcheck-package.frame.bin")
        write_bytes(frame_path, frame)

        outdir = context.art("selfcheck-run")
        check(not os.path.exists(outdir), "selfcheck outdir already exists: {}".format(outdir))
        wrapper_log = context.art("selfcheck-wrapper.log")
        receiver_json = context.art("selfcheck-package.receiver.json")
        ready = context.art("selfcheck-package.receiver.ready")

        receiver = HelperProcess(
            context,
            [
                "recv-raw",
                "--iface",
                topology.host_if,
                "--ethertype",
                hex(VLAN_ETHERTYPE),
                "--count",
                "100",
                "--timeout",
                "40",
                "--out",
                receiver_json,
                "--ready-file",
                ready,
            ],
            context.art("selfcheck-package.receiver.log"),
        )
        receiver.wait_ready(ready, 20)

        wrapper_handle = open_private_log(wrapper_log)
        wrapper_process = subprocess.Popen(
            [wrapper, topology.host_if, outdir],
            cwd=package_dir,
            stdout=wrapper_handle,
            stderr=subprocess.STDOUT,
        )
        try:
            wait_for_packaged_capture_attach(
                outdir, topology.host_if, wrapper_process, wrapper_log, 60
            )
            print(
                "[INFO] run-selfcheck capture XDP is attached on {}".format(
                    topology.host_if
                ),
                flush=True,
            )
            send_raw_burst(context, topology, frame_path, 100)
            receiver_code = receiver.wait(40)
            check(
                receiver_code == 0,
                "selfcheck package: the peer did not receive all 100 frames; XDP "
                "must PASS:\n{}".format(receiver.log()),
            )
            wrapper_code = wrapper_process.wait(timeout=60)
        finally:
            if wrapper_process.poll() is None:
                wrapper_process.kill()
                wrapper_process.wait()
            wrapper_handle.close()
        check(
            wrapper_code == 0,
            "run-selfcheck.sh exited with code {}:\n{}".format(
                wrapper_code, read_text(wrapper_log)
            ),
        )

        selfcheck_json = os.path.join(outdir, "selfcheck.json")
        selfcheck_log = os.path.join(outdir, "selfcheck.log")
        capture_pcapng = os.path.join(outdir, "capture.pcapng")
        capture_log = os.path.join(outdir, "capture.log")
        summary_path = os.path.join(outdir, "summary.txt")
        archive_path = outdir + ".tar.gz"
        for label, path in (
            ("selfcheck.json", selfcheck_json),
            ("selfcheck.log", selfcheck_log),
            ("capture.pcapng", capture_pcapng),
            ("capture.log", capture_log),
            ("summary.txt", summary_path),
            ("archive", archive_path),
        ):
            check(os.path.exists(path), "run-selfcheck output is missing {}: {}".format(label, path))
            assert_file_mode(path, 0o600, "run-selfcheck {}".format(label))
        assert_file_mode(outdir, 0o700, "run-selfcheck output directory")
        assert_file_mode(wrapper_log, 0o600, "run-selfcheck wrapper log")

        summary = {}
        for line in read_text(summary_path).splitlines():
            key, _, value = line.partition("=")
            summary[key.strip()] = value.strip()
        check(
            summary.get("selfcheck_rc") == "0",
            "run-selfcheck summary selfcheck_rc={!r}".format(summary.get("selfcheck_rc")),
        )
        check(
            summary.get("capture_rc") == "0",
            "run-selfcheck summary capture_rc={!r}".format(summary.get("capture_rc")),
        )
        check(
            summary.get("iface") == topology.host_if,
            "run-selfcheck summary iface={!r}, expected {!r}".format(
                summary.get("iface"), topology.host_if
            ),
        )
        check(
            "archive={}".format(archive_path) in read_text(wrapper_log),
            "run-selfcheck did not report archive={} in its log:\n{}".format(
                archive_path, read_text(wrapper_log)
            ),
        )

        with open(selfcheck_json, "r", encoding="utf-8") as stream:
            report = json.load(stream)
        check(report.get("schema_version") == "0.1-poc", "package selfcheck schema")
        check(report.get("iface") == topology.host_if, "package selfcheck iface")
        check(report.get("driver") == "veth", "package selfcheck driver")
        check(report.get("mtu") == 9000, "package selfcheck mtu")
        check(report.get("promisc") is True, "package selfcheck promisc")
        check(
            report.get("promisc_details", {}).get("restored") is True,
            "package selfcheck did not restore promisc",
        )
        check(
            report.get("xdp_mode") in ("native", "generic"),
            "package selfcheck xdp_mode={!r}".format(report.get("xdp_mode")),
        )
        check(
            report.get("xdp_details", {}).get("attach_succeeded") is True,
            "package selfcheck did not attach XDP: {!r}".format(report.get("xdp_details")),
        )
        check(
            report.get("xdp_details", {}).get("attached_and_detached") is True,
            "package selfcheck did not detach XDP: {!r}".format(report.get("xdp_details")),
        )

        capture_summary = summary_from_log(read_text(capture_log))
        check(capture_summary is not None, "capture.log has no capture_complete")
        startup_lines = [
            line
            for line in read_text(capture_log).splitlines()
            if "backend=" in line and "mode=" in line
        ]
        check(
            len(startup_lines) == 1,
            "capture.log must contain exactly one backend=... mode=... startup "
            "line, found {!r}".format(startup_lines),
        )
        check(
            capture_summary.get("packets") == "100",
            "run-selfcheck capture wrote {} packets, expected 100:\n{}".format(
                capture_summary.get("packets"), read_text(capture_log)
            ),
        )
        check(
            capture_summary.get("reason") == "timeout",
            "run-selfcheck capture reason={!r}, expected timeout (100 < count 1000)".format(
                capture_summary.get("reason")
            ),
        )
        check(
            capture_summary.get("drops") == "0",
            "run-selfcheck capture drops={}, expected 0".format(
                capture_summary.get("drops")
            ),
        )

        info = parse_pcapng(capture_pcapng)
        check(
            len(info["packets"]) == 100,
            "run-selfcheck pcapng contains {} packets, expected 100".format(
                len(info["packets"])
            ),
        )
        check(
            info["interfaces"][0]["snaplen"] == 9000,
            "run-selfcheck pcapng snaplen is {}".format(info["interfaces"][0]["snaplen"]),
        )
        for index, packet in enumerate(info["packets"]):
            check(
                packet["data"] == frame,
                "run-selfcheck pcapng record {} differs from the sent frame".format(index),
            )
            check(
                packet["captured_len"] == len(frame)
                and packet["original_len"] == len(frame),
                "run-selfcheck record {} lengths are {}/{}".format(
                    index, packet["captured_len"], packet["original_len"]
                ),
            )
        tcpdump_open_check(capture_pcapng, 100)

        # The archive must contain the same evidence with owner-only modes.
        with tarfile.open(archive_path, "r:gz") as archive:
            members = archive.getmembers()
            base = os.path.basename(outdir)
            expected = {
                base: 0o700,
                base + "/selfcheck.json": 0o600,
                base + "/selfcheck.log": 0o600,
                base + "/capture.pcapng": 0o600,
                base + "/capture.log": 0o600,
                base + "/summary.txt": 0o600,
            }
            found = {member.name.rstrip("/"): member for member in members}
            check(
                set(found) == set(expected),
                "run-selfcheck archive members are {!r}, expected {!r}".format(
                    sorted(found), sorted(expected)
                ),
            )
            for name, expected_mode in expected.items():
                actual = found[name].mode & 0o777
                check(
                    actual == expected_mode,
                    "run-selfcheck archive member {} has mode 0o{:o}, expected "
                    "0o{:o}".format(name, actual, expected_mode),
                )
            archive_extract = context.art("selfcheck-archive-extracted")
            os.makedirs(archive_extract, mode=0o700, exist_ok=True)
            os.chmod(archive_extract, 0o700)
            archive.extractall(archive_extract)
        archived_json = os.path.join(archive_extract, base, "selfcheck.json")
        archived_pcapng = os.path.join(archive_extract, base, "capture.pcapng")
        with open(archived_json, "r", encoding="utf-8") as stream:
            check(
                json.load(stream) == report,
                "archived selfcheck.json differs from the live report",
            )
        check(
            parse_pcapng(archived_pcapng)["packets"] == info["packets"],
            "archived pcapng differs from the live capture",
        )

        return {
            "package": os.path.basename(package_tar),
            "package_sha256": actual_tar_sha,
            "package_members": package_modes,
            "wrapper_exit": wrapper_code,
            "selfcheck_rc": summary.get("selfcheck_rc"),
            "capture_rc": summary.get("capture_rc"),
            "xdp_mode": report.get("xdp_mode"),
            "driver": report.get("driver"),
            "capture_packets": 100,
            "archive": os.path.basename(archive_path),
            "archive_members": sorted(expected),
            "modes": "0600 (0700 directory)",
        }
    finally:
        if wrapper_process is not None and wrapper_process.poll() is None:
            wrapper_process.kill()
            wrapper_process.wait()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


SCENARIOS = {
    "capture": scenario_capture,
    "vlan": scenario_vlan,
    "jumbo": scenario_jumbo,
    "promisc": scenario_promisc,
    "promisc-real-hw": scenario_promisc_real_hw,
    "selfcheck": scenario_selfcheck,
    "permissions": scenario_permissions,
    "signals": scenario_signals,
    "snaplen": scenario_snaplen,
    "ring-overflow": scenario_ring_overflow,
    "selfcheck-internal": scenario_selfcheck_internal,
    "selfcheck-package": scenario_selfcheck_package,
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
    parser.add_argument(
        "--probe",
        required=True,
        help="path to the probe binary under test",
    )
    parser.add_argument(
        "--selfcheck-probe",
        help=(
            "binary used by scenarios that need the `selfcheck` subcommand; "
            "defaults to --probe (required when --probe is a flattened PoC)"
        ),
    )
    parser.add_argument(
        "--probe-style",
        choices=("subcommand", "flattened"),
        default="subcommand",
        help="'subcommand' for nsmbit-probe, 'flattened' for the poc-* binaries",
    )
    parser.add_argument("--artifacts", required=True, help="artifact directory")
    parser.add_argument(
        "--package-tar",
        help="self-check package archive built by the packaging CI job",
    )
    parser.add_argument(
        "--package-sha256",
        help="published SHA256 file for --package-tar",
    )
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
    parser.add_argument(
        "--real-hw-iface",
        help=(
            "existing real capture NIC for the manual promisc-real-hw "
            "scenario; never used by cloud CI"
        ),
    )
    parser.add_argument(
        "--real-hw-inject-iface",
        help=(
            "existing real peer NIC on the same L2 segment for the manual "
            "promisc-real-hw scenario; never used by cloud CI"
        ),
    )
    parser.add_argument(
        "--real-hw-timeout",
        type=float,
        default=10.0,
        help="capture duration for each manual promisc-real-hw run",
    )
    parser.add_argument(
        "--real-hw-interval",
        type=float,
        default=0.1,
        help="delay between injected frames in promisc-real-hw",
    )
    parser.add_argument(
        "--real-hw-frames",
        type=int,
        default=20,
        help="number of foreign-MAC frames injected in promisc-real-hw",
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
    selfcheck_probe = args.selfcheck_probe or args.probe
    if not os.path.isfile(selfcheck_probe) or not os.access(selfcheck_probe, os.X_OK):
        print(
            "error: selfcheck probe binary is missing or not executable: {}".format(
                selfcheck_probe
            ),
            file=sys.stderr,
        )
        return 2

    # promisc-real-hw is deliberately not in the default list: it is the
    # manual real-NIC negative assertion behind NSMBIT_REAL_HW=1 (D-008) and
    # must not be reported as a cloud result.
    scenarios = args.scenarios or ["capture", "vlan", "jumbo", "selfcheck", "promisc"]
    os.makedirs(args.artifacts, mode=0o700, exist_ok=True)
    os.chmod(args.artifacts, 0o700)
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
