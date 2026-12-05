# nsmBit stage-0 probe self-check package

Status: **stage-0 proof of concept**. The GitHub Actions cloud evidence covers
GitHub-hosted Ubuntu runners (KVM guests) only. Physical machines, ESXi, real
KVM and cloud hosts remain **unverified** until this package is run on the
target machine. Do not read this package as a claim of "supported", "adapted"
or "1 Gbit/s verified".

## 1. What this package does

- `nsmbit-probe capture` attaches an XDP program to an interface, copies frames
  into a ring buffer, and writes standard pcapng.
- `nsmbit-probe selfcheck` inspects kernel, distro, interface, driver, XDP
  attach mode, promiscuous mode, MTU, VLAN offload, snaplen advice and ring
  buffer size, then writes a JSON report.
- The eBPF program always returns `XDP_PASS`. When the ring buffer is full it
  drops only the userspace copy and increments a per-CPU counter; mirrored
  traffic keeps flowing.

## 2. Requirements

- Linux x86_64, running as root (`sudo`).
- Kernel **5.18 or newer** for `bpf_xdp_load_bytes()`. Older kernels are
  reported as `unsupported` with a clear message; the probe refuses to attach a
  program the verifier would reject.
- The XDP program object is compiled with clang at build time. The CI-built
  binary does not need clang on the target machine.
- `ethtool` is optional; without it the JSON report says `unknown` for VLAN
  offload instead of guessing.

## 3. Run it on a target machine

1. Copy the CI-built `nsmbit-probe` binary and `scripts/selfcheck/` to the
   target machine.
2. Run:

   ```bash
   sudo ./run-selfcheck.sh <mirror-iface> /root/nsmbit-selfcheck-<host>
   ```

   For example:

   ```bash
   sudo NSMBIT_PROBE=/opt/nsmbit/nsmbit-probe \
       ./run-selfcheck.sh ens192 /root/nsmbit-selfcheck-db01
   ```

3. Archive the whole output directory (`<output-dir>.tar.gz` is created by the
   script) and hand it to the project. The archive contains:

   | File | Content |
   | --- | --- |
   | `selfcheck.json` | Machine-readable platform report |
   | `selfcheck.log` | Console output of the self-check |
   | `capture.pcapng` | Short probe capture (5 s or 1000 packets, snaplen 9000) |
   | `capture.log` | Console output of the capture, including `mode=`, `packets=`, `drops=` |
   | `summary.txt` | Exit codes, interface, kernel and timestamp |

The script archives evidence even when the self-check or capture fails; it
returns non-zero so the failure is not mistaken for success. All evidence
files are owner-only (`0600`): the script sets `umask 077`, and the probe
creates its pcapng and JSON through 0600 temporary files that are atomically
renamed into place.

## 4. Self-check JSON fields

Required fields (values are measured, never fabricated):

| Field | Meaning |
| --- | --- |
| `kernel` | Kernel release from `uname(2)` |
| `distro` | `PRETTY_NAME` from `/etc/os-release` |
| `iface` | Interface name that was inspected |
| `driver` | Driver name from sysfs (`veth`, `virtio_net`, `ixgbe`, ...) or `unknown` |
| `xdp_mode` | Actual attach mode: `native`, `generic`, `unsupported` or `unknown` |
| `promisc` | `true` only if `IFF_PROMISC` was successfully enabled and observed during the check |
| `mtu` | Interface MTU in bytes, or `null` when unreadable |
| `vlan_offload` | `{status, rx_vlan_offload, tx_vlan_offload, rx_vlan_filter, tool, reason}` |
| `snaplen_recommendation` | Recommended snaplen: `max(MTU + 18, 9000)` capped at 65535, so one VLAN-tagged full frame fits |
| `ring_buffer` | `{size_bytes, backend, created, drops_on_full}` |

Supporting detail: `iface_index`, `kernel_details`, `distro_details`,
`xdp_details`, `promisc_details`, `snaplen_details`, `limitations`, `notes`.

Honesty rules:

- `generic` is never reported as `native`; the mode comes from the attach call
  that actually succeeded.
- `unsupported` / `unknown` is used when the kernel, driver, permissions or
  platform cannot provide a real answer. The `limitations` array explains why.
  A malformed or incomplete eBPF object (missing map/program, wrong map type)
  is an internal error and is reported as `unknown` with the real reason, never
  as `unsupported`.
- `promisc` is restored before the report is written; `promisc_details.restored`
  records whether the restore succeeded.

## 5. Capture output

- pcapng is written to a temporary sibling file and renamed into place only
  after a clean finish, so a failed run does not leave a half file under the
  requested name. The first temporary name is `<output>.partial.<pid>` with a
  random-suffix fallback on collision; it is opened with
  `O_CREAT|O_EXCL|O_NOFOLLOW` so a pre-created file or symlink is never followed
  or truncated. Both the temporary and final pcapng are owner-only (`0600`).
- The self-check JSON is written the same way: a 0600 temporary sibling is
  atomically renamed into place, so the final JSON is never more permissive.
- SIGINT/SIGTERM stop the capture loop cleanly: the pcapng is flushed and
  atomically finalised, promiscuous mode is cleared, and the XDP program is
  detached before exit. The summary line records `reason=signal`.
- VLAN tags are preserved because the raw L2 frame is copied.
- `--snaplen 9000` keeps jumbo frames up to 9000 bytes. If the interface MTU is
  below 9000, a warning is printed: frames larger than MTU + overhead cannot
  reach XDP until jumbo frames are enabled on the mirror port and the whole
  path.
- If RX VLAN offload is on, a warning is printed because the NIC may strip
  tags before XDP sees them.
- Exit codes: `0` success, `2` usage, `3` permission, `4` interface/kernel/XDP
  failure, `5` file/disk failure, `6` internal error.

## 6. Backend comparison (stage-0 selection)

Both PoCs load the **same clang-compiled C eBPF object**, so the comparison is
about the userspace loader/ring-buffer path:

| Item | aya 0.14 (primary `nsmbit-probe`) | libbpf-rs 0.27 (`poc-libbpf`) |
| --- | --- | --- |
| Userspace | Pure Rust | Rust FFI over C libbpf |
| License | MIT OR Apache-2.0 | LGPL-2.1-only OR BSD-2-Clause (choose BSD-2-Clause) |
| Build on stock GitHub Ubuntu | Works with Rust + clang | Needs `libelf-dev`, `zlib1g-dev`, `pkg-config` in addition to Rust + clang |
| Ring buffer | `aya::maps::RingBuf` + `poll(2)` | `libbpf_rs::RingBufferBuilder` |
| Maintenance | Active; latest 0.16 (2026-10), pinned 0.14 for Rust 1.87 | Active; 0.27 (2026-09) |
| CO-RE / skeleton ecosystem | Supported; not needed by this simple object | Full libbpf ecosystem |
| Recommendation | **Primary backend** | Reference PoC / fallback |

Recommendation: keep **aya** as the primary loader. It removes C libelf/zlib
build dependencies, keeps the license permissive, and is reproducible on a
stock GitHub-hosted Ubuntu runner. libbpf-rs remains viable if the team later
needs the wider libbpf ecosystem; the extra CI `apt-get` step and the
LGPL-2.1/BSD-2-Clause choice must be recorded as a deliberate decision.

## 7. Known limitations (stage 0)

- GitHub-hosted runners are KVM guests; they normally expose **generic** XDP
  and cannot prove physical-NIC native XDP or 1 Gbit/s performance.
- Physical machine native XDP, ESXi, real KVM and cloud hosts are unverified
  until run on the target hardware.
- `bpf_xdp_load_bytes` requires Linux 5.18+. Older kernels are reported as
  unsupported rather than silently producing an empty capture.
- VLAN offload state depends on `ethtool` being installed.
- This is a PoC pcapng writer and a minimal CLI, not the stage-1 product CLI.
  Filtering, meta/stats files, resource limits and the stage-1 exit-code
  contract are not implemented yet. Stage 0 already handles SIGINT/SIGTERM by
  finalising the pcapng, clearing promisc and detaching XDP, and exits `0` for
  a signal-stopped capture (`reason=signal`).
