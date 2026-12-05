use std::io::Write;
use std::path::Path;
use std::time::SystemTime;

use serde::Serialize;

use crate::backend::aya_backend::AyaBackend;
use crate::cli::SelfcheckArgs;
use crate::error::{interface, internal, io as io_error, ProbeError};
use crate::model::{kernel_supports_xdp_load_bytes, Mode, RING_BUFFER_BYTES};
use crate::net;
use crate::sysinfo;

#[derive(Debug, Serialize)]
struct SelfcheckReport {
    schema_version: String,
    generated_at_utc: String,

    // Required stage-0 fields (simple, directly consumable values).
    kernel: String,
    distro: String,
    iface: String,
    driver: String,
    xdp_mode: String,
    promisc: bool,
    mtu: Option<u32>,
    vlan_offload: net::VlanOffload,
    snaplen_recommendation: u32,
    ring_buffer: RingBufferInfo,

    // Supporting detail. Engines may ignore unknown fields.
    iface_index: Option<u32>,
    kernel_details: KernelDetails,
    distro_details: DistroDetails,
    xdp_details: XdpDetails,
    promisc_details: PromiscDetails,
    snaplen_details: SnaplenDetails,
    limitations: Vec<String>,
    notes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct KernelDetails {
    release: String,
    version: String,
    machine: String,
}

#[derive(Debug, Serialize)]
struct DistroDetails {
    id: String,
    version_id: String,
    pretty_name: String,
}

#[derive(Debug, Serialize)]
struct XdpDetails {
    attach_succeeded: bool,
    attached_and_detached: bool,
    native_supported: Option<bool>,
    generic_supported: Option<bool>,
    cleanup_error: Option<String>,
    reason: Option<String>,
    kernel_minimum_for_xdp_load_bytes: String,
}

#[derive(Debug, Serialize)]
struct PromiscDetails {
    supported: bool,
    enabled: bool,
    restored: bool,
    was_enabled_before: bool,
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct SnaplenDetails {
    jumbo_frame_capable: bool,
    max_frame_bytes: Option<u32>,
    reason: String,
}

#[derive(Debug, Serialize)]
struct RingBufferInfo {
    size_bytes: u32,
    backend: String,
    created: bool,
    drops_on_full: bool,
}

struct XdpProbe {
    mode: Mode,
    ring_buffer_created: bool,
    attach_succeeded: bool,
    attached_and_detached: bool,
    native_supported: Option<bool>,
    generic_supported: Option<bool>,
    cleanup_error: Option<String>,
    reason: Option<String>,
}

impl XdpProbe {
    fn unsupported(reason: impl Into<String>) -> Self {
        Self {
            mode: Mode::Unsupported,
            ring_buffer_created: false,
            attach_succeeded: false,
            attached_and_detached: false,
            native_supported: None,
            generic_supported: None,
            cleanup_error: None,
            reason: Some(reason.into()),
        }
    }

    fn unknown(reason: impl Into<String>) -> Self {
        Self {
            mode: Mode::Unknown,
            ring_buffer_created: false,
            attach_succeeded: false,
            attached_and_detached: false,
            native_supported: None,
            generic_supported: None,
            cleanup_error: None,
            reason: Some(reason.into()),
        }
    }
}

pub fn run(args: SelfcheckArgs) -> Result<(), ProbeError> {
    net::validate_iface_name(&args.iface)?;

    let kernel = sysinfo::kernel_info();
    let distro = sysinfo::distro_info();
    let iface_index = net::ifindex(&args.iface);
    let mtu = net::read_mtu(&args.iface);
    let driver = net::driver_name(&args.iface);
    let vlan_offload = net::query_vlan_offload(&args.iface);
    let snaplen = net::snaplen_advice(mtu);
    let effective_uid = sysinfo::effective_uid();

    let mut limitations = Vec::new();
    let mut notes = Vec::new();

    let promisc_details = if iface_index.is_none() {
        PromiscDetails {
            supported: false,
            enabled: false,
            restored: false,
            was_enabled_before: false,
            reason: Some(format!("interface {} does not exist", args.iface)),
        }
    } else if effective_uid != 0 {
        PromiscDetails {
            supported: false,
            enabled: false,
            restored: false,
            was_enabled_before: false,
            reason: Some("run as root (sudo) to test promiscuous mode".to_string()),
        }
    } else {
        probe_promisc(&args.iface)
    };
    if !promisc_details.supported {
        limitations.push(format!(
            "promiscuous mode could not be verified: {}",
            promisc_details
                .reason
                .clone()
                .unwrap_or_else(|| "unknown reason".to_string())
        ));
    }

    let kernel_supports_helper = kernel_supports_xdp_load_bytes(&kernel.release);
    if !kernel_supports_helper {
        limitations.push(format!(
            "kernel {} does not support bpf_xdp_load_bytes (requires >= 5.18); XDP capture is unsupported",
            kernel.release
        ));
    }

    let xdp_probe = if iface_index.is_none() {
        XdpProbe::unsupported(format!("interface {} does not exist", args.iface))
    } else if effective_uid != 0 {
        XdpProbe::unknown("run as root (sudo) to probe the real XDP attach mode")
    } else if !kernel_supports_helper {
        XdpProbe::unsupported(format!(
            "kernel {} is older than the minimum required for bpf_xdp_load_bytes",
            kernel.release
        ))
    } else {
        probe_xdp(&args.iface)
    };

    if let Some(mtu) = mtu {
        if mtu < 9000 {
            limitations.push(format!(
                "interface MTU is {mtu}; ~9000-byte jumbo frames cannot be delivered to XDP \
                 until jumbo frames are enabled on the mirror port and the whole path"
            ));
        }
    } else {
        limitations.push("interface MTU could not be read".to_string());
    }

    if vlan_offload.status != "queried" {
        limitations.push(format!(
            "VLAN offload state is {}: {}",
            vlan_offload.status,
            vlan_offload
                .reason
                .clone()
                .unwrap_or_else(|| "no reason reported".to_string())
        ));
    } else if vlan_offload
        .rx_vlan_offload
        .as_deref()
        .is_some_and(|value| value.starts_with("on"))
    {
        limitations.push(
            "rx-vlan-offload is on: the NIC may strip VLAN tags before XDP sees the frame; \
             disable RX VLAN offload on the mirror port if tags must be preserved"
                .to_string(),
        );
    }

    notes.push(
        "promiscuous mode is restored before this report is written; `promisc` means the probe \
         successfully enabled and observed IFF_PROMISC during the check"
            .to_string(),
    );
    notes.push(
        "this report is local evidence from the machine where it was run, not a GitHub Actions \
         run; real-machine results do not by themselves close the stage-1 performance gate"
            .to_string(),
    );

    let xdp_mode = xdp_probe.mode.as_str().to_string();
    let report = SelfcheckReport {
        schema_version: "0.1-poc".to_string(),
        generated_at_utc: sysinfo::format_utc(SystemTime::now()),
        kernel: kernel.release.clone(),
        distro: distro.pretty_name.clone(),
        iface: args.iface.clone(),
        driver,
        xdp_mode,
        promisc: promisc_details.enabled,
        mtu,
        vlan_offload,
        snaplen_recommendation: snaplen.snaplen,
        ring_buffer: RingBufferInfo {
            size_bytes: RING_BUFFER_BYTES,
            backend: "aya".to_string(),
            created: xdp_probe.ring_buffer_created,
            drops_on_full: true,
        },
        iface_index,
        kernel_details: KernelDetails {
            release: kernel.release,
            version: kernel.version,
            machine: kernel.machine,
        },
        distro_details: DistroDetails {
            id: distro.id,
            version_id: distro.version_id,
            pretty_name: distro.pretty_name,
        },
        xdp_details: XdpDetails {
            attach_succeeded: xdp_probe.attach_succeeded,
            attached_and_detached: xdp_probe.attached_and_detached,
            native_supported: xdp_probe.native_supported,
            generic_supported: xdp_probe.generic_supported,
            cleanup_error: xdp_probe.cleanup_error,
            reason: xdp_probe.reason,
            kernel_minimum_for_xdp_load_bytes: "5.18".to_string(),
        },
        promisc_details,
        snaplen_details: SnaplenDetails {
            jumbo_frame_capable: snaplen.jumbo_frame_capable,
            max_frame_bytes: snaplen.max_frame_bytes,
            reason: snaplen.reason,
        },
        limitations,
        notes,
    };

    let json = serde_json::to_vec_pretty(&report)
        .map_err(|error| internal(format!("failed to serialise selfcheck report: {error}")))?;
    write_json_atomic(&args.json, &json)?;

    println!("selfcheck_json={}", args.json.display());
    println!(
        "xdp_mode={} promisc={} mtu={} ring_buffer_bytes={}",
        report.xdp_mode,
        report.promisc,
        report
            .mtu
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        report.ring_buffer.size_bytes
    );

    if iface_index.is_none() {
        return Err(interface(format!(
            "interface {} does not exist; the report records the failure",
            args.iface
        )));
    }

    Ok(())
}

fn probe_promisc(iface: &str) -> PromiscDetails {
    let original_flags = match net::read_flags(iface) {
        Ok(flags) => flags,
        Err(error) => {
            return PromiscDetails {
                supported: false,
                enabled: false,
                restored: false,
                was_enabled_before: false,
                reason: Some(error.to_string()),
            };
        }
    };
    let promisc_bit = libc::IFF_PROMISC as libc::c_short;
    let was_enabled_before = original_flags & promisc_bit != 0;

    if was_enabled_before {
        return PromiscDetails {
            supported: true,
            enabled: true,
            restored: true,
            was_enabled_before: true,
            reason: None,
        };
    }

    // `PromiscGuard::enable` already constructs the guard immediately after
    // setting IFF_PROMISC, so any failed verification restores the interface.
    let guard = match net::PromiscGuard::enable(iface) {
        Ok(guard) => guard,
        Err(error) => {
            return PromiscDetails {
                supported: false,
                enabled: false,
                restored: false,
                was_enabled_before: false,
                reason: Some(error.to_string()),
            };
        }
    };

    let enabled = net::read_promisc(iface).unwrap_or(false);
    let restore = guard.restore();
    PromiscDetails {
        supported: enabled,
        enabled,
        restored: restore.is_ok(),
        was_enabled_before: false,
        reason: match restore {
            Ok(()) if enabled => None,
            Ok(()) => Some("kernel did not keep IFF_PROMISC enabled".to_string()),
            Err(error) => Some(format!(
                "IFF_PROMISC was enabled but could not be restored: {error}"
            )),
        },
    }
}

fn probe_xdp(iface: &str) -> XdpProbe {
    match AyaBackend::open(iface, crate::model::DEFAULT_SNAPLEN) {
        Ok(mut backend) => {
            let mode = backend.mode();
            let cleanup = backend.finish();
            let cleanup_error = cleanup.err().map(|error| error.to_string());
            XdpProbe {
                mode,
                ring_buffer_created: true,
                attach_succeeded: true,
                attached_and_detached: cleanup_error.is_none(),
                native_supported: Some(mode == Mode::Native),
                generic_supported: if mode == Mode::Native {
                    None
                } else {
                    Some(mode == Mode::Generic)
                },
                cleanup_error,
                reason: None,
            }
        }
        Err(error) => {
            let mode = match &error {
                // Missing maps/programs or an unexpected map type are bugs in
                // this crate, not a platform rejection. Report `unknown` with
                // the real reason instead of claiming the platform is
                // unsupported.
                ProbeError::Internal(_) => Mode::Unknown,
                ProbeError::Permission(_) => Mode::Unknown,
                ProbeError::Interface(message) if message.contains("already attached") => {
                    Mode::Unknown
                }
                // Only a platform/XDP rejection is reported as unsupported.
                ProbeError::Interface(_) => Mode::Unsupported,
                ProbeError::Usage(_) | ProbeError::Io(_) => Mode::Unknown,
            };
            XdpProbe {
                mode,
                ring_buffer_created: false,
                attach_succeeded: false,
                attached_and_detached: false,
                native_supported: None,
                generic_supported: None,
                cleanup_error: None,
                reason: Some(error.to_string()),
            }
        }
    }
}

fn write_json_atomic(path: &Path, bytes: &[u8]) -> Result<(), ProbeError> {
    let (mut file, temp_path) =
        crate::private_file::create_private_temp(path).map_err(|error| {
            let message = format!("cannot write selfcheck report {}: {error}", path.display());
            io_error(message)
        })?;

    let write_result = file
        .write_all(bytes)
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all());
    drop(file);

    if let Err(error) = write_result {
        if let Err(cleanup) = std::fs::remove_file(&temp_path) {
            if cleanup.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "warning: failed to remove partial selfcheck report {}: {cleanup}",
                    temp_path.display()
                );
            }
        }
        let message = format!("cannot write selfcheck report {}: {error}", path.display());
        return Err(io_error(message));
    }

    // The temporary file was created 0600 and rename(2) preserves the inode,
    // so the final JSON is owner-only before and after the atomic replace.
    if let Err(error) = std::fs::rename(&temp_path, path) {
        if let Err(cleanup) = std::fs::remove_file(&temp_path) {
            if cleanup.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "warning: failed to remove partial selfcheck report {}: {cleanup}",
                    temp_path.display()
                );
            }
        }
        return Err(io_error(format!(
            "cannot move selfcheck report into place at {}: {error}",
            path.display()
        )));
    }
    Ok(())
}
