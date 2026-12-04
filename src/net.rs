use std::ffi::CString;
use std::io;
use std::path::Path;
use std::process::Command;

use serde::Serialize;

use crate::error::{interface, internal, usage, ProbeError};

/// Linux `IFNAMSIZ`, including the trailing NUL.
const IF_NAME_MAX: usize = libc::IFNAMSIZ - 1;

pub fn validate_iface_name(iface: &str) -> Result<(), ProbeError> {
    if iface.is_empty() {
        return Err(usage("--iface must not be empty"));
    }
    if iface.len() > IF_NAME_MAX {
        return Err(usage(format!(
            "--iface is too long for a Linux interface name (max {IF_NAME_MAX} bytes)"
        )));
    }
    let allowed = iface.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':' | b'@')
    });
    if !allowed {
        return Err(usage(format!(
            "--iface contains characters that are not allowed in this probe: {iface:?}"
        )));
    }
    Ok(())
}

pub fn ifindex(iface: &str) -> Option<u32> {
    let name = CString::new(iface).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

pub fn read_mtu(iface: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{iface}/mtu"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

pub fn driver_name(iface: &str) -> String {
    let driver_link = format!("/sys/class/net/{iface}/device/driver");
    if let Ok(target) = std::fs::read_link(Path::new(&driver_link)) {
        if let Some(name) = target.file_name() {
            return name.to_string_lossy().into_owned();
        }
    }

    // veth devices have no /device directory; their uevent identifies them.
    if let Ok(uevent) = std::fs::read_to_string(format!("/sys/class/net/{iface}/uevent")) {
        if uevent.lines().any(|line| line.trim() == "DEVTYPE=veth") {
            return "veth".to_string();
        }
    }

    // Fall back to ethtool for virtual devices whose sysfs layout has no
    // `/device/driver` link (for example veth on some kernels).
    if let Ok(output) = Command::new("ethtool").args(["-i", iface]).output() {
        if output.status.success() {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                if let Some(driver) = line.strip_prefix("driver:") {
                    return driver.trim().to_string();
                }
            }
        }
    }

    "unknown".to_string()
}

fn open_socket() -> Result<libc::c_int, ProbeError> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(internal(format!(
            "socket(AF_INET, SOCK_DGRAM) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(fd)
}

fn ifreq_for(iface: &str) -> Result<libc::ifreq, ProbeError> {
    validate_iface_name(iface)?;
    let name = CString::new(iface).map_err(|_| usage("--iface contains a NUL byte"))?;
    let bytes = name.as_bytes_with_nul();
    if bytes.len() > libc::IFNAMSIZ {
        return Err(usage("--iface is too long"));
    }

    let mut ifreq: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in ifreq.ifr_name.iter_mut().zip(bytes.iter()) {
        *slot = *byte as libc::c_char;
    }
    Ok(ifreq)
}

pub fn read_flags(iface: &str) -> Result<libc::c_short, ProbeError> {
    let fd = open_socket()?;
    let mut ifreq = ifreq_for(iface)?;
    let rc = unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut ifreq) };
    let error = io::Error::last_os_error();
    unsafe {
        libc::close(fd);
    }
    if rc < 0 {
        return Err(interface(format!(
            "cannot read interface flags for {iface}: {error}"
        )));
    }
    Ok(unsafe { ifreq.ifr_ifru.ifru_flags })
}

pub fn write_flags(iface: &str, flags: libc::c_short) -> Result<(), ProbeError> {
    let fd = open_socket()?;
    let mut ifreq = ifreq_for(iface)?;
    ifreq.ifr_ifru.ifru_flags = flags;
    let rc = unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS, &ifreq) };
    let error = io::Error::last_os_error();
    unsafe {
        libc::close(fd);
    }
    if rc < 0 {
        return Err(interface(format!(
            "cannot set interface flags for {iface}: {error}"
        )));
    }
    Ok(())
}

pub fn read_promisc(iface: &str) -> Result<bool, ProbeError> {
    let flags = read_flags(iface)?;
    Ok(flags & libc::IFF_PROMISC as libc::c_short != 0)
}

pub fn set_promisc(iface: &str, enabled: bool) -> Result<(), ProbeError> {
    let flags = read_flags(iface)?;
    let updated = if enabled {
        flags | libc::IFF_PROMISC as libc::c_short
    } else {
        flags & !(libc::IFF_PROMISC as libc::c_short)
    };
    write_flags(iface, updated)
}

/// Enables promiscuous mode and clears only `IFF_PROMISC` on drop.
///
/// The guard is constructed immediately after the flag is written, so a failed
/// verification (including a failed `read_flags`) still restores the
/// interface. Restore reads the current flags and clears only `IFF_PROMISC`,
/// preserving any other flag changes made by someone else in the meantime.
///
/// `restore()` is the explicit, error-reporting path used by the capture
/// command; `Drop` is only a last-resort cleanup and warns if it fails.
pub struct PromiscGuard {
    iface: String,
    changed: bool,
}

impl PromiscGuard {
    pub fn enable(iface: &str) -> Result<Self, ProbeError> {
        let original_flags = read_flags(iface)?;
        let promisc_bit = libc::IFF_PROMISC as libc::c_short;

        if original_flags & promisc_bit != 0 {
            return Ok(Self {
                iface: iface.to_string(),
                changed: false,
            });
        }

        write_flags(iface, original_flags | promisc_bit)?;
        let guard = Self {
            iface: iface.to_string(),
            changed: true,
        };

        // From here on `Drop` clears IFF_PROMISC, so neither a failed read nor
        // a kernel that silently drops the flag can leave it enabled.
        let observed = read_flags(iface)?;
        if observed & promisc_bit == 0 {
            return Err(interface(format!(
                "kernel did not keep IFF_PROMISC enabled on {iface}"
            )));
        }

        Ok(guard)
    }

    pub fn restore(mut self) -> Result<(), ProbeError> {
        if self.changed {
            self.clear_promisc()?;
            self.changed = false;
        }
        Ok(())
    }

    /// Clears only `IFF_PROMISC` from the current flags.
    ///
    /// The original flag set is intentionally not written back: other flags
    /// may have changed while the capture was running, and restoring this
    /// process's single change must not overwrite them.
    fn clear_promisc(&self) -> Result<(), ProbeError> {
        let promisc_bit = libc::IFF_PROMISC as libc::c_short;
        let current = read_flags(&self.iface)?;
        if current & promisc_bit == 0 {
            return Ok(());
        }
        write_flags(&self.iface, current & !promisc_bit)
    }
}

impl Drop for PromiscGuard {
    fn drop(&mut self) {
        if self.changed {
            if let Err(error) = self.clear_promisc() {
                eprintln!(
                    "warning: failed to clear IFF_PROMISC for {}: {error}",
                    self.iface
                );
            }
        }
    }
}

/// VLAN offload state reported by `ethtool -k`. Values are strings exactly as
/// the tool reports them (`on`, `off`, `off [fixed]`, ...), or `None` when the
/// tool is unavailable.
#[derive(Debug, Clone, Serialize)]
pub struct VlanOffload {
    pub status: String,
    pub rx_vlan_offload: Option<String>,
    pub tx_vlan_offload: Option<String>,
    pub rx_vlan_filter: Option<String>,
    pub tool: String,
    pub reason: Option<String>,
}

impl VlanOffload {
    fn unknown(reason: impl Into<String>) -> Self {
        Self {
            status: "unknown".to_string(),
            rx_vlan_offload: None,
            tx_vlan_offload: None,
            rx_vlan_filter: None,
            tool: "ethtool".to_string(),
            reason: Some(reason.into()),
        }
    }
}

pub fn query_vlan_offload(iface: &str) -> VlanOffload {
    let output = match Command::new("ethtool").args(["-k", iface]).output() {
        Ok(output) => output,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return VlanOffload::unknown(
                "ethtool is not installed; VLAN offload state could not be queried",
            );
        }
        Err(error) => {
            return VlanOffload::unknown(format!("failed to run ethtool: {error}"));
        }
    };

    if !output.status.success() {
        return VlanOffload::unknown(format!(
            "ethtool -k {iface} exited with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let mut offload = VlanOffload {
        status: "queried".to_string(),
        rx_vlan_offload: None,
        tx_vlan_offload: None,
        rx_vlan_filter: None,
        tool: "ethtool".to_string(),
        reason: None,
    };

    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim().to_string();
        match key.trim() {
            "rx-vlan-offload" => offload.rx_vlan_offload = Some(value),
            "tx-vlan-offload" => offload.tx_vlan_offload = Some(value),
            "rx-vlan-filter" => offload.rx_vlan_filter = Some(value),
            _ => {}
        }
    }

    if offload.rx_vlan_offload.is_none()
        && offload.tx_vlan_offload.is_none()
        && offload.rx_vlan_filter.is_none()
    {
        offload.status = "unknown".to_string();
        offload.reason = Some("ethtool did not report any VLAN offload keys".to_string());
    }

    offload
}

#[derive(Debug, Clone)]
pub struct SnaplenAdvice {
    pub snaplen: u32,
    pub jumbo_frame_capable: bool,
    pub max_frame_bytes: Option<u32>,
    pub reason: String,
}

pub fn snaplen_advice(mtu: Option<u32>) -> SnaplenAdvice {
    match mtu {
        Some(mtu) => {
            let jumbo_frame_capable = mtu >= 9000;
            let max_frame_bytes = mtu.saturating_add(18); // Ethernet + one VLAN tag.
            let recommended =
                max_frame_bytes.clamp(crate::model::DEFAULT_SNAPLEN, crate::model::MAX_SNAPLEN);
            let reason = if jumbo_frame_capable {
                format!(
                    "MTU {mtu} can carry jumbo frames; snaplen {recommended} keeps a full frame \
                     including one VLAN tag intact"
                )
            } else {
                format!(
                    "MTU {mtu} cannot deliver ~9000-byte frames; jumbo frames must be enabled on \
                     the mirror port and the whole path before capture"
                )
            };
            SnaplenAdvice {
                snaplen: recommended,
                jumbo_frame_capable,
                max_frame_bytes: Some(max_frame_bytes),
                reason,
            }
        }
        None => SnaplenAdvice {
            snaplen: crate::model::DEFAULT_SNAPLEN,
            jumbo_frame_capable: false,
            max_frame_bytes: None,
            reason: "MTU could not be read; 9000-byte snaplen recommended for jumbo-capable ports"
                .to_string(),
        },
    }
}
