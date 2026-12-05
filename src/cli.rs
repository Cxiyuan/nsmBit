use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Command line interface for the stage-0 probe.
///
/// This is deliberately smaller than the stage-1 CLI: only the commands needed
/// to prove the XDP/ring-buffer/pcapng path and to produce an archiveable
/// self-check report are implemented.
#[derive(Debug, Parser)]
#[command(
    name = "nsmbit-probe",
    version,
    about = "nsmBit stage-0 eBPF/XDP capture probe (proof of concept)",
    long_about = None
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Attach an XDP program, copy packets through a ring buffer and write pcapng.
    Capture(CaptureArgs),
    /// Inspect the interface, driver, XDP mode, promisc, MTU, VLAN offload and ring buffer.
    Selfcheck(SelfcheckArgs),
}

#[derive(Debug, Clone, Args)]
pub struct CaptureArgs {
    /// Network interface to attach XDP to (the mirror/SPAN port).
    #[arg(long)]
    pub iface: String,

    /// Output pcapng file. The file is written to a temporary sibling and
    /// renamed into place only after a clean finish.
    #[arg(long)]
    pub output: PathBuf,

    /// Stop after this many captured packets. 0 means unlimited.
    #[arg(long, default_value_t = 0)]
    pub count: u64,

    /// Stop after this many seconds. 0 means unlimited.
    #[arg(long, default_value_t = 0)]
    pub timeout: u64,

    /// Bytes of each frame to keep. Jumbo frames need 9000 or more.
    #[arg(long, default_value_t = crate::model::DEFAULT_SNAPLEN, value_parser = parse_snaplen)]
    pub snaplen: u32,

    /// Do not set/restore IFF_PROMISC. Useful on virtual NICs that reject it;
    /// the startup output makes the resulting capture limitation explicit.
    #[arg(long)]
    pub no_promisc: bool,
}

pub(crate) fn parse_snaplen(value: &str) -> Result<u32, String> {
    let snaplen: u32 = value
        .parse()
        .map_err(|_| format!("snaplen must be an integer, got {value:?}"))?;
    if !(crate::model::MIN_SNAPLEN..=crate::model::MAX_SNAPLEN).contains(&snaplen) {
        return Err(format!(
            "snaplen must be between {} and {}, got {snaplen}",
            crate::model::MIN_SNAPLEN,
            crate::model::MAX_SNAPLEN
        ));
    }
    Ok(snaplen)
}

#[derive(Debug, Clone, Args)]
pub struct SelfcheckArgs {
    /// Network interface to inspect (the prospective mirror/SPAN port).
    #[arg(long)]
    pub iface: String,

    /// Path for the JSON report.
    #[arg(long)]
    pub json: PathBuf,
}
