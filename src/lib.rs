//! nsmBit stage-0 eBPF/XDP capture probe.
//!
//! The crate is intentionally Linux-only: it uses XDP, BPF and Linux network
//! ioctls directly. The stage-0 deliverable is a proof of concept, not the
//! stage-1 production CLI.

#[cfg(not(target_os = "linux"))]
compile_error!("nsmbit-probe supports Linux only: it relies on XDP/eBPF and Linux network ioctls");

pub mod backend;
pub mod capture;
pub mod cli;
pub mod error;
pub mod model;
pub mod net;
pub mod pcapng;
pub mod private_file;
pub mod selfcheck;
pub mod sysinfo;
