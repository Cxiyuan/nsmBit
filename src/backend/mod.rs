pub mod aya_backend;
#[cfg(feature = "poc-libbpf")]
pub mod libbpf_backend;

/// The clang-compiled eBPF object is embedded by each backend with
/// `aya::include_bytes_aligned!`, which guarantees the 8-byte alignment the
/// ELF loader expects. Both backends use the exact same object so the
/// comparison is about the userspace loader, not a different eBPF program.

