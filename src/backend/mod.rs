pub mod aya_backend;
#[cfg(feature = "poc-libbpf")]
pub mod libbpf_backend;

/// The clang-compiled eBPF object shared by both backends.
///
/// `include_bytes_aligned!` guarantees the 8-byte alignment aya expects for
/// statically embedded ELF data. It expands to a block with a `const` item, so
/// it is wrapped in a function rather than used as a `static` initializer.
pub fn bpf_object() -> &'static [u8] {
    ::aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_capture.o"))
}
