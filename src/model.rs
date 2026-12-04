/// Ring buffer size used by the eBPF map in `src/ebpf/xdp_capture.c`.
///
/// It must stay in sync with the `max_entries` value in the C map definition.
/// 8 MiB comfortably holds 9 KiB records while keeping the per-interface
/// memory budget small.
pub const RING_BUFFER_BYTES: u32 = 8 * 1024 * 1024;

/// `struct record_hdr` in `src/ebpf/xdp_capture.c`: u64 + u32 + u32.
pub const RECORD_HEADER_LEN: usize = 16;

pub const DEFAULT_SNAPLEN: u32 = 9000;
pub const MIN_SNAPLEN: u32 = 64;
pub const MAX_SNAPLEN: u32 = 65535;

/// `bpf_xdp_load_bytes()` was added in Linux 5.18.
pub const MIN_XDP_LOAD_BYTES_KERNEL: (u32, u32) = (5, 18);

/// Actual XDP attach mode. Never report generic as native: the value is taken
/// from the attach call that succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Native,
    Generic,
    Unsupported,
    Unknown,
}

impl Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Generic => "generic",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug)]
pub struct Record<'a> {
    pub ts_ns: u64,
    pub cap_len: u32,
    pub orig_len: u32,
    pub payload: &'a [u8],
}

/// Parses one ring-buffer record produced by the eBPF program.
///
/// Returns `None` for truncated or inconsistent records. The caller counts
/// those separately instead of writing a corrupt pcapng packet.
pub fn parse_record(data: &[u8]) -> Option<Record<'_>> {
    if data.len() < RECORD_HEADER_LEN {
        return None;
    }

    let ts_ns = u64::from_le_bytes(data[0..8].try_into().ok()?);
    let cap_len = u32::from_le_bytes(data[8..12].try_into().ok()?);
    let orig_len = u32::from_le_bytes(data[12..16].try_into().ok()?);

    let captured = cap_len as usize;
    if captured > MAX_SNAPLEN as usize {
        return None;
    }
    let end = RECORD_HEADER_LEN.checked_add(captured)?;
    if end > data.len() {
        return None;
    }

    Some(Record {
        ts_ns,
        cap_len,
        orig_len,
        payload: &data[RECORD_HEADER_LEN..end],
    })
}

/// Parses the leading `major.minor` components of a kernel release string.
pub fn parse_kernel_major_minor(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts
        .next()?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse::<u32>()
        .ok()?;
    Some((major, minor))
}

pub fn kernel_supports_xdp_load_bytes(release: &str) -> bool {
    match parse_kernel_major_minor(release) {
        Some(version) => version >= MIN_XDP_LOAD_BYTES_KERNEL,
        None => false,
    }
}
