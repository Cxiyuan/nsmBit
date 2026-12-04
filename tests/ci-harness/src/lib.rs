//! Deterministic packet fixtures used by the nsmBit CI harness.
//!
//! This crate is intentionally dependency-free: it must build and run before
//! the application crate exists, and it provides deterministic inputs for the
//! end-to-end tests added in later stage 0 work.

/// Length of an Ethernet II header without VLAN tags.
pub const ETHERNET_HEADER_LEN: usize = 14;

/// Length of an IPv4 header without options.
pub const IPV4_HEADER_LEN: usize = 20;

/// Length of a UDP header.
pub const UDP_HEADER_LEN: usize = 8;

/// A deterministic Ethernet/IPv4/UDP frame carrying a sequence number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpFrame {
    bytes: Vec<u8>,
    sequence: u32,
}

impl UdpFrame {
    /// Returns the serialized frame bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the sequence number encoded in this frame.
    pub fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Consumes the frame and returns its bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Computes the IPv4 header checksum as defined by RFC 791.
///
/// Passing a complete header (including its checksum field) must return zero.
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    assert!(
        header.len() & 1 == 0,
        "IPv4 header must have an even length"
    );
    let mut sum: u32 = 0;
    for chunk in header.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    // Fold carries into the low 16 bits before taking the one's complement.
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a deterministic Ethernet/IPv4/UDP frame.
///
/// The first four payload bytes are the sequence number in network byte order.
/// Remaining payload bytes follow a deterministic pattern so that packet loss
/// and reordering become detectable in later end-to-end tests.
pub fn build_udp_frame(sequence: u32, payload_len: usize) -> UdpFrame {
    let total_ip_len = IPV4_HEADER_LEN + UDP_HEADER_LEN + payload_len;
    assert!(
        total_ip_len <= usize::from(u16::MAX),
        "IPv4 length exceeds 16 bits"
    );

    let mut bytes = vec![0u8; ETHERNET_HEADER_LEN + total_ip_len];

    // Ethernet II: destination MAC, source MAC, EtherType IPv4.
    bytes[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    bytes[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip_start = ETHERNET_HEADER_LEN;
    bytes[ip_start] = 0x45; // IPv4, 5 32-bit header words.
    bytes[ip_start + 1] = 0; // DSCP / ECN.
    bytes[ip_start + 2..ip_start + 4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
    bytes[ip_start + 4..ip_start + 6].copy_from_slice(&(sequence as u16).to_be_bytes());
    bytes[ip_start + 6..ip_start + 8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF.
    bytes[ip_start + 8] = 64; // TTL.
    bytes[ip_start + 9] = 17; // UDP.
    bytes[ip_start + 12..ip_start + 16].copy_from_slice(&[10, 0, 0, 1]);
    bytes[ip_start + 16..ip_start + 20].copy_from_slice(&[10, 0, 0, 2]);

    let checksum = ipv4_checksum(&bytes[ip_start..ip_start + IPV4_HEADER_LEN]);
    bytes[ip_start + 10..ip_start + 12].copy_from_slice(&checksum.to_be_bytes());

    let udp_start = ip_start + IPV4_HEADER_LEN;
    bytes[udp_start..udp_start + 2].copy_from_slice(&40000u16.to_be_bytes());
    bytes[udp_start + 2..udp_start + 4].copy_from_slice(&40001u16.to_be_bytes());
    let udp_len = UDP_HEADER_LEN + payload_len;
    bytes[udp_start + 4..udp_start + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    // A zero UDP checksum is valid for IPv4 and keeps the fixture deterministic.

    let payload_start = udp_start + UDP_HEADER_LEN;
    let sequence_bytes = sequence.to_be_bytes();
    for (index, byte) in bytes[payload_start..].iter_mut().enumerate() {
        *byte = if index < sequence_bytes.len() {
            sequence_bytes[index]
        } else {
            (sequence as u8).wrapping_add(index as u8)
        };
    }

    UdpFrame { bytes, sequence }
}

/// Parses the sequence number from a frame produced by [`build_udp_frame`].
///
/// Returns `None` when the frame is truncated, is not IPv4, or carries fewer
/// than four payload bytes.
pub fn parse_sequence(frame: &[u8]) -> Option<u32> {
    let headers_len = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN;
    if frame.len() < headers_len + 4 {
        return None;
    }
    if frame[12..14] != [0x08, 0x00] {
        return None;
    }
    let mut sequence = [0u8; 4];
    sequence.copy_from_slice(&frame[headers_len..headers_len + 4]);
    Some(u32::from_be_bytes(sequence))
}
