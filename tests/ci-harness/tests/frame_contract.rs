//! Contract tests for the deterministic packet fixtures.
//!
//! These tests must stay dependency-free so the CI gate can run before the
//! application crate exists.

use nsmbit_ci_harness::{
    build_udp_frame, ipv4_checksum, parse_sequence, ETHERNET_HEADER_LEN, IPV4_HEADER_LEN,
    UDP_HEADER_LEN,
};

#[test]
fn ipv4_header_checksum_is_valid() {
    let frame = build_udp_frame(7, 32);
    let header_end = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN;
    let header = &frame.bytes()[ETHERNET_HEADER_LEN..header_end];
    assert_eq!(
        ipv4_checksum(header),
        0,
        "a complete IPv4 header must checksum to zero"
    );
}

#[test]
fn ipv4_checksum_matches_known_vector() {
    // Standard IPv4 header example (total length 60, TCP, 172.16.10.99 ->
    // 172.16.10.12) whose header checksum is 0xb1e6. The checksum field is
    // zero here because the checksum is computed over the header without it.
    #[rustfmt::skip]
    let header: [u8; 20] = [
        0x45, 0x00, 0x00, 0x3c,
        0x1c, 0x46, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xac, 0x10, 0x0a, 0x63,
        0xac, 0x10, 0x0a, 0x0c,
    ];
    assert_eq!(ipv4_checksum(&header), 0xb1e6);
}

#[test]
fn one_thousand_frames_roundtrip_in_order() {
    let payload_len = 64;
    let expected_len = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN + payload_len;
    for sequence in 0..1000 {
        let frame = build_udp_frame(sequence, payload_len);
        assert_eq!(frame.sequence(), sequence);
        assert_eq!(frame.bytes().len(), expected_len);
        assert_eq!(parse_sequence(frame.bytes()), Some(sequence));
    }
}

#[test]
fn ipv4_total_length_matches_frame_length() {
    let frame = build_udp_frame(3, 128);
    let ip_start = ETHERNET_HEADER_LEN;
    let total_len_bytes = [frame.bytes()[ip_start + 2], frame.bytes()[ip_start + 3]];
    let total_len = u16::from_be_bytes(total_len_bytes);
    let expected = IPV4_HEADER_LEN + UDP_HEADER_LEN + 128;
    assert_eq!(usize::from(total_len), expected);
}

#[test]
fn zero_length_payload_has_no_sequence() {
    let frame = build_udp_frame(9, 0);
    assert_eq!(parse_sequence(frame.bytes()), None);
}

#[test]
fn truncated_frames_are_rejected() {
    let frame = build_udp_frame(11, 8);
    let header_len = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN;
    let truncated = &frame.bytes()[..header_len + 2];
    assert_eq!(parse_sequence(truncated), None);
}

#[test]
fn non_ipv4_frames_are_rejected() {
    let mut frame = build_udp_frame(5, 16).into_bytes();
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    assert_eq!(parse_sequence(&frame), None);
}

#[test]
fn frames_are_deterministic() {
    let first = build_udp_frame(42, 16);
    let second = build_udp_frame(42, 16);
    let other = build_udp_frame(43, 16);
    assert_eq!(first.bytes(), second.bytes());
    assert_ne!(other.bytes(), first.bytes());
}
