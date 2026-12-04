//! Contract tests for the stage-0 probe.
//!
//! These tests need neither root nor eBPF: they pin the public building
//! blocks that the veth/netns end-to-end tests depend on. The ring-buffer
//! record layout, the pcapng on-disk format and the kernel version gate are
//! all part of the observable contract, so a change to any of them must be
//! deliberate and must keep these tests green.

use std::path::PathBuf;

use clap::Parser;
use nsmbit_probe::cli::{Cli, Command};
use nsmbit_probe::model::{
    kernel_supports_xdp_load_bytes, parse_kernel_major_minor, parse_record, Mode,
    RECORD_HEADER_LEN, RING_BUFFER_BYTES,
};
use nsmbit_probe::pcapng::PcapNgWriter;

const SHB: u32 = 0x0A0D_0D0A;
const IDB: u32 = 1;
const EPB: u32 = 6;

fn temp_path(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("nsmbit-{}-{}-{}", name, std::process::id(), nanos))
}

fn encode_record(ts_ns: u64, cap_len: u32, orig_len: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(RECORD_HEADER_LEN + payload.len());
    bytes.extend_from_slice(&ts_ns.to_le_bytes());
    bytes.extend_from_slice(&cap_len.to_le_bytes());
    bytes.extend_from_slice(&orig_len.to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(
        bytes[offset..offset + 2]
            .try_into()
            .expect("two bytes are available"),
    )
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("four bytes are available"),
    )
}

/// Parses pcapng blocks without using the crate's writer internals, so the
/// on-disk format is checked against an independent reading of the spec.
fn parse_blocks(bytes: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut blocks = Vec::new();
    let mut offset = 0usize;

    while offset < bytes.len() {
        assert!(
            bytes.len() - offset >= 12,
            "pcapng block header is truncated"
        );
        let block_type = read_u32(bytes, offset);
        let total_length = read_u32(bytes, offset + 4) as usize;
        assert!(total_length >= 12, "pcapng block is smaller than 12 bytes");
        assert_eq!(
            total_length % 4,
            0,
            "pcapng block length must be a multiple of four"
        );
        assert!(
            offset + total_length <= bytes.len(),
            "pcapng block overruns the file"
        );
        let trailing_length = read_u32(bytes, offset + total_length - 4) as usize;
        assert_eq!(
            trailing_length, total_length,
            "pcapng block trailer does not match its length"
        );
        blocks.push((
            block_type,
            bytes[offset + 8..offset + total_length - 4].to_vec(),
        ));
        offset += total_length;
    }

    blocks
}

#[test]
fn record_layout_roundtrips() {
    let payload = b"nsmbit-contract";
    let captured = payload.len() as u32;
    let bytes = encode_record(123_456_789, captured, captured + 20, payload);

    let record = parse_record(&bytes).expect("well-formed record must parse");
    assert_eq!(record.ts_ns, 123_456_789);
    assert_eq!(record.cap_len as usize, payload.len());
    assert_eq!(record.orig_len as usize, payload.len() + 20);
    assert_eq!(record.payload, &payload[..]);
}

#[test]
fn record_rejects_truncated_and_oversized_capture_lengths() {
    // The header claims 16 bytes but only 8 bytes follow it.
    let truncated = encode_record(1, 16, 16, &[0u8; 8]);
    assert!(parse_record(&truncated).is_none());

    // The claimed capture length is above the maximum the probe accepts.
    let oversized = encode_record(1, 65_536, 65_536, &[]);
    assert!(parse_record(&oversized).is_none());

    let short_header = vec![0u8; RECORD_HEADER_LEN - 1];
    assert!(parse_record(&short_header).is_none());
}

#[test]
fn kernel_version_gate_matches_xdp_load_bytes_requirement() {
    assert_eq!(parse_kernel_major_minor("6.8.0-1073-azure"), Some((6, 8)));
    assert_eq!(parse_kernel_major_minor("5.18"), Some((5, 18)));

    assert!(!kernel_supports_xdp_load_bytes("5.17.99"));
    assert!(kernel_supports_xdp_load_bytes("5.18.0"));
    assert!(kernel_supports_xdp_load_bytes("7.0.0-1020-azure"));
    assert!(!kernel_supports_xdp_load_bytes("not-a-version"));
}

#[test]
fn mode_strings_are_the_reporting_contract() {
    assert_eq!(Mode::Native.as_str(), "native");
    assert_eq!(Mode::Generic.as_str(), "generic");
    assert_eq!(Mode::Unsupported.as_str(), "unsupported");
    assert_eq!(Mode::Unknown.as_str(), "unknown");
}

#[test]
fn defaults_match_the_capture_contract() {
    assert_eq!(nsmbit_probe::model::DEFAULT_SNAPLEN, 9000);
    assert_eq!(RING_BUFFER_BYTES, 8 * 1024 * 1024);
    assert_eq!(RECORD_HEADER_LEN, 16);
}

#[test]
fn pcapng_writer_emits_standard_blocks_and_preserves_frames() {
    let path = temp_path("pcapng-blocks");
    let frame: &[u8] = b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00payload";

    let mut writer =
        PcapNgWriter::create(&path, "nb-test", 9000, "0.1.0").expect("pcapng file is created");
    writer
        .write_packet(1_700_000_000_123_456_789, frame.len() as u32, frame)
        .expect("packet is written");
    writer.finish().expect("pcapng file is finalised");

    let bytes = std::fs::read(&path).expect("pcapng file is readable");
    let blocks = parse_blocks(&bytes);
    assert_eq!(blocks.len(), 3, "expected SHB, IDB and exactly one EPB");
    assert_eq!(blocks[0].0, SHB);
    assert_eq!(blocks[1].0, IDB);
    assert_eq!(blocks[2].0, EPB);

    let shb = &blocks[0].1;
    assert_eq!(read_u32(shb, 0), 0x1A2B_3C4D);

    let idb = &blocks[1].1;
    assert_eq!(read_u16(idb, 0), 1, "link type must be Ethernet");
    assert_eq!(read_u32(idb, 4), 9000, "IDB snaplen must match the writer");

    let epb = &blocks[2].1;
    assert_eq!(read_u32(epb, 0), 0, "interface id must be zero");
    let timestamp = (u64::from(read_u32(epb, 4)) << 32) | u64::from(read_u32(epb, 8));
    assert_eq!(timestamp, 1_700_000_000_123_456);
    let captured = read_u32(epb, 12) as usize;
    let original = read_u32(epb, 16) as usize;
    assert_eq!(captured, frame.len());
    assert_eq!(original, frame.len());
    assert_eq!(&epb[20..20 + captured], frame);

    std::fs::remove_file(&path).expect("temporary pcapng is removed");
}

#[test]
fn pcapng_writer_truncates_to_snaplen_and_keeps_original_length() {
    let path = temp_path("pcapng-snaplen");
    let frame = vec![0xABu8; 100];

    let mut writer =
        PcapNgWriter::create(&path, "nb-test", 64, "0.1.0").expect("pcapng file is created");
    writer
        .write_packet(1_000, frame.len() as u32, &frame)
        .expect("packet is written");
    writer.finish().expect("pcapng file is finalised");

    let blocks = parse_blocks(&std::fs::read(&path).expect("pcapng file is readable"));
    let epb = &blocks[2].1;
    assert_eq!(read_u32(epb, 12), 64, "capture length must honour snaplen");
    assert_eq!(read_u32(epb, 16), 100, "original length must be preserved");
    assert!(
        epb.len() >= 20 + 64,
        "the EPB must contain the truncated frame"
    );
    assert_eq!(&epb[20..20 + 64], &frame[..64]);

    std::fs::remove_file(&path).expect("temporary pcapng is removed");
}

#[test]
fn pcapng_abort_removes_the_partial_file() {
    let path = temp_path("pcapng-abort");
    let partial = PathBuf::from(format!("{}.partial.{}", path.display(), std::process::id()));

    let writer =
        PcapNgWriter::create(&path, "nb-test", 9000, "0.1.0").expect("pcapng file is created");
    assert!(
        partial.exists(),
        "the temporary sibling must exist before the writer finishes"
    );

    writer.abort();
    assert!(!partial.exists(), "abort must remove the temporary sibling");
    assert!(
        !path.exists(),
        "abort must not publish a half-written pcapng"
    );
}

#[test]
fn cli_accepts_snaplen_bounds_and_rejects_out_of_range() {
    let base = vec![
        "nsmbit-probe",
        "capture",
        "--iface",
        "eth0",
        "--output",
        "/tmp/out.pcapng",
        "--count",
        "1",
    ];

    let cli = Cli::try_parse_from(base.clone()).expect("default snaplen must parse");
    match cli.command {
        Command::Capture(args) => assert_eq!(args.snaplen, 9000),
        Command::Selfcheck(_) => panic!("expected the capture subcommand"),
    }

    let mut below_minimum = base.clone();
    below_minimum.extend_from_slice(&["--snaplen", "63"]);
    assert!(
        Cli::try_parse_from(below_minimum).is_err(),
        "snaplen below 64 must be rejected"
    );

    let mut above_maximum = base;
    above_maximum.extend_from_slice(&["--snaplen", "65536"]);
    assert!(
        Cli::try_parse_from(above_maximum).is_err(),
        "snaplen above 65535 must be rejected"
    );
}
