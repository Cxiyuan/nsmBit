//! `nsmbit` — stage-1 production capture CLI.

use clap::Parser;

use nsmbit_probe::model::{RING_BUFFER_BYTES_MAX, STAGE1_RING_BUFFER_BYTES};
use nsmbit_probe::stage1::limits::RING_BUFFER_128_BYTES;
use nsmbit_probe::stage1::{self, cli::Cli, RingBufferObject};

/// The eBPF objects embedded in this binary. Each one is the same program with
/// a different compile-time ring-buffer capacity (the map size is fixed when
/// the object is loaded). Only `nsmbit` embeds them, so the stage-0 probe keeps
/// its single embedded object.
fn ring_buffer_objects() -> [RingBufferObject; 3] {
    [
        RingBufferObject {
            bytes: STAGE1_RING_BUFFER_BYTES,
            object: ::aya::include_bytes_aligned!(concat!(
                env!("OUT_DIR"),
                "/xdp_capture_ring_67108864.o"
            )),
        },
        RingBufferObject {
            bytes: RING_BUFFER_128_BYTES,
            object: ::aya::include_bytes_aligned!(concat!(
                env!("OUT_DIR"),
                "/xdp_capture_ring_134217728.o"
            )),
        },
        RingBufferObject {
            bytes: RING_BUFFER_BYTES_MAX,
            object: ::aya::include_bytes_aligned!(concat!(
                env!("OUT_DIR"),
                "/xdp_capture_ring_268435456.o"
            )),
        },
    ]
}

fn main() {
    let cli = Cli::parse();
    let objects = ring_buffer_objects();

    let result = match cli.command {
        stage1::cli::Command::Capture(args) => stage1::run(args, &objects),
    };

    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(error.exit_code());
        }
    }
}
