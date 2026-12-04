// Build script for the stage-0 probe.
//
// The eBPF program is written in C and compiled with clang for the `bpf`
// target. Keeping the program in C lets aya and libbpf-rs load exactly the
// same object, which makes the backend comparison fair, and avoids depending
// on a nightly Rust toolchain plus a `bpfel-unknown-none` build of `core`.
//
// The build fails loudly when clang is missing or the verifier-facing object
// cannot be produced; there is no silent fallback.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/ebpf/xdp_capture.c");
    println!("cargo:rerun-if-env-changed=CLANG");

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
    let source = Path::new("src/ebpf/xdp_capture.c");
    let object = out_dir.join("xdp_capture.o");
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".to_string());

    let output = Command::new(&clang)
        .args(["-O2", "-g", "-target", "bpfel", "-Wall", "-c"])
        .arg(source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "failed to run `{clang}`: {error}. Install clang (14 or newer) or set CLANG."
            )
        });

    if !output.status.success() {
        panic!(
            "clang failed to compile {} (exit {:?})\nstdout:\n{}\nstderr:\n{}",
            source.display(),
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    if !object.is_file() {
        panic!(
            "clang reported success but {} was not produced",
            object.display()
        );
    }

    println!("cargo:rustc-env=NSMBIT_XDP_OBJECT={}", object.display());
}
