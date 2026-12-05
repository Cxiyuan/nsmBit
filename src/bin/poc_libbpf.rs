use clap::Parser;

use nsmbit_probe::backend::libbpf_backend;
use nsmbit_probe::cli::CaptureArgs;

#[derive(Debug, Parser)]
#[command(
    name = "poc-libbpf",
    version,
    about = "libbpf-rs backend proof of concept for the nsmBit stage-0 probe"
)]
struct PocCli {
    #[command(flatten)]
    capture: CaptureArgs,
}

fn main() {
    let cli = PocCli::parse();
    println!("poc=libbpf-rs");
    if let Err(error) = libbpf_backend::run(cli.capture) {
        eprintln!("error: {error}");
        std::process::exit(error.exit_code());
    }
}
