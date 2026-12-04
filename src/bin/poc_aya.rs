use clap::Parser;

use nsmbit_probe::capture;
use nsmbit_probe::cli::CaptureArgs;

#[derive(Debug, Parser)]
#[command(
    name = "poc-aya",
    version,
    about = "aya backend proof of concept for the nsmBit stage-0 probe"
)]
struct PocCli {
    #[command(flatten)]
    capture: CaptureArgs,
}

fn main() {
    let cli = PocCli::parse();
    println!("poc=aya");
    if let Err(error) = capture::run_aya(cli.capture) {
        eprintln!("error: {error}");
        std::process::exit(error.exit_code());
    }
}
