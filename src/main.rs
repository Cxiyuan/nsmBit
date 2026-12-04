use clap::Parser;

use nsmbit_probe::capture;
use nsmbit_probe::cli::{Cli, Command};
use nsmbit_probe::selfcheck;

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Command::Capture(args) => capture::run_aya(args),
        Command::Selfcheck(args) => selfcheck::run(args),
    };

    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(error.exit_code());
    }
}
