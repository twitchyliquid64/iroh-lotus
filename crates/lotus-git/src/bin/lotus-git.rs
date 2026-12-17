use std::process::ExitCode;

use clap::Parser;
use lotus_git::{
    cli::{self, Cli},
    home::Home,
};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let done = match Home::from_env() {
        Ok(home) => cli::execute(cli, &home, &mut std::io::stdout()).await,
        Err(e) => Err(e.into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            std::iter::successors(std::error::Error::source(&e), |e| (*e).source())
                .for_each(|cause| eprintln!("  caused by: {cause}"));
            ExitCode::FAILURE
        }
    }
}
