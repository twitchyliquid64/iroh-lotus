use std::process::ExitCode;

use clap::Parser;
use lotusfs::cli::{self, Cli};
use tokio::{
    runtime::Builder,
    signal::unix::{SignalKind, signal},
};
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    let runtime = Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime needs no resources to start");

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let format = cli.format();
    let res = runtime.block_on(cli::execute(
        cli,
        tokio::io::stdin(),
        &mut std::io::stdout(),
        interrupted(),
    ));
    drop(runtime);

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Nowhere left to report a failure to report.
            let _ = e.report(format, &mut std::io::stderr());
            ExitCode::FAILURE
        }
    }
}

/// Resolves on the first interrupt or terminate signal; never, where the
/// signals cannot be listened for — a mount then stays until killed.
async fn interrupted() {
    let (Ok(mut interrupt), Ok(mut terminate)) = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) else {
        tracing::warn!("not listening for signals");
        return std::future::pending().await;
    };
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
}
