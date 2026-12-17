use lotus_git::{
    helper::{self, HelperError},
    home::Home,
};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    // Standard output belongs to git: logs go to standard error.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_env("LOTUS_GIT_LOG").unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let url = std::env::args().nth(2);
    let done = async {
        let url = url.ok_or(HelperError::Usage)?;
        let home = Home::from_env()?;
        helper::run(&home, &url, tokio::io::stdin(), tokio::io::stdout()).await
    };
    let code = match done.await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("fatal: {e}");
            std::iter::successors(std::error::Error::source(&e), |e| (*e).source())
                .for_each(|cause| eprintln!("  caused by: {cause}"));
            e.exit_code()
        }
    };
    // Returning would wait for the runtime to shut down, and that waits for
    // the blocking read of standard input, which git may hold open forever.
    std::process::exit(code.into())
}
