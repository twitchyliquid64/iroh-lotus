//! The `lotus-git` command: its arguments, and the action of each
//! subcommand. [`execute`] does all that `main` does, except to read the
//! arguments and set up logging.
//!
//!  - `id` prints the device id of the client.
//!  - `enroll` lists that id under a repository, through the local lotusd.
//!  - `ticket` prints the ticket of a repository.
//!  - `create NAME --on GITD` lists a new repository for a gitd to make.
//!    `GITD` is the endpoint id that `gitd id` prints.
//!  - `ls` lists the repositories, each with its gitd and the mode of this
//!    device on it.

use std::io::{self, Write};

use clap::{Args, Parser, Subcommand};
use git_proto::{Mode, RepoName, Repos};
use iroh::EndpointId;
use service_ledger::{ClientName, Entry, Ledger, parse_mode};

use crate::home::{Home, HomeError};

#[derive(Debug, Parser)]
#[command(name = "lotus-git", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "Manages git repositories served by gitd, listed in an iroh-lotus ledger")]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Prints the device id of this client. Creates its key if necessary
    #[command(
        long_about = "Prints the device id of this client. Creates its key if necessary.\n\n\
        gitd knows a client only by this id. An operator lists the id under \
        the `allowed_clients` of a repository in the ledger, with a mode. Each \
        git command connects from a new endpoint that the device key vouches \
        for. Thus many git commands of one device can run at the same time."
    )]
    Id,
    /// Gives this client access to a repository, in the ledger of the local lotusd
    Enroll(EnrollArgs),
    /// Prints a ticket for a repository, for a client that has no local lotusd
    #[command(long_about = "Prints a ticket for a repository.\n\n\
        A client that has no local lotusd clones `lotus::<ticket>`. A client \
        that has a local lotusd clones `lotus://<name>`, and follows gitd when \
        gitd moves.")]
    Ticket(RepoArgs),
    /// Lists a new repository in the ledger, for a gitd to make
    #[command(
        long_about = "Lists a new repository in the ledger, for a gitd to make.\n\n\
        --on gives the endpoint id of the gitd (`gitd id` prints it). That \
        gitd sees the entry, makes the bare repository below its root, and \
        writes its address to the entry."
    )]
    Create(CreateArgs),
    /// Lists the repositories in the ledger
    Ls,
}

#[derive(Debug, Args)]
struct EnrollArgs {
    /// The repository to give this client access to
    repo: RepoName,
    /// The access of this client: ro to read, rw to read and write
    #[arg(long, value_parser = parse_mode, default_value = "ro")]
    mode: Mode,
    /// The name under which to list this client (default: `name` in
    /// config.toml, else the hostname of this machine)
    #[arg(long)]
    name: Option<ClientName>,
}

#[derive(Debug, Args)]
struct RepoArgs {
    /// The repository
    repo: RepoName,
}

#[derive(Debug, Args)]
struct CreateArgs {
    /// The name of the new repository, such as `org/tool`
    repo: RepoName,
    /// The endpoint id of the gitd that serves it, as `gitd id` prints it
    #[arg(long, value_parser = parse_endpoint_id)]
    on: EndpointId,
}

/// Reads an endpoint id in the z32 form of `gitd id`, for clap.
fn parse_endpoint_id(text: &str) -> Result<EndpointId, String> {
    EndpointId::from_z32(text).map_err(|_| format!("`{text}` is not an endpoint id"))
}

/// The reason that the command failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Home(#[from] HomeError),
    #[error(transparent)]
    Ledger(#[from] service_ledger::Error),
    #[error("encoding the ticket")]
    Ticket(#[source] service_ledger::TicketError),
    #[error("this machine's hostname makes no client name; pass --name")]
    NoClientName,
    #[error("writing the output")]
    Output(#[source] io::Error),
}

/// Runs the command in `cli` with the state in `home`, and prints to `out`.
pub async fn execute(cli: Cli, home: &Home, out: &mut impl Write) -> Result<(), Error> {
    let print = |out: &mut dyn Write, text: &dyn std::fmt::Display| {
        writeln!(out, "{text}").map_err(Error::Output)
    };
    match cli.command {
        Command::Id => print(out, &home.device()?.id()),
        Command::Enroll(args) => {
            let name = args
                .name
                .or_else(|| home.name())
                .ok_or(Error::NoClientName)?;
            let enrolled = home
                .ledger()?
                .enroll(&args.repo, home.device()?.id(), &name, args.mode)
                .await?;
            print(out, &format!("{}: {enrolled}", args.repo))
        }
        Command::Ticket(args) => {
            let ticket = home.ledger()?.ticket(&args.repo).await?;
            print(out, &ticket.encode().map_err(Error::Ticket)?)
        }
        Command::Create(args) => {
            home.ledger()?.assign(&args.repo, args.on).await?;
            print(
                out,
                &format!("{}: listed on {}", args.repo, args.on.fmt_short()),
            )
        }
        Command::Ls => ls(&home.ledger()?, home, out).await,
    }
}

/// Prints each repository, its gitd, and the mode of this device on it.
async fn ls(ledger: &Ledger<Repos>, home: &Home, out: &mut impl Write) -> Result<(), Error> {
    let device = home.device()?.id();
    let entries = Entry::all::<Repos>(ledger.read().await?.as_ref());
    entries.iter().try_for_each(|(name, entry)| {
        let server = match &entry.claim {
            service_ledger::Claim::Endpoint(addr) => addr.id.fmt_short().to_string(),
            service_ledger::Claim::Unclaimed => "-".to_owned(),
            service_ledger::Claim::Unreadable(_) => "?".to_owned(),
        };
        let mode = entry
            .allowed
            .grant(device)
            .map_or("-", |grant| match grant.mode {
                Mode::ReadOnly => "ro",
                Mode::ReadWrite => "rw",
            });
        writeln!(out, "{name}\t{server}\t{mode}").map_err(Error::Output)
    })
}
