//! The standalone library client. The CLI and the MCP adapter use the
//! same HTTP client. MCP resolves files through local directory handles.

mod mcp;

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use color_eyre::eyre::{ContextCompat, Result, WrapErr};
use library_client::{Client, Deposit, Digest, Edit, Format, Merge, Metadata, Search, Upload};
use serde::Serialize;

#[derive(Parser)]
#[command(version = version::VERSION, long_version = version::LONG_VERSION)]
struct Args {
    #[arg(long, env = "LOTUSLIB_URL", default_value = "http://127.0.0.1:8090")]
    url: String,
    #[arg(long, env = "LOTUSLIB_TOKEN_FILE")]
    token_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Search public metadata.
    Search {
        query: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, value_enum)]
        format: Option<FileFormat>,
        #[arg(long)]
        library: Option<String>,
        #[arg(long)]
        local: bool,
        #[arg(long, default_value_t = 0)]
        offset: u32,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Find records by publication identifier.
    Find {
        identifier: String,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    /// View a qualified record ID.
    Show { id: String },
    /// Find descriptions for a digest.
    Check {
        digest: Digest,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    /// List sources for a document.
    Sources { digest: Digest },
    /// Save a document to a new local file.
    Get { digest: Digest, output: PathBuf },
    /// Create an edition from metadata JSON, or deposit a copy of a known digest.
    Deposit {
        file: PathBuf,
        #[arg(long)]
        request_id: String,
        #[arg(long, required_unless_present = "copy", conflicts_with = "copy")]
        metadata: Option<PathBuf>,
        #[arg(long)]
        copy: Option<Digest>,
        #[arg(long)]
        expected_digest: Option<Digest>,
    },
    /// Attach a file to a local edition.
    Attach {
        id: String,
        file: PathBuf,
        #[arg(long)]
        version: u64,
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        expected_digest: Option<Digest>,
    },
    /// Soft-delete one file of a local edition that has more than one.
    Detach {
        id: String,
        digest: Digest,
        #[arg(long)]
        version: u64,
    },
    /// Soft-delete a local edition and its files.
    Delete {
        id: String,
        #[arg(long)]
        version: u64,
    },
    /// Move the files of a local edition to another, and soft-delete the first.
    Merge {
        id: String,
        into: String,
        #[arg(long)]
        version: u64,
        #[arg(long)]
        into_version: u64,
    },
    /// List soft-deleted editions and files.
    Deleted {
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    /// Restore a soft-deleted edition or file by its deletion number.
    Restore { deletion: u32 },
    /// Replace a local edition's metadata from JSON.
    Edit {
        id: String,
        metadata: PathBuf,
        #[arg(long)]
        version: u64,
    },
    /// Run an MCP server on standard input and output.
    Mcp,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum FileFormat {
    Pdf,
    Epub,
}

impl From<FileFormat> for Format {
    fn from(format: FileFormat) -> Self {
        match format {
            FileFormat::Pdf => Self::Pdf,
            FileFormat::Epub => Self::Epub,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    color_eyre::install()?;
    let args = Args::parse();
    let mut client = Client::new(&args.url)?;
    if let Some(path) = args.token_file {
        let token = tokio::fs::read_to_string(&path)
            .await
            .wrap_err_with(|| format!("reading {}", path.display()))?;
        client = client.with_token(token.trim().to_owned());
    }
    match args.command {
        Command::Search {
            query,
            kind,
            format,
            library,
            local,
            offset,
            limit,
        } => output(
            client
                .search(&Search {
                    q: query,
                    kind,
                    format: format.map(Into::into),
                    library,
                    local: local.then_some(true),
                    offset,
                    limit,
                    ..Search::default()
                })
                .await?,
        ),
        Command::Find { identifier, offset } => output(
            client
                .search(&Search {
                    identifier: Some(identifier),
                    offset,
                    ..Search::default()
                })
                .await?,
        ),
        Command::Check { digest, offset } => output(
            client
                .search(&Search {
                    digest: Some(digest),
                    offset,
                    ..Search::default()
                })
                .await?,
        ),
        Command::Show { id } => output(client.show(&id).await?),
        Command::Sources { digest } => output(client.sources(digest).await?),
        Command::Get {
            digest,
            output: path,
        } => {
            save(&client, digest, &path).await?;
            output(path)
        }
        Command::Deposit {
            file,
            request_id,
            metadata,
            copy,
            expected_digest,
        } => {
            let action = if let Some(digest) = copy {
                Deposit::Copy { digest }
            } else {
                let path = metadata.wrap_err("deposit requires metadata or a copy digest")?;
                Deposit::Create {
                    metadata: Box::new(read_metadata(&path).await?),
                }
            };
            let opened = tokio::fs::File::open(&file).await?;
            output(
                client
                    .upload(
                        &Upload {
                            request_id,
                            expected_digest,
                            action,
                        },
                        &file,
                        opened,
                    )
                    .await?,
            )
        }
        Command::Attach {
            id,
            file,
            version,
            request_id,
            expected_digest,
        } => {
            let opened = tokio::fs::File::open(&file).await?;
            let upload = Upload {
                request_id,
                expected_digest,
                action: Deposit::Attach { id, version },
            };
            output(client.upload(&upload, &file, opened).await?)
        }
        Command::Detach {
            id,
            digest,
            version,
        } => output(client.detach(&id, digest, version).await?),
        Command::Delete { id, version } => output(client.delete(&id, version).await?),
        Command::Merge {
            id,
            into,
            version,
            into_version,
        } => output(
            client
                .merge(
                    &id,
                    &Merge {
                        version,
                        into,
                        into_version,
                    },
                )
                .await?,
        ),
        Command::Deleted { offset } => output(client.deleted(offset).await?),
        Command::Restore { deletion } => output(client.restore(deletion).await?),
        Command::Edit {
            id,
            metadata,
            version,
        } => output(
            client
                .edit(
                    &id,
                    &Edit {
                        version,
                        metadata: read_metadata(&metadata).await?,
                    },
                )
                .await?,
        ),
        Command::Mcp => mcp::run(client).await,
    }
}

/// Save downloads a document to a new file. It never replaces a file.
async fn save(client: &Client, digest: Digest, path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staged = tempfile::NamedTempFile::new_in(parent)?;
    let mut file = tokio::fs::File::from_std(staged.reopen()?);
    client.get(digest, &mut file).await?;
    file.sync_all().await?;
    staged
        .persist_noclobber(path)
        .wrap_err_with(|| format!("saving {}", path.display()))?;
    Ok(())
}

async fn read_metadata(path: &Path) -> Result<Metadata> {
    let bytes = tokio::fs::read(path)
        .await
        .wrap_err_with(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes).wrap_err_with(|| format!("decoding {}", path.display()))
}

fn output(value: impl Serialize) -> Result<()> {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &value)?;
    writeln!(stdout)?;
    Ok(())
}
