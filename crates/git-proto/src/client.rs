//! The client side of a connection: open it, then pipe git through it.

use std::{io, time::SystemTime};

use iroh::{
    Endpoint, EndpointAddr,
    endpoint::{Connection, ConnectionError, ReadError, RecvStream, SendStream},
};
use lotus_auth::{AuthError, DeviceKey};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::{
    ALPN, Close, FrameError, GitProtocol, GitService, Hello, RepoName, Welcome, read_frame,
    write_frame,
};

/// The reason why a connection failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("signing the delegation for the connection")]
    Delegate(#[source] AuthError),
    #[error("connecting to gitd")]
    Connect(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// gitd closed the connection, with this reason.
    #[error("gitd refused: {0}")]
    Refused(Close),
    #[error("the connection to gitd was lost")]
    Lost(#[source] ConnectionError),
    #[error("talking to gitd")]
    Frame(#[source] FrameError),
    #[error("copying git's bytes")]
    Io(#[source] io::Error),
    /// git on the side of gitd exited with this code, or did not exit
    /// normally ([`RESET_ABNORMAL`](crate::RESET_ABNORMAL)).
    #[error("git on the server exited with {0}")]
    Exit(u32),
}

/// A connection that gitd welcomed.
#[derive(Debug)]
pub struct Opened {
    pub conn: Connection,
    pub send: SendStream,
    pub recv: RecvStream,
    pub welcome: Welcome,
}

/// The reason why the other side closed `conn`, as an error.
fn lost(closed: ConnectionError) -> Error {
    match &closed {
        ConnectionError::ApplicationClosed(close) => {
            Close::from_code(close.error_code.into_inner())
                .map_or(Error::Lost(closed), Error::Refused)
        }
        _ => Error::Lost(closed),
    }
}

/// Opens a connection from `endpoint` to gitd at `addr` for `service` on
/// `repo`, speaking for `device`.
///
/// Before the dial, it puts each relay that `addr` names in the relay map
/// of `endpoint`, with a fresh token from `device` (`relay_ledger::vouch`).
/// Thus the client reaches a gitd behind a relayd with any relay setting.
pub async fn open(
    endpoint: &Endpoint,
    device: &DeviceKey,
    addr: EndpointAddr,
    repo: RepoName,
    service: GitService,
    protocol: Option<GitProtocol>,
) -> Result<Opened, Error> {
    relay_ledger::vouch(endpoint, device, &addr).await;
    let conn = endpoint
        .connect(addr, ALPN)
        .await
        .map_err(|e| Error::Connect(Box::new(e)))?;
    let delegation = lotus_auth::delegate(
        device,
        endpoint.id(),
        ALPN,
        lotus_auth::TTL,
        SystemTime::now(),
    )
    .map_err(Error::Delegate)?;
    let hello = Hello {
        repo,
        service,
        protocol,
        delegation,
    };
    let greeted = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(lost)?;
        write_frame(&mut send, &hello).await.map_err(Error::Frame)?;
        let welcome: Welcome = read_frame(&mut recv).await.map_err(Error::Frame)?;
        Ok::<_, Error>((send, recv, welcome))
    };
    match greeted.await {
        Ok((send, recv, welcome)) => Ok(Opened {
            conn,
            send,
            recv,
            welcome,
        }),
        // gitd refuses by closing the connection; the close has the reason.
        Err(error) => match conn.close_reason() {
            Some(closed) => Err(lost(closed)),
            None => {
                match tokio::time::timeout(std::time::Duration::from_secs(5), conn.closed()).await {
                    Ok(closed) => Err(lost(closed)),
                    Err(_) => Err(error),
                }
            }
        },
    }
}

/// The exit code in a stream reset, if `error` is one.
fn reset_code(error: &io::Error) -> Option<u32> {
    match error.get_ref()?.downcast_ref::<ReadError>()? {
        ReadError::Reset(code) => u32::try_from(code.into_inner()).ok(),
        _ => None,
    }
}

/// Copies `input` to gitd and what gitd sends to `output`, until gitd ends
/// its side. Returns `Ok` if git on the side of gitd exited 0.
pub async fn pipe(
    opened: Opened,
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
) -> Result<(), Error> {
    let Opened {
        conn,
        mut send,
        mut recv,
        ..
    } = opened;
    // The copies borrow the streams; they end with this block.
    let received = {
        let mut sending = std::pin::pin!(async {
            tokio::io::copy(&mut input, &mut send).await?;
            send.finish().map_err(io::Error::other)
        });
        // One copy for the whole stream: a copy dropped mid-way loses the
        // bytes it read and did not write yet.
        let mut receiving = std::pin::pin!(tokio::io::copy(&mut recv, &mut output));
        let mut sent = false;
        loop {
            tokio::select! {
                done = &mut sending, if !sent => {
                    sent = true;
                    // git closed its side; what it sent is all gitd gets.
                    if let Err(error) = done {
                        tracing::debug!(%error, "sending git's bytes");
                    }
                }
                received = &mut receiving => break received,
            }
        }
    };
    match received {
        Ok(_) => {
            output.flush().await.map_err(Error::Io)?;
            conn.close(0u32.into(), b"done");
            Ok(())
        }
        Err(error) => match reset_code(&error) {
            Some(code) => Err(Error::Exit(code)),
            None => match conn.close_reason() {
                Some(closed) => Err(lost(closed)),
                None => Err(Error::Io(error)),
            },
        },
    }
}
