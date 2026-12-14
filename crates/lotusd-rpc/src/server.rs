//! Serving one request per connection.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use crate::{Error, Failure, Request, Response, frame};

/// Serves requests arriving on the local control socket.
///
/// A handler sends the number of responses that the method needs, which can be
/// zero. The stream ends for the client when the connection closes.
pub trait Handler {
    /// Serves one request, writing each response to `responses`.
    ///
    /// If this returns [`Error::Failed`], the stream ends with that failure and
    /// the client gets the reason. Any other error is a failure of the
    /// transport, so it cannot be reported to the client.
    fn handle(
        &mut self,
        request: Request,
        responses: &mut Responses<'_>,
    ) -> impl Future<Output = Result<(), Error>> + Send;
}

/// The responses to one request, which a handler writes.
pub struct Responses<'a> {
    writer: &'a mut (dyn AsyncWrite + Unpin + Send),
}

impl Responses<'_> {
    /// Writes one response frame.
    pub async fn send(&mut self, response: Response) -> Result<(), Error> {
        frame::write(self.writer, &response).await
    }
}

/// Serves one request on `stream`. It reads the request frame, gives it to
/// `handler`, and writes the responses of the handler.
///
/// The connection contains only this request. The responses end when the
/// caller drops `stream`. Thus a handler that has sent all its responses
/// only returns.
///
/// When the client closes the connection, the responses also end. This
/// function monitors for the close, and does not wait for the next write to
/// fail. If it did not, a handler that streams for a long time (for example,
/// a subscription that may send nothing for hours) would keep its source open
/// until a send failed.
pub async fn serve<S, H>(stream: &mut S, handler: &mut H) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    H: Handler,
{
    let request = match frame::read(stream).await {
        // The client closed the connection before it sent a request.
        Ok(None) => return Ok(()),
        Ok(Some(request)) => request,
        // This build does not serve a request that it cannot decode. It sends
        // a response and does not drop the request, so a newer client gets the reason.
        Err(Error::Codec(e)) => {
            return Responses { writer: stream }
                .send(Response::Failed(Failure::unsupported(e.to_string())))
                .await;
        }
        Err(e) => return Err(e),
    };

    let (mut reader, mut writer) = tokio::io::split(stream);

    // The scope ends the handler's borrow of the writer when the race ends.
    // Thus the code below can still report a failure on the writer.
    let answered = {
        let mut responses = Responses {
            writer: &mut writer,
        };
        tokio::select! {
            answered = handler.handle(request, &mut responses) => Some(answered),
            () = hung_up(&mut reader) => None,
        }
    };

    match answered {
        // The client is gone, so there is nobody to report to.
        None => Ok(()),
        Some(Ok(())) => Ok(()),
        Some(Err(Error::Failed(failure))) => {
            Responses {
                writer: &mut writer,
            }
            .send(Response::Failed(failure))
            .await
        }
        Some(Err(e)) => Err(e),
    }
}

/// Resolves when the client sends no more data on this connection. This
/// occurs when:
///  - the client closed the connection,
///  - the connection failed, or
///  - the client sent more bytes. There is one request per connection, so
///    these bytes cannot be part of the request that is being served.
async fn hung_up<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut scratch = [0u8; 1];
    // Each outcome ends the responses, so no outcome is an error here.
    let _ = reader.read(&mut scratch).await;
}
