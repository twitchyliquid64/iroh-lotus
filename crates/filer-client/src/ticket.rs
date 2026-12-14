//! The ticket: one word that gives the volume to mount and the address of
//! the filer that serves it.
//!
//! A ticket contains no secret, and it gives no permission. The filer
//! accepts a client by its endpoint id, which the ledger must list. A ticket
//! only lets a client find the filer without the ledger. The ticket is only
//! correct while its address is correct. If the filer moves, or a different
//! filer takes over the volume, the ticket becomes out of date. A client
//! that runs next to a lotusd does not use a ticket. It finds the filer in
//! the ledger before each dial.
//!
//! As text, a ticket is [`PREFIX`] followed by the canonical CBOR of the
//! body in unpadded lowercase base32. A lotus invite has the same format.

use core::{fmt, str::FromStr};

use cbor2::Cbor;
use data_encoding::BASE32_NOPAD;
use filer_proto::VolumeName;
use iroh::EndpointAddr;
use wire::msg::{AddrError, Value};

/// The start of each ticket: the type of the text, and the version of the body.
pub const PREFIX: &str = "lotusfs1";

/// The volume to mount, and the address of the filer that serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    pub volume: VolumeName,
    /// The endpoint id of the filer, and its addresses when the ticket was
    /// made. The id is necessary. The addresses only make the first dial
    /// faster.
    pub filer: EndpointAddr,
}

/// The encoded ticket. The address uses the same format as the ledger, so
/// the two formats always agree.
#[derive(Cbor)]
struct Body {
    #[cbor(key = 1)]
    volume: VolumeName,
    #[cbor(key = 2)]
    filer: Value,
}

/// The reason why text is not a ticket, or why a ticket could not be written.
#[derive(Debug, thiserror::Error)]
pub enum TicketError {
    #[error("not a ticket: it does not start with `{PREFIX}`")]
    Prefix,
    #[error("not a ticket: the text after `{PREFIX}` is not base32")]
    Base32,
    #[error("not a ticket: its body does not decode")]
    Body(#[source] wire::Error),
    #[error("the ticket's filer address does not read")]
    Addr(#[source] AddrError),
    #[error("encoding the ticket")]
    Encode(#[source] wire::Error),
}

impl Ticket {
    /// The ticket as text.
    pub fn encode(&self) -> Result<String, TicketError> {
        let body = wire::encode(&Body {
            volume: self.volume.clone(),
            filer: Value::try_from(&self.filer).map_err(TicketError::Addr)?,
        })
        .map_err(TicketError::Encode)?;
        Ok(format!(
            "{PREFIX}{}",
            BASE32_NOPAD.encode(&body).to_ascii_lowercase()
        ))
    }

    /// Reads a ticket from text.
    pub fn decode(text: &str) -> Result<Self, TicketError> {
        let body = text
            .trim()
            .strip_prefix(PREFIX)
            .ok_or(TicketError::Prefix)?;
        let bytes = BASE32_NOPAD
            .decode(body.to_ascii_uppercase().as_bytes())
            .map_err(|_| TicketError::Base32)?;
        let body: Body = wire::decode(&bytes).map_err(TicketError::Body)?;
        Ok(Self {
            volume: body.volume,
            filer: EndpointAddr::try_from(&body.filer).map_err(TicketError::Addr)?,
        })
    }
}

impl FromStr for Ticket {
    type Err = TicketError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::decode(text)
    }
}

impl fmt::Display for Ticket {
    /// Shows the volume and the filer to a person. To get the ticket itself,
    /// use [`encode`](Self::encode).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} on {}", self.volume, self.filer.id.fmt_short())
    }
}

#[cfg(test)]
mod tests {
    use iroh::{SecretKey, TransportAddr};

    use super::*;

    fn ticket() -> Ticket {
        Ticket {
            volume: VolumeName::try_new("scratch").unwrap(),
            filer: EndpointAddr::from_parts(
                SecretKey::from_bytes(&[7; 32]).public(),
                [
                    TransportAddr::Ip("192.0.2.1:4433".parse().unwrap()),
                    TransportAddr::Relay("https://relay.example./".parse().unwrap()),
                ],
            ),
        }
    }

    #[test]
    fn a_ticket_roundtrips_as_one_lowercase_word() {
        let text = ticket().encode().unwrap();

        assert!(text.starts_with(PREFIX));
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
        assert_eq!(Ticket::decode(&text).unwrap(), ticket());
        assert_eq!(format!("  {text}\n").parse::<Ticket>().unwrap(), ticket());
    }

    #[test]
    fn text_that_is_not_a_ticket_says_why() {
        let text = ticket().encode().unwrap();

        assert!(matches!(
            Ticket::decode("lotus1abc"),
            Err(TicketError::Prefix)
        ));
        assert!(matches!(
            Ticket::decode(&format!("{PREFIX}!!!")),
            Err(TicketError::Base32)
        ));
        assert!(matches!(
            Ticket::decode(&text[..text.len() - 8]),
            Err(TicketError::Body(_) | TicketError::Base32)
        ));
    }
}
