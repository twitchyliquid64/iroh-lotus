//! The ticket: one word that gives an item and the address of the server
//! that serves it.
//!
//! A ticket contains no secret, and it gives no permission. The server
//! admits a client by its device, which the ledger must list. A ticket only
//! lets a client find the server without the ledger. It is correct only
//! while its address is correct.
//!
//! As text, a ticket is the prefix of its service followed by the canonical
//! CBOR of the body in unpadded lowercase base32. A lotus invite has the
//! same format.

use core::{fmt, marker::PhantomData, str::FromStr};

use cbor2::Cbor;
use data_encoding::BASE32_NOPAD;
use iroh::EndpointAddr;
use wire::msg::{AddrError, Value};

use crate::Service;

/// An item of `S`, and the address of the server that serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket<S: Service> {
    pub name: S::Name,
    /// The endpoint id of the server, and its addresses when the ticket was
    /// made. The id is necessary. The addresses only make the first dial
    /// faster.
    pub server: EndpointAddr,
    service: PhantomData<S>,
}

/// The encoded ticket. The address uses the same format as the ledger, so
/// the two formats always agree.
#[derive(Cbor)]
struct Body {
    #[cbor(key = 1)]
    name: String,
    #[cbor(key = 2)]
    server: Value,
}

/// The reason why text is not a ticket, or why a ticket could not be written.
#[derive(Debug, thiserror::Error)]
pub enum TicketError {
    #[error("not a ticket: it does not start with `{0}`")]
    Prefix(&'static str),
    #[error("not a ticket: the text after the prefix is not base32")]
    Base32,
    #[error("not a ticket: its body does not decode")]
    Body(#[source] wire::Error),
    #[error("not a ticket: `{0}` is not a valid name")]
    Name(String),
    #[error("the ticket's server address does not read")]
    Addr(#[source] AddrError),
    #[error("encoding the ticket")]
    Encode(#[source] wire::Error),
}

impl<S: Service> Ticket<S> {
    /// The ticket for `name` on the server at `server`.
    pub fn new(name: S::Name, server: EndpointAddr) -> Self {
        Self {
            name,
            server,
            service: PhantomData,
        }
    }

    /// The ticket as text.
    pub fn encode(&self) -> Result<String, TicketError> {
        let body = wire::encode(&Body {
            name: self.name.as_ref().to_owned(),
            server: Value::try_from(&self.server).map_err(TicketError::Addr)?,
        })
        .map_err(TicketError::Encode)?;
        Ok(format!(
            "{}{}",
            S::TICKET_PREFIX,
            BASE32_NOPAD.encode(&body).to_ascii_lowercase()
        ))
    }

    /// Reads a ticket from text.
    pub fn decode(text: &str) -> Result<Self, TicketError> {
        let body = text
            .trim()
            .strip_prefix(S::TICKET_PREFIX)
            .ok_or(TicketError::Prefix(S::TICKET_PREFIX))?;
        let bytes = BASE32_NOPAD
            .decode(body.to_ascii_uppercase().as_bytes())
            .map_err(|_| TicketError::Base32)?;
        let body: Body = wire::decode(&bytes).map_err(TicketError::Body)?;
        Ok(Self::new(
            body.name
                .parse()
                .map_err(|_| TicketError::Name(body.name.clone()))?,
            EndpointAddr::try_from(&body.server).map_err(TicketError::Addr)?,
        ))
    }
}

impl<S: Service> FromStr for Ticket<S> {
    type Err = TicketError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::decode(text)
    }
}

impl<S: Service> fmt::Display for Ticket<S> {
    /// Shows the item and the server to a person. To get the ticket itself,
    /// use [`encode`](Self::encode).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} on {}", self.name, self.server.id.fmt_short())
    }
}

#[cfg(test)]
mod tests {
    use iroh::{SecretKey, TransportAddr};

    use super::*;

    #[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
    struct Things;

    impl Service for Things {
        type Name = String;
        const NAMESPACE: &'static str = "things";
        const TICKET_PREFIX: &'static str = "thing1";
        const SERVER: &'static str = "thinger";
        const ITEM: &'static str = "thing";
    }

    fn ticket() -> Ticket<Things> {
        Ticket::new(
            "scratch".to_owned(),
            EndpointAddr::from_parts(
                SecretKey::from_bytes(&[7; 32]).public(),
                [
                    TransportAddr::Ip("192.0.2.1:4433".parse().unwrap()),
                    TransportAddr::Relay("https://relay.example./".parse().unwrap()),
                ],
            ),
        )
    }

    #[test]
    fn a_ticket_roundtrips_as_one_lowercase_word() {
        let text = ticket().encode().unwrap();

        assert!(text.starts_with("thing1"));
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
        assert_eq!(Ticket::<Things>::decode(&text).unwrap(), ticket());
        assert_eq!(
            format!("  {text}\n").parse::<Ticket<Things>>().unwrap(),
            ticket()
        );
    }

    #[test]
    fn text_that_is_not_a_ticket_says_why() {
        let text = ticket().encode().unwrap();

        assert!(matches!(
            Ticket::<Things>::decode("lotus1abc"),
            Err(TicketError::Prefix(_))
        ));
        assert!(matches!(
            Ticket::<Things>::decode("thing1!!!"),
            Err(TicketError::Base32)
        ));
        assert!(matches!(
            Ticket::<Things>::decode(&text[..text.len() - 8]),
            Err(TicketError::Body(_) | TicketError::Base32)
        ));
    }
}
