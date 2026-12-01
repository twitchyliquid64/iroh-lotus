//! How a command names a volume: by name, found through the ledger, or by
//! ticket, found nowhere but in the ticket.

use core::{fmt, str::FromStr};

use filer_client::{Session, TICKET_PREFIX, Ticket, TicketError};
use filer_proto::VolumeName;
use iroh::Endpoint;

use crate::{Error, Ledger};

/// A volume as a command is given it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Volume {
    /// By name: the filer is looked up in the local lotusd's ledger before
    /// every dial, so the session follows it wherever it moves.
    Named(VolumeName),
    /// By ticket: the filer is wherever it was when the ticket was made.
    Ticket(Ticket),
}

impl Volume {
    /// The volume's name.
    pub fn name(&self) -> &VolumeName {
        match self {
            Volume::Named(name) => name,
            Volume::Ticket(ticket) => &ticket.volume,
        }
    }

    /// A session for the volume, dialling from `endpoint`. `ledger` is
    /// asked for only when the volume is named, so a ticket needs no
    /// lotusd.
    pub fn session(
        self,
        endpoint: Endpoint,
        ledger: impl FnOnce() -> Result<Ledger, Error>,
    ) -> Result<Session, Error> {
        Ok(match self {
            Volume::Named(name) => Session::new(endpoint, name, ledger()?),
            Volume::Ticket(ticket) => Session::new(endpoint, ticket.volume, ticket.filer),
        })
    }
}

/// Why text names no volume.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error(transparent)]
    Ticket(#[from] TicketError),
    #[error(
        "`{0}` is neither a ticket nor a volume name: lowercase letters, digits, `-` and `_` only"
    )]
    Name(String),
}

/// Text starting with the ticket prefix is a ticket; anything else, a
/// name.
impl FromStr for Volume {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        match text.starts_with(TICKET_PREFIX) {
            true => Ok(Volume::Ticket(text.parse()?)),
            false => VolumeName::try_new(text)
                .map(Volume::Named)
                .map_err(|_| ParseError::Name(text.to_owned())),
        }
    }
}

impl fmt::Display for Volume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Volume::Named(name) => write!(f, "{name}"),
            Volume::Ticket(ticket) => write!(f, "{ticket}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use iroh::{EndpointAddr, SecretKey};

    use super::*;

    #[test]
    fn a_name_is_a_name_and_a_ticket_a_ticket() {
        let scratch = VolumeName::try_new("scratch").unwrap();
        let ticket = Ticket {
            volume: scratch.clone(),
            filer: EndpointAddr::new(SecretKey::from_bytes(&[1; 32]).public()),
        };

        assert_eq!(
            "scratch".parse::<Volume>().unwrap(),
            Volume::Named(scratch.clone())
        );
        let parsed: Volume = ticket.encode().unwrap().parse().unwrap();
        assert_eq!(parsed, Volume::Ticket(ticket));
        assert_eq!(parsed.name(), &scratch);
    }

    #[test]
    fn what_is_neither_says_which_it_tried() {
        assert!(matches!(
            "Scratch".parse::<Volume>(),
            Err(ParseError::Name(_))
        ));
        assert!(matches!(
            format!("{TICKET_PREFIX}!!").parse::<Volume>(),
            Err(ParseError::Ticket(_))
        ));
    }
}
