//! How a command names a volume: by a name, which the ledger resolves, or by
//! a ticket, which contains all the data itself.

use core::{fmt, str::FromStr};

use filer_client::{Cached, DeviceKey, Session, TICKET_PREFIX, Ticket, TicketError};
use filer_proto::VolumeName;
use iroh::Endpoint;

use crate::{Error, Ledger};

/// A volume, as a command gets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Volume {
    /// By name. Before each dial, the session finds the filer in the ledger
    /// of the local lotusd. Thus the session finds the filer when it moves.
    Named(VolumeName),
    /// By ticket. The filer address is the address when the ticket was made.
    Ticket(Ticket),
}

impl Volume {
    /// The name of the volume.
    pub fn name(&self) -> &VolumeName {
        match self {
            Volume::Named(name) => name,
            Volume::Ticket(ticket) => &ticket.name,
        }
    }

    /// A session for the volume, which dials from `endpoint` and speaks for
    /// `device`. It calls `ledger` only for a volume given by name. Thus a
    /// ticket does not need a lotusd.
    ///
    /// A session for a name remembers the last address that the ledger gave,
    /// and uses it while the ledger cannot be read.
    pub fn session(
        self,
        endpoint: Endpoint,
        device: DeviceKey,
        ledger: impl FnOnce() -> Result<Ledger, Error>,
    ) -> Result<Session, Error> {
        Ok(match self {
            Volume::Named(name) => Session::new(endpoint, device, name, Cached::new(ledger()?)),
            Volume::Ticket(ticket) => Session::new(endpoint, device, ticket.name, ticket.server),
        })
    }
}

/// The reason why text does not name a volume.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error(transparent)]
    Ticket(#[from] TicketError),
    #[error(
        "`{0}` is neither a ticket nor a volume name: lowercase letters, digits, `-` and `_` only"
    )]
    Name(String),
}

/// Text that starts with the ticket prefix is a ticket. All other text is a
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
        let ticket = Ticket::new(
            scratch.clone(),
            EndpointAddr::new(SecretKey::from_bytes(&[1; 32]).public()),
        );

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
