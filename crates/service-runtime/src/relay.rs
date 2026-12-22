//! The relays that an endpoint binds with, as given on a command line or in
//! the environment: the `--relay` setting of the service binaries.
//!
//! `lotusd` does not use this type. It keeps its own copy of `Relay`.

use std::{fmt, str::FromStr};

use iroh::{RelayMap, RelayMode, RelayUrl, endpoint::default_relay_mode};

/// The relay infrastructure that an endpoint binds with: `none`, `n0`, the
/// URL of one relay server that the operator runs, or the relays that the
/// ledger lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Relay {
    /// No relays. Only direct connections.
    None,
    /// The n0 public relay network.
    N0,
    /// One relay server, at this URL.
    Url(RelayUrl),
    /// The relays in `relays.servers` of the ledger of the local lotusd,
    /// kept current by [`crate::relays`].
    Ledger,
}

impl Relay {
    /// Mode returns the relay mode an iroh endpoint builder takes. With
    /// [`Relay::Ledger`], the endpoint starts with no relays; the caller
    /// adds them with [`crate::relays`].
    pub fn mode(&self) -> RelayMode {
        match self {
            Relay::None => RelayMode::Disabled,
            Relay::N0 => default_relay_mode(),
            Relay::Url(url) => RelayMode::custom([url.clone()]),
            Relay::Ledger => RelayMode::Custom(RelayMap::empty()),
        }
    }
}

/// The reason why a relay setting could not be read.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("`{0}` is not `none`, `n0`, `ledger` or an http(s) relay URL")]
    Unknown(String),
    #[error("`{text}` is not a relay URL")]
    Url {
        text: String,
        #[source]
        source: iroh::RelayUrlParseError,
    },
}

impl FromStr for Relay {
    type Err = RelayError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "none" => Ok(Relay::None),
            "n0" => Ok(Relay::N0),
            "ledger" => Ok(Relay::Ledger),
            _ if text.starts_with("https://") || text.starts_with("http://") => text
                .parse()
                .map(Relay::Url)
                .map_err(|source| RelayError::Url {
                    text: text.to_string(),
                    source,
                }),
            _ => Err(RelayError::Unknown(text.to_string())),
        }
    }
}

impl fmt::Display for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Relay::None => f.write_str("none"),
            Relay::N0 => f.write_str("n0"),
            Relay::Ledger => f.write_str("ledger"),
            Relay::Url(url) => write!(f, "{url}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_parse() {
        assert_eq!("none".parse::<Relay>().unwrap(), Relay::None);
        assert_eq!("n0".parse::<Relay>().unwrap(), Relay::N0);
        assert_eq!("ledger".parse::<Relay>().unwrap(), Relay::Ledger);
    }

    #[test]
    fn url_names_one_relay() {
        let relay: Relay = "https://relay.example.com".parse().unwrap();
        assert_eq!(
            relay.mode().relay_map().urls::<Vec<_>>(),
            vec!["https://relay.example.com".parse::<RelayUrl>().unwrap()]
        );
    }

    #[test]
    fn other_text_is_refused() {
        assert!("n1".parse::<Relay>().is_err());
        assert!("relay.example.com".parse::<Relay>().is_err());
        assert!("ftp://relay.example.com".parse::<Relay>().is_err());
    }

    #[test]
    fn display_reads_back() {
        ["none", "n0", "ledger", "https://relay.example.com/"]
            .into_iter()
            .for_each(|text| assert_eq!(text.parse::<Relay>().unwrap().to_string(), text));
    }
}
