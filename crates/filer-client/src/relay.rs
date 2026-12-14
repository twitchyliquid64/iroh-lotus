//! The relays that an endpoint binds with, as given on a command line or in
//! the environment.

use std::{fmt, str::FromStr};

use iroh::{RelayMode, RelayUrl, endpoint::default_relay_mode};

/// The relay infrastructure that an endpoint binds with: `none`, `n0`, or the
/// URL of one relay server that the operator runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Relay {
    /// No relays. Only direct connections.
    None,
    /// The n0 public relay network.
    N0,
    /// One relay server, at this URL.
    Url(RelayUrl),
}

impl Relay {
    /// Mode returns the relay mode an iroh endpoint builder takes.
    pub fn mode(&self) -> RelayMode {
        match self {
            Relay::None => RelayMode::Disabled,
            Relay::N0 => default_relay_mode(),
            Relay::Url(url) => RelayMode::custom([url.clone()]),
        }
    }
}

/// The reason why a relay setting could not be read.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("`{0}` is not `none`, `n0` or an http(s) relay URL")]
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
        ["none", "n0", "https://relay.example.com/"]
            .into_iter()
            .for_each(|text| assert_eq!(text.parse::<Relay>().unwrap().to_string(), text));
    }
}
