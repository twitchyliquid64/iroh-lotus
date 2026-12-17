//! The name under which a client is listed.

use nutype::nutype;

/// The maximum length of a [`ClientName`], in bytes.
const MAX_CLIENT_NAME_LEN: usize = 64;

/// The name under which `allowed_clients` lists a client.
///
/// It contains only lowercase ASCII letters, digits, `-` and `_`. Thus it
/// has the same spelling as a ledger key and a command-line argument.
#[nutype(
    validate(predicate = |name| {
        !name.is_empty()
            && name.len() <= MAX_CLIENT_NAME_LEN
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    }),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        AsRef,
        Display,
        FromStr,
        Serialize,
        Deserialize
    )
)]
pub struct ClientName(String);

impl ClientName {
    /// The name as text.
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// The short hostname of this machine followed by `suffix`, in lowercase.
    /// Each character that a name cannot contain becomes `-`. Returns `None`
    /// if no usable name is left.
    pub fn of_host(suffix: &str) -> Option<Self> {
        let uname = rustix::system::uname();
        let host = uname.nodename().to_string_lossy();
        let short = host.split('.').next().unwrap_or_default();
        let name: String = short
            .chars()
            .chain(suffix.chars())
            .map(|c| c.to_ascii_lowercase())
            .map(|c| match c {
                'a'..='z' | '0'..='9' | '_' => c,
                _ => '-',
            })
            .collect();
        Self::try_new(name.trim_matches('-')).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_plain() {
        assert!(ClientName::try_new("laptop-2_b").is_ok());
        assert!(ClientName::try_new("").is_err());
        assert!(ClientName::try_new("Laptop").is_err());
        assert!(ClientName::try_new("a.b").is_err());
    }

    #[test]
    fn the_host_name_is_usable() {
        if let Some(name) = ClientName::of_host("-web") {
            assert!(name.as_str().ends_with("-web"));
        }
    }
}
