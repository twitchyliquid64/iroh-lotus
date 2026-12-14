//! Password hashes, as written in the `auth.users` map of a namespace.

use argon2::{Argon2, PasswordHasher};

use crate::Error;

/// The key of the password hash inside the entry of a user.
pub const PASSWORD_KEY: &str = "password";

/// Returns the argon2id hash of `password` as a PHC string, at the default cost
/// and with a fresh salt. It runs off the async runtime, because by design a
/// hash uses tens of milliseconds of CPU.
pub async fn hash(password: String) -> Result<String, Error> {
    if password.is_empty() {
        return Err(Error::Invalid("a password cannot be empty".into()));
    }
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|hashed| hashed.to_string())
            .map_err(Error::Hash)
    })
    .await
    .expect("a blocking task is only cancelled at runtime shutdown, and hashing does not panic")
}

#[cfg(test)]
mod tests {
    use argon2::{PasswordHash, PasswordVerifier};

    use super::*;

    #[tokio::test]
    async fn the_hash_is_argon2id_and_verifies_the_password() {
        let hashed = hash("hunter2".into()).await.unwrap();
        assert!(hashed.starts_with("$argon2id$"), "{hashed}");

        let parsed = PasswordHash::new(&hashed).unwrap();
        let argon2 = Argon2::default();
        argon2.verify_password(b"hunter2", &parsed).unwrap();
        assert!(argon2.verify_password(b"hunter3", &parsed).is_err());
    }

    #[tokio::test]
    async fn each_hash_is_salted_afresh() {
        assert_ne!(
            hash("same".into()).await.unwrap(),
            hash("same".into()).await.unwrap()
        );
    }

    #[tokio::test]
    async fn an_empty_password_is_refused() {
        assert!(matches!(hash(String::new()).await, Err(Error::Invalid(_))));
    }
}
