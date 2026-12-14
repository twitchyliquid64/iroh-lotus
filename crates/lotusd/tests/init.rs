//! `Core::init_with_state_dir` must read, on the next start, the same state
//! that `Core::create_in_state_dir` wrote.

use std::path::{Path, PathBuf};

use ed25519_zebra::SigningKey;
use iroh::SecretKey;
use lotusd::{Core, IfInitialized, InitError};
use state::{Chain, Insert, Ledger};
use storage::{SqliteStorage, Storage};
use tempfile::TempDir;
use wire::{
    Envelope, Msg, Signature, VerificationStatus,
    keys::{Ed25519PublicKey, Ed25519Signature, PublicKey},
    msg::{Namespace, NamespaceKey, SetNamespace, Value},
};

async fn create(dir: &TempDir, if_initialized: IfInitialized) -> Result<Core, InitError> {
    Core::create_in_state_dir(dir.path().to_path_buf(), if_initialized).await
}

/// The one signing key that `create_in_state_dir` writes in `dir`.
fn signing_key_file(dir: &Path) -> PathBuf {
    dir.join(lotusd::SIGNING_KEY_FILENAME)
}

/// The key in the signing key file of `dir`.
fn stored_signing_key(dir: &Path) -> SigningKey {
    let bytes = std::fs::read(signing_key_file(dir)).expect("init writes a signing key");
    SigningKey::from(<[u8; 32]>::try_from(bytes.as_slice()).unwrap())
}

/// The one iroh secret that `create_in_state_dir` writes in `dir`.
fn iroh_secret_file(dir: &Path) -> PathBuf {
    dir.join(lotusd::IROH_SECRET_FILENAME)
}

/// The key in the iroh secret file of `dir`.
fn stored_iroh_secret(dir: &Path) -> SecretKey {
    let bytes = std::fs::read(iroh_secret_file(dir)).expect("init writes an iroh secret");
    SecretKey::from_bytes(&<[u8; 32]>::try_from(bytes.as_slice()).unwrap())
}

#[tokio::test]
async fn created_cluster_reopens_at_the_same_head() {
    let dir = TempDir::new().unwrap();
    let created = create(&dir, IfInitialized::Fail).await.unwrap();
    let (root, head) = (created.root(), created.head());
    drop(created);

    let opened = Core::init_with_state_dir(dir.path().to_path_buf())
        .await
        .unwrap();

    assert_eq!(opened.root(), root);
    assert_eq!(opened.head(), head);
}

#[tokio::test]
async fn create_refuses_an_initialized_state_dir() {
    let dir = TempDir::new().unwrap();
    create(&dir, IfInitialized::Fail).await.unwrap();

    assert!(matches!(
        create(&dir, IfInitialized::Fail).await,
        Err(InitError::AlreadyInitialized(_))
    ));
}

#[tokio::test]
async fn overwrite_reinitializes_an_openable_cluster() {
    let dir = TempDir::new().unwrap();
    create(&dir, IfInitialized::Fail).await.unwrap();
    let recreated = create(&dir, IfInitialized::Overwrite).await.unwrap();
    let head = recreated.head();
    drop(recreated);

    let opened = Core::init_with_state_dir(dir.path().to_path_buf())
        .await
        .unwrap();

    assert_eq!(opened.head(), head);
}

#[cfg(unix)]
#[tokio::test]
async fn the_keys_are_written_unreadable_to_anyone_else() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    create(&dir, IfInitialized::Fail).await.unwrap();

    for key in [signing_key_file(dir.path()), iroh_secret_file(dir.path())] {
        assert_eq!(
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600,
            "{} is readable by someone else",
            key.display(),
        );
    }
}

/// Genesis is verified against the key set that genesis itself installs.
/// Thus a weight above zero shows two things: the signature is valid, and
/// the key that made it is in the key set of the same envelope.
#[tokio::test]
async fn genesis_is_signed_by_the_key_it_trusts() {
    let dir = TempDir::new().unwrap();
    let core = create(&dir, IfInitialized::Fail).await.unwrap();
    let (root, key_id) = (core.root(), core.key_id());
    drop(core);

    let storage = SqliteStorage::open(dir.path().join(lotusd::SQLITE_DB_FILENAME)).unwrap();
    let genesis = storage
        .envelope(root)
        .unwrap()
        .expect("the root is in the log");

    let signers: Vec<_> = genesis.signatures().keys().collect();
    assert_eq!(signers.len(), 1);
    assert_eq!(
        *signers[0], key_id,
        "the key on disk is the one that signed genesis",
    );

    assert!(genesis.verification_status().signature_weight() > 0);
}

#[tokio::test]
async fn reopening_loads_the_signing_key_on_disk() {
    let dir = TempDir::new().unwrap();
    let created = create(&dir, IfInitialized::Fail).await.unwrap();
    let key_id = created.key_id();
    drop(created);

    let opened = Core::init_with_state_dir(dir.path().to_path_buf())
        .await
        .unwrap();

    assert_eq!(opened.key_id(), key_id);
    assert_eq!(
        opened.signing_key().as_ref(),
        stored_signing_key(dir.path()).as_ref(),
    );
}

/// A node has exactly one key of each kind. A new initialization replaces the
/// keys, and does not keep the old keys next to the new keys.
#[tokio::test]
async fn reinitializing_replaces_the_one_key() {
    let dir = TempDir::new().unwrap();
    let created = create(&dir, IfInitialized::Fail).await.unwrap();
    let (key_id, iroh_secret) = (created.key_id(), created.iroh_secret().clone());
    drop(created);

    let recreated = create(&dir, IfInitialized::Overwrite).await.unwrap();

    assert_ne!(recreated.key_id(), key_id);
    assert_eq!(
        recreated.signing_key().as_ref(),
        stored_signing_key(dir.path()).as_ref(),
    );

    assert_ne!(recreated.iroh_secret().public(), iroh_secret.public());
    assert_eq!(
        recreated.iroh_secret().public(),
        stored_iroh_secret(dir.path()).public(),
    );
}

/// The endpoint at which peers dial a node stays the same after a restart. A
/// node that made a new iroh secret at each start would be a new peer each
/// time.
#[tokio::test]
async fn reopening_loads_the_iroh_secret_on_disk() {
    let dir = TempDir::new().unwrap();
    let created = create(&dir, IfInitialized::Fail).await.unwrap();
    let endpoint = created.iroh_secret().public();
    drop(created);

    let opened = Core::init_with_state_dir(dir.path().to_path_buf())
        .await
        .unwrap();

    assert_eq!(opened.iroh_secret().public(), endpoint);
    assert_eq!(
        opened.iroh_secret().public(),
        stored_iroh_secret(dir.path()).public(),
    );
}

/// The two keys are generated separately. One file must never contain the
/// key of the other file.
#[tokio::test]
async fn the_iroh_secret_is_not_the_signing_key() {
    let dir = TempDir::new().unwrap();
    create(&dir, IfInitialized::Fail).await.unwrap();

    assert_ne!(
        std::fs::read(signing_key_file(dir.path())).unwrap(),
        std::fs::read(iroh_secret_file(dir.path())).unwrap(),
    );
}

#[tokio::test]
async fn a_truncated_signing_key_is_refused() {
    let dir = TempDir::new().unwrap();
    create(&dir, IfInitialized::Fail).await.unwrap();
    let key = signing_key_file(dir.path());
    std::fs::write(&key, [0u8; 31]).unwrap();

    assert!(matches!(
        Core::init_with_state_dir(dir.path().to_path_buf()).await,
        Err(InitError::SigningKeyLength(path, 31)) if path == key
    ));
}

#[tokio::test]
async fn a_truncated_iroh_secret_is_refused() {
    let dir = TempDir::new().unwrap();
    create(&dir, IfInitialized::Fail).await.unwrap();
    let key = iroh_secret_file(dir.path());
    std::fs::write(&key, [0u8; 31]).unwrap();

    assert!(matches!(
        Core::init_with_state_dir(dir.path().to_path_buf()).await,
        Err(InitError::IrohSecretLength(path, 31)) if path == key
    ));
}

/// The stored verification status is a cache that `Chain::init` wrote at
/// creation time. This test calculates the status again from the persisted
/// data. Thus it fails if the trusted key set was lost in the round trip
/// through storage, even if the cached status still shows that genesis
/// verified.
#[tokio::test]
async fn genesis_reverifies_against_the_state_at_head() {
    let dir = TempDir::new().unwrap();
    create(&dir, IfInitialized::Fail).await.unwrap();

    let core = Core::init_with_state_dir(dir.path().to_path_buf())
        .await
        .unwrap();

    let storage = SqliteStorage::open(dir.path().join(lotusd::SQLITE_DB_FILENAME)).unwrap();
    let genesis = storage
        .envelope(core.root())
        .unwrap()
        .expect("the root is in the log");

    // For verification, genesis is its own parent. Thus the signatures are
    // scored from a ledger at the head.
    let ledger = Ledger::open(&storage, core.head()).unwrap();
    let trusted = ledger.trusted_keys(&storage).unwrap();

    let expected: u32 = genesis
        .signatures()
        .keys()
        .map(|id| {
            let key = trusted.get(id).expect("every signer is trusted at head");
            assert_eq!(
                *id,
                core.key_id(),
                "the node holds the key that signed its own genesis",
            );
            key.weight()
        })
        .sum();
    assert!(expected > 0, "genesis carries a signature worth something");

    assert_eq!(
        ledger.verify_envelope(&storage, &genesis).unwrap(),
        VerificationStatus::AllMatched {
            total_weight: expected
        },
    );
}

/// The chain of a new cluster contains only its genesis.
#[tokio::test]
async fn a_fresh_chain_holds_only_genesis() {
    let dir = TempDir::new().unwrap();
    let core = create(&dir, IfInitialized::Fail).await.unwrap();

    let chain = core.canonical_chain(None, None).unwrap();
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0].0, core.root());
    assert_eq!(chain[0].0, core.head());
}

/// The order is oldest first. A chain with one envelope cannot show the
/// difference from newest first.
#[tokio::test]
async fn the_chain_is_walked_back_to_the_root_and_returned_oldest_first() {
    let dir = TempDir::new().unwrap();
    let core = create(&dir, IfInitialized::Fail).await.unwrap();
    let (root, signing_key) = (core.root(), *core.signing_key());
    drop(core);

    // Appended directly to storage, not through lotusd. Only `init` writes
    // envelopes at this point.
    let mut storage = SqliteStorage::open(dir.path().join(lotusd::SQLITE_DB_FILENAME)).unwrap();
    let mut chain = Chain::open(&mut storage, root).unwrap();

    let envelope = Envelope::new(Msg::SetNamespace(SetNamespace {
        prev: chain.head(),
        key: NamespaceKey::try_new("greeting").unwrap(),
        namespace: Namespace {
            value: Value::String("hello".to_string()),
        },
    }));
    let signature = Signature::Ed25519(Ed25519Signature::from_bytes(
        signing_key
            .sign(envelope.signature_digest().unwrap().as_bytes())
            .to_bytes(),
    ));
    let envelope = envelope.with_signature(
        PublicKey::Ed25519(Ed25519PublicKey::from_bytes(
            signing_key.verification_key().into(),
        ))
        .id(),
        signature,
    );

    let appended = envelope.digest().unwrap();
    assert_eq!(
        chain.insert(&mut storage, envelope).unwrap(),
        Insert::Extended
    );
    drop(storage);

    let core = Core::init_with_state_dir(dir.path().to_path_buf())
        .await
        .unwrap();

    let walked: Vec<_> = core
        .canonical_chain(None, None)
        .unwrap()
        .into_iter()
        .map(|(digest, _)| digest)
        .collect();
    assert_eq!(walked, vec![root, appended]);
    assert_eq!(core.head(), appended);
}
