//! Ledger state. The ledger advances one envelope at a time.
//!
//! [`wire`] defines the encoding. This crate defines the meaning of an envelope.
//! A [`Ledger`] opens from the `Init` envelope that starts a chain.
//! [`Ledger::apply`] moves the ledger forward, as a database replays its log.
//! [`storage`] stores the state. A [`Ledger`] is a cursor into a
//! [`storage::Storage`] and addresses state by head. Thus many ledgers can
//! share one store, and an apply touches only the state that its envelope
//! addresses.
//!
//! A [`Chain`] is a layer above the cursor. It stores in the log of the store
//! every envelope that a node has seen, competing forks included. It keeps the
//! ledger on the canonical path through these envelopes. At every fork, the
//! child with the highest verified signature weight wins. If the weights are
//! equal, the child with the highest digest wins.

mod chain;
pub use chain::{Chain, Insert};

mod change;
pub use change::{Change, ChangeDiffer, ChangeSet, Movement};

mod error;
pub use error::{ApplyError, Error, TrustedKeysError, ValueError};

pub use schema::{
    Bounds, Schema, SchemaError, SchemaErrorKind, SchemaSetError, Violation, ViolationKind,
};

mod ledger;
pub use ledger::{
    CLUSTER_NODES_KEY, ClusterNode, DEFAULT_MIN_KEEP_MINUTES, Ledger, MIN_ENVELOPE_SIGNATURES_KEY,
    MIN_ENVELOPE_WEIGHT_KEY, MIN_KEEP_MINUTES_KEY, NODE_NAME_FIELD, SCHEMA_KEY, TRUSTED_KEYS_KEY,
};
