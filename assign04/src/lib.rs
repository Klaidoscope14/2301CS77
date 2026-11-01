//! UTXO ledger and transaction validator (assignment 4).
//!
//! * [`tx`]: outpoints, outputs with P2PKH locks, canonical bytes, txid, sighash
//! * [`ledger`]: validation and atomic application, undo, persistence
//! * [`builder`]: deterministic largest-first coin selection with change

pub mod builder;
pub mod ledger;
pub mod tx;

pub use builder::*;
pub use ledger::*;
pub use tx::*;
