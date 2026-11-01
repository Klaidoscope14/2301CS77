//! Blocks, toy Proof of Work, most-work chain selection and reorganisation
//! (assignment 5). Transactions and the UTXO set come from assignment 4,
//! the Merkle root from assignment 2.

pub mod block;
pub mod chain;

pub use block::*;
pub use chain::*;
