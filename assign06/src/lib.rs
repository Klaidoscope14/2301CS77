//! Peer-to-peer mempool and block relay network (assignment 6), built on the
//! assignment-5 chain manager.
//!
//! * [`protocol`]: versioned messages and length-prefixed framing
//! * [`mempool`]: validation, duplicate suppression, fee-rate ordering, expiry, RBF
//! * [`node`]: TCP node with handshake, discovery, inv/getdata relay,
//!   rate limiting, timeouts, peer scoring and partition controls
//! * [`log`]: structured JSON-lines logs
//! * [`sim`]: the five-node partition experiment

pub mod log;
pub mod mempool;
pub mod node;
pub mod protocol;
pub mod sim;
