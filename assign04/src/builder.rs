//! Wallet-side transaction builder.
//!
//! Coin selection strategy: **largest-first**. Candidate UTXOs are sorted by
//! value descending, ties broken by outpoint (txid bytes, then vout)
//! ascending, and taken in that order until `amount + fee` is covered. This
//! is deterministic: the same UTXO set and request always give the same tx.

use crate::ledger::Ledger;
use crate::tx::*;
use std::fmt;
use wallet::SigningKey;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    ZeroAmount,
    Overflow,
    InsufficientFunds { available: u64, needed: u64 },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::ZeroAmount => write!(f, "amount must be positive"),
            BuildError::Overflow => write!(f, "amount + fee overflows"),
            BuildError::InsufficientFunds { available, needed } => {
                write!(f, "insufficient funds: have {available}, need {needed}")
            }
        }
    }
}

impl std::error::Error for BuildError {}

pub struct WalletKey {
    pub key: SigningKey,
}

impl WalletKey {
    pub fn new(key: SigningKey) -> Self {
        WalletKey { key }
    }

    /// Deterministic key from a label — **demo/test only**.
    pub fn from_label(label: &str) -> Self {
        WalletKey { key: SigningKey::from_bytes(&wallet::sha256(format!("TEST-ONLY:{label}").as_bytes())) }
    }

    pub fn pkh(&self) -> PubKeyHash {
        wallet::pubkey_hash(&self.key.verifying_key())
    }

    pub fn lock(&self) -> Lock {
        Lock::P2pkh { pubkey_hash: self.pkh() }
    }

    pub fn address(&self) -> String {
        wallet::Address::testnet(&self.key.verifying_key()).encode()
    }
}

/// Largest-first selection over `candidates`.
pub fn select_coins(mut candidates: Vec<(OutPoint, TxOut)>, target: u64) -> Result<Vec<(OutPoint, TxOut)>, BuildError> {
    candidates.sort_by(|a, b| b.1.value.cmp(&a.1.value).then(a.0.cmp(&b.0)));
    let available: u64 = candidates.iter().map(|c| c.1.value).sum();
    let mut chosen = Vec::new();
    let mut total = 0u64;
    for c in candidates {
        if total >= target {
            break;
        }
        total += c.1.value;
        chosen.push(c);
    }
    if total < target {
        return Err(BuildError::InsufficientFunds { available, needed: target });
    }
    Ok(chosen)
}

/// Build and sign a payment of `amount` to `to` paying exactly `fee`.
/// Output 0 is the payment; output 1 (only if non-zero) is change back to the payer.
pub fn build_payment(
    ledger: &Ledger,
    from: &WalletKey,
    to: Lock,
    amount: u64,
    fee: u64,
) -> Result<Transaction, BuildError> {
    if amount == 0 {
        return Err(BuildError::ZeroAmount);
    }
    let target = amount.checked_add(fee).ok_or(BuildError::Overflow)?;
    let chosen = select_coins(ledger.utxos_for(&from.pkh()), target)?;
    let total: u64 = chosen.iter().map(|c| c.1.value).sum();
    let change = total - target;

    let mut tx = Transaction {
        version: 1,
        inputs: chosen.iter().map(|(op, _)| TxIn { prevout: *op, witness: EMPTY_WITNESS }).collect(),
        outputs: vec![TxOut { value: amount, lock: to }],
        lock_time: 0,
    };
    if change > 0 {
        tx.outputs.push(TxOut { value: change, lock: from.lock() });
    }
    for (i, (_, spent)) in chosen.iter().enumerate() {
        tx.sign_input(i, spent, &from.key);
    }
    Ok(tx)
}

/// Genesis/airdrop helper: one coinbase-style tx creating the given outputs.
pub fn genesis(outputs: Vec<TxOut>, tag: u64) -> Transaction {
    Transaction { version: 1, inputs: vec![], outputs, lock_time: tag }
}
