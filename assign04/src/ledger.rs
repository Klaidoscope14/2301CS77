//! In-memory UTXO set with all-or-nothing transaction application.

use crate::tx::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use wallet::{Signature, VerifyingKey};

/// Why a transaction was rejected. Every variant names the exact culprit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reject {
    NoInputs,
    NoOutputs,
    DuplicateTransaction(String),
    DuplicateInput { outpoint: OutPoint, first: usize, second: usize },
    MissingInput { index: usize, outpoint: OutPoint },
    AlreadySpent { index: usize, outpoint: OutPoint, by_txid: String },
    ZeroValueOutput { index: usize },
    OutputAboveMaxMoney { index: usize, value: u64 },
    InputSumOverflow,
    OutputSumOverflow,
    ValueCreation { inputs: u64, outputs: u64 },
    FeeTooHigh { fee: u64, max_fee: u64 },
    WrongKey { index: usize },
    BadPublicKey { index: usize },
    BadSignature { index: usize },
    UnsupportedVersion(u32),
    CoinbaseHasInputs,
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use Reject::*;
        match self {
            NoInputs => write!(f, "transaction has no inputs (only coinbase may create coins)"),
            NoOutputs => write!(f, "transaction has no outputs"),
            DuplicateTransaction(t) => write!(f, "transaction {t} was already applied"),
            DuplicateInput { outpoint, first, second } => {
                write!(f, "outpoint {outpoint} is spent twice in one transaction (inputs {first} and {second})")
            }
            MissingInput { index, outpoint } => write!(f, "input {index} references nonexistent output {outpoint}"),
            AlreadySpent { index, outpoint, by_txid } => {
                write!(f, "input {index} double-spends {outpoint}, already consumed by {by_txid}")
            }
            ZeroValueOutput { index } => write!(f, "output {index} has zero value"),
            OutputAboveMaxMoney { index, value } => write!(f, "output {index} value {value} exceeds MAX_MONEY {MAX_MONEY}"),
            InputSumOverflow => write!(f, "sum of input values overflows MAX_MONEY"),
            OutputSumOverflow => write!(f, "sum of output values overflows MAX_MONEY"),
            ValueCreation { inputs, outputs } => {
                write!(f, "outputs ({outputs}) exceed inputs ({inputs}): would create {} units", outputs - inputs)
            }
            FeeTooHigh { fee, max_fee } => {
                write!(f, "implied fee {fee} exceeds policy maximum {max_fee} (missing or wrong change output?)")
            }
            WrongKey { index } => write!(f, "input {index}: public key does not hash to the output's pubkey_hash"),
            BadPublicKey { index } => write!(f, "input {index}: public key is not a valid Ed25519 point"),
            BadSignature { index } => write!(f, "input {index}: signature does not verify"),
            UnsupportedVersion(v) => write!(f, "unsupported transaction version {v}"),
            CoinbaseHasInputs => write!(f, "coinbase transaction must not have inputs"),
        }
    }
}

impl std::error::Error for Reject {}

/// Everything needed to reverse one applied transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Undo {
    pub txid: Hash32,
    pub spent: Vec<(OutPoint, TxOut)>,
    pub created: Vec<OutPoint>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ledger {
    utxos: BTreeMap<OutPoint, TxOut>,
    /// outpoint -> txid that consumed it (for precise double-spend messages)
    spent_by: BTreeMap<OutPoint, Hash32>,
    applied: BTreeSet<Hash32>,
    /// Relay/wallet policy: maximum accepted fee. Protects against a missing
    /// or too-small change output silently donating value to miners.
    pub max_fee: u64,
}

pub const DEFAULT_MAX_FEE: u64 = 10_000;

impl Ledger {
    pub fn new() -> Self {
        Ledger { max_fee: DEFAULT_MAX_FEE, ..Default::default() }
    }

    pub fn utxos(&self) -> &BTreeMap<OutPoint, TxOut> {
        &self.utxos
    }

    pub fn get(&self, op: &OutPoint) -> Option<&TxOut> {
        self.utxos.get(op)
    }

    pub fn contains_tx(&self, txid: &Hash32) -> bool {
        self.applied.contains(txid)
    }

    pub fn total_value(&self) -> u64 {
        self.utxos.values().map(|o| o.value).sum()
    }

    pub fn balance(&self, pkh: &PubKeyHash) -> u64 {
        self.utxos_for(pkh).iter().map(|(_, o)| o.value).sum()
    }

    pub fn utxos_for(&self, pkh: &PubKeyHash) -> Vec<(OutPoint, TxOut)> {
        self.utxos
            .iter()
            .filter(|(_, o)| matches!(o.lock, Lock::P2pkh { pubkey_hash } if &pubkey_hash == pkh))
            .map(|(k, v)| (*k, *v))
            .collect()
    }

    fn check_outputs(tx: &Transaction) -> Result<u64, Reject> {
        if tx.outputs.is_empty() {
            return Err(Reject::NoOutputs);
        }
        let mut sum: u64 = 0;
        for (index, o) in tx.outputs.iter().enumerate() {
            if o.value == 0 {
                return Err(Reject::ZeroValueOutput { index });
            }
            if o.value > MAX_MONEY {
                return Err(Reject::OutputAboveMaxMoney { index, value: o.value });
            }
            sum = sum.checked_add(o.value).filter(|s| *s <= MAX_MONEY).ok_or(Reject::OutputSumOverflow)?;
        }
        Ok(sum)
    }

    /// Validate without mutating anything. Returns the fee.
    pub fn check(&self, tx: &Transaction) -> Result<u64, Reject> {
        self.check_with_policy(tx, true)
    }

    /// `enforce_fee_policy = false` is used for consensus (block) validation,
    /// where any non-negative fee is valid.
    pub fn check_with_policy(&self, tx: &Transaction, enforce_fee_policy: bool) -> Result<u64, Reject> {
        if tx.version != 1 {
            return Err(Reject::UnsupportedVersion(tx.version));
        }
        if tx.inputs.is_empty() {
            return Err(Reject::NoInputs);
        }
        let txid = tx.txid();
        if self.applied.contains(&txid) {
            return Err(Reject::DuplicateTransaction(hex::encode(txid)));
        }
        let out_sum = Self::check_outputs(tx)?;

        let mut seen: Vec<(OutPoint, usize)> = Vec::with_capacity(tx.inputs.len());
        let mut in_sum: u64 = 0;
        for (index, input) in tx.inputs.iter().enumerate() {
            if let Some((_, first)) = seen.iter().find(|(op, _)| *op == input.prevout) {
                return Err(Reject::DuplicateInput { outpoint: input.prevout, first: *first, second: index });
            }
            seen.push((input.prevout, index));

            let spent = match self.utxos.get(&input.prevout) {
                Some(o) => o,
                None => {
                    return Err(match self.spent_by.get(&input.prevout) {
                        Some(by) => Reject::AlreadySpent { index, outpoint: input.prevout, by_txid: hex::encode(by) },
                        None => Reject::MissingInput { index, outpoint: input.prevout },
                    });
                }
            };
            in_sum = in_sum.checked_add(spent.value).filter(|s| *s <= MAX_MONEY).ok_or(Reject::InputSumOverflow)?;

            // Authorisation: P2PKH
            let Lock::P2pkh { pubkey_hash } = spent.lock;
            let pk = VerifyingKey::from_bytes(&input.witness.pubkey).map_err(|_| Reject::BadPublicKey { index })?;
            if wallet::pubkey_hash(&pk) != pubkey_hash {
                return Err(Reject::WrongKey { index });
            }
            let sig = Signature::from_bytes(&input.witness.signature);
            pk.verify_strict(&tx.sighash(index, spent), &sig).map_err(|_| Reject::BadSignature { index })?;
        }

        if out_sum > in_sum {
            return Err(Reject::ValueCreation { inputs: in_sum, outputs: out_sum });
        }
        let fee = in_sum - out_sum;
        if enforce_fee_policy && fee > self.max_fee {
            return Err(Reject::FeeTooHigh { fee, max_fee: self.max_fee });
        }
        Ok(fee)
    }

    /// Validate, then update the UTXO set. On error nothing changes.
    pub fn apply(&mut self, tx: &Transaction) -> Result<(u64, Undo), Reject> {
        self.apply_with_policy(tx, true)
    }

    pub fn apply_with_policy(&mut self, tx: &Transaction, enforce_fee_policy: bool) -> Result<(u64, Undo), Reject> {
        let fee = self.check_with_policy(tx, enforce_fee_policy)?;
        // All checks passed; the mutation below cannot fail.
        Ok((fee, self.commit(tx)))
    }

    /// Create coins from nothing. Used for genesis allocations here and for
    /// block rewards in assignment 5 (where the amount is checked by the block validator).
    pub fn apply_coinbase(&mut self, tx: &Transaction) -> Result<Undo, Reject> {
        if !tx.is_coinbase() {
            return Err(Reject::CoinbaseHasInputs);
        }
        if tx.version != 1 {
            return Err(Reject::UnsupportedVersion(tx.version));
        }
        let txid = tx.txid();
        if self.applied.contains(&txid) {
            return Err(Reject::DuplicateTransaction(hex::encode(txid)));
        }
        Self::check_outputs(tx)?;
        Ok(self.commit(tx))
    }

    fn commit(&mut self, tx: &Transaction) -> Undo {
        let txid = tx.txid();
        let mut undo = Undo { txid, spent: Vec::new(), created: Vec::new() };
        for i in &tx.inputs {
            let o = self.utxos.remove(&i.prevout).expect("validated");
            self.spent_by.insert(i.prevout, txid);
            undo.spent.push((i.prevout, o));
        }
        for (vout, o) in tx.outputs.iter().enumerate() {
            let op = OutPoint { txid, vout: vout as u32 };
            self.utxos.insert(op, *o);
            undo.created.push(op);
        }
        self.applied.insert(txid);
        undo
    }

    /// Reverse an applied transaction. Must be called in reverse order of application.
    pub fn undo(&mut self, undo: &Undo) {
        for op in &undo.created {
            self.utxos.remove(op);
        }
        for (op, o) in &undo.spent {
            self.spent_by.remove(op);
            self.utxos.insert(*op, *o);
        }
        self.applied.remove(&undo.txid);
    }

    /// Commitment to the logical UTXO set: SHA256 over the sorted entries.
    pub fn utxo_commitment(&self) -> Hash32 {
        let mut b = Vec::new();
        for (op, o) in &self.utxos {
            b.extend_from_slice(&op.txid);
            b.extend_from_slice(&op.vout.to_be_bytes());
            b.extend_from_slice(&o.value.to_be_bytes());
            let Lock::P2pkh { pubkey_hash } = o.lock;
            b.push(LOCK_P2PKH);
            b.extend_from_slice(&pubkey_hash);
        }
        wallet::sha256(&b)
    }

    // ----- persistence -----

    pub fn to_snapshot(&self) -> Snapshot {
        Snapshot {
            format: "utxo-snapshot-v1".into(),
            utxo_count: self.utxos.len(),
            total_value: self.total_value(),
            utxo_commitment: hex::encode(self.utxo_commitment()),
            utxos: self.utxos.iter().map(|(k, v)| SnapshotEntry { outpoint: *k, output: *v }).collect(),
            spent: self.spent_by.iter().map(|(k, v)| (k.to_string(), hex::encode(v))).collect(),
            applied_txids: self.applied.iter().map(hex::encode).collect(),
            max_fee: self.max_fee,
        }
    }

    pub fn from_snapshot(s: &Snapshot) -> Result<Ledger, String> {
        if s.format != "utxo-snapshot-v1" {
            return Err(format!("unknown snapshot format {:?}", s.format));
        }
        let mut l = Ledger { max_fee: s.max_fee, ..Default::default() };
        for e in &s.utxos {
            if l.utxos.insert(e.outpoint, e.output).is_some() {
                return Err(format!("duplicate outpoint {} in snapshot", e.outpoint));
            }
        }
        for (k, v) in &s.spent {
            let mut t = [0u8; 32];
            hex::decode_to_slice(v, &mut t).map_err(|e| e.to_string())?;
            l.spent_by.insert(k.parse()?, t);
        }
        for t in &s.applied_txids {
            let mut h = [0u8; 32];
            hex::decode_to_slice(t, &mut h).map_err(|e| e.to_string())?;
            l.applied.insert(h);
        }
        if hex::encode(l.utxo_commitment()) != s.utxo_commitment {
            return Err("snapshot commitment does not match its contents".into());
        }
        Ok(l)
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        // write-then-rename so a crash never leaves a half-written snapshot
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&self.to_snapshot()).unwrap() + "\n")?;
        std::fs::rename(tmp, path)
    }

    pub fn load(path: &std::path::Path) -> Result<Ledger, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let s: Snapshot = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        Self::from_snapshot(&s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SnapshotEntry {
    pub outpoint: OutPoint,
    pub output: TxOut,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub format: String,
    pub utxo_count: usize,
    pub total_value: u64,
    pub utxo_commitment: String,
    pub utxos: Vec<SnapshotEntry>,
    pub spent: BTreeMap<String, String>,
    pub applied_txids: Vec<String>,
    pub max_fee: u64,
}

/// Convenience used by tests: set of outpoints.
pub fn outpoints(l: &Ledger) -> HashSet<OutPoint> {
    l.utxos.keys().copied().collect()
}
