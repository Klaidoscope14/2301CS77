//! Transaction pool: validation against the active UTXO set, duplicate
//! suppression, fee-rate ordering, expiry and conflict (replace-by-fee) handling.

use std::collections::HashMap;
use std::time::{Duration, Instant};
use utxo::{Hash32, Ledger, OutPoint, Reject, Transaction};

#[derive(Debug, Clone)]
pub struct Entry {
    pub tx: Transaction,
    pub fee: u64,
    pub size: usize,
    pub added: Instant,
}

impl Entry {
    /// Fee rate in units per 1000 bytes (integer, so ordering is exact).
    pub fn fee_rate(&self) -> u64 {
        self.fee * 1000 / self.size as u64
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolError {
    Duplicate,
    Invalid(Reject),
    Conflict { with: Hash32 },
    InsufficientReplacementFee { needed_rate: u64, got_rate: u64 },
    Full,
}

impl std::fmt::Display for MempoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MempoolError::Duplicate => write!(f, "already in mempool"),
            MempoolError::Invalid(r) => write!(f, "invalid: {r}"),
            MempoolError::Conflict { with } => {
                write!(f, "conflicts with mempool tx {}", hex::encode(&with[..8]))
            }
            MempoolError::InsufficientReplacementFee {
                needed_rate,
                got_rate,
            } => {
                write!(
                    f,
                    "replacement fee rate {got_rate} below required {needed_rate}"
                )
            }
            MempoolError::Full => write!(f, "mempool full and fee rate too low"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    New,
    /// Replaced these lower-fee-rate conflicting transactions.
    Replaced(Vec<Hash32>),
}

pub struct Mempool {
    entries: HashMap<Hash32, Entry>,
    spends: HashMap<OutPoint, Hash32>,
    pub ttl: Duration,
    pub max_entries: usize,
    /// A replacement must beat every conflicting fee rate by this many percent.
    pub rbf_increment_pct: u64,
}

impl Mempool {
    pub fn new(ttl: Duration) -> Self {
        Mempool {
            entries: HashMap::new(),
            spends: HashMap::new(),
            ttl,
            max_entries: 5000,
            rbf_increment_pct: 10,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, txid: &Hash32) -> bool {
        self.entries.contains_key(txid)
    }

    pub fn get(&self, txid: &Hash32) -> Option<&Transaction> {
        self.entries.get(txid).map(|e| &e.tx)
    }

    pub fn txids(&self) -> Vec<Hash32> {
        let mut v: Vec<Hash32> = self.entries.keys().copied().collect();
        v.sort();
        v
    }

    /// Validate `tx` against the confirmed UTXO set and insert it.
    pub fn accept(
        &mut self,
        tx: Transaction,
        ledger: &Ledger,
        now: Instant,
    ) -> Result<Accepted, MempoolError> {
        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
            return Err(MempoolError::Duplicate);
        }
        let fee = ledger.check(&tx).map_err(MempoolError::Invalid)?;
        let entry = Entry {
            size: tx.size(),
            tx,
            fee,
            added: now,
        };

        let mut conflicts: Vec<Hash32> = entry
            .tx
            .inputs
            .iter()
            .filter_map(|i| self.spends.get(&i.prevout).copied())
            .collect();
        conflicts.sort();
        conflicts.dedup();
        if !conflicts.is_empty() {
            let best = conflicts
                .iter()
                .map(|c| self.entries[c].fee_rate())
                .max()
                .unwrap();
            let best_fee: u64 = conflicts.iter().map(|c| self.entries[c].fee).sum();
            let needed_rate = best + best * self.rbf_increment_pct / 100 + 1;
            if entry.fee_rate() < needed_rate || entry.fee <= best_fee {
                return Err(if conflicts.len() == 1 && entry.fee_rate() <= best {
                    MempoolError::Conflict { with: conflicts[0] }
                } else {
                    MempoolError::InsufficientReplacementFee {
                        needed_rate,
                        got_rate: entry.fee_rate(),
                    }
                });
            }
            for c in &conflicts {
                self.remove(c);
            }
        }
        if self.entries.len() >= self.max_entries {
            let (worst, rate) = self
                .entries
                .iter()
                .map(|(k, e)| (*k, e.fee_rate()))
                .min_by_key(|(_, r)| *r)
                .unwrap();
            if rate >= entry.fee_rate() {
                return Err(MempoolError::Full);
            }
            self.remove(&worst);
        }
        for i in &entry.tx.inputs {
            self.spends.insert(i.prevout, txid);
        }
        self.entries.insert(txid, entry);
        Ok(if conflicts.is_empty() {
            Accepted::New
        } else {
            Accepted::Replaced(conflicts)
        })
    }

    pub fn remove(&mut self, txid: &Hash32) -> Option<Entry> {
        let e = self.entries.remove(txid)?;
        for i in &e.tx.inputs {
            if self.spends.get(&i.prevout) == Some(txid) {
                self.spends.remove(&i.prevout);
            }
        }
        Some(e)
    }

    /// Drop entries older than the TTL. Returns the expired txids.
    pub fn expire(&mut self, now: Instant) -> Vec<Hash32> {
        let old: Vec<Hash32> = self
            .entries
            .iter()
            .filter(|(_, e)| now.duration_since(e.added) > self.ttl)
            .map(|(k, _)| *k)
            .collect();
        for t in &old {
            self.remove(t);
        }
        old
    }

    /// After the tip changes: drop confirmed or now-invalid transactions.
    pub fn reconcile(&mut self, ledger: &Ledger) -> Vec<(Hash32, Reject)> {
        let bad: Vec<(Hash32, Reject)> = self
            .entries
            .iter()
            .filter_map(|(k, e)| ledger.check(&e.tx).err().map(|r| (*k, r)))
            .collect();
        for (t, _) in &bad {
            self.remove(t);
        }
        bad
    }

    /// Highest fee rate first; ties by txid for determinism.
    pub fn by_fee_rate(&self) -> Vec<&Entry> {
        let mut v: Vec<&Entry> = self.entries.values().collect();
        v.sort_by(|a, b| {
            b.fee_rate()
                .cmp(&a.fee_rate())
                .then(a.tx.txid().cmp(&b.tx.txid()))
        });
        v
    }

    /// Pick transactions for a block template, skipping any that conflict.
    pub fn select_for_block(&self, ledger: &Ledger, max: usize) -> (Vec<Transaction>, u64) {
        let mut l = ledger.clone();
        let (mut txs, mut fees) = (Vec::new(), 0);
        for e in self.by_fee_rate() {
            if txs.len() >= max {
                break;
            }
            if let Ok((fee, _)) = l.apply(&e.tx) {
                fees += fee;
                txs.push(e.tx.clone());
            }
        }
        (txs, fees)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use utxo::*;

    fn setup() -> (Ledger, WalletKey, WalletKey) {
        let alice = WalletKey::from_label("alice");
        let bob = WalletKey::from_label("bob");
        let mut l = Ledger::new();
        l.apply_coinbase(&genesis(
            vec![
                TxOut {
                    value: 1000,
                    lock: alice.lock(),
                },
                TxOut {
                    value: 500,
                    lock: alice.lock(),
                },
            ],
            0,
        ))
        .unwrap();
        (l, alice, bob)
    }

    #[test]
    fn duplicate_and_invalid() {
        let (l, a, b) = setup();
        let mut m = Mempool::new(Duration::from_secs(60));
        let tx = build_payment(&l, &a, b.lock(), 100, 10).unwrap();
        let now = Instant::now();
        assert_eq!(m.accept(tx.clone(), &l, now), Ok(Accepted::New));
        assert_eq!(m.accept(tx.clone(), &l, now), Err(MempoolError::Duplicate));
        let mut bad = tx;
        bad.outputs[0].value = 101;
        assert!(matches!(
            m.accept(bad, &l, now),
            Err(MempoolError::Invalid(Reject::BadSignature { .. }))
        ));
    }

    #[test]
    fn conflict_and_replace_by_fee() {
        let (l, a, b) = setup();
        let mut m = Mempool::new(Duration::from_secs(60));
        let now = Instant::now();
        let low = build_payment(&l, &a, b.lock(), 100, 10).unwrap();
        let same_fee =
            build_payment(&l, &a, WalletKey::from_label("carol").lock(), 100, 10).unwrap();
        let high = build_payment(&l, &a, b.lock(), 100, 50).unwrap();
        m.accept(low.clone(), &l, now).unwrap();
        assert!(matches!(
            m.accept(same_fee, &l, now),
            Err(MempoolError::Conflict { .. })
        ));
        assert_eq!(
            m.accept(high.clone(), &l, now),
            Ok(Accepted::Replaced(vec![low.txid()]))
        );
        assert!(m.contains(&high.txid()) && !m.contains(&low.txid()));
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn fee_rate_ordering_and_selection() {
        let (mut l, a, b) = setup();
        // split Alice's outputs so we can make independent txs
        let split = build_payment(&l, &a, a.lock(), 1000, 0).unwrap();
        l.apply(&split).unwrap();
        let mut m = Mempool::new(Duration::from_secs(60));
        let now = Instant::now();
        let t1 = build_payment(&l, &a, b.lock(), 900, 5).unwrap(); // spends the 1000
        let mut l2 = l.clone();
        l2.apply(&t1).unwrap();
        let t2 = build_payment(&l2, &a, b.lock(), 400, 40).unwrap(); // spends the 500 (+change)
        m.accept(t1.clone(), &l, now).unwrap();
        m.accept(t2.clone(), &l, now).unwrap();
        let order: Vec<Hash32> = m.by_fee_rate().iter().map(|e| e.tx.txid()).collect();
        assert_eq!(order, vec![t2.txid(), t1.txid()]);
        let (txs, fees) = m.select_for_block(&l, 10);
        assert_eq!(txs.len(), 2);
        assert_eq!(fees, 45);
    }

    #[test]
    fn expiry() {
        let (l, a, b) = setup();
        let mut m = Mempool::new(Duration::from_secs(5));
        let t0 = Instant::now();
        let tx = build_payment(&l, &a, b.lock(), 100, 1).unwrap();
        m.accept(tx.clone(), &l, t0).unwrap();
        assert!(m.expire(t0 + Duration::from_secs(4)).is_empty());
        assert_eq!(m.expire(t0 + Duration::from_secs(6)), vec![tx.txid()]);
        assert!(m.is_empty());
    }

    #[test]
    fn reconcile_drops_confirmed() {
        let (mut l, a, b) = setup();
        let mut m = Mempool::new(Duration::from_secs(60));
        let tx = build_payment(&l, &a, b.lock(), 100, 1).unwrap();
        m.accept(tx.clone(), &l, Instant::now()).unwrap();
        l.apply(&tx).unwrap(); // "confirmed in a block"
        let dropped = m.reconcile(&l);
        assert_eq!(dropped.len(), 1);
        assert!(m.is_empty());
    }
}
