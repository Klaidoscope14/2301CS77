//! Node-local chain manager: block index, most-work selection, reorgs.

use crate::block::*;
use num_bigint::BigUint;
use std::collections::HashMap;
use std::fmt;
use utxo::{Hash32, Ledger, Lock, Reject, Transaction, Undo};

#[derive(Debug, Clone)]
pub struct Params {
    /// Easiest allowed target. Each block declares its own target, which must be <= this.
    pub pow_limit: Hash32,
    pub subsidy: u64,
    pub max_block_txs: usize,
    /// Block timestamp must exceed the median of this many ancestors.
    pub mtp_window: usize,
    /// Reject timestamps more than this far past the local clock (None = don't check).
    pub max_future_secs: Option<u64>,
}

impl Params {
    pub fn toy(zero_bits: u32) -> Params {
        Params {
            pow_limit: target_from_zero_bits(zero_bits),
            subsidy: 5_000,
            max_block_txs: 10_000,
            mtp_window: 11,
            max_future_secs: Some(2 * 60 * 60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockError {
    InvalidPow,
    TargetAboveLimit,
    BadMerkleRoot,
    NoTransactions,
    TooManyTransactions(usize),
    FirstTxNotCoinbase,
    ExtraCoinbase { index: usize },
    BadCoinbaseHeight { expected: u64, got: u64 },
    ExcessCoinbase { claimed: u64, allowed: u64 },
    UnsupportedVersion(u32),
    Orphan { parent: String },
    InvalidAncestor,
    TimestampTooOld { timestamp: u64, median: u64 },
    TimestampTooNew { timestamp: u64, now: u64 },
    InvalidTransaction { index: usize, txid: String, reason: Reject },
    BadCoinbase(Reject),
    KnownInvalid,
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use BlockError::*;
        match self {
            InvalidPow => write!(f, "header hash is above the declared target"),
            TargetAboveLimit => write!(f, "declared target is easier than the proof-of-work limit"),
            BadMerkleRoot => write!(f, "merkle root does not match the block's transactions"),
            NoTransactions => write!(f, "block has no transactions"),
            TooManyTransactions(n) => write!(f, "block has {n} transactions, above the limit"),
            FirstTxNotCoinbase => write!(f, "first transaction is not a coinbase"),
            ExtraCoinbase { index } => write!(f, "transaction {index} is a second coinbase"),
            BadCoinbaseHeight { expected, got } => write!(f, "coinbase lock_time {got} must equal height {expected}"),
            ExcessCoinbase { claimed, allowed } => {
                write!(f, "coinbase claims {claimed}, but subsidy + fees is only {allowed}")
            }
            UnsupportedVersion(v) => write!(f, "unsupported block version {v}"),
            Orphan { parent } => write!(f, "unknown parent block {parent}"),
            InvalidAncestor => write!(f, "block builds on a block known to be invalid"),
            TimestampTooOld { timestamp, median } => {
                write!(f, "timestamp {timestamp} is not after the median-time-past {median}")
            }
            TimestampTooNew { timestamp, now } => write!(f, "timestamp {timestamp} is too far ahead of local time {now}"),
            InvalidTransaction { index, txid, reason } => write!(f, "transaction {index} ({}…) invalid: {reason}", &txid[..16]),
            BadCoinbase(r) => write!(f, "coinbase invalid: {r}"),
            KnownInvalid => write!(f, "block was previously found invalid"),
        }
    }
}

impl std::error::Error for BlockError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    AlreadyKnown,
    /// Became the new tip by extending the old tip.
    Extended,
    /// Stored on a side branch with no more work than the active chain.
    SideBranch,
    /// Active chain switched. Hashes listed in disconnect / connect order.
    Reorganized { disconnected: Vec<Hash32>, connected: Vec<Hash32> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// Header and context-free checks passed; transactions not yet connected.
    HeaderValid,
    /// Fully connected at some point (currently or previously active).
    Valid,
    Invalid,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub block: Block,
    pub height: u64,
    pub chain_work: BigUint,
    status: Status,
}

pub struct ChainManager {
    pub params: Params,
    index: HashMap<Hash32, Entry>,
    /// Active chain, genesis first.
    active: Vec<Hash32>,
    ledger: Ledger,
    undo: HashMap<Hash32, Vec<Undo>>,
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// Deterministic genesis block mined at the PoW limit.
pub fn genesis_block(params: &Params, reward_to: Lock, timestamp: u64) -> Block {
    let mut b = assemble([0; 32], timestamp, params.pow_limit, vec![coinbase(0, params.subsidy, reward_to)]);
    mine(&mut b.header, u64::MAX).expect("genesis mined");
    b
}

impl ChainManager {
    pub fn new(params: Params, genesis: Block) -> Result<Self, BlockError> {
        Self::check_context_free(&params, &genesis)?;
        let mut ledger = Ledger::new();
        let undo = ledger.apply_coinbase(&genesis.txs[0]).map_err(BlockError::BadCoinbase)?;
        let h = genesis.hash();
        let work = work(&genesis.header.target);
        let mut index = HashMap::new();
        index.insert(h, Entry { block: genesis, height: 0, chain_work: work, status: Status::Valid });
        Ok(ChainManager { params, index, active: vec![h], ledger, undo: HashMap::from([(h, vec![undo])]) })
    }

    pub fn tip(&self) -> Hash32 {
        *self.active.last().unwrap()
    }

    pub fn height(&self) -> u64 {
        self.active.len() as u64 - 1
    }

    pub fn tip_entry(&self) -> &Entry {
        &self.index[&self.tip()]
    }

    pub fn tip_work(&self) -> &BigUint {
        &self.tip_entry().chain_work
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub fn active_chain(&self) -> &[Hash32] {
        &self.active
    }

    pub fn get(&self, h: &Hash32) -> Option<&Entry> {
        self.index.get(h)
    }

    pub fn contains(&self, h: &Hash32) -> bool {
        self.index.contains_key(h)
    }

    pub fn is_active(&self, h: &Hash32) -> bool {
        self.index.get(h).is_some_and(|e| self.active.get(e.height as usize) == Some(h))
    }

    pub fn block_count(&self) -> usize {
        self.index.len()
    }

    /// All known blocks (any branch), for diagrams.
    pub fn entries(&self) -> impl Iterator<Item = (&Hash32, &Entry)> {
        self.index.iter()
    }

    /// Median timestamp of up to `mtp_window` blocks ending at `h`.
    pub fn median_time_past(&self, mut h: Hash32) -> u64 {
        let mut ts = Vec::new();
        for _ in 0..self.params.mtp_window {
            let Some(e) = self.index.get(&h) else { break };
            ts.push(e.block.header.timestamp);
            if e.height == 0 {
                break;
            }
            h = e.block.header.prev_hash;
        }
        ts.sort_unstable();
        ts[ts.len() / 2]
    }

    /// Checks that need no chain state.
    pub fn check_context_free(params: &Params, b: &Block) -> Result<(), BlockError> {
        let h = &b.header;
        if h.version != 1 {
            return Err(BlockError::UnsupportedVersion(h.version));
        }
        if h.target > params.pow_limit {
            return Err(BlockError::TargetAboveLimit);
        }
        if !h.meets_target() {
            return Err(BlockError::InvalidPow);
        }
        if b.txs.is_empty() {
            return Err(BlockError::NoTransactions);
        }
        if b.txs.len() > params.max_block_txs {
            return Err(BlockError::TooManyTransactions(b.txs.len()));
        }
        if Block::compute_merkle_root(&b.txs) != h.merkle_root {
            return Err(BlockError::BadMerkleRoot);
        }
        if !b.txs[0].is_coinbase() {
            return Err(BlockError::FirstTxNotCoinbase);
        }
        if let Some(index) = b.txs.iter().skip(1).position(|t| t.is_coinbase()) {
            return Err(BlockError::ExtraCoinbase { index: index + 1 });
        }
        Ok(())
    }

    /// Submit a block from any source (local miner or peer).
    pub fn submit_block(&mut self, block: Block) -> Result<Outcome, BlockError> {
        let hash = block.hash();
        if let Some(e) = self.index.get(&hash) {
            return if e.status == Status::Invalid { Err(BlockError::KnownInvalid) } else { Ok(Outcome::AlreadyKnown) };
        }
        Self::check_context_free(&self.params, &block)?;
        let parent = block.header.prev_hash;
        let Some(pe) = self.index.get(&parent) else {
            return Err(BlockError::Orphan { parent: hex::encode(parent) });
        };
        if pe.status == Status::Invalid {
            return Err(BlockError::InvalidAncestor);
        }
        let median = self.median_time_past(parent);
        if block.header.timestamp <= median {
            return Err(BlockError::TimestampTooOld { timestamp: block.header.timestamp, median });
        }
        if let Some(max) = self.params.max_future_secs {
            let now = now_secs();
            if block.header.timestamp > now + max {
                return Err(BlockError::TimestampTooNew { timestamp: block.header.timestamp, now });
            }
        }
        let height = pe.height + 1;
        let cb_height = block.txs[0].lock_time;
        if cb_height != height {
            return Err(BlockError::BadCoinbaseHeight { expected: height, got: cb_height });
        }
        let chain_work = &pe.chain_work + work(&block.header.target);
        let more_work = chain_work > *self.tip_work();
        self.index.insert(hash, Entry { block, height, chain_work, status: Status::HeaderValid });

        if !more_work {
            return Ok(Outcome::SideBranch);
        }
        if parent == self.tip() {
            match self.connect(hash) {
                Ok(()) => Ok(Outcome::Extended),
                Err(e) => {
                    self.mark_invalid(hash);
                    Err(e)
                }
            }
        } else {
            self.reorganize_to(hash)
        }
    }

    /// Validate and apply all transactions of `hash` (whose parent is the tip).
    /// Atomic: on error the ledger is restored.
    fn connect(&mut self, hash: Hash32) -> Result<(), BlockError> {
        let block = self.index[&hash].block.clone();
        let height = self.index[&hash].height;
        let mut undos = Vec::with_capacity(block.txs.len());
        let mut fees: u64 = 0;
        let mut fail = None;
        for (i, tx) in block.txs.iter().enumerate().skip(1) {
            match self.ledger.apply_with_policy(tx, false) {
                Ok((fee, u)) => {
                    fees += fee; // bounded by MAX_MONEY per tx, many txs cannot overflow u64
                    undos.push(u);
                }
                Err(reason) => {
                    fail = Some(BlockError::InvalidTransaction { index: i, txid: tx.txid_hex(), reason });
                    break;
                }
            }
        }
        if fail.is_none() {
            let allowed = self.params.subsidy + fees;
            let claimed: u64 = block.txs[0].outputs.iter().map(|o| o.value).fold(0u64, |a, v| a.saturating_add(v));
            if claimed > allowed {
                fail = Some(BlockError::ExcessCoinbase { claimed, allowed });
            } else {
                match self.ledger.apply_coinbase(&block.txs[0]) {
                    Ok(u) => undos.push(u),
                    Err(r) => fail = Some(BlockError::BadCoinbase(r)),
                }
            }
        }
        if let Some(e) = fail {
            for u in undos.iter().rev() {
                self.ledger.undo(u);
            }
            return Err(e);
        }
        debug_assert_eq!(height as usize, self.active.len());
        self.active.push(hash);
        self.undo.insert(hash, undos);
        self.index.get_mut(&hash).unwrap().status = Status::Valid;
        Ok(())
    }

    /// Undo the tip block, restoring every output it spent.
    fn disconnect_tip(&mut self) -> Hash32 {
        let hash = self.active.pop().expect("never disconnect genesis");
        let undos = self.undo.remove(&hash).expect("undo data for active block");
        for u in undos.iter().rev() {
            self.ledger.undo(u);
        }
        hash
    }

    fn mark_invalid(&mut self, hash: Hash32) {
        // The block and every stored descendant become invalid.
        let mut bad = vec![hash];
        while let Some(h) = bad.pop() {
            if let Some(e) = self.index.get_mut(&h) {
                e.status = Status::Invalid;
            }
            bad.extend(self.index.iter().filter(|(_, e)| e.block.header.prev_hash == h && e.status != Status::Invalid).map(|(k, _)| *k));
        }
    }

    /// Switch the active chain to end at `new_tip`.
    fn reorganize_to(&mut self, new_tip: Hash32) -> Result<Outcome, BlockError> {
        // Path from new_tip back to the first block on the active chain.
        let mut path = Vec::new();
        let mut h = new_tip;
        while !self.is_active(&h) {
            path.push(h);
            h = self.index[&h].block.header.prev_hash;
        }
        path.reverse();
        let fork_point = h;

        let mut disconnected = Vec::new();
        while self.tip() != fork_point {
            disconnected.push(self.disconnect_tip());
        }
        let mut connected = Vec::new();
        for b in &path {
            if let Err(e) = self.connect(*b) {
                self.mark_invalid(*b);
                // Roll back to the original chain; it was valid before so this cannot fail.
                for _ in &connected {
                    self.disconnect_tip();
                }
                for old in disconnected.iter().rev() {
                    self.connect(*old).expect("previously valid block reconnects");
                }
                return Err(e);
            }
            connected.push(*b);
        }
        Ok(Outcome::Reorganized { disconnected, connected })
    }

    /// Transactions (excluding coinbase) of the given blocks, for mempool re-insertion.
    pub fn block_txs(&self, hashes: &[Hash32]) -> Vec<Transaction> {
        hashes.iter().filter_map(|h| self.index.get(h)).flat_map(|e| e.block.txs.iter().skip(1).cloned()).collect()
    }

    /// Sum of fees of `txs` if applied in order on top of the current tip.
    pub fn fees_at_tip(&self, txs: &[Transaction]) -> Result<u64, Reject> {
        let mut l = self.ledger.clone();
        let mut fees = 0;
        for t in txs {
            fees += l.apply_with_policy(t, false)?.0;
        }
        Ok(fees)
    }

    /// Build and mine a block on `parent` (default: tip). `timestamp` must be
    /// supplied by the caller so simulations are reproducible.
    pub fn mine_block(
        &self,
        parent: Option<Hash32>,
        txs: Vec<Transaction>,
        fees: u64,
        reward_to: Lock,
        target: Hash32,
        timestamp: u64,
    ) -> (Block, MineResult) {
        let parent = parent.unwrap_or(self.tip());
        let height = self.index[&parent].height + 1;
        let mut all = vec![coinbase(height, self.params.subsidy + fees, reward_to)];
        all.extend(txs);
        let mut b = assemble(parent, timestamp, target, all);
        let r = mine(&mut b.header, u64::MAX).expect("found a nonce");
        (b, r)
    }
}
