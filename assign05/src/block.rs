//! Block headers, toy Proof of Work and work accounting.

use num_bigint::BigUint;
use num_traits::One;
use serde::{Deserialize, Serialize};
use utxo::{Hash32, Lock, Transaction, TxOut, hexbytes, sha256d};

pub const HEADER_LEN: usize = 116;

/// Block header. Serialised as exactly 116 bytes, integers big-endian:
/// `u32 version | 32B prev_hash | 32B merkle_root | u64 timestamp | 32B target | u64 nonce`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockHeader {
    pub version: u32,
    #[serde(with = "hexbytes")]
    pub prev_hash: Hash32,
    #[serde(with = "hexbytes")]
    pub merkle_root: Hash32,
    pub timestamp: u64,
    /// 256-bit big-endian threshold: the header hash must be <= target.
    #[serde(with = "hexbytes")]
    pub target: Hash32,
    pub nonce: u64,
}

impl BlockHeader {
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&self.version.to_be_bytes());
        b[4..36].copy_from_slice(&self.prev_hash);
        b[36..68].copy_from_slice(&self.merkle_root);
        b[68..76].copy_from_slice(&self.timestamp.to_be_bytes());
        b[76..108].copy_from_slice(&self.target);
        b[108..116].copy_from_slice(&self.nonce.to_be_bytes());
        b
    }

    /// Block hash = SHA256d(header bytes), interpreted as a big-endian integer.
    pub fn hash(&self) -> Hash32 {
        sha256d(&self.to_bytes())
    }

    pub fn meets_target(&self) -> bool {
        // Lexicographic comparison of big-endian byte strings == integer comparison.
        self.hash() <= self.target
    }

    /// Annotated hex dump used in the report.
    pub fn hex_dump(&self) -> String {
        let b = self.to_bytes();
        let row = |name: &str, r: std::ops::Range<usize>, note: String| {
            format!("{:>3}..{:<3} {:<12} {}  {}\n", r.start, r.end, name, hex::encode(&b[r.clone()]), note)
        };
        let mut s = String::new();
        s += &row("version", 0..4, format!("= {}", self.version));
        s += &row("prev_hash", 4..36, String::new());
        s += &row("merkle_root", 36..68, String::new());
        s += &row("timestamp", 68..76, format!("= {}", self.timestamp));
        s += &row("target", 76..108, format!("= 2^256 / {} (approx.)", work(&self.target)));
        s += &row("nonce", 108..116, format!("= {}", self.nonce));
        s += &format!("block hash  {}\n", hex::encode(self.hash()));
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub header: BlockHeader,
    pub txs: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Hash32 {
        self.header.hash()
    }

    pub fn compute_merkle_root(txs: &[Transaction]) -> Hash32 {
        let ids: Vec<Hash32> = txs.iter().map(|t| t.txid()).collect();
        merkle::merkle_root(&ids)
    }
}

/// Target with the top `zero_bits` bits clear: `2^(256 - zero_bits) - 1`.
/// Expected attempts to meet it: `2^zero_bits`.
pub fn target_from_zero_bits(zero_bits: u32) -> Hash32 {
    assert!(zero_bits < 256);
    let t = (BigUint::one() << (256 - zero_bits)) - BigUint::one();
    to_hash32(&t)
}

pub fn to_hash32(n: &BigUint) -> Hash32 {
    let bytes = n.to_bytes_be();
    assert!(bytes.len() <= 32);
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

/// Expected number of hashes to find a header at or below `target`:
/// `floor(2^256 / (target + 1))` — the same definition Bitcoin uses for chainwork.
pub fn work(target: &Hash32) -> BigUint {
    (BigUint::one() << 256u32) / (BigUint::from_bytes_be(target) + BigUint::one())
}

pub struct MineResult {
    pub attempts: u64,
    pub elapsed: std::time::Duration,
}

/// Vary the nonce from `header.nonce` upward until the hash meets the target.
pub fn mine(header: &mut BlockHeader, max_attempts: u64) -> Option<MineResult> {
    let start = std::time::Instant::now();
    let mut bytes = header.to_bytes();
    for attempt in 1..=max_attempts {
        let h = sha256d(&bytes);
        if h <= header.target {
            return Some(MineResult { attempts: attempt, elapsed: start.elapsed() });
        }
        header.nonce = header.nonce.wrapping_add(1);
        bytes[108..116].copy_from_slice(&header.nonce.to_be_bytes());
    }
    None
}

pub fn coinbase(height: u64, reward: u64, lock: Lock) -> Transaction {
    Transaction { version: 1, inputs: vec![], outputs: vec![TxOut { value: reward, lock }], lock_time: height }
}

/// Assemble an unmined block (nonce 0).
pub fn assemble(prev_hash: Hash32, timestamp: u64, target: Hash32, txs: Vec<Transaction>) -> Block {
    let merkle_root = Block::compute_merkle_root(&txs);
    Block { header: BlockHeader { version: 1, prev_hash, merkle_root, timestamp, target, nonce: 0 }, txs }
}
