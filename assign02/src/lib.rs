//! Merkle tree with domain-separated hashing and strict inclusion proofs.
//!
//! Specification (see readme.md for the full text):
//! * `leaf_hash(d)  = SHA256(0x00 || d)`
//! * `node_hash(l,r) = SHA256(0x01 || l || r)`
//! * empty tree root = `SHA256("")`
//! * odd level: the last node has no partner and is **promoted unchanged**
//!   to the next level (never duplicated). This is equivalent to the RFC 6962
//!   Merkle Tree Hash.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

pub type Hash = [u8; 32];

pub const LEAF_PREFIX: u8 = 0x00;
pub const NODE_PREFIX: u8 = 0x01;

pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([LEAF_PREFIX]);
    h.update(data);
    h.finalize().into()
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([NODE_PREFIX]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn empty_root() -> Hash {
    Sha256::digest(b"").into()
}

pub fn to_hex(h: &Hash) -> String {
    hex::encode(h)
}

/// Parse a hash: exactly 64 lowercase hex characters.
pub fn parse_hash(s: &str) -> Result<Hash, ProofError> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(ProofError::MalformedHash(s.to_owned()));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|_| ProofError::MalformedHash(s.to_owned()))?;
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Left,
    Right,
}

/// One step of an inclusion proof: the sibling hash and which side of the
/// running hash it sits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub side: Side,
    pub hash: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub siblings: Vec<Step>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProofError {
    MalformedJson(String),
    MalformedHash(String),
    InvalidSide(String),
    EmptyTree,
    IndexOutOfRange { index: u64, size: u64 },
    WrongLength { expected: usize, got: usize },
    WrongDirection { level: usize, expected: Side, got: Side },
    RootMismatch { expected: String, computed: String },
    SizeMismatch { expected: u64, got: u64 },
}

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ProofError::*;
        match self {
            MalformedJson(e) => write!(f, "malformed proof JSON: {e}"),
            MalformedHash(h) => write!(f, "malformed hash {h:?}: need 64 lowercase hex chars"),
            InvalidSide(s) => write!(f, "invalid direction {s:?}: must be \"left\" or \"right\""),
            EmptyTree => write!(f, "an empty tree has no inclusion proofs"),
            IndexOutOfRange { index, size } => {
                write!(f, "leaf_index {index} out of range for tree_size {size}")
            }
            WrongLength { expected, got } => write!(
                f,
                "proof has {got} siblings but a tree of this size needs exactly {expected}"
            ),
            WrongDirection { level, expected, got } => {
                write!(f, "sibling at level {level} is {got:?}, position requires {expected:?}")
            }
            RootMismatch { expected, computed } => {
                write!(f, "root mismatch: expected {expected}, computed {computed}")
            }
            SizeMismatch { expected, got } => {
                write!(f, "proof claims tree_size {got}, trusted size is {expected}")
            }
        }
    }
}

impl std::error::Error for ProofError {}

/// The exact sequence of sibling sides required for `index` in a tree of
/// `size` leaves. Promoted (sibling-less) levels contribute nothing.
pub fn expected_path(index: u64, size: u64) -> Result<Vec<Side>, ProofError> {
    if size == 0 {
        return Err(ProofError::EmptyTree);
    }
    if index >= size {
        return Err(ProofError::IndexOutOfRange { index, size });
    }
    let (mut i, mut n) = (index, size);
    let mut path = Vec::new();
    while n > 1 {
        if i % 2 == 1 {
            path.push(Side::Left);
        } else if i + 1 < n {
            path.push(Side::Right);
        } // else: last node of an odd level, promoted
        i /= 2;
        n = n.div_ceil(2);
    }
    Ok(path)
}

/// A fully materialised tree: `levels[0]` are leaf hashes, the last level
/// holds the root.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    levels: Vec<Vec<Hash>>,
}

impl MerkleTree {
    pub fn from_leaves<D: AsRef<[u8]>>(leaves: &[D]) -> Self {
        Self::from_leaf_hashes(leaves.iter().map(|d| leaf_hash(d.as_ref())).collect())
    }

    pub fn from_leaf_hashes(leaf_hashes: Vec<Hash>) -> Self {
        let mut levels = vec![leaf_hashes];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let next: Vec<Hash> = prev
                .chunks(2)
                .map(|pair| match pair {
                    [l, r] => node_hash(l, r),
                    [lone] => *lone,
                    _ => unreachable!(),
                })
                .collect();
            levels.push(next);
        }
        MerkleTree { levels }
    }

    pub fn len(&self) -> u64 {
        self.levels[0].len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }

    pub fn root(&self) -> Hash {
        if self.is_empty() { empty_root() } else { self.levels.last().unwrap()[0] }
    }

    pub fn levels(&self) -> &[Vec<Hash>] {
        &self.levels
    }

    pub fn prove(&self, index: u64) -> Result<Proof, ProofError> {
        expected_path(index, self.len())?; // range checks
        let mut i = index as usize;
        let mut siblings = Vec::new();
        for level in &self.levels[..self.levels.len() - 1] {
            if i % 2 == 1 {
                siblings.push(Step { side: Side::Left, hash: level[i - 1] });
            } else if i + 1 < level.len() {
                siblings.push(Step { side: Side::Right, hash: level[i + 1] });
            }
            i /= 2;
        }
        Ok(Proof { leaf_index: index, tree_size: self.len(), siblings })
    }
}

/// Root of arbitrary leaves without keeping the whole tree.
pub fn merkle_root<D: AsRef<[u8]>>(leaves: &[D]) -> Hash {
    MerkleTree::from_leaves(leaves).root()
}

/// Verify that `leaf_data` is at `proof.leaf_index` in a tree whose root is
/// `expected_root`. Shape (length and every direction) is checked against
/// the position before any hashing.
pub fn verify(leaf_data: &[u8], proof: &Proof, expected_root: &Hash) -> Result<(), ProofError> {
    verify_leaf_hash(&leaf_hash(leaf_data), proof, expected_root)
}

/// Like [`verify`], but also pins the tree size to a trusted value. The
/// root alone does not commit to `tree_size` (as in RFC 6962, where the size
/// comes from a signed tree head), so a proof for index 2 of a 5-leaf tree
/// would also pass shape checks as index 2 of a 6-leaf tree.
pub fn verify_sized(
    leaf_data: &[u8],
    proof: &Proof,
    expected_root: &Hash,
    trusted_size: u64,
) -> Result<(), ProofError> {
    if proof.tree_size != trusted_size {
        return Err(ProofError::SizeMismatch { expected: trusted_size, got: proof.tree_size });
    }
    verify(leaf_data, proof, expected_root)
}

pub fn verify_leaf_hash(leaf: &Hash, proof: &Proof, expected_root: &Hash) -> Result<(), ProofError> {
    let path = expected_path(proof.leaf_index, proof.tree_size)?;
    if path.len() != proof.siblings.len() {
        return Err(ProofError::WrongLength { expected: path.len(), got: proof.siblings.len() });
    }
    let mut acc = *leaf;
    for (level, (want, step)) in path.iter().zip(&proof.siblings).enumerate() {
        if *want != step.side {
            return Err(ProofError::WrongDirection { level, expected: *want, got: step.side });
        }
        acc = match step.side {
            Side::Left => node_hash(&step.hash, &acc),
            Side::Right => node_hash(&acc, &step.hash),
        };
    }
    if &acc != expected_root {
        return Err(ProofError::RootMismatch {
            expected: to_hex(expected_root),
            computed: to_hex(&acc),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// JSON form
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofJson {
    leaf_index: u64,
    tree_size: u64,
    siblings: Vec<StepJson>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepJson {
    side: String,
    hash: String,
}

impl Proof {
    pub fn to_json(&self) -> String {
        let j = ProofJson {
            leaf_index: self.leaf_index,
            tree_size: self.tree_size,
            siblings: self
                .siblings
                .iter()
                .map(|s| StepJson {
                    side: match s.side {
                        Side::Left => "left".into(),
                        Side::Right => "right".into(),
                    },
                    hash: to_hex(&s.hash),
                })
                .collect(),
        };
        serde_json::to_string_pretty(&j).unwrap()
    }

    /// Strict parser: unknown fields, bad hashes, bad sides, out-of-range
    /// indexes and wrong-length proofs are all rejected here.
    pub fn from_json(s: &str) -> Result<Proof, ProofError> {
        let j: ProofJson =
            serde_json::from_str(s).map_err(|e| ProofError::MalformedJson(e.to_string()))?;
        let mut siblings = Vec::with_capacity(j.siblings.len());
        for st in j.siblings {
            let side = match st.side.as_str() {
                "left" => Side::Left,
                "right" => Side::Right,
                other => return Err(ProofError::InvalidSide(other.to_owned())),
            };
            siblings.push(Step { side, hash: parse_hash(&st.hash)? });
        }
        let path = expected_path(j.leaf_index, j.tree_size)?;
        if path.len() != siblings.len() {
            return Err(ProofError::WrongLength { expected: path.len(), got: siblings.len() });
        }
        Ok(Proof { leaf_index: j.leaf_index, tree_size: j.tree_size, siblings })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("tx{i}").into_bytes()).collect()
    }

    /// Reference RFC 6962 definition (recursive split at largest power of 2).
    fn rfc6962(leaves: &[Vec<u8>]) -> Hash {
        match leaves.len() {
            0 => empty_root(),
            1 => leaf_hash(&leaves[0]),
            n => {
                let mut k = 1; // largest power of two strictly less than n
                while k * 2 < n {
                    k *= 2;
                }
                node_hash(&rfc6962(&leaves[..k]), &rfc6962(&leaves[k..]))
            }
        }
    }

    #[test]
    fn small_trees() {
        assert_eq!(MerkleTree::from_leaves::<Vec<u8>>(&[]).root(), empty_root());
        let one = leaves(1);
        assert_eq!(merkle_root(&one), leaf_hash(b"tx0"));
        let two = leaves(2);
        assert_eq!(merkle_root(&two), node_hash(&leaf_hash(b"tx0"), &leaf_hash(b"tx1")));
        let three = leaves(3);
        let l = |i: usize| leaf_hash(&three[i]);
        assert_eq!(merkle_root(&three), node_hash(&node_hash(&l(0), &l(1)), &l(2)));
    }

    #[test]
    fn matches_rfc6962_definition() {
        for n in 0..70 {
            let ls = leaves(n);
            assert_eq!(merkle_root(&ls), rfc6962(&ls), "n={n}");
        }
    }

    #[test]
    fn domain_separation_blocks_second_preimage() {
        // An internal node presented as a leaf must not reproduce the root.
        let ls = leaves(2);
        let root = merkle_root(&ls);
        let mut fake = Vec::new();
        fake.extend_from_slice(&leaf_hash(&ls[0]));
        fake.extend_from_slice(&leaf_hash(&ls[1]));
        assert_ne!(merkle_root(&[fake]), root);
    }

    #[test]
    fn no_duplication_ambiguity() {
        // Bitcoin's duplicate-last rule makes [a,b,c] and [a,b,c,c] collide; ours does not.
        let a = leaves(3);
        let mut b = a.clone();
        b.push(a[2].clone());
        assert_ne!(merkle_root(&a), merkle_root(&b));
    }

    #[test]
    fn every_proof_verifies() {
        for n in 1..40 {
            let ls = leaves(n);
            let t = MerkleTree::from_leaves(&ls);
            for (i, leaf) in ls.iter().enumerate() {
                let p = t.prove(i as u64).unwrap();
                assert_eq!(p.siblings.len(), expected_path(i as u64, n as u64).unwrap().len());
                verify(leaf, &p, &t.root()).unwrap();
                let parsed = Proof::from_json(&p.to_json()).unwrap();
                assert_eq!(parsed, p);
                // wrong leaf fails
                assert!(verify(b"forged", &p, &t.root()).is_err());
            }
        }
    }

    #[test]
    fn proof_for_five_leaves_index_2() {
        let ls = leaves(5);
        let t = MerkleTree::from_leaves(&ls);
        let p = t.prove(2).unwrap();
        let sides: Vec<Side> = p.siblings.iter().map(|s| s.side).collect();
        assert_eq!(sides, vec![Side::Right, Side::Left, Side::Right]);
        assert_eq!(p.siblings[0].hash, leaf_hash(b"tx3"));
        assert_eq!(p.siblings[1].hash, node_hash(&leaf_hash(b"tx0"), &leaf_hash(b"tx1")));
        assert_eq!(p.siblings[2].hash, leaf_hash(b"tx4"));
        // last leaf of a 5-tree is promoted twice: one sibling only
        assert_eq!(t.prove(4).unwrap().siblings.len(), 1);
    }

    #[test]
    fn rejects_tampering() {
        let ls = leaves(5);
        let t = MerkleTree::from_leaves(&ls);
        let root = t.root();
        let good = t.prove(2).unwrap();

        let mut wrong_index = good.clone();
        wrong_index.leaf_index = 3;
        assert!(verify(&ls[2], &wrong_index, &root).is_err());

        let mut out_of_range = good.clone();
        out_of_range.leaf_index = 5;
        assert_eq!(
            verify(&ls[2], &out_of_range, &root),
            Err(ProofError::IndexOutOfRange { index: 5, size: 5 })
        );

        let mut too_long = good.clone();
        too_long.siblings.push(Step { side: Side::Right, hash: [0; 32] });
        assert!(matches!(verify(&ls[2], &too_long, &root), Err(ProofError::WrongLength { .. })));

        let mut flipped = good.clone();
        flipped.siblings[0].side = Side::Left;
        assert!(matches!(verify(&ls[2], &flipped, &root), Err(ProofError::WrongDirection { .. })));

        let mut bad_hash = good.clone();
        bad_hash.siblings[1].hash[0] ^= 1;
        assert!(matches!(verify(&ls[2], &bad_hash, &root), Err(ProofError::RootMismatch { .. })));

        // A size whose path shape differs is rejected outright...
        let mut wrong_size = good.clone();
        wrong_size.tree_size = 4;
        assert!(matches!(verify(&ls[2], &wrong_size, &root), Err(ProofError::WrongLength { .. })));
        // ...but a size with the same shape is only caught with a trusted size.
        let mut same_shape = good;
        same_shape.tree_size = 8;
        assert!(verify(&ls[2], &same_shape, &root).is_ok());
        assert!(matches!(
            verify_sized(&ls[2], &same_shape, &root, 5),
            Err(ProofError::SizeMismatch { expected: 5, got: 8 })
        ));
    }

    #[test]
    fn json_rejections() {
        let h = "ab".repeat(32);
        let ok = format!(r#"{{"leaf_index":0,"tree_size":2,"siblings":[{{"side":"right","hash":"{h}"}}]}}"#);
        assert!(Proof::from_json(&ok).is_ok());
        let cases = [
            (ok.replace("right", "up"), "invalid direction"),
            (ok.replace(&h, &"AB".repeat(32)), "malformed hash"),
            (ok.replace(&h, &"ab".repeat(31)), "malformed hash"),
            (ok.replace(&h, &"zz".repeat(32)), "malformed hash"),
            (ok.replace("\"leaf_index\":0", "\"leaf_index\":2"), "out of range"),
            (ok.replace("\"tree_size\":2", "\"tree_size\":1"), "needs exactly 0"),
            (ok.replace("\"tree_size\":2", "\"tree_size\":0"), "empty tree"),
            (ok.replace("\"leaf_index\":0", "\"leaf_index\":-1"), "malformed proof JSON"),
            (ok.replace("\"siblings\"", "\"extra\":1,\"siblings\""), "malformed proof JSON"),
            ("not json".to_string(), "malformed proof JSON"),
        ];
        for (input, msg) in cases {
            let e = Proof::from_json(&input).unwrap_err().to_string();
            assert!(e.contains(msg), "{input} -> {e}");
        }
    }
}
