//! Transaction data model and canonical serialisation.

use serde::{Deserialize, Serialize};
use std::fmt;
use wallet::{Signature, Signer, SigningKey, VerifyingKey, sha256};

pub type Hash32 = [u8; 32];
pub type PubKeyHash = [u8; 20];

/// Total supply cap; every individual value and every sum must stay at or below it.
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

pub const LOCK_P2PKH: u8 = 0x01;
const SIGHASH_TAG: &[u8] = b"UTXO-SIGHASH-V1";

pub fn sha256d(b: &[u8]) -> Hash32 {
    sha256(&sha256(b))
}

/// Reference to an output: `transaction_id + output_index`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    pub txid: Hash32,
    pub vout: u32,
}

impl fmt::Display for OutPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", hex::encode(self.txid), self.vout)
    }
}

impl std::str::FromStr for OutPoint {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (t, v) = s.split_once(':').ok_or("outpoint must be <txid>:<vout>")?;
        let mut txid = [0u8; 32];
        hex::decode_to_slice(t, &mut txid).map_err(|e| format!("outpoint txid: {e}"))?;
        Ok(OutPoint { txid, vout: v.parse().map_err(|e| format!("outpoint vout: {e}"))? })
    }
}

impl Serialize for OutPoint {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for OutPoint {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// Locking condition. Only pay-to-public-key-hash is defined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Lock {
    /// Spendable by a public key whose HASH160 equals `pubkey_hash`.
    P2pkh {
        #[serde(with = "hexbytes")]
        pubkey_hash: PubKeyHash,
    },
}

impl Lock {
    pub fn p2pkh(pk: &VerifyingKey) -> Lock {
        Lock::P2pkh { pubkey_hash: wallet::pubkey_hash(pk) }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Lock::P2pkh { pubkey_hash } => {
                out.push(LOCK_P2PKH);
                out.extend_from_slice(pubkey_hash);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxOut {
    pub value: u64,
    pub lock: Lock,
}

/// Unlocking data for a P2PKH input. Not covered by the txid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    #[serde(with = "hexbytes")]
    pub pubkey: [u8; 32],
    #[serde(with = "hexbytes")]
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxIn {
    pub prevout: OutPoint,
    pub witness: Witness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    /// Free-form 64-bit field. Coinbase transactions put the block height
    /// here so that every coinbase has a distinct txid.
    pub lock_time: u64,
}

impl Transaction {
    pub fn is_coinbase(&self) -> bool {
        self.inputs.is_empty()
    }

    /// Canonical bytes *without* witnesses:
    /// `u32 version | u32 n_in | n_in × (32B txid | u32 vout)
    ///  | u32 n_out | n_out × (u64 value | u8 lock_type | 20B pkh) | u64 lock_time`
    /// (all integers big-endian).
    pub fn base_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(16 + 36 * self.inputs.len() + 29 * self.outputs.len());
        b.extend_from_slice(&self.version.to_be_bytes());
        b.extend_from_slice(&(self.inputs.len() as u32).to_be_bytes());
        for i in &self.inputs {
            b.extend_from_slice(&i.prevout.txid);
            b.extend_from_slice(&i.prevout.vout.to_be_bytes());
        }
        b.extend_from_slice(&(self.outputs.len() as u32).to_be_bytes());
        for o in &self.outputs {
            b.extend_from_slice(&o.value.to_be_bytes());
            o.lock.encode(&mut b);
        }
        b.extend_from_slice(&self.lock_time.to_be_bytes());
        b
    }

    /// Full serialisation: base bytes followed by one 96-byte witness per input.
    pub fn full_bytes(&self) -> Vec<u8> {
        let mut b = self.base_bytes();
        for i in &self.inputs {
            b.extend_from_slice(&i.witness.pubkey);
            b.extend_from_slice(&i.witness.signature);
        }
        b
    }

    /// Transaction ID = SHA256d(base bytes). Witnesses are excluded so that
    /// signature malleability cannot change the ID.
    pub fn txid(&self) -> Hash32 {
        sha256d(&self.base_bytes())
    }

    pub fn txid_hex(&self) -> String {
        hex::encode(self.txid())
    }

    pub fn size(&self) -> usize {
        self.full_bytes().len()
    }

    /// Message signed by input `index`: commits to the whole transaction and
    /// to the value and lock of the output being spent.
    pub fn sighash(&self, index: usize, spent: &TxOut) -> Hash32 {
        let mut m = Vec::new();
        m.extend_from_slice(SIGHASH_TAG);
        m.extend_from_slice(&self.base_bytes());
        m.extend_from_slice(&(index as u32).to_be_bytes());
        m.extend_from_slice(&spent.value.to_be_bytes());
        spent.lock.encode(&mut m);
        sha256(&m)
    }

    /// Fill in the witness for input `index`.
    pub fn sign_input(&mut self, index: usize, spent: &TxOut, key: &SigningKey) {
        let sig: Signature = key.sign(&self.sighash(index, spent));
        self.inputs[index].witness = Witness { pubkey: key.verifying_key().to_bytes(), signature: sig.to_bytes() };
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap()
    }

    pub fn from_json(s: &str) -> Result<Self, String> {
        serde_json::from_str(s).map_err(|e| format!("malformed transaction JSON: {e}"))
    }
}

pub const EMPTY_WITNESS: Witness = Witness { pubkey: [0; 32], signature: [0; 64] };

/// Serde helper: fixed-size byte arrays as lowercase hex strings.
pub mod hexbytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(b: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        let mut out = [0u8; N];
        if s.len() != 2 * N {
            return Err(serde::de::Error::custom(format!("expected {} hex chars, got {}", 2 * N, s.len())));
        }
        hex::decode_to_slice(&s, &mut out).map_err(serde::de::Error::custom)?;
        Ok(out)
    }
}
