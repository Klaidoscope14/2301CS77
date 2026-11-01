//! Educational Ed25519 wallet for a toy chain.
//!
//! Cryptography is delegated: Ed25519 to `ed25519-dalek`, randomness to the
//! operating system via `getrandom`, SHA-256 to `sha2`, RIPEMD-160 to
//! `ripemd`, and Base58 to `bs58`. This crate defines the formats around
//! them: addresses, canonical transaction bytes and validation rules.
//! The byte-level format is documented in `docs/transaction-format.md`.

pub use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
pub use ed25519_dalek::Signer;
use ripemd::Ripemd160;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

pub const TESTNET: &str = "course-testnet";
pub const MAINNET: &str = "course-mainnet";
/// Address version bytes. Base58Check of 0x42-prefixed payloads starts with 'T'… 'U'.
pub const TESTNET_VERSION: u8 = 0x42;
pub const MAINNET_VERSION: u8 = 0x00;

pub const TX_MAGIC: &[u8; 4] = b"CTX1";
pub const TX_VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletError {
    Rng(String),
    MalformedAddress(String),
    BadChecksum,
    UnknownVersionByte(u8),
    MalformedHex { field: &'static str, reason: String },
    MalformedTx(String),
    UnsupportedTxVersion(u16),
    WrongNetwork { expected: String, got: String },
    AddressNetworkMismatch { address: String, network: String },
    ZeroAmount,
    NonCanonicalSignature,
    BadSignature,
    WrongSigner { sender: String, key_address: String },
    ReplayedNonce { sender: String, nonce: u64, last: u64 },
    MainnetRefused,
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use WalletError::*;
        match self {
            Rng(e) => write!(f, "OS randomness unavailable: {e}"),
            MalformedAddress(e) => write!(f, "malformed address: {e}"),
            BadChecksum => write!(f, "invalid address checksum"),
            UnknownVersionByte(v) => write!(f, "unknown address version byte 0x{v:02x}"),
            MalformedHex { field, reason } => write!(f, "malformed {field}: {reason}"),
            MalformedTx(e) => write!(f, "malformed transaction: {e}"),
            UnsupportedTxVersion(v) => write!(f, "unsupported transaction version {v}"),
            WrongNetwork { expected, got } => {
                write!(f, "wrong network: verifier expects {expected:?}, transaction says {got:?}")
            }
            AddressNetworkMismatch { address, network } => {
                write!(f, "address {address} does not belong to network {network:?}")
            }
            ZeroAmount => write!(f, "amount_units must be greater than zero"),
            NonCanonicalSignature => write!(f, "non-canonical signature encoding"),
            BadSignature => write!(f, "signature does not verify for these transaction bytes"),
            WrongSigner { sender, key_address } => {
                write!(f, "wrong signer: sender is {sender} but public key belongs to {key_address}")
            }
            ReplayedNonce { sender, nonce, last } => {
                write!(f, "replayed nonce {nonce} for {sender} (last accepted nonce is {last})")
            }
            MainnetRefused => write!(f, "this educational wallet refuses to operate on mainnet"),
        }
    }
}

impl std::error::Error for WalletError {}

type Result<T> = std::result::Result<T, WalletError>;

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Generate a key pair from 32 bytes of OS randomness.
pub fn generate_key() -> Result<SigningKey> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| WalletError::Rng(e.to_string()))?;
    let sk = SigningKey::from_bytes(&seed);
    seed.fill(0);
    Ok(sk)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

/// HASH160 = RIPEMD160(SHA256(pubkey)), as in Bitcoin.
pub fn pubkey_hash(pk: &VerifyingKey) -> [u8; 20] {
    Ripemd160::digest(sha256(pk.as_bytes())).into()
}

pub fn parse_hex_exact<const N: usize>(field: &'static str, s: &str) -> Result<[u8; N]> {
    if s.len() != 2 * N {
        return Err(WalletError::MalformedHex { field, reason: format!("need {} hex chars, got {}", 2 * N, s.len()) });
    }
    if !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(WalletError::MalformedHex { field, reason: "only lowercase hex allowed".into() });
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|e| WalletError::MalformedHex { field, reason: e.to_string() })?;
    Ok(out)
}

pub fn parse_public_key(s: &str) -> Result<VerifyingKey> {
    let b = parse_hex_exact::<32>("public key", s)?;
    VerifyingKey::from_bytes(&b)
        .map_err(|_| WalletError::MalformedHex { field: "public key", reason: "not a valid Ed25519 point".into() })
}

// ---------------------------------------------------------------------------
// Addresses: Base58Check(version(1) || HASH160(pubkey)(20) || checksum(4))
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address {
    pub version: u8,
    pub hash: [u8; 20],
}

pub fn version_for_network(network: &str) -> Option<u8> {
    match network {
        TESTNET => Some(TESTNET_VERSION),
        MAINNET => Some(MAINNET_VERSION),
        _ => None,
    }
}

impl Address {
    pub fn from_pubkey(pk: &VerifyingKey, version: u8) -> Address {
        Address { version, hash: pubkey_hash(pk) }
    }

    pub fn testnet(pk: &VerifyingKey) -> Address {
        Self::from_pubkey(pk, TESTNET_VERSION)
    }

    pub fn payload(&self) -> [u8; 21] {
        let mut p = [0u8; 21];
        p[0] = self.version;
        p[1..].copy_from_slice(&self.hash);
        p
    }

    pub fn encode(&self) -> String {
        let p = self.payload();
        let mut full = p.to_vec();
        full.extend_from_slice(&sha256d(&p)[..4]);
        bs58::encode(full).into_string()
    }

    pub fn decode(s: &str) -> Result<Address> {
        let raw = bs58::decode(s).into_vec().map_err(|e| WalletError::MalformedAddress(e.to_string()))?;
        if raw.len() != 25 {
            return Err(WalletError::MalformedAddress(format!("decodes to {} bytes, need 25", raw.len())));
        }
        let (payload, check) = raw.split_at(21);
        if &sha256d(payload)[..4] != check {
            return Err(WalletError::BadChecksum);
        }
        let version = payload[0];
        if version != TESTNET_VERSION && version != MAINNET_VERSION {
            return Err(WalletError::UnknownVersionByte(version));
        }
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&payload[1..]);
        Ok(Address { version, hash })
    }

    pub fn is_for_network(&self, network: &str) -> bool {
        version_for_network(network) == Some(self.version)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

// ---------------------------------------------------------------------------
// Transactions
// ---------------------------------------------------------------------------

/// JSON shape of an unsigned transaction. Strict: unknown fields rejected,
/// numbers must be non-negative integers that fit in the declared width.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxJson {
    pub version: u16,
    pub network_id: String,
    pub sender: String,
    pub recipient: String,
    pub amount_units: u64,
    pub nonce: u64,
    pub memo_hash: String,
}

/// A validated transaction in canonical form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub version: u16,
    pub network_id: String,
    pub sender: Address,
    pub recipient: Address,
    pub amount_units: u64,
    pub nonce: u64,
    pub memo_hash: [u8; 32],
}

fn valid_network_id(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Transaction {
    pub fn from_json_value(j: &TxJson) -> Result<Transaction> {
        if j.version != TX_VERSION {
            return Err(WalletError::UnsupportedTxVersion(j.version));
        }
        if !valid_network_id(&j.network_id) {
            return Err(WalletError::MalformedTx("network_id must be 1-32 chars of [a-z0-9-]".into()));
        }
        let sender = Address::decode(&j.sender)?;
        let recipient = Address::decode(&j.recipient)?;
        for a in [&sender, &recipient] {
            if !a.is_for_network(&j.network_id) {
                return Err(WalletError::AddressNetworkMismatch { address: a.encode(), network: j.network_id.clone() });
            }
        }
        if j.amount_units == 0 {
            return Err(WalletError::ZeroAmount);
        }
        Ok(Transaction {
            version: j.version,
            network_id: j.network_id.clone(),
            sender,
            recipient,
            amount_units: j.amount_units,
            nonce: j.nonce,
            memo_hash: parse_hex_exact::<32>("memo_hash", &j.memo_hash)?,
        })
    }

    pub fn from_json(s: &str) -> Result<Transaction> {
        let j: TxJson = serde_json::from_str(s).map_err(|e| WalletError::MalformedTx(e.to_string()))?;
        Self::from_json_value(&j)
    }

    pub fn to_json_value(&self) -> TxJson {
        TxJson {
            version: self.version,
            network_id: self.network_id.clone(),
            sender: self.sender.encode(),
            recipient: self.recipient.encode(),
            amount_units: self.amount_units,
            nonce: self.nonce,
            memo_hash: hex::encode(self.memo_hash),
        }
    }

    /// Canonical signed bytes (see docs/transaction-format.md):
    /// `"CTX1" | u16 version | u8 len | network_id | 21B sender | 21B recipient
    ///  | u64 amount | u64 nonce | 32B memo_hash`, integers big-endian.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(4 + 2 + 1 + self.network_id.len() + 21 + 21 + 8 + 8 + 32);
        b.extend_from_slice(TX_MAGIC);
        b.extend_from_slice(&self.version.to_be_bytes());
        b.push(self.network_id.len() as u8);
        b.extend_from_slice(self.network_id.as_bytes());
        b.extend_from_slice(&self.sender.payload());
        b.extend_from_slice(&self.recipient.payload());
        b.extend_from_slice(&self.amount_units.to_be_bytes());
        b.extend_from_slice(&self.nonce.to_be_bytes());
        b.extend_from_slice(&self.memo_hash);
        b
    }

    pub fn txid(&self) -> [u8; 32] {
        sha256(&self.signing_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTxJson {
    pub tx: TxJson,
    pub public_key: String,
    pub signature: String,
}

pub fn sign(tx: &Transaction, key: &SigningKey) -> Result<SignedTxJson> {
    if tx.network_id == MAINNET {
        return Err(WalletError::MainnetRefused);
    }
    let key_addr = Address::from_pubkey(&key.verifying_key(), tx.sender.version);
    if key_addr != tx.sender {
        return Err(WalletError::WrongSigner { sender: tx.sender.encode(), key_address: key_addr.encode() });
    }
    let sig = key.sign(&tx.signing_bytes());
    Ok(SignedTxJson {
        tx: tx.to_json_value(),
        public_key: hex::encode(key.verifying_key().as_bytes()),
        signature: hex::encode(sig.to_bytes()),
    })
}

/// Group order of Ed25519, little-endian.
const ED25519_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// S must be strictly less than L (RFC 8032 §5.1.7); checked explicitly so the
/// rejection reason is precise.
fn s_is_canonical(s_le: &[u8]) -> bool {
    for i in (0..32).rev() {
        if s_le[i] != ED25519_L[i] {
            return s_le[i] < ED25519_L[i];
        }
    }
    false
}

/// Stateless verification: structure, network, signer and signature.
pub fn verify_signed(signed: &SignedTxJson, expected_network: &str) -> Result<Transaction> {
    if signed.tx.network_id != expected_network {
        return Err(WalletError::WrongNetwork { expected: expected_network.into(), got: signed.tx.network_id.clone() });
    }
    let tx = Transaction::from_json_value(&signed.tx)?;
    let pk = parse_public_key(&signed.public_key)?;
    let key_addr = Address::from_pubkey(&pk, tx.sender.version);
    if key_addr != tx.sender {
        return Err(WalletError::WrongSigner { sender: tx.sender.encode(), key_address: key_addr.encode() });
    }
    let sig_bytes = parse_hex_exact::<64>("signature", &signed.signature).map_err(|_| WalletError::NonCanonicalSignature)?;
    if !s_is_canonical(&sig_bytes[32..]) {
        return Err(WalletError::NonCanonicalSignature);
    }
    let sig = Signature::from_bytes(&sig_bytes);
    // verify_strict also rejects small-order / non-canonical R and A.
    pk.verify_strict(&tx.signing_bytes(), &sig).map_err(|_| WalletError::BadSignature)?;
    Ok(tx)
}

/// Replay protection: per-sender strictly increasing nonces.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonceTracker {
    pub last_nonce: BTreeMap<String, u64>,
}

impl NonceTracker {
    pub fn check(&self, tx: &Transaction) -> Result<()> {
        let sender = tx.sender.encode();
        match self.last_nonce.get(&sender) {
            Some(&last) if tx.nonce <= last => Err(WalletError::ReplayedNonce { sender, nonce: tx.nonce, last }),
            _ => Ok(()),
        }
    }

    pub fn record(&mut self, tx: &Transaction) {
        self.last_nonce.insert(tx.sender.encode(), tx.nonce);
    }

    /// Verify and, if everything passes, record the nonce.
    pub fn accept(&mut self, signed: &SignedTxJson, network: &str) -> Result<Transaction> {
        let tx = verify_signed(signed, network)?;
        self.check(&tx)?;
        self.record(&tx);
        Ok(tx)
    }
}

// ---------------------------------------------------------------------------
// Key files
// ---------------------------------------------------------------------------

pub const PRIVATE_KEY_WARNING: &str =
    "TEST-ONLY DEVELOPMENT KEY. DO NOT USE ON ANY REAL NETWORK OR TO HOLD VALUE. Stored unencrypted.";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateKeyFile {
    pub warning: String,
    pub network_id: String,
    pub secret_key_hex: String,
    pub public_key_hex: String,
    pub address: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyFile {
    pub network_id: String,
    pub public_key_hex: String,
    pub address: String,
}

impl PrivateKeyFile {
    pub fn new(key: &SigningKey) -> Self {
        let pk = key.verifying_key();
        PrivateKeyFile {
            warning: PRIVATE_KEY_WARNING.into(),
            network_id: TESTNET.into(),
            secret_key_hex: hex::encode(key.to_bytes()),
            public_key_hex: hex::encode(pk.as_bytes()),
            address: Address::testnet(&pk).encode(),
        }
    }

    pub fn signing_key(&self) -> Result<SigningKey> {
        let seed = parse_hex_exact::<32>("secret key", &self.secret_key_hex)?;
        let sk = SigningKey::from_bytes(&seed);
        if hex::encode(sk.verifying_key().as_bytes()) != self.public_key_hex {
            return Err(WalletError::MalformedTx("key file public key does not match secret key".into()));
        }
        Ok(sk)
    }
}

impl PublicKeyFile {
    pub fn new(pk: &VerifyingKey) -> Self {
        PublicKeyFile {
            network_id: TESTNET.into(),
            public_key_hex: hex::encode(pk.as_bytes()),
            address: Address::testnet(pk).encode(),
        }
    }
}

#[cfg(test)]
mod tests;
