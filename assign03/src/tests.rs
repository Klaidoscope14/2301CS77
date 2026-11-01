use super::*;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sample_tx(from: &SigningKey, to: &SigningKey, nonce: u64) -> Transaction {
    Transaction {
        version: 1,
        network_id: TESTNET.into(),
        sender: Address::testnet(&from.verifying_key()),
        recipient: Address::testnet(&to.verifying_key()),
        amount_units: 1_250_000,
        nonce,
        memo_hash: sha256(b"rent for october"),
    }
}

fn signed(nonce: u64) -> SignedTxJson {
    let (a, b) = (key(1), key(2));
    sign(&sample_tx(&a, &b, nonce), &a).unwrap()
}

#[test]
fn keygen_uses_fresh_randomness() {
    let k1 = generate_key().unwrap();
    let k2 = generate_key().unwrap();
    assert_ne!(k1.to_bytes(), k2.to_bytes());
}

#[test]
fn address_roundtrip_and_prefix() {
    let a = Address::testnet(&key(1).verifying_key());
    let s = a.encode();
    assert_eq!(Address::decode(&s).unwrap(), a);
    assert!(s.starts_with('T') || s.starts_with('U'), "{s}");
    assert_eq!(bs58::decode(&s).into_vec().unwrap().len(), 25);
}

#[test]
fn address_rejects_bad_checksum() {
    let s = Address::testnet(&key(1).verifying_key()).encode();
    // change the last character to another valid base58 symbol
    let mut chars: Vec<char> = s.chars().collect();
    let last = chars.pop().unwrap();
    chars.push(if last == '2' { '3' } else { '2' });
    let bad: String = chars.into_iter().collect();
    assert_eq!(Address::decode(&bad), Err(WalletError::BadChecksum));
}

#[test]
fn address_rejects_malformed() {
    assert!(matches!(Address::decode("0OIl"), Err(WalletError::MalformedAddress(_))));
    assert!(matches!(Address::decode(""), Err(WalletError::MalformedAddress(_))));
    assert!(matches!(Address::decode("TooShort"), Err(WalletError::MalformedAddress(_))));
    // valid checksum but unknown version byte
    let mut p = vec![0x99u8];
    p.extend_from_slice(&[7u8; 20]);
    let mut full = p.clone();
    full.extend_from_slice(&sha256d(&p)[..4]);
    let s = bs58::encode(full).into_string();
    assert_eq!(Address::decode(&s), Err(WalletError::UnknownVersionByte(0x99)));
}

#[test]
fn sign_and_verify() {
    let s = signed(7);
    let tx = verify_signed(&s, TESTNET).unwrap();
    assert_eq!(tx.nonce, 7);
}

#[test]
fn canonical_bytes_layout() {
    let tx = sample_tx(&key(1), &key(2), 7);
    let b = tx.signing_bytes();
    assert_eq!(&b[..4], b"CTX1");
    assert_eq!(&b[4..6], &[0, 1]);
    assert_eq!(b[6] as usize, TESTNET.len());
    assert_eq!(b.len(), 4 + 2 + 1 + 14 + 21 + 21 + 8 + 8 + 32);
    let amount_off = 7 + 14 + 42;
    assert_eq!(&b[amount_off..amount_off + 8], &1_250_000u64.to_be_bytes());
}

#[test]
fn whitespace_and_key_order_do_not_matter() {
    let tx = sample_tx(&key(1), &key(2), 7);
    let j = tx.to_json_value();
    let compact = serde_json::to_string(&j).unwrap();
    let reordered = format!(
        "{{\n  \"memo_hash\" : \"{}\",\n\t\"nonce\": 7, \"amount_units\":1250000,\n \"recipient\":\"{}\", \"sender\": \"{}\", \"network_id\":\"{}\",   \"version\":1 }}",
        j.memo_hash, j.recipient, j.sender, j.network_id
    );
    let a = Transaction::from_json(&compact).unwrap();
    let b = Transaction::from_json(&reordered).unwrap();
    assert_eq!(a.signing_bytes(), b.signing_bytes());
}

#[test]
fn changed_amount_fails() {
    let mut s = signed(7);
    s.tx.amount_units += 1;
    assert_eq!(verify_signed(&s, TESTNET), Err(WalletError::BadSignature));
}

#[test]
fn every_signed_field_is_covered() {
    let base = signed(7);
    let other = Address::testnet(&key(9).verifying_key()).encode();
    type Mutation = Box<dyn Fn(&mut SignedTxJson)>;
    let mutations: Vec<Mutation> = vec![
        Box::new(|s| s.tx.amount_units = 1),
        Box::new(|s| s.tx.nonce = 8),
        Box::new(|s| s.tx.memo_hash = hex::encode(sha256(b"other memo"))),
        Box::new(move |s| s.tx.recipient = other.clone()),
    ];
    for m in mutations {
        let mut s = base.clone();
        m(&mut s);
        assert_eq!(verify_signed(&s, TESTNET), Err(WalletError::BadSignature));
    }
}

#[test]
fn wrong_network_fails() {
    let mut s = signed(7);
    s.tx.network_id = "other-testnet".into();
    assert!(matches!(verify_signed(&s, TESTNET), Err(WalletError::WrongNetwork { .. })));
    // and a verifier for another network rejects a valid testnet tx
    assert!(matches!(verify_signed(&signed(7), "other-testnet"), Err(WalletError::WrongNetwork { .. })));
}

#[test]
fn mainnet_addresses_on_testnet_fail() {
    let mut s = signed(7);
    s.tx.recipient = Address::from_pubkey(&key(2).verifying_key(), MAINNET_VERSION).encode();
    assert!(matches!(verify_signed(&s, TESTNET), Err(WalletError::AddressNetworkMismatch { .. })));
}

#[test]
fn wallet_refuses_mainnet() {
    let a = key(1);
    let mut tx = sample_tx(&a, &key(2), 1);
    tx.network_id = MAINNET.into();
    tx.sender = Address::from_pubkey(&a.verifying_key(), MAINNET_VERSION);
    assert_eq!(sign(&tx, &a), Err(WalletError::MainnetRefused));
}

#[test]
fn wrong_signer_fails() {
    // Mallory signs a transaction that claims to come from Alice.
    let (alice, bob, mallory) = (key(1), key(2), key(3));
    let tx = sample_tx(&alice, &bob, 1);
    assert!(matches!(sign(&tx, &mallory), Err(WalletError::WrongSigner { .. })));
    let sig = mallory.sign(&tx.signing_bytes());
    let forged = SignedTxJson {
        tx: tx.to_json_value(),
        public_key: hex::encode(mallory.verifying_key().as_bytes()),
        signature: hex::encode(sig.to_bytes()),
    };
    assert!(matches!(verify_signed(&forged, TESTNET), Err(WalletError::WrongSigner { .. })));
    // Alice's key listed, Mallory's signature: bad signature.
    let mut swapped = forged.clone();
    swapped.public_key = hex::encode(alice.verifying_key().as_bytes());
    assert_eq!(verify_signed(&swapped, TESTNET), Err(WalletError::BadSignature));
}

#[test]
fn replayed_nonce_fails() {
    let mut nt = NonceTracker::default();
    nt.accept(&signed(7), TESTNET).unwrap();
    assert!(matches!(nt.accept(&signed(7), TESTNET), Err(WalletError::ReplayedNonce { .. })));
    assert!(matches!(nt.accept(&signed(3), TESTNET), Err(WalletError::ReplayedNonce { .. })));
    nt.accept(&signed(8), TESTNET).unwrap();
}

#[test]
fn non_canonical_signature_fails() {
    let s = signed(7);
    // S + L is the same scalar mod L, so a lax verifier would accept it.
    let mut sig = hex::decode(&s.signature).unwrap();
    let mut carry = 0u16;
    for i in 0..32 {
        let v = sig[32 + i] as u16 + ED25519_L[i] as u16 + carry;
        sig[32 + i] = v as u8;
        carry = v >> 8;
    }
    let mut malleated = s.clone();
    malleated.signature = hex::encode(&sig);
    assert_eq!(verify_signed(&malleated, TESTNET), Err(WalletError::NonCanonicalSignature));

    let mut upper = s.clone();
    upper.signature = s.signature.to_uppercase();
    assert_eq!(verify_signed(&upper, TESTNET), Err(WalletError::NonCanonicalSignature));

    let mut short = s.clone();
    short.signature.pop();
    assert_eq!(verify_signed(&short, TESTNET), Err(WalletError::NonCanonicalSignature));
}

#[test]
fn strict_json_parsing() {
    let j = serde_json::to_value(signed(7).tx).unwrap();
    let mut extra = j.clone();
    extra["fee"] = 1.into();
    assert!(Transaction::from_json(&extra.to_string()).is_err());
    let mut neg = j.clone();
    neg["amount_units"] = (-5).into();
    assert!(Transaction::from_json(&neg.to_string()).is_err());
    let mut float = j.clone();
    float["amount_units"] = serde_json::json!(1.5);
    assert!(Transaction::from_json(&float.to_string()).is_err());
    let mut zero = j.clone();
    zero["amount_units"] = 0.into();
    assert_eq!(Transaction::from_json(&zero.to_string()), Err(WalletError::ZeroAmount));
    let mut v2 = j;
    v2["version"] = 2.into();
    assert_eq!(Transaction::from_json(&v2.to_string()), Err(WalletError::UnsupportedTxVersion(2)));
}

#[test]
fn key_file_roundtrip() {
    let k = key(5);
    let f = PrivateKeyFile::new(&k);
    assert!(f.warning.contains("TEST-ONLY"));
    let text = serde_json::to_string(&f).unwrap();
    let back: PrivateKeyFile = serde_json::from_str(&text).unwrap();
    assert_eq!(back.signing_key().unwrap().to_bytes(), k.to_bytes());
}
