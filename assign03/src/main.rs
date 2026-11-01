use clap::{Parser, Subcommand};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use wallet::*;

#[derive(Parser)]
#[command(name = "wallet", version, about = "Educational Ed25519 wallet for course-testnet (TEST ONLY)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a key pair from OS randomness. Prints only the public key.
    Keygen {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "keys")]
        dir: PathBuf,
    },
    /// Derive an address from a public key, or check an address
    Address {
        /// Hex public key (64 chars)
        #[arg(long, conflicts_with_all = ["key_file", "check"])]
        pubkey: Option<String>,
        /// Public (or private) key file
        #[arg(long, conflicts_with = "check")]
        key_file: Option<PathBuf>,
        /// Validate an existing address and print its parts
        #[arg(long)]
        check: Option<String>,
    },
    /// Sign a transaction with a development key
    Sign {
        #[arg(long)]
        key: PathBuf,
        /// Unsigned transaction JSON file
        #[arg(long, conflicts_with_all = ["to", "amount", "nonce", "memo"], required_unless_present = "to")]
        tx: Option<PathBuf>,
        #[arg(long, requires_all = ["amount", "nonce"])]
        to: Option<String>,
        #[arg(long)]
        amount: Option<u64>,
        #[arg(long)]
        nonce: Option<u64>,
        /// Memo text; its SHA-256 becomes memo_hash
        #[arg(long)]
        memo: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a signed transaction using only public data
    Verify {
        signed: PathBuf,
        #[arg(long, default_value = TESTNET)]
        network: String,
        /// JSON file of last-seen nonces per sender (replay protection)
        #[arg(long)]
        nonce_state: Option<PathBuf>,
        /// Record the nonce in --nonce-state if verification passes
        #[arg(long, requires = "nonce_state")]
        record: bool,
    },
    /// Print the canonical signed bytes of a transaction as hex
    Bytes { tx: PathBuf },
}

fn read(p: &Path) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn write_private_key(path: &Path, f: &PrivateKeyFile) -> Result<(), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600); // owner read/write only, applied atomically at creation
    }
    let mut file = opts.open(path).map_err(|e| format!("{}: {e} (refusing to overwrite)", path.display()))?;
    file.write_all(serde_json::to_string_pretty(f).unwrap().as_bytes()).map_err(|e| e.to_string())?;
    file.write_all(b"\n").map_err(|e| e.to_string())
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Keygen { name, dir } => {
            if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                return Err("name may only contain letters, digits, - and _".into());
            }
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let sk = generate_key().map_err(|e| e.to_string())?;
            let priv_path = dir.join(format!("{name}.privkey"));
            let pub_path = dir.join(format!("{name}.pub.json"));
            write_private_key(&priv_path, &PrivateKeyFile::new(&sk))?;
            let pubf = serde_json::to_string_pretty(&PublicKeyFile::new(&sk.verifying_key())).unwrap();
            std::fs::write(&pub_path, format!("{pubf}\n")).map_err(|e| e.to_string())?;
            eprintln!("!! {PRIVATE_KEY_WARNING}");
            eprintln!("!! private key written to {} (mode 0600)", priv_path.display());
            eprintln!("public key exported to {}", pub_path.display());
            println!("{pubf}");
        }
        Cmd::Address { pubkey, key_file, check } => {
            if let Some(a) = check {
                let addr = Address::decode(&a).map_err(|e| e.to_string())?;
                let net = if addr.version == TESTNET_VERSION { TESTNET } else { MAINNET };
                println!("valid: {a}");
                println!("version_byte: 0x{:02x} ({net})", addr.version);
                println!("pubkey_hash160: {}", hex::encode(addr.hash));
                return Ok(());
            }
            let hex_pk = match (pubkey, key_file) {
                (Some(h), _) => h,
                (_, Some(p)) => {
                    let v: serde_json::Value = serde_json::from_str(&read(&p)?).map_err(|e| e.to_string())?;
                    v["public_key_hex"].as_str().ok_or("key file has no public_key_hex")?.to_string()
                }
                _ => return Err("give --pubkey, --key-file or --check".into()),
            };
            let pk = parse_public_key(&hex_pk).map_err(|e| e.to_string())?;
            let addr = Address::testnet(&pk);
            println!("public_key: {hex_pk}");
            println!("pubkey_hash160: {}", hex::encode(addr.hash));
            println!("address: {addr}");
        }
        Cmd::Sign { key, tx, to, amount, nonce, memo, out } => {
            let kf: PrivateKeyFile = serde_json::from_str(&read(&key)?).map_err(|e| format!("key file: {e}"))?;
            let sk = kf.signing_key().map_err(|e| e.to_string())?;
            let t = match tx {
                Some(p) => Transaction::from_json(&read(&p)?).map_err(|e| e.to_string())?,
                None => {
                    let j = TxJson {
                        version: TX_VERSION,
                        network_id: TESTNET.into(),
                        sender: Address::testnet(&sk.verifying_key()).encode(),
                        recipient: to.unwrap(),
                        amount_units: amount.unwrap(),
                        nonce: nonce.unwrap(),
                        memo_hash: hex::encode(sha256(memo.unwrap_or_default().as_bytes())),
                    };
                    Transaction::from_json_value(&j).map_err(|e| e.to_string())?
                }
            };
            let signed = sign(&t, &sk).map_err(|e| e.to_string())?;
            let text = serde_json::to_string_pretty(&signed).unwrap();
            eprintln!("txid: {}", hex::encode(t.txid()));
            match out {
                Some(p) => std::fs::write(&p, text + "\n").map_err(|e| e.to_string())?,
                None => println!("{text}"),
            }
        }
        Cmd::Verify { signed, network, nonce_state, record } => {
            let s: SignedTxJson =
                serde_json::from_str(&read(&signed)?).map_err(|e| format!("REJECTED: malformed signed transaction: {e}"))?;
            let mut tracker: NonceTracker = match &nonce_state {
                Some(p) if p.exists() => serde_json::from_str(&read(p)?).map_err(|e| e.to_string())?,
                _ => NonceTracker::default(),
            };
            let tx = verify_signed(&s, &network).map_err(|e| format!("REJECTED: {e}"))?;
            if nonce_state.is_some() {
                tracker.check(&tx).map_err(|e| format!("REJECTED: {e}"))?;
            }
            println!("VALID");
            println!("txid: {}", hex::encode(tx.txid()));
            println!("from: {} to: {} amount_units: {} nonce: {}", tx.sender, tx.recipient, tx.amount_units, tx.nonce);
            if record {
                tracker.record(&tx);
                let p = nonce_state.unwrap();
                std::fs::write(&p, serde_json::to_string_pretty(&tracker).unwrap()).map_err(|e| e.to_string())?;
                println!("nonce {} recorded in {}", tx.nonce, p.display());
            }
        }
        Cmd::Bytes { tx } => {
            let text = read(&tx)?;
            // accept either an unsigned tx or a signed envelope
            let t = match serde_json::from_str::<SignedTxJson>(&text) {
                Ok(s) => Transaction::from_json_value(&s.tx),
                Err(_) => Transaction::from_json(&text),
            }
            .map_err(|e| e.to_string())?;
            let b = t.signing_bytes();
            println!("length: {}", b.len());
            println!("hex: {}", hex::encode(&b));
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}
