use ::chain::*;
use clap::{Parser, Subcommand};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;
use utxo::*;

#[derive(Parser)]
#[command(name = "chain", version, about = "Toy PoW blockchain: mining, forks, reorganisation")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Mine N blocks on a fresh chain and print each header
    Mine {
        #[arg(long, default_value_t = 5)]
        blocks: u32,
        /// Leading zero bits required (difficulty)
        #[arg(long, default_value_t = 16)]
        zero_bits: u32,
        /// Save the resulting chain (blocks as JSON lines)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Two miners produce competing blocks; the fork is resolved by most work
    SimulateFork,
    /// A longer low-work branch versus a shorter high-work branch
    WorkVsLength,
    /// Measure hashes/second and expected vs observed attempts at three targets
    Bench {
        #[arg(long, value_delimiter = ',', default_value = "12,16,20")]
        zero_bits: Vec<u32>,
    },
    /// Run everything and write a Markdown report
    Report {
        #[arg(long, default_value = "examples/report.md")]
        out: PathBuf,
    },
}

fn short(h: &Hash32) -> String {
    hex::encode(&h[..4])
}

fn label(pkh: &PubKeyHash) -> String {
    for n in ["alice", "bob", "carol", "miner-a", "miner-b"] {
        if &WalletKey::from_label(n).pkh() == pkh {
            return n.into();
        }
    }
    hex::encode(&pkh[..4])
}

fn balances(cm: &ChainManager) -> String {
    let mut m = std::collections::BTreeMap::<String, u64>::new();
    for o in cm.ledger().utxos().values() {
        let Lock::P2pkh { pubkey_hash } = o.lock;
        *m.entry(label(&pubkey_hash)).or_default() += o.value;
    }
    m.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ")
}

fn outcome(o: &Outcome) -> String {
    match o {
        Outcome::Reorganized { disconnected, connected } => format!(
            "Reorganized (disconnect {} block(s), connect {})",
            disconnected.len(),
            connected.len()
        ),
        other => format!("{other:?}"),
    }
}

fn params(zero_bits: u32) -> Params {
    Params::toy(zero_bits)
}

struct Clock(u64);
impl Clock {
    fn tick(&mut self) -> u64 {
        self.0 += 1;
        self.0
    }
}

fn cmd_mine(blocks: u32, zero_bits: u32, out: Option<PathBuf>) -> Result<String, String> {
    let mut s = String::new();
    let p = params(zero_bits);
    let target = p.pow_limit;
    let miner = WalletKey::from_label("miner-a");
    let mut clock = Clock(now_secs() - 3600);
    let g = genesis_block(&p, miner.lock(), clock.tick());
    let mut cm = ChainManager::new(p, g.clone()).map_err(|e| e.to_string())?;
    let mut lines = vec![serde_json::to_string(&g).unwrap()];
    let _ = writeln!(s, "genesis {}  target {} zero bits", hex::encode(g.hash()), zero_bits);
    let (mut attempts, mut secs) = (0u64, 0f64);
    for _ in 0..blocks {
        let (b, r) = cm.mine_block(None, vec![], 0, miner.lock(), target, clock.tick());
        attempts += r.attempts;
        secs += r.elapsed.as_secs_f64();
        let out = cm.submit_block(b.clone()).map_err(|e| e.to_string())?;
        let _ = writeln!(
            s,
            "height {:>3}  {}  nonce {:>9}  attempts {:>9}  {}",
            cm.height(),
            hex::encode(b.hash()),
            b.header.nonce,
            r.attempts,
            outcome(&out)
        );
        lines.push(serde_json::to_string(&b).unwrap());
    }
    let _ = writeln!(s, "total attempts {attempts}, {:.0} hashes/s, miner balance {}", attempts as f64 / secs.max(1e-9), cm.ledger().balance(&miner.pkh()));
    if let Some(p) = out {
        std::fs::write(&p, lines.join("\n") + "\n").map_err(|e| e.to_string())?;
        let _ = writeln!(s, "chain written to {}", p.display());
    }
    Ok(s)
}

fn cmd_simulate_fork() -> Result<String, String> {
    let mut s = String::new();
    let p = params(14);
    let target = p.pow_limit;
    let (alice, bob, carol) = (WalletKey::from_label("alice"), WalletKey::from_label("bob"), WalletKey::from_label("carol"));
    let (ma, mb) = (WalletKey::from_label("miner-a"), WalletKey::from_label("miner-b"));
    let mut clock = Clock(now_secs() - 3600);
    let g = genesis_block(&p, alice.lock(), clock.tick());
    let mut a = ChainManager::new(p.clone(), g.clone()).map_err(|e| e.to_string())?;
    let mut b = ChainManager::new(p, g.clone()).map_err(|e| e.to_string())?;
    let _ = writeln!(s, "Two node-local chain managers (miner A, miner B) share genesis {} (Alice holds 5000).\n", short(&g.hash()));

    // Height 1: A mines a block with Alice -> Bob 1000, both nodes accept it.
    let tx1 = build_payment(a.ledger(), &alice, bob.lock(), 1000, 10).unwrap();
    let (b1, _) = a.mine_block(None, vec![tx1], 10, ma.lock(), target, clock.tick());
    a.submit_block(b1.clone()).unwrap();
    b.submit_block(b1.clone()).unwrap();
    let _ = writeln!(s, "1. A mines block 1 [{}] with tx1 (Alice→Bob 1000, fee 10); B accepts it.", short(&b1.hash()));

    // Height 2: both mine at the same time without seeing each other.
    let tx2 = build_payment(a.ledger(), &bob, carol.lock(), 400, 5).unwrap();
    let (a2, _) = a.mine_block(None, vec![tx2.clone()], 5, ma.lock(), target, clock.tick());
    let (b2, _) = b.mine_block(None, vec![], 0, mb.lock(), target, clock.tick());
    let _ = writeln!(s, "2. Simultaneously: A mines A2 [{}] containing tx2 (Bob→Carol 400); B mines B2 [{}] (empty).", short(&a2.hash()), short(&b2.hash()));
    let _ = writeln!(s, "   A: {:?}   B: {:?}", a.submit_block(a2.clone()).unwrap(), b.submit_block(b2.clone()).unwrap());
    let _ = writeln!(s, "3. Blocks are exchanged. Equal work, so each node keeps the block it saw first:");
    let _ = writeln!(s, "   A receives B2: {:?}    B receives A2: {:?}", a.submit_block(b2.clone()).unwrap(), b.submit_block(a2.clone()).unwrap());
    let _ = writeln!(s, "   A tip {} (height {})   B tip {} (height {})  ← temporary disagreement", short(&a.tip()), a.height(), short(&b.tip()), b.height());
    let _ = writeln!(s, "   A balances: {}\n   B balances: {}", balances(&a), balances(&b));

    // B extends its branch first.
    let (b3, _) = b.mine_block(None, vec![], 0, mb.lock(), target, clock.tick());
    let _ = writeln!(s, "4. B mines B3 [{}] on B2. B: {:?}", short(&b3.hash()), b.submit_block(b3.clone()).unwrap());
    let out = a.submit_block(b3.clone()).unwrap();
    let _ = writeln!(s, "   A receives B3 → more cumulative work on the B branch:");
    if let Outcome::Reorganized { disconnected, connected } = &out {
        let _ = writeln!(
            s,
            "   A REORGANISES: disconnect [{}], connect [{}]",
            disconnected.iter().map(short).collect::<Vec<_>>().join(", "),
            connected.iter().map(short).collect::<Vec<_>>().join(", ")
        );
        let stale = a.block_txs(disconnected);
        for t in &stale {
            let still_valid = a.ledger().check(t).is_ok();
            let _ = writeln!(s, "   stale tx {} from A2 → back to mempool? still valid on new tip: {}", short(&t.txid()), still_valid);
        }
    }
    let _ = writeln!(s, "   A tip {}  B tip {}  — converged: {}", short(&a.tip()), short(&b.tip()), a.tip() == b.tip());
    let _ = writeln!(s, "   UTXO commitment A {}  B {}  — identical: {}", short(&a.ledger().utxo_commitment()), short(&b.ledger().utxo_commitment()), a.ledger().utxo_commitment() == b.ledger().utxo_commitment());
    let _ = writeln!(s, "   balances: {}", balances(&a));

    // A re-mines the stale transaction on top of the winning chain.
    let fees = a.fees_at_tip(std::slice::from_ref(&tx2)).unwrap();
    let (a4, _) = a.mine_block(None, vec![tx2.clone()], fees, ma.lock(), target, clock.tick());
    a.submit_block(a4.clone()).unwrap();
    b.submit_block(a4.clone()).unwrap();
    let _ = writeln!(s, "5. A re-includes tx2 in block 4 [{}]; both nodes accept. Tips equal: {}; Carol now has {}.", short(&a4.hash()), a.tip() == b.tip(), a.ledger().balance(&carol.pkh()));

    let _ = writeln!(s, "\n```mermaid\ngraph LR\n  G[\"genesis {}\"] --> B1[\"1: {}\"]\n  B1 --> A2[\"A2: {} (stale, had tx2)\"]\n  B1 --> B2[\"B2: {}\"]\n  B2 --> B3[\"B3: {}\"]\n  B3 --> A4[\"4: {} (tx2 re-mined)\"]\n  style A2 fill:#ffcdd2\n  style B2 fill:#c8e6c9\n  style B3 fill:#c8e6c9\n  style A4 fill:#c8e6c9\n```",
        short(&g.hash()), short(&b1.hash()), short(&a2.hash()), short(&b2.hash()), short(&b3.hash()), short(&a4.hash()));
    let _ = writeln!(s, "\n```\ngenesis ── 1 ──┬── A2 ✗ (stale: orphaned by reorg, tx2 returned to mempool)\n                └── B2 ── B3 ── 4 (tx2)   ← active chain on both nodes\n```");
    Ok(s)
}

fn cmd_work_vs_length() -> Result<String, String> {
    let mut s = String::new();
    let mut p = params(8);
    p.max_future_secs = None;
    let (ma, mb) = (WalletKey::from_label("miner-a"), WalletKey::from_label("miner-b"));
    let mut clock = Clock(1_700_000_000);
    let g = genesis_block(&p, ma.lock(), clock.tick());
    let mut cm = ChainManager::new(p, g.clone()).map_err(|e| e.to_string())?;
    let gh = g.hash();
    let mut parent = gh;
    let _ = writeln!(s, "Branch L (longer): 3 blocks at 8 zero bits, work 256 each.");
    let mut long = vec![];
    for _ in 0..3 {
        let (b, _) = cm.mine_block(Some(parent), vec![], 0, ma.lock(), target_from_zero_bits(8), clock.tick());
        parent = b.hash();
        long.push(parent);
        let o = cm.submit_block(b).unwrap();
        let _ = writeln!(s, "  L block {} → {}; L-branch work {}", short(&parent), outcome(&o), cm.tip_work());
    }
    let _ = writeln!(s, "Branch S (shorter): 2 blocks at 9 zero bits, work 512 each.");
    let mut parent = gh;
    for _ in 0..2 {
        let (b, _) = cm.mine_block(Some(parent), vec![], 0, mb.lock(), target_from_zero_bits(9), clock.tick());
        parent = b.hash();
        let o = cm.submit_block(b).unwrap();
        let _ = writeln!(s, "  S block {} → {}; S-branch work {}", short(&parent), outcome(&o), cm.get(&parent).unwrap().chain_work);
    }
    let _ = writeln!(s, "Result: active height {} (S), tip {}, work {} (genesis 256 + 2×512) beats 1024 (genesis 256 + 3×256) — the longer branch L lost.", cm.height(), short(&cm.tip()), cm.tip_work());
    Ok(s)
}

fn cmd_bench(bits: &[u32]) -> Result<String, String> {
    let mut s = String::new();
    let _ = writeln!(s, "| zero bits | target (prefix) | trials | expected attempts 2^k | observed mean | observed/expected | hashes/s |");
    let _ = writeln!(s, "|---:|---|---:|---:|---:|---:|---:|");
    for &k in bits {
        let target = target_from_zero_bits(k);
        let trials: u64 = match k {
            0..=12 => 400,
            13..=16 => 60,
            17..=20 => 40,
            _ => 3,
        };
        let (mut attempts, start) = (0u64, Instant::now());
        for t in 0..trials {
            let mut b = assemble(wallet::sha256(&t.to_be_bytes()), 1_700_000_000 + t, target, vec![]);
            attempts += mine(&mut b.header, u64::MAX).unwrap().attempts;
        }
        let secs = start.elapsed().as_secs_f64();
        let expected = 2f64.powi(k as i32);
        let mean = attempts as f64 / trials as f64;
        let _ = writeln!(s, "| {k} | {}… | {trials} | {expected:.0} | {mean:.0} | {:.2} | {:.0} |", &hex::encode(target)[..12], mean / expected, attempts as f64 / secs);
    }
    Ok(s)
}

fn cmd_report(out: PathBuf) -> Result<String, String> {
    let mut r = String::from("# Assignment 5 report (generated by `chain report`)\n\n");
    let p = params(16);
    let g = genesis_block(&p, WalletKey::from_label("miner-a").lock(), 1_700_000_000);
    let mut cm = ChainManager::new(p.clone(), g.clone()).map_err(|e| e.to_string())?;
    let tx = build_payment(cm.ledger(), &WalletKey::from_label("miner-a"), WalletKey::from_label("bob").lock(), 1200, 3).unwrap();
    let (b1, res) = cm.mine_block(None, vec![tx], 3, WalletKey::from_label("miner-a").lock(), p.pow_limit, 1_700_000_600);
    cm.submit_block(b1.clone()).map_err(|e| e.to_string())?;
    let _ = writeln!(r, "## Block-header hex dump\n\nBlock 1 (2 transactions, 16 zero bits, found after {} attempts):\n\n```\n{}```\n", res.attempts, b1.header.hex_dump());
    let _ = writeln!(r, "Raw 116-byte header:\n\n```\n{}\n```\n", hex::encode(b1.header.to_bytes()));
    let _ = writeln!(r, "## Fork simulation (two miners)\n\n{}", cmd_simulate_fork()?);
    let _ = writeln!(r, "## Longer chain vs. more work\n\n```\n{}```\n", cmd_work_vs_length()?);
    let _ = writeln!(r, "## Proof-of-work measurements\n\n{}", cmd_bench(&[12, 16, 20])?);
    let _ = writeln!(r, "Observed/expected near 1.0 confirms the geometric distribution with mean 2^k (individual trials vary widely, so fewer trials at 20 bits means more noise).");
    if let Some(d) = out.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    std::fs::write(&out, &r).map_err(|e| e.to_string())?;
    Ok(format!("{r}\nreport written to {}\n", out.display()))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.cmd {
        Cmd::Mine { blocks, zero_bits, out } => cmd_mine(blocks, zero_bits, out),
        Cmd::SimulateFork => cmd_simulate_fork(),
        Cmd::WorkVsLength => cmd_work_vs_length(),
        Cmd::Bench { zero_bits } => cmd_bench(&zero_bits),
        Cmd::Report { out } => cmd_report(out),
    };
    match r {
        Ok(s) => {
            print!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
