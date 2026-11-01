use clap::{Parser, Subcommand};
use merkle::*;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "merkle", version, about = "Merkle roots and inclusion proofs")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args)]
struct LeavesArg {
    /// File with one leaf per line ("-" = stdin). A final newline does not add a leaf.
    leaves: PathBuf,
    /// Interpret each line as hex bytes instead of UTF-8 text
    #[arg(long)]
    hex: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print the Merkle root
    Root(LeavesArg),
    /// Print an inclusion proof (JSON) for one leaf
    Prove {
        #[command(flatten)]
        leaves: LeavesArg,
        #[arg(long)]
        index: u64,
        /// Write the proof to a file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a proof using only the leaf, the proof and the expected root
    Verify {
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        root: String,
        /// Leaf as UTF-8 text
        #[arg(long, conflicts_with = "leaf_hex", required_unless_present = "leaf_hex")]
        leaf: Option<String>,
        /// Leaf as hex bytes
        #[arg(long)]
        leaf_hex: Option<String>,
        /// Trusted tree size (the root alone does not commit to it)
        #[arg(long)]
        tree_size: Option<u64>,
    },
    /// Print every level of the tree (useful for drawing diagrams)
    Tree(LeavesArg),
    /// Measure construction time and proof size
    Bench {
        #[arg(long, value_delimiter = ',', default_value = "8,1024,100000,1000000")]
        sizes: Vec<usize>,
    },
    /// Emit the JSON test vectors used by tests/vectors.rs
    Vectors,
}

fn read_leaves(a: &LeavesArg) -> Result<Vec<Vec<u8>>, String> {
    let text = if a.leaves.as_os_str() == "-" {
        std::io::read_to_string(std::io::stdin()).map_err(|e| e.to_string())?
    } else {
        std::fs::read_to_string(&a.leaves).map_err(|e| format!("{}: {e}", a.leaves.display()))?
    };
    let body = text.strip_suffix('\n').unwrap_or(&text);
    if body.is_empty() && text.len() <= 1 {
        return Ok(vec![]);
    }
    body.split('\n')
        .enumerate()
        .map(|(i, line)| {
            if a.hex {
                hex::decode(line).map_err(|e| format!("line {}: malformed hex: {e}", i + 1))
            } else {
                Ok(line.as_bytes().to_vec())
            }
        })
        .collect()
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Root(a) => {
            let ls = read_leaves(&a)?;
            println!("tree_size: {}", ls.len());
            println!("root: {}", to_hex(&merkle_root(&ls)));
        }
        Cmd::Prove { leaves, index, out } => {
            let ls = read_leaves(&leaves)?;
            let t = MerkleTree::from_leaves(&ls);
            let json = t.prove(index).map_err(|e| e.to_string())?.to_json();
            match out {
                Some(p) => std::fs::write(&p, json + "\n").map_err(|e| e.to_string())?,
                None => println!("{json}"),
            }
        }
        Cmd::Verify { proof, root, leaf, leaf_hex, tree_size } => {
            let text = std::fs::read_to_string(&proof).map_err(|e| format!("{}: {e}", proof.display()))?;
            let p = Proof::from_json(&text).map_err(|e| e.to_string())?;
            let root = parse_hash(&root).map_err(|e| e.to_string())?;
            let data = match (leaf, leaf_hex) {
                (Some(s), _) => s.into_bytes(),
                (_, Some(h)) => hex::decode(h).map_err(|e| format!("malformed leaf hex: {e}"))?,
                _ => unreachable!(),
            };
            match tree_size {
                Some(n) => verify_sized(&data, &p, &root, n),
                None => verify(&data, &p, &root),
            }
            .map_err(|e| format!("INVALID: {e}"))?;
            println!("VALID: leaf {} of {} is included under root {}", p.leaf_index, p.tree_size, to_hex(&root));
        }
        Cmd::Tree(a) => {
            let ls = read_leaves(&a)?;
            let t = MerkleTree::from_leaves(&ls);
            for (depth, level) in t.levels().iter().enumerate() {
                println!("level {depth} ({} nodes):", level.len());
                for (i, h) in level.iter().enumerate() {
                    let tag = if depth == 0 { format!("  {:?}", String::from_utf8_lossy(&ls[i])) } else { String::new() };
                    println!("  [{i}] {}{tag}", to_hex(h));
                }
            }
            println!("root: {}", to_hex(&t.root()));
        }
        Cmd::Bench { sizes } => {
            println!("| leaves | build time | root (first 16 hex) | proof siblings | proof bytes (raw) | proof JSON bytes | verify time |");
            println!("|---:|---:|---|---:|---:|---:|---:|");
            for n in sizes {
                let ls: Vec<Vec<u8>> = (0..n).map(|i| format!("tx-{i:08}").into_bytes()).collect();
                let start = Instant::now();
                let t = MerkleTree::from_leaves(&ls);
                let build = start.elapsed();
                let idx = (n / 2) as u64;
                let p = t.prove(idx).map_err(|e| e.to_string())?;
                let raw = 16 + p.siblings.len() * 33; // index+size, (side byte + hash) per step
                let vs = Instant::now();
                const REPS: u32 = 1000;
                for _ in 0..REPS {
                    verify(&ls[idx as usize], &p, &t.root()).unwrap();
                }
                let vt = vs.elapsed() / REPS;
                println!(
                    "| {n} | {build:.2?} | {} | {} | {raw} | {} | {vt:.2?} |",
                    &to_hex(&t.root())[..16],
                    p.siblings.len(),
                    p.to_json().len(),
                );
            }
        }
        Cmd::Vectors => {
            let mut cases = Vec::new();
            for n in [0usize, 1, 2, 3, 4, 5, 7, 8, 9] {
                let ls: Vec<String> = (0..n).map(|i| format!("tx{i}")).collect();
                let t = MerkleTree::from_leaves(&ls);
                let proofs: Vec<serde_json::Value> = (0..n as u64)
                    .map(|i| serde_json::from_str(&t.prove(i).unwrap().to_json()).unwrap())
                    .collect();
                cases.push(serde_json::json!({
                    "leaves": ls,
                    "root": to_hex(&t.root()),
                    "proofs": proofs,
                }));
            }
            println!("{}", serde_json::to_string_pretty(&cases).unwrap());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
