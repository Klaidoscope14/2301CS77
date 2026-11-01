use chain::{Params, genesis_block};
use clap::{Parser, Subcommand};
use p2p::log::Logger;
use p2p::node::{Config, Node};
use p2p::sim::{SimConfig, run, short};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use utxo::WalletKey;

#[derive(Parser)]
#[command(
    name = "p2p",
    version,
    about = "P2P mempool and block relay network over localhost TCP"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the five-node partition experiment
    Sim {
        #[arg(long, default_value_t = 12)]
        zero_bits: u32,
        /// Structured JSON-lines log for all nodes
        #[arg(long, default_value = "examples/sim-log.jsonl")]
        log: PathBuf,
        /// Also write the narrative to this file
        #[arg(long, default_value = "examples/sim-output.txt")]
        out: PathBuf,
        /// Print every log line as it happens
        #[arg(long)]
        verbose: bool,
    },
    /// Run a single node (start several in different terminals)
    Node {
        #[arg(long)]
        id: String,
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Peer address to bootstrap from, e.g. 127.0.0.1:7000
        #[arg(long)]
        seed: Vec<String>,
        /// Mine a block every N seconds (0 = never)
        #[arg(long, default_value_t = 0)]
        mine_every: u64,
        #[arg(long, default_value_t = 0)]
        latency_ms: u64,
        #[arg(long, default_value_t = 12)]
        zero_bits: u32,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    match Cli::parse().cmd {
        Cmd::Sim {
            zero_bits,
            log,
            out,
            verbose,
        } => {
            if let Some(d) = log.parent() {
                let _ = std::fs::create_dir_all(d);
            }
            let cfg = SimConfig {
                zero_bits,
                log_path: Some(log.clone()),
                verbose,
                ..Default::default()
            };
            match run(cfg).await {
                Ok(r) => {
                    let mut text = r.narrative.clone();
                    text.push_str("\nEvent counts from the structured log:\n");
                    for (k, v) in &r.event_counts {
                        text.push_str(&format!("   {k:<22} {v}\n"));
                    }
                    print!("{}", &text[r.narrative.len()..]);
                    let _ = std::fs::write(&out, &text);
                    println!(
                        "\nconverged: {}   log: {}   narrative: {}",
                        r.converged,
                        log.display(),
                        out.display()
                    );
                    if r.converged {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Cmd::Node {
            id,
            port,
            seed,
            mine_every,
            latency_ms,
            zero_bits,
        } => {
            let params = Params::toy(zero_bits);
            let genesis = genesis_block(
                &params,
                WalletKey::from_label("alice").lock(),
                1_700_000_000,
            );
            let mut cfg = Config::new(
                &id,
                params,
                genesis,
                WalletKey::from_label(&format!("miner-{id}")).lock(),
            );
            cfg.listen = format!("127.0.0.1:{port}").parse().unwrap();
            cfg.seeds = seed;
            cfg.latency = Duration::from_millis(latency_ms);
            let node = match Node::start(cfg, Logger::stdout(&id)).await {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(1);
                }
            };
            eprintln!("node {id} listening on {}", node.listen_addr());
            let mut tick = tokio::time::interval(Duration::from_secs(mine_every.max(1)));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        if mine_every > 0 {
                            let h = node.mine();
                            let s = node.status();
                            eprintln!("mined {} height {} peers {:?}", short(&h), s.height, s.peers);
                        }
                    }
                    _ = tokio::signal::ctrl_c() => {
                        node.shutdown();
                        return ExitCode::SUCCESS;
                    }
                }
            }
        }
    }
}
