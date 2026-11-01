//! The five-node experiment: discovery, relay, hostile peers, partition,
//! reconnection and eventual convergence on the most-work chain.

use crate::log::Logger;
use crate::node::{Config, Node, Status};
use crate::protocol::*;
use chain::{Params, assemble, genesis_block};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use utxo::{Hash32, WalletKey, build_payment};

pub struct SimConfig {
    pub zero_bits: u32,
    pub latency_ms: [u64; 5],
    pub log_path: Option<PathBuf>,
    /// Print every JSON log line as well as the narrative.
    pub verbose: bool,
}

impl Default for SimConfig {
    fn default() -> Self {
        SimConfig {
            zero_bits: 12,
            latency_ms: [10, 30, 50, 20, 40],
            log_path: None,
            verbose: false,
        }
    }
}

pub struct SimResult {
    pub narrative: String,
    pub converged: bool,
    pub final_status: Vec<Status>,
    pub event_counts: BTreeMap<String, usize>,
}

pub fn short(h: &Hash32) -> String {
    hex::encode(&h[..4])
}

pub async fn wait_until(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    f()
}

/// Counting writer so the experiment can report how often each event happened.
struct Tee {
    inner: Box<dyn std::io::Write + Send>,
    counts: std::sync::Arc<std::sync::Mutex<BTreeMap<String, usize>>>,
    line: Vec<u8>,
}

impl std::io::Write for Tee {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for &b in buf {
            if b == b'\n' {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&self.line)
                    && let Some(e) = v["event"].as_str()
                {
                    *self
                        .counts
                        .lock()
                        .unwrap()
                        .entry(e.to_string())
                        .or_default() += 1;
                }
                self.line.clear();
            } else {
                self.line.push(b);
            }
        }
        self.inner.write_all(buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// A hostile client speaking raw frames.
pub struct RawPeer {
    pub stream: TcpStream,
}

impl RawPeer {
    pub async fn connect(addr: &str, node_id: &str) -> std::io::Result<RawPeer> {
        let mut stream = TcpStream::connect(addr).await?;
        send(
            &mut stream,
            &Message::Version {
                protocol: PROTOCOL_VERSION,
                node_id: node_id.into(),
                listen_addr: String::new(),
                best_height: 0,
                tip: [0; 32],
            },
        )
        .await?;
        let _ = read_frame(&mut stream).await; // their version
        Ok(RawPeer { stream })
    }

    pub async fn raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        self.stream.write_all(bytes).await
    }

    pub async fn send(&mut self, m: &Message) -> std::io::Result<()> {
        send(&mut self.stream, m).await
    }

    /// Read frames until the connection closes (or `limit` passes); return the error codes seen.
    pub async fn drain(&mut self, limit: Duration) -> Vec<String> {
        let mut codes = Vec::new();
        let deadline = Instant::now() + limit;
        while let Ok(Ok(bytes)) =
            tokio::time::timeout_at(deadline.into(), read_frame(&mut self.stream)).await
        {
            if let Ok(Message::Error { code, .. }) = decode(&bytes) {
                codes.push(code);
            }
        }
        codes
    }
}

async fn step<F: Future<Output = bool>>(out: &mut String, what: &str, f: F) -> bool {
    let start = Instant::now();
    let ok = f.await;
    let line = format!(
        "   {} {what} ({} ms)",
        if ok { "✔" } else { "✘ TIMEOUT:" },
        start.elapsed().as_millis()
    );
    println!("{line}");
    let _ = writeln!(out, "{line}");
    ok
}

macro_rules! say {
    ($out:expr, $($arg:tt)*) => {{
        let line = format!($($arg)*);
        println!("{line}");
        let _ = writeln!($out, "{line}");
    }};
}

fn table(nodes: &[Node], out: &mut String) {
    for n in nodes {
        let s = n.status();
        say!(
            out,
            "   {:<3} height {}  tip {}  mempool {:<2} peers {:<20} utxo {}",
            s.node_id,
            s.height,
            short(&s.tip),
            s.mempool.len(),
            s.peers.join(","),
            short(&s.utxo_commitment)
        );
    }
}

pub async fn run(cfg: SimConfig) -> Result<SimResult, String> {
    let mut out = String::new();
    let counts = std::sync::Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    let sink_inner: Box<dyn std::io::Write + Send> = match &cfg.log_path {
        Some(p) => Box::new(std::io::BufWriter::new(
            std::fs::File::create(p).map_err(|e| e.to_string())?,
        )),
        None => Box::new(std::io::sink()),
    };
    let sink: std::sync::Arc<std::sync::Mutex<Box<dyn std::io::Write + Send>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Box::new(Tee {
            inner: sink_inner,
            counts: counts.clone(),
            line: vec![],
        })));

    let params = Params::toy(cfg.zero_bits);
    let (alice, bob, carol, dave) = (
        WalletKey::from_label("alice"),
        WalletKey::from_label("bob"),
        WalletKey::from_label("carol"),
        WalletKey::from_label("dave"),
    );
    let genesis = genesis_block(&params, alice.lock(), 1_700_000_000);

    // ---------------------------------------------------------------- 1. start
    say!(
        out,
        "1. Starting 5 nodes on 127.0.0.1 (n1..n4 know only n0; per-node latency {:?} ms)",
        cfg.latency_ms
    );
    let mut nodes = Vec::new();
    let mut seed = Vec::new();
    for i in 0..5 {
        let id = format!("n{i}");
        let mut c = Config::new(
            &id,
            params.clone(),
            genesis.clone(),
            WalletKey::from_label(&format!("miner-{id}")).lock(),
        );
        c.latency = Duration::from_millis(cfg.latency_ms[i]);
        c.seeds = seed.clone();
        let n = Node::start(c, Logger::new(&id, sink.clone(), cfg.verbose))
            .await
            .map_err(|e| e.to_string())?;
        if i == 0 {
            seed = vec![n.listen_addr()];
        }
        nodes.push(n);
    }
    let all_ids: Vec<String> = nodes.iter().map(|n| n.id().to_string()).collect();
    step(
        &mut out,
        "peer discovery: every node connected to all 4 others",
        wait_until(Duration::from_secs(15), || {
            nodes.iter().all(|n| n.status().peers.len() == 4)
        }),
    )
    .await;
    table(&nodes, &mut out);

    // ---------------------------------------------------------------- 2. relay
    let tx1 = nodes[3]
        .with_state(|s| build_payment(s.chain.ledger(), &alice, bob.lock(), 1000, 20).unwrap());
    say!(
        out,
        "\n2. Relay: Alice→Bob 1000 (tx {}) submitted at n3; peers learn it via inv → getdata → tx",
        short(&tx1.txid())
    );
    nodes[3].submit_tx(tx1.clone());
    step(
        &mut out,
        "tx reached every mempool",
        wait_until(Duration::from_secs(10), || {
            nodes
                .iter()
                .all(|n| n.status().mempool.contains(&tx1.txid()))
        }),
    )
    .await;
    let b1 = nodes[0].mine();
    say!(
        out,
        "   n0 mines block {} (height 1) containing the tx",
        short(&b1)
    );
    step(
        &mut out,
        "block reached every node and mempools emptied",
        wait_until(Duration::from_secs(10), || {
            nodes.iter().all(|n| {
                let s = n.status();
                s.tip == b1 && s.mempool.is_empty()
            })
        }),
    )
    .await;

    // ---------------------------------------------------------------- 3. hostile peers
    say!(
        out,
        "\n3. Hostile input against n1 (it must stay responsive)"
    );
    let target = nodes[1].listen_addr();

    let mut m = RawPeer::connect(&target, "mallory")
        .await
        .map_err(|e| e.to_string())?;
    wait_until(Duration::from_secs(2), || {
        nodes[1].peer_score("mallory").is_some()
    })
    .await;
    for _ in 0..3 {
        let junk = b"{not json";
        m.raw(&(junk.len() as u32).to_be_bytes()).await.ok();
        m.raw(junk).await.ok();
    }
    wait_until(Duration::from_secs(2), || {
        nodes[1].peer_score("mallory") == Some(60)
    })
    .await;
    say!(
        out,
        "   mallory sent 3 malformed JSON frames → score {:?}",
        nodes[1].peer_score("mallory")
    );
    m.send(&Message::Version {
        protocol: 1,
        node_id: "mallory".into(),
        listen_addr: String::new(),
        best_height: 0,
        tip: [0; 32],
    })
    .await
    .ok();
    wait_until(Duration::from_secs(2), || {
        nodes[1].peer_score("mallory") == Some(70)
    })
    .await;
    say!(
        out,
        "   repeated handshake message → score {:?}",
        nodes[1].peer_score("mallory")
    );
    let mut bogus = assemble(
        nodes[1].status().tip,
        chain::now_secs(),
        params.pow_limit,
        vec![chain::coinbase(2, 5000, bob.lock())],
    );
    while bogus.header.meets_target() {
        bogus.header.nonce += 1; // make sure the PoW is *invalid*
    }
    m.send(&Message::Block { block: bogus }).await.ok();
    let codes = m.drain(Duration::from_secs(2)).await;
    say!(
        out,
        "   block with invalid proof of work → n1 replies {:?}, banned: {}",
        codes,
        nodes[1].is_banned("mallory")
    );
    let mut again = RawPeer::connect(&target, "mallory")
        .await
        .map_err(|e| e.to_string())?;
    say!(
        out,
        "   mallory reconnects → {:?}",
        again.drain(Duration::from_secs(1)).await
    );

    let mut flood = RawPeer::connect(&target, "flooder")
        .await
        .map_err(|e| e.to_string())?;
    wait_until(Duration::from_secs(2), || {
        nodes[1].peer_score("flooder").is_some()
    })
    .await;
    let ping = encode(&Message::Ping { nonce: 1 });
    let mut burst = Vec::new();
    for _ in 0..600 {
        burst.extend_from_slice(&(ping.len() as u32).to_be_bytes());
        burst.extend_from_slice(&ping);
    }
    flood.raw(&burst).await.ok();
    let codes = flood.drain(Duration::from_secs(3)).await;
    say!(
        out,
        "   flooder sent 600 pings in one burst (bucket: 200 burst, 100/s) → {:?}, banned: {}",
        codes,
        nodes[1].is_banned("flooder")
    );

    let mut big = RawPeer::connect(&target, "bigframe")
        .await
        .map_err(|e| e.to_string())?;
    big.raw(&(100u32 * 1024 * 1024).to_be_bytes()).await.ok();
    say!(
        out,
        "   bigframe declared a 100 MiB frame (limit {} bytes) → {:?}",
        MAX_MESSAGE_SIZE,
        big.drain(Duration::from_secs(2)).await
    );

    let mut slow = TcpStream::connect(&target)
        .await
        .map_err(|e| e.to_string())?;
    let _ = read_frame(&mut slow).await;
    let t = Instant::now();
    let closed = matches!(
        tokio::time::timeout(Duration::from_secs(8), read_frame(&mut slow)).await,
        Ok(Err(_))
    );
    say!(
        out,
        "   silent client never sends version → closed by handshake timeout: {} after {:.1}s",
        closed,
        t.elapsed().as_secs_f32()
    );

    let tx2 = nodes[1]
        .with_state(|s| build_payment(s.chain.ledger(), &bob, dave.lock(), 100, 10).unwrap());
    nodes[1].submit_tx(tx2.clone());
    step(
        &mut out,
        "n1 still relays honest traffic (Bob→Dave tx reached all nodes)",
        wait_until(Duration::from_secs(10), || {
            nodes
                .iter()
                .all(|n| n.status().mempool.contains(&tx2.txid()))
        }),
    )
    .await;
    let b2 = nodes[1].mine();
    step(
        &mut out,
        &format!(
            "n1 mined block {} (height 2) and every node accepted it",
            short(&b2)
        ),
        wait_until(Duration::from_secs(10), || {
            nodes.iter().all(|n| n.status().tip == b2)
        }),
    )
    .await;

    // ---------------------------------------------------------------- 4. partition
    let (ga, gb) = (
        vec!["n0".to_string(), "n1".to_string()],
        vec!["n2".to_string(), "n3".to_string(), "n4".to_string()],
    );
    say!(out, "\n4. Partition: {{n0,n1}} | {{n2,n3,n4}}");
    for n in &nodes {
        n.block_peers(if ga.contains(&n.id().to_string()) {
            &gb
        } else {
            &ga
        });
    }
    step(
        &mut out,
        "links across the partition dropped",
        wait_until(Duration::from_secs(5), || {
            nodes.iter().all(|n| {
                let me = n.id().to_string();
                let mine = if ga.contains(&me) { &ga } else { &gb };
                n.status().peers.iter().all(|p| mine.contains(p))
            })
        }),
    )
    .await;

    let tx_a = nodes[0]
        .with_state(|s| build_payment(s.chain.ledger(), &alice, carol.lock(), 300, 15).unwrap());
    nodes[0].submit_tx(tx_a.clone());
    wait_until(Duration::from_secs(5), || {
        nodes[1].status().mempool.contains(&tx_a.txid())
    })
    .await;
    let a3 = nodes[0].mine();
    say!(
        out,
        "   side A: Alice→Carol 300 (tx {}) mined by n0 in block A3 {}",
        short(&tx_a.txid()),
        short(&a3)
    );
    step(
        &mut out,
        "n1 follows A3",
        wait_until(Duration::from_secs(5), || nodes[1].status().tip == a3),
    )
    .await;

    let tx_b =
        nodes[2].with_state(|s| build_payment(s.chain.ledger(), &bob, dave.lock(), 50, 5).unwrap());
    nodes[2].submit_tx(tx_b.clone());
    wait_until(Duration::from_secs(5), || {
        nodes[3].status().mempool.contains(&tx_b.txid())
    })
    .await;
    let b3 = nodes[3].mine();
    wait_until(Duration::from_secs(5), || nodes[4].status().tip == b3).await;
    let b4 = nodes[4].mine();
    say!(
        out,
        "   side B: Bob→Dave 50 (tx {}) mined by n3 in B3 {}, then n4 mines B4 {} (more work)",
        short(&tx_b.txid()),
        short(&b3),
        short(&b4)
    );
    step(
        &mut out,
        "side B agrees on B4",
        wait_until(Duration::from_secs(5), || {
            nodes[2..].iter().all(|n| n.status().tip == b4)
        }),
    )
    .await;
    say!(
        out,
        "   state during the partition (temporary disagreement):"
    );
    table(&nodes, &mut out);
    let _ = tx_b;

    // ---------------------------------------------------------------- 5. heal
    say!(
        out,
        "\n5. Heal the partition; nodes redial known addresses and exchange tips in the handshake"
    );
    for n in &nodes {
        n.heal();
    }
    step(
        &mut out,
        "full mesh restored",
        wait_until(Duration::from_secs(15), || {
            nodes.iter().all(|n| n.status().peers.len() == 4)
        }),
    )
    .await;
    step(
        &mut out,
        "all honest nodes converged on B4, the most-work chain",
        wait_until(Duration::from_secs(15), || {
            nodes.iter().all(|n| n.status().tip == b4)
        }),
    )
    .await;
    step(
        &mut out,
        "stale-block tx (Alice→Carol) reconsidered: back in every mempool",
        wait_until(Duration::from_secs(15), || {
            nodes
                .iter()
                .all(|n| n.status().mempool.contains(&tx_a.txid()))
        }),
    )
    .await;
    let b5 = nodes[1].mine();
    say!(
        out,
        "   n1 mines block {} re-confirming the stale transaction",
        short(&b5)
    );
    let converged = step(
        &mut out,
        "final convergence: same tip and identical UTXO commitment everywhere",
        wait_until(Duration::from_secs(15), || {
            let s: Vec<Status> = nodes.iter().map(|n| n.status()).collect();
            s.iter().all(|x| {
                x.tip == b5 && x.utxo_commitment == s[0].utxo_commitment && x.mempool.is_empty()
            })
        }),
    )
    .await;
    table(&nodes, &mut out);
    let carol_bal: Vec<u64> = nodes
        .iter()
        .map(|n| n.with_state(|s| s.chain.ledger().balance(&carol.pkh())))
        .collect();
    say!(out, "   Carol's balance on each node: {:?}", carol_bal);

    let final_status: Vec<Status> = nodes.iter().map(|n| n.status()).collect();
    for n in &nodes {
        n.shutdown();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = sink.lock().unwrap().flush();
    let event_counts = counts.lock().unwrap().clone();
    let _ = all_ids;
    Ok(SimResult {
        narrative: out,
        converged,
        final_status,
        event_counts,
    })
}
