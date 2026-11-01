//! A networked node: the assignment-5 chain manager plus a mempool, speaking
//! the protocol in [`crate::protocol`] over localhost TCP.
//!
//! Protocol logic lives in [`State::on_message`], a synchronous function that
//! returns the messages to send ([`Out`]). The async layer only moves frames,
//! so no lock is ever held across an `.await`.

use crate::log::Logger;
use crate::mempool::{Accepted, Mempool, MempoolError};
use crate::protocol::*;
use chain::{Block, BlockError, ChainManager, Outcome, Params};
use serde_json::json;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use utxo::{Hash32, Lock, Reject, Transaction};

pub const BAN_SCORE: i32 = 100;
pub const BAN_DURATION: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct Config {
    pub node_id: String,
    /// Use port 0 for an ephemeral port.
    pub listen: SocketAddr,
    pub seeds: Vec<String>,
    /// Artificial one-way latency added before every outgoing message.
    pub latency: Duration,
    pub max_peers: usize,
    pub mempool_ttl: Duration,
    pub params: Params,
    pub genesis: Block,
    /// Token bucket: burst capacity and refill rate (messages per second).
    pub rate_capacity: f64,
    pub rate_per_sec: f64,
    pub handshake_timeout: Duration,
    pub ping_interval: Duration,
    pub pong_timeout: Duration,
    pub reward_to: Lock,
}

impl Config {
    pub fn new(node_id: &str, params: Params, genesis: Block, reward_to: Lock) -> Config {
        Config {
            node_id: node_id.into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            seeds: vec![],
            latency: Duration::ZERO,
            max_peers: 8,
            mempool_ttl: Duration::from_secs(600),
            params,
            genesis,
            rate_capacity: 200.0,
            rate_per_sec: 100.0,
            handshake_timeout: Duration::from_secs(5),
            ping_interval: Duration::from_secs(5),
            pong_timeout: Duration::from_secs(15),
            reward_to,
        }
    }
}

/// Outgoing queue. Each message is stamped with its send time so the writer
/// can delay it by the simulated latency without throttling throughput.
#[derive(Clone)]
struct Outbox(mpsc::UnboundedSender<(Instant, Message)>);

impl Outbox {
    fn send(&self, m: Message) -> Result<(), ()> {
        self.0.send((Instant::now(), m)).map_err(|_| ())
    }
}

struct Peer {
    conn: u64,
    tx: Outbox,
    kill: Arc<Notify>,
    listen_addr: String,
    score: i32,
    tokens: f64,
    last_refill: Instant,
    last_pong: Instant,
    /// Objects this peer is known to have (suppresses redundant `inv`s).
    known: HashSet<Hash32>,
}

pub enum Out {
    To(String, Message),
    Broadcast {
        except: Option<String>,
        msg: Message,
    },
    Disconnect(String),
}

pub struct State {
    pub node_id: String,
    pub chain: ChainManager,
    pub mempool: Mempool,
    peers: HashMap<String, Peer>,
    known_addrs: BTreeSet<String>,
    addr_ids: HashMap<String, String>,
    last_dial: HashMap<String, Instant>,
    blocked: HashSet<String>,
    banned: HashMap<String, Instant>,
    in_flight: HashMap<Hash32, Instant>,
    orphans: HashMap<Hash32, Block>,
    listen_addr: String,
    rate_capacity: f64,
    rate_per_sec: f64,
    reward_to: Lock,
    log: Logger,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub node_id: String,
    pub height: u64,
    pub tip: Hash32,
    pub mempool: Vec<Hash32>,
    pub peers: Vec<String>,
    pub utxo_commitment: Hash32,
}

fn short(h: &Hash32) -> String {
    hex::encode(&h[..4])
}

impl State {
    fn have(&self, inv: &Inv) -> bool {
        match inv.kind {
            InvKind::Tx => {
                self.mempool.contains(&inv.id) || self.chain.ledger().contains_tx(&inv.id)
            }
            InvKind::Block => self.chain.contains(&inv.id) || self.orphans.contains_key(&inv.id),
        }
    }

    pub fn status(&self) -> Status {
        let mut peers: Vec<String> = self.peers.keys().cloned().collect();
        peers.sort();
        Status {
            node_id: self.node_id.clone(),
            height: self.chain.height(),
            tip: self.chain.tip(),
            mempool: self.mempool.txids(),
            peers,
            utxo_commitment: self.chain.ledger().utxo_commitment(),
        }
    }

    pub fn peer_score(&self, id: &str) -> Option<i32> {
        self.peers.get(id).map(|p| p.score)
    }

    pub fn is_banned(&self, id: &str) -> bool {
        self.banned.get(id).is_some_and(|t| Instant::now() < *t)
    }

    /// Add to a peer's misbehaviour score; ban and disconnect at [`BAN_SCORE`].
    fn misbehave(&mut self, peer: &str, points: i32, reason: &str, outs: &mut Vec<Out>) {
        let Some(p) = self.peers.get_mut(peer) else {
            return;
        };
        p.score += points;
        let score = p.score;
        self.log.log(
            Some(peer),
            None,
            "misbehavior",
            json!({"points": points, "score": score, "reason": reason}),
        );
        if score >= BAN_SCORE {
            self.banned
                .insert(peer.to_string(), Instant::now() + BAN_DURATION);
            self.log.log(
                Some(peer),
                None,
                "peer_banned",
                json!({"score": score, "secs": BAN_DURATION.as_secs()}),
            );
            outs.push(Out::To(
                peer.into(),
                Message::error("banned", format!("misbehavior score {score}")),
            ));
            outs.push(Out::Disconnect(peer.into()));
        }
    }

    fn rate_ok(&mut self, peer: &str) -> bool {
        let Some(p) = self.peers.get_mut(peer) else {
            return false;
        };
        let now = Instant::now();
        p.tokens = (p.tokens + now.duration_since(p.last_refill).as_secs_f64() * self.rate_per_sec)
            .min(self.rate_capacity);
        p.last_refill = now;
        if p.tokens >= 1.0 {
            p.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Decode and handle one frame from a handshaken peer.
    pub fn on_frame(&mut self, peer: &str, payload: &[u8]) -> Vec<Out> {
        let mut outs = Vec::new();
        if !self.rate_ok(peer) {
            self.log.log(Some(peer), None, "rate_limited", json!({}));
            self.misbehave(peer, 2, "rate limit exceeded", &mut outs);
            return outs;
        }
        match decode(payload) {
            Ok(msg) => self.on_message(peer, msg, &mut outs),
            Err(e) => {
                self.log.log(
                    Some(peer),
                    None,
                    "malformed_message",
                    json!({"error": e.to_string(), "bytes": payload.len()}),
                );
                outs.push(Out::To(
                    peer.into(),
                    Message::error("malformed", e.to_string()),
                ));
                self.misbehave(peer, 20, "malformed message", &mut outs);
            }
        }
        outs
    }

    fn on_message(&mut self, peer: &str, msg: Message, outs: &mut Vec<Out>) {
        match msg {
            Message::Ping { nonce } => outs.push(Out::To(peer.into(), Message::Pong { nonce })),
            Message::Pong { .. } => {
                if let Some(p) = self.peers.get_mut(peer) {
                    p.last_pong = Instant::now();
                }
            }
            Message::GetAddr => {
                let mut addrs: Vec<String> = self
                    .peers
                    .values()
                    .map(|p| p.listen_addr.clone())
                    .filter(|a| !a.is_empty())
                    .collect();
                addrs.push(self.listen_addr.clone());
                addrs.truncate(MAX_ADDRS);
                outs.push(Out::To(peer.into(), Message::Addr { addrs }));
            }
            Message::Addr { addrs } => {
                let mut new = 0;
                for a in addrs {
                    if a.parse::<SocketAddr>().is_ok()
                        && a != self.listen_addr
                        && self.known_addrs.insert(a)
                    {
                        new += 1;
                    }
                }
                self.log.log(
                    Some(peer),
                    None,
                    "addr_received",
                    json!({"new": new, "known": self.known_addrs.len()}),
                );
            }
            Message::Inv { items } => {
                let now = Instant::now();
                let mut want = Vec::new();
                for it in items {
                    if let Some(p) = self.peers.get_mut(peer) {
                        p.known.insert(it.id);
                    }
                    let recently_requested = self
                        .in_flight
                        .get(&it.id)
                        .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(5));
                    if !self.have(&it) && !recently_requested {
                        self.in_flight.insert(it.id, now);
                        want.push(it);
                    }
                }
                for it in &want {
                    self.log.log(
                        Some(peer),
                        Some(&it.id),
                        "getdata_sent",
                        json!({"kind": it.kind}),
                    );
                }
                if !want.is_empty() {
                    outs.push(Out::To(peer.into(), Message::GetData { items: want }));
                }
            }
            Message::GetData { items } => {
                for it in items {
                    let reply = match it.kind {
                        InvKind::Tx => self
                            .mempool
                            .get(&it.id)
                            .map(|t| Message::Tx { tx: t.clone() }),
                        InvKind::Block => self.chain.get(&it.id).map(|e| Message::Block {
                            block: e.block.clone(),
                        }),
                    };
                    outs.push(Out::To(
                        peer.into(),
                        reply.unwrap_or_else(|| Message::error("not_found", hex::encode(it.id))),
                    ));
                }
            }
            Message::Tx { tx } => self.process_tx(tx, Some(peer), outs),
            Message::Block { block } => self.process_block(block, Some(peer), outs),
            Message::Error { code, message } => {
                self.log.log(
                    Some(peer),
                    None,
                    "peer_error",
                    json!({"code": code, "message": message}),
                );
            }
            Message::Version { .. } | Message::Verack => {
                self.misbehave(peer, 10, "unexpected handshake message", outs);
            }
        }
    }

    pub fn process_tx(&mut self, tx: Transaction, from: Option<&str>, outs: &mut Vec<Out>) {
        let txid = tx.txid();
        self.in_flight.remove(&txid);
        if let Some(p) = from.and_then(|f| self.peers.get_mut(f)) {
            p.known.insert(txid);
        }
        match self.mempool.accept(tx, self.chain.ledger(), Instant::now()) {
            Ok(a) => {
                let replaced: Vec<String> = match &a {
                    Accepted::Replaced(v) => v.iter().map(short).collect(),
                    Accepted::New => vec![],
                };
                self.log.log(
                    from,
                    Some(&txid),
                    "tx_accepted",
                    json!({"mempool": self.mempool.len(), "replaced": replaced}),
                );
                outs.push(Out::Broadcast {
                    except: from.map(String::from),
                    msg: Message::Inv {
                        items: vec![Inv {
                            kind: InvKind::Tx,
                            id: txid,
                        }],
                    },
                });
            }
            Err(MempoolError::Duplicate) => {
                self.log.log(from, Some(&txid), "tx_duplicate", json!({}))
            }
            Err(e) => {
                self.log.log(
                    from,
                    Some(&txid),
                    "tx_rejected",
                    json!({"reason": e.to_string()}),
                );
                let punish = matches!(
                    e,
                    MempoolError::Invalid(
                        Reject::BadSignature { .. }
                            | Reject::WrongKey { .. }
                            | Reject::ValueCreation { .. }
                            | Reject::NoInputs
                    )
                );
                if let (true, Some(f)) = (punish, from) {
                    self.misbehave(f, 10, "invalid transaction", outs);
                }
            }
        }
    }

    pub fn process_block(&mut self, block: Block, from: Option<&str>, outs: &mut Vec<Out>) {
        let mut queue = vec![(block, from.map(String::from))];
        while let Some((block, from)) = queue.pop() {
            let hash = block.hash();
            self.in_flight.remove(&hash);
            if let Some(p) = from.as_deref().and_then(|f| self.peers.get_mut(f)) {
                p.known.insert(hash);
            }
            match self.chain.submit_block(block.clone()) {
                Ok(Outcome::AlreadyKnown) => {
                    self.log
                        .log(from.as_deref(), Some(&hash), "block_duplicate", json!({}))
                }
                Ok(outcome) => {
                    let label = match &outcome {
                        Outcome::Extended => "extended",
                        Outcome::SideBranch => "side_branch",
                        Outcome::Reorganized { .. } => "reorganized",
                        Outcome::AlreadyKnown => unreachable!(),
                    };
                    self.log.log(
                        from.as_deref(),
                        Some(&hash),
                        "block_accepted",
                        json!({"outcome": label, "height": self.chain.get(&hash).map(|e| e.height), "tip_height": self.chain.height(), "txs": block.txs.len()}),
                    );
                    let mut stale = Vec::new();
                    if let Outcome::Reorganized {
                        disconnected,
                        connected,
                    } = &outcome
                    {
                        self.log.log(
                            from.as_deref(),
                            Some(&hash),
                            "reorg",
                            json!({"disconnected": disconnected.iter().map(short).collect::<Vec<_>>(), "connected": connected.iter().map(short).collect::<Vec<_>>()}),
                        );
                        stale = self.chain.block_txs(disconnected);
                    }
                    if !matches!(outcome, Outcome::SideBranch) {
                        for (t, r) in self.mempool.reconcile(self.chain.ledger()) {
                            self.log.log(
                                None,
                                Some(&t),
                                "mempool_removed",
                                json!({"reason": r.to_string()}),
                            );
                        }
                    }
                    for tx in stale {
                        let id = tx.txid();
                        match self.mempool.accept(tx, self.chain.ledger(), Instant::now()) {
                            Ok(_) => {
                                self.log.log(None, Some(&id), "mempool_readd", json!({"reason": "transaction from disconnected block is still valid"}));
                                outs.push(Out::Broadcast {
                                    except: None,
                                    msg: Message::Inv {
                                        items: vec![Inv {
                                            kind: InvKind::Tx,
                                            id,
                                        }],
                                    },
                                });
                            }
                            Err(e) => self.log.log(
                                None,
                                Some(&id),
                                "mempool_readd_failed",
                                json!({"reason": e.to_string()}),
                            ),
                        }
                    }
                    outs.push(Out::Broadcast {
                        except: from.clone(),
                        msg: Message::Inv {
                            items: vec![Inv {
                                kind: InvKind::Block,
                                id: hash,
                            }],
                        },
                    });
                    // Any orphans that were waiting for this block can now be processed.
                    let ready: Vec<Hash32> = self
                        .orphans
                        .iter()
                        .filter(|(_, b)| b.header.prev_hash == hash)
                        .map(|(k, _)| *k)
                        .collect();
                    for k in ready {
                        let b = self.orphans.remove(&k).unwrap();
                        queue.push((b, None));
                    }
                }
                Err(BlockError::Orphan { parent }) => {
                    let mut p = [0u8; 32];
                    hex::decode_to_slice(&parent, &mut p).expect("chain reports hex");
                    if self.orphans.len() < 100 {
                        self.orphans.insert(hash, block);
                    }
                    self.log.log(
                        from.as_deref(),
                        Some(&hash),
                        "orphan_stored",
                        json!({"missing_parent": &parent[..8]}),
                    );
                    if let Some(f) = &from
                        && let std::collections::hash_map::Entry::Vacant(slot) =
                            self.in_flight.entry(p)
                    {
                        slot.insert(Instant::now());
                        {
                            outs.push(Out::To(
                                f.clone(),
                                Message::GetData {
                                    items: vec![Inv {
                                        kind: InvKind::Block,
                                        id: p,
                                    }],
                                },
                            ));
                        }
                    }
                }
                Err(e) => {
                    self.log.log(
                        from.as_deref(),
                        Some(&hash),
                        "block_rejected",
                        json!({"reason": e.to_string()}),
                    );
                    if let Some(f) = &from {
                        self.misbehave(f, 50, "invalid block", outs);
                    }
                }
            }
        }
    }

    /// Build, mine and connect a block from the mempool. Returns its hash.
    pub fn mine(&mut self, outs: &mut Vec<Out>) -> Hash32 {
        let (txs, fees) = self.mempool.select_for_block(self.chain.ledger(), 1000);
        let ts = chain::now_secs().max(self.chain.median_time_past(self.chain.tip()) + 1);
        let n = txs.len();
        let (block, r) = self.chain.mine_block(
            None,
            txs,
            fees,
            self.reward_to,
            self.chain.params.pow_limit,
            ts,
        );
        let hash = block.hash();
        self.log.log(None, Some(&hash), "mined", json!({"height": self.chain.height() + 1, "txs": n + 1, "fees": fees, "attempts": r.attempts}));
        self.process_block(block, None, outs);
        hash
    }

    fn route(&mut self, outs: Vec<Out>) {
        for o in outs {
            match o {
                Out::To(id, m) => {
                    if let Some(p) = self.peers.get(&id) {
                        let _ = p.tx.send(m);
                    }
                }
                Out::Broadcast { except, msg } => {
                    let ids: Vec<Hash32> = match &msg {
                        Message::Inv { items } => items.iter().map(|i| i.id).collect(),
                        _ => vec![],
                    };
                    for (pid, p) in self.peers.iter_mut() {
                        if Some(pid) == except.as_ref()
                            || ids.iter().all(|i| p.known.contains(i)) && !ids.is_empty()
                        {
                            continue;
                        }
                        p.known.extend(ids.iter().copied());
                        let _ = p.tx.send(msg.clone());
                        self.log.log(Some(pid), ids.first(), "inv_sent", json!({}));
                    }
                }
                Out::Disconnect(id) => {
                    if let Some(p) = self.peers.remove(&id) {
                        p.kill.notify_one();
                        self.log.log(
                            Some(&id),
                            None,
                            "peer_disconnected",
                            json!({"reason": "disconnect requested"}),
                        );
                    }
                }
            }
        }
    }
}

struct Inner {
    cfg: Config,
    state: Mutex<State>,
    log: Logger,
    next_conn: AtomicU64,
    shutdown: Notify,
}

/// Cheap-to-clone handle to a running node.
#[derive(Clone)]
pub struct Node(Arc<Inner>);

impl Node {
    /// Bind the listener and start background tasks.
    pub async fn start(cfg: Config, log: Logger) -> std::io::Result<Node> {
        let listener = TcpListener::bind(cfg.listen).await?;
        let listen_addr = listener.local_addr()?.to_string();
        let chain =
            ChainManager::new(cfg.params.clone(), cfg.genesis.clone()).expect("valid genesis");
        let state = State {
            node_id: cfg.node_id.clone(),
            chain,
            mempool: Mempool::new(cfg.mempool_ttl),
            peers: HashMap::new(),
            known_addrs: cfg.seeds.iter().cloned().collect(),
            addr_ids: HashMap::new(),
            last_dial: HashMap::new(),
            blocked: HashSet::new(),
            banned: HashMap::new(),
            in_flight: HashMap::new(),
            orphans: HashMap::new(),
            listen_addr: listen_addr.clone(),
            rate_capacity: cfg.rate_capacity,
            rate_per_sec: cfg.rate_per_sec,
            reward_to: cfg.reward_to,
            log: log.clone(),
        };
        let node = Node(Arc::new(Inner {
            cfg,
            state: Mutex::new(state),
            log,
            next_conn: AtomicU64::new(1),
            shutdown: Notify::new(),
        }));
        node.0
            .log
            .log(None, None, "started", json!({"listen": listen_addr}));

        let n = node.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    r = listener.accept() => match r {
                        Ok((stream, addr)) => {
                            let n2 = n.clone();
                            tokio::spawn(async move { n2.run_conn(stream, addr.to_string()).await });
                        }
                        Err(_) => continue,
                    },
                    _ = n.0.shutdown.notified() => break,
                }
            }
        });
        let n = node.clone();
        tokio::spawn(async move { n.maintenance().await });
        Ok(node)
    }

    pub fn id(&self) -> &str {
        &self.0.cfg.node_id
    }

    pub fn listen_addr(&self) -> String {
        self.0.state.lock().unwrap().listen_addr.clone()
    }

    pub fn status(&self) -> Status {
        self.0.state.lock().unwrap().status()
    }

    pub fn log(&self) -> &Logger {
        &self.0.log
    }

    /// Run a closure with exclusive access to the node's state.
    pub fn with_state<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.0.state.lock().unwrap())
    }

    pub fn peer_score(&self, id: &str) -> Option<i32> {
        self.0.state.lock().unwrap().peer_score(id)
    }

    pub fn is_banned(&self, id: &str) -> bool {
        self.0.state.lock().unwrap().is_banned(id)
    }

    pub fn submit_tx(&self, tx: Transaction) {
        let mut s = self.0.state.lock().unwrap();
        let mut outs = Vec::new();
        s.process_tx(tx, None, &mut outs);
        s.route(outs);
    }

    pub fn mine(&self) -> Hash32 {
        let mut s = self.0.state.lock().unwrap();
        let mut outs = Vec::new();
        let h = s.mine(&mut outs);
        s.route(outs);
        h
    }

    /// Simulated network partition: drop and refuse connections to these nodes.
    pub fn block_peers(&self, ids: &[String]) {
        let mut s = self.0.state.lock().unwrap();
        s.blocked = ids.iter().cloned().collect();
        let outs: Vec<Out> = ids
            .iter()
            .filter(|i| s.peers.contains_key(*i))
            .map(|i| Out::Disconnect(i.clone()))
            .collect();
        s.log.log(None, None, "partition", json!({"blocked": ids}));
        s.route(outs);
    }

    pub fn heal(&self) {
        let mut s = self.0.state.lock().unwrap();
        s.blocked.clear();
        s.last_dial.clear();
        s.log.log(None, None, "heal", json!({}));
    }

    pub fn shutdown(&self) {
        self.0.shutdown.notify_waiters();
        let mut s = self.0.state.lock().unwrap();
        let ids: Vec<String> = s.peers.keys().cloned().collect();
        s.route(ids.into_iter().map(Out::Disconnect).collect());
        self.0.log.flush();
    }

    fn version_msg(&self) -> Message {
        let s = self.0.state.lock().unwrap();
        Message::Version {
            protocol: PROTOCOL_VERSION,
            node_id: s.node_id.clone(),
            listen_addr: s.listen_addr.clone(),
            best_height: s.chain.height(),
            tip: s.chain.tip(),
        }
    }

    /// Periodic work: dial known addresses, expire mempool entries.
    async fn maintenance(&self) {
        let mut tick = tokio::time::interval(Duration::from_millis(300));
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = self.0.shutdown.notified() => return,
            }
            let dial: Vec<String> = {
                let mut s = self.0.state.lock().unwrap();
                for t in s.mempool.expire(Instant::now()) {
                    s.log.log(None, Some(&t), "mempool_expired", json!({}));
                }
                if s.peers.len() >= self.0.cfg.max_peers {
                    continue;
                }
                let connected: HashSet<String> =
                    s.peers.values().map(|p| p.listen_addr.clone()).collect();
                let now = Instant::now();
                let cands: Vec<String> = s
                    .known_addrs
                    .iter()
                    .filter(|a| **a != s.listen_addr && !connected.contains(*a))
                    .filter(|a| {
                        // Once both ids are known only the lower id dials, so two
                        // nodes never race to open duplicate connections.
                        s.addr_ids.get(*a).is_none_or(|id| {
                            !s.blocked.contains(id)
                                && !s.is_banned(id)
                                && !s.peers.contains_key(id)
                                && s.node_id < *id
                        })
                    })
                    .filter(|a| {
                        s.last_dial
                            .get(*a)
                            .is_none_or(|t| now.duration_since(*t) > Duration::from_secs(1))
                    })
                    .cloned()
                    .collect();
                for a in &cands {
                    s.last_dial.insert(a.clone(), now);
                }
                cands
            };
            for a in dial {
                let n = self.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&a)).await
                    {
                        n.run_conn(stream, a).await;
                    }
                });
            }
        }
    }

    /// One TCP connection, inbound or outbound, from handshake to close.
    async fn run_conn(&self, stream: TcpStream, remote: String) {
        let conn = self.0.next_conn.fetch_add(1, Ordering::Relaxed);
        let _ = stream.set_nodelay(true);
        let (mut rd, mut wr) = stream.into_split();
        let (raw_tx, mut rx) = mpsc::unbounded_channel::<(Instant, Message)>();
        let tx = Outbox(raw_tx);
        let latency = self.0.cfg.latency;
        let writer = tokio::spawn(async move {
            while let Some((queued, m)) = rx.recv().await {
                if !latency.is_zero() {
                    tokio::time::sleep_until((queued + latency).into()).await;
                }
                if send(&mut wr, &m).await.is_err() {
                    break;
                }
            }
        });
        let _ = tx.send(self.version_msg());

        // --- handshake ---
        let first = tokio::time::timeout(self.0.cfg.handshake_timeout, read_frame(&mut rd)).await;
        let (peer_id, listen_addr, peer_tip) = match first {
            Err(_) => {
                self.0.log.log(
                    None,
                    None,
                    "handshake_failed",
                    json!({"remote": remote, "reason": "timeout"}),
                );
                writer.abort();
                return;
            }
            Ok(Err(e)) => {
                self.0.log.log(
                    None,
                    None,
                    "handshake_failed",
                    json!({"remote": remote, "reason": e.to_string()}),
                );
                writer.abort();
                return;
            }
            Ok(Ok(bytes)) => match decode(&bytes) {
                Ok(Message::Version {
                    protocol,
                    node_id,
                    listen_addr,
                    tip,
                    ..
                }) if protocol == PROTOCOL_VERSION
                    && !node_id.is_empty()
                    && node_id.len() <= 64 =>
                {
                    (node_id, listen_addr, tip)
                }
                other => {
                    let reason = match other {
                        Ok(m) => format!("expected version, got {}", m.name()),
                        Err(e) => e.to_string(),
                    };
                    let _ = tx.send(Message::error("handshake", reason.clone()));
                    self.0.log.log(
                        None,
                        None,
                        "handshake_failed",
                        json!({"remote": remote, "reason": reason}),
                    );
                    drop(tx);
                    let _ = tokio::time::timeout(Duration::from_millis(200), writer).await;
                    return;
                }
            },
        };

        let kill = Arc::new(Notify::new());
        let refused: Option<&'static str> = {
            let mut s = self.0.state.lock().unwrap();
            let refuse = if peer_id == s.node_id {
                Some("self connection")
            } else if s.is_banned(&peer_id) {
                Some("banned")
            } else if s.blocked.contains(&peer_id) {
                Some("partitioned")
            } else if s.peers.contains_key(&peer_id) {
                Some("duplicate connection")
            } else if s.peers.len() >= self.0.cfg.max_peers + 2 {
                Some("too many peers")
            } else {
                None
            };
            if !listen_addr.is_empty() && listen_addr.parse::<SocketAddr>().is_ok() {
                s.addr_ids.insert(listen_addr.clone(), peer_id.clone());
                if listen_addr != s.listen_addr {
                    s.known_addrs.insert(listen_addr.clone());
                }
            }
            if let Some(reason) = refuse {
                s.log.log(
                    Some(&peer_id),
                    None,
                    "connection_refused",
                    json!({"reason": reason}),
                );
                Some(reason)
            } else {
                let now = Instant::now();
                let tokens = s.rate_capacity;
                s.peers.insert(
                    peer_id.clone(),
                    Peer {
                        conn,
                        tx: tx.clone(),
                        kill: kill.clone(),
                        listen_addr: listen_addr.clone(),
                        score: 0,
                        tokens,
                        last_refill: now,
                        last_pong: now,
                        known: HashSet::new(),
                    },
                );
                s.log.log(
                    Some(&peer_id),
                    None,
                    "handshake_complete",
                    json!({"remote": remote, "listen": listen_addr, "peers": s.peers.len()}),
                );
                let mut outs = vec![
                    Out::To(peer_id.clone(), Message::Verack),
                    Out::To(peer_id.clone(), Message::GetAddr),
                ];
                if !s.chain.contains(&peer_tip) {
                    s.in_flight.insert(peer_tip, now);
                    outs.push(Out::To(
                        peer_id.clone(),
                        Message::GetData {
                            items: vec![Inv {
                                kind: InvKind::Block,
                                id: peer_tip,
                            }],
                        },
                    ));
                }
                s.route(outs);
                None
            }
        };
        if let Some(reason) = refused {
            let _ = tx.send(Message::error("refused", reason));
            drop(tx);
            let _ = tokio::time::timeout(Duration::from_millis(200), writer).await;
            return;
        }

        // --- main loop: frames arrive via a reader task so select! never cancels a partial read ---
        let (ftx, mut frx) = mpsc::channel::<Result<Vec<u8>, FrameError>>(64);
        let reader = tokio::spawn(async move {
            loop {
                let r = read_frame(&mut rd).await;
                let stop = r.is_err();
                if ftx.send(r).await.is_err() || stop {
                    break;
                }
            }
        });
        let mut ping = tokio::time::interval(self.0.cfg.ping_interval);
        ping.tick().await;
        let mut nonce = 0u64;
        let reason = loop {
            tokio::select! {
                f = frx.recv() => match f {
                    Some(Ok(bytes)) => {
                        let mut s = self.0.state.lock().unwrap();
                        let outs = s.on_frame(&peer_id, &bytes);
                        s.route(outs);
                        if !s.peers.get(&peer_id).is_some_and(|p| p.conn == conn) {
                            break "disconnected by node".to_string();
                        }
                    }
                    Some(Err(FrameError::TooLarge(n))) => {
                        let mut s = self.0.state.lock().unwrap();
                        let mut outs = vec![Out::To(peer_id.clone(), Message::error("frame_too_large", format!("{n} bytes")))];
                        s.log.log(Some(&peer_id), None, "malformed_frame", json!({"declared_len": n, "max": MAX_MESSAGE_SIZE}));
                        s.misbehave(&peer_id, 50, "oversized frame", &mut outs);
                        s.route(outs);
                        break format!("oversized frame ({n} bytes); stream cannot be resynchronised");
                    }
                    Some(Err(e)) => break e.to_string(),
                    None => break "reader closed".into(),
                },
                _ = kill.notified() => break "disconnected by node".into(),
                _ = ping.tick() => {
                    let s = self.0.state.lock().unwrap();
                    let Some(p) = s.peers.get(&peer_id) else { break "peer removed".into() };
                    if p.last_pong.elapsed() > self.0.cfg.pong_timeout {
                        break "ping timeout".into();
                    }
                    nonce += 1;
                    let _ = p.tx.send(Message::Ping { nonce });
                }
            }
        };
        reader.abort();
        {
            let mut s = self.0.state.lock().unwrap();
            if s.peers.get(&peer_id).is_some_and(|p| p.conn == conn) {
                s.peers.remove(&peer_id);
            }
            s.log.log(
                Some(&peer_id),
                None,
                "peer_disconnected",
                json!({"reason": reason}),
            );
        }
        drop(tx);
        let _ = tokio::time::timeout(Duration::from_millis(200), writer).await;
    }
}
