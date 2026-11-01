# Assignment 6 — A Peer-to-Peer Mempool and Block Relay Network

This assignment connects **five instances** of the Assignment 5 node over **localhost TCP**, using
`tokio`. Nodes discover each other, relay transactions and blocks by inventory, keep a
validated mempool, and stay responsive when given malformed, repeated or flooding input.
Each node wraps the [assign05](../assign05) `ChainManager`, which validates blocks and
reorganises using the [assign04](../assign04) UTXO ledger.

## Build, test, run

```bash
cargo test                      # mempool unit tests + framing/decoding + full 5-node experiment
cargo build --release
./target/release/p2p sim        # the experiment; writes examples/sim-output.txt + examples/sim-log.jsonl
./target/release/p2p sim --verbose   # also print every structured log line
```

Manual multi-terminal run:
```bash
./target/release/p2p node --id n0 --port 7000 --mine-every 10
./target/release/p2p node --id n1 --port 7001 --seed 127.0.0.1:7000
./target/release/p2p node --id n2 --port 7002 --seed 127.0.0.1:7000 --latency-ms 50
```

## Protocol (`src/protocol.rs`)

**Framing:** `u32 big-endian length ‖ JSON payload`. The length is checked *before*
any allocation. Zero-length frames and frames above **2 MiB** are rejected. An oversized frame closes the
connection, because the stream can no longer be resynchronised, and adds 50 to the peer's score.

**Versioned envelope:** `{"v": 1, "msg": {"type": …}}`. An unknown `v`, unknown message types,
unknown fields, more than 500 inventory items or more than 100 addresses all count as *malformed*.

| Message | Purpose |
|---|---|
| `version {protocol, node_id, listen_addr, best_height, tip}` / `verack` | handshake, which must finish within 5 s |
| `getaddr` / `addr {addrs}` | peer discovery |
| `inv {items:[{kind: tx\|block, id}]}` | announces objects by ID only |
| `getdata {items}` | requests only the missing objects |
| `tx {tx}` / `block {block}` | full objects |
| `ping {nonce}` / `pong {nonce}` | liveness: a ping every 5 s, and the peer is dropped after 15 s without a pong |
| `error {code, message}` | `malformed`, `not_found`, `refused`, `banned`, `frame_too_large`, `handshake` |

## Node behaviour (`src/node.rs`)

- **Discovery:** n1–n4 know only n0. Each handshake triggers `getaddr`, the addresses get
  dialled, and a full mesh forms. Once both ids are known, only the lower id dials, so two nodes
  don't race to open duplicate connections.
- **Inventory-first relay:** a new tx or block is announced with `inv` to every peer that isn't already
  known to have it. The receiver sends `getdata` only for objects it doesn't have and hasn't
  requested in the last 5 s. Duplicate arrivals are counted (`tx_duplicate`, `block_duplicate`) and ignored.
- **Block sync:** the handshake carries the peer's tip. An unknown tip is requested. A block whose
  parent is unknown is stored as an **orphan**, and its parent is requested from the same peer. This
  walks back to the fork point after a partition.
- **Mempool (`src/mempool.rs`):**
  - **validation:** the full Assignment 4 rules against the active UTXO set
  - **duplicate suppression**
  - **fee-rate ordering:** fee per 1000 bytes, which also drives block-template selection
  - **expiry:** a TTL (default 10 min)
  - **conflict handling:** a conflicting tx is rejected unless it pays a ≥ 10 % higher fee rate *and* a higher absolute fee, in which case it replaces the old one (replace-by-fee)
  - **after a new tip:** confirmed or invalidated txs are dropped
  - **after a reorg:** txs from disconnected blocks are **re-validated and re-added** when still valid
- **Protection:**
  - **per-peer token-bucket rate limiting:** a burst of 200 messages, refilled at 100/s
  - **timeouts:** 5 s for the handshake, 15 s for pongs
  - **peer scoring:** malformed message +20, unexpected handshake message +10, invalid block +50,
    invalid tx +10, oversized frame +50, rate-limited message +2. At **100** the peer is **banned for 5 min**
    and its reconnections are refused.
- **Simulated network conditions:** each node has its own outgoing latency. Every message is delayed
  from the moment it was queued, so a burst is not throttled. `block_peers()` and `heal()` partition and reconnect.

Protocol logic is one synchronous function (`State::on_frame`) that returns the messages to send.
The async layer only moves frames, so no lock is ever held across an `.await`.

## Structured logs

Each line in [`examples/sim-log.jsonl`](examples/sim-log.jsonl) is one JSON object:
```json
{"ts":1793502857497,"node":"n0","peer":"n3","object":"fef50c09…","event":"tx_accepted","detail":{"mempool":1,"replaced":[]}}
```
Events: `started, handshake_complete, handshake_failed, connection_refused, addr_received, getdata_sent,
inv_sent, tx_accepted, tx_duplicate, tx_rejected, block_accepted, block_duplicate, block_rejected,
orphan_stored, reorg, mempool_readd, mempool_removed, mempool_expired, mined, misbehavior,
rate_limited, malformed_message, malformed_frame, peer_banned, peer_disconnected, partition, heal`.

## The experiment (`src/sim.rs`, output in [`examples/sim-output.txt`](examples/sim-output.txt))

1. **Start and discovery:** 5 nodes with latencies of 10, 30, 50, 20 and 40 ms form a full mesh.
2. **Relay:** a tx submitted at n3 reaches all mempools through inv → getdata → tx. n0 mines it, and all nodes reach height 1.
3. **Hostile peers against n1:**
   - malformed JSON ×3, a second `version`, and a block with invalid PoW, which leads to a **ban** and a refused reconnect
   - 600 pings in one burst, which leads to **rate limiting** and then a ban
   - a declared 100 MiB frame, which gets `frame_too_large` and a disconnect
   - a silent client, which hits the **handshake timeout**

   After all of this, n1 still relays honest traffic.
4. **Partition {n0, n1} | {n2, n3, n4}:** side A mines A3 with *Alice→Carol*. Side B mines B3 with
   *Bob→Dave*, then B4. The two sides disagree, at height 3 versus height 4.
5. **Heal:** the nodes redial, exchange tips, chase orphans, and the A side **reorganises** onto B4,
   the most-work chain. *Alice→Carol*, now in a stale block, is **reconsidered**: it's still valid, so it goes back into every
   mempool, is relayed, and is mined again. All 5 nodes end with the same tip and an identical UTXO commitment.

Excerpt from a run:
```
4. Partition: {n0,n1} | {n2,n3,n4}
   n0  height 3  tip 000d2fd8  peers n1          utxo c33a6643
   n2  height 4  tip 0004d009  peers n3,n4       utxo 9a8d34f5
5. Heal the partition; …
   ✔ full mesh restored (103 ms)
   ✔ all honest nodes converged on B4, the most-work chain
   ✔ stale-block tx (Alice→Carol) reconsidered: back in every mempool
   ✔ final convergence: same tip and identical UTXO commitment everywhere
   Carol's balance on each node: [300, 300, 300, 300, 300]
```

The integration test `five_node_partition_converges` runs the whole experiment. It asserts that all nodes
converge, that there are exactly 2 bans, at least 2 reorgs and at least 1 stale tx re-added, that rate limiting and malformed
input were observed, and that every log line has the required fields.

## Video demo
YouTube (unlisted): _add link here_
