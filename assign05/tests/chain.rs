use ::chain::*;
use utxo::*;

const T0: u64 = 1_700_000_000;

struct Net {
    cm: ChainManager,
    alice: WalletKey,
    bob: WalletKey,
    miner_a: WalletKey,
    miner_b: WalletKey,
    easy: Hash32,
    t: u64,
}

impl Net {
    fn new() -> Net {
        let mut params = Params::toy(8);
        params.max_future_secs = None;
        let alice = WalletKey::from_label("alice");
        let g = genesis_block(&params, alice.lock(), T0);
        let easy = params.pow_limit;
        Net {
            cm: ChainManager::new(params, g).unwrap(),
            alice,
            bob: WalletKey::from_label("bob"),
            miner_a: WalletKey::from_label("miner-a"),
            miner_b: WalletKey::from_label("miner-b"),
            easy,
            t: T0,
        }
    }

    fn ts(&mut self) -> u64 {
        self.t += 60;
        self.t
    }

    fn block(&mut self, parent: Option<Hash32>, txs: Vec<Transaction>, who: Lock, target: Hash32) -> Block {
        let fees = if parent.is_none() || parent == Some(self.cm.tip()) { self.cm.fees_at_tip(&txs).unwrap_or(0) } else { 0 };
        let ts = self.ts();
        self.cm.mine_block(parent, txs, fees, who, target, ts).0
    }

    fn pay(&self, from: &WalletKey, to: &WalletKey, amount: u64, fee: u64) -> Transaction {
        build_payment(self.cm.ledger(), from, to.lock(), amount, fee).unwrap()
    }
}

/// Mine a valid block, then tamper with it and re-mine so only the targeted rule fails.
fn remine(mut b: Block) -> Block {
    b.header.nonce = 0;
    mine(&mut b.header, u64::MAX).unwrap();
    b
}

#[test]
fn extend_chain_and_pay() {
    let mut n = Net::new();
    let tx = n.pay(&n.alice, &n.bob, 1000, 5);
    let b = n.block(None, vec![tx], n.miner_a.lock(), n.easy);
    assert_eq!(n.cm.submit_block(b.clone()).unwrap(), Outcome::Extended);
    assert_eq!(n.cm.height(), 1);
    assert_eq!(n.cm.ledger().balance(&n.bob.pkh()), 1000);
    assert_eq!(n.cm.ledger().balance(&n.miner_a.pkh()), 5005); // subsidy + fee
    assert_eq!(n.cm.submit_block(b).unwrap(), Outcome::AlreadyKnown);
}

#[test]
fn header_is_116_bytes_and_hash_meets_target() {
    let mut n = Net::new();
    let b = n.block(None, vec![], n.miner_a.lock(), n.easy);
    assert_eq!(b.header.to_bytes().len(), 116);
    assert!(b.header.meets_target());
    assert_eq!(::chain::work(&target_from_zero_bits(8)), 256u32.into());
}

fn assert_rejected_unchanged(n: &mut Net, b: Block, check: impl Fn(&BlockError) -> bool) {
    let tip = n.cm.tip();
    let utxo = n.cm.ledger().utxo_commitment();
    let e = n.cm.submit_block(b).unwrap_err();
    assert!(check(&e), "unexpected error: {e}");
    assert_eq!(n.cm.tip(), tip);
    assert_eq!(n.cm.ledger().utxo_commitment(), utxo);
}

#[test]
fn reject_invalid_pow() {
    let mut n = Net::new();
    let mut b = n.block(None, vec![], n.miner_a.lock(), n.easy);
    // find a nonce that does NOT meet the target
    while b.header.meets_target() {
        b.header.nonce += 1;
    }
    assert_rejected_unchanged(&mut n, b, |e| *e == BlockError::InvalidPow);
}

#[test]
fn reject_target_easier_than_limit() {
    let mut n = Net::new();
    let b = n.block(None, vec![], n.miner_a.lock(), target_from_zero_bits(4));
    assert_rejected_unchanged(&mut n, b, |e| *e == BlockError::TargetAboveLimit);
}

#[test]
fn reject_incorrect_merkle_root() {
    let mut n = Net::new();
    let tx = n.pay(&n.alice, &n.bob, 1000, 5);
    let mut b = n.block(None, vec![tx], n.miner_a.lock(), n.easy);
    b.txs.pop(); // drop the payment, keep header
    let b = remine(b);
    assert_rejected_unchanged(&mut n, b, |e| *e == BlockError::BadMerkleRoot);
}

#[test]
fn reject_excess_coinbase_value() {
    let mut n = Net::new();
    let tx = n.pay(&n.alice, &n.bob, 1000, 5);
    let mut b = n.block(None, vec![tx], n.miner_a.lock(), n.easy);
    b.txs[0].outputs[0].value += 1; // subsidy 5000 + fee 5 + 1
    b.header.merkle_root = Block::compute_merkle_root(&b.txs);
    let b = remine(b);
    assert_rejected_unchanged(&mut n, b, |e| *e == BlockError::ExcessCoinbase { claimed: 5006, allowed: 5005 });
}

#[test]
fn reject_block_with_invalid_transaction() {
    let mut n = Net::new();
    let good = n.pay(&n.alice, &n.bob, 1000, 5);
    let mut bad = good.clone();
    bad.outputs[0].value = 1001; // tampered after signing
    let b = n.block(None, vec![good, bad], n.miner_a.lock(), n.easy);
    assert_rejected_unchanged(&mut n, b, |e| matches!(e, BlockError::InvalidTransaction { index: 2, .. }));
    // nothing from the block leaked into the UTXO set
    assert_eq!(n.cm.ledger().balance(&n.bob.pkh()), 0);
}

#[test]
fn reject_double_spend_inside_block() {
    let mut n = Net::new();
    let a = n.pay(&n.alice, &n.bob, 1000, 5);
    let b2 = build_payment(n.cm.ledger(), &n.alice, n.miner_b.lock(), 999, 5).unwrap(); // same input
    let b = n.block(None, vec![a, b2], n.miner_a.lock(), n.easy);
    assert_rejected_unchanged(&mut n, b, |e| {
        matches!(e, BlockError::InvalidTransaction { reason: Reject::AlreadySpent { .. }, .. })
    });
}

#[test]
fn reject_coinbase_rules() {
    let mut n = Net::new();
    let mut b = n.block(None, vec![], n.miner_a.lock(), n.easy);
    b.txs[0].lock_time = 7;
    b.header.merkle_root = Block::compute_merkle_root(&b.txs);
    let b = remine(b);
    assert_rejected_unchanged(&mut n, b, |e| *e == BlockError::BadCoinbaseHeight { expected: 1, got: 7 });

    let mut b = n.block(None, vec![], n.miner_a.lock(), n.easy);
    b.txs.push(coinbase(1, 1, n.miner_a.lock()));
    b.header.merkle_root = Block::compute_merkle_root(&b.txs);
    let b = remine(b);
    assert_rejected_unchanged(&mut n, b, |e| *e == BlockError::ExtraCoinbase { index: 1 });

    let tx = n.pay(&n.alice, &n.bob, 1, 0);
    let mut b = n.block(None, vec![tx], n.miner_a.lock(), n.easy);
    b.txs.swap(0, 1);
    b.header.merkle_root = Block::compute_merkle_root(&b.txs);
    let b = remine(b);
    assert_rejected_unchanged(&mut n, b, |e| *e == BlockError::FirstTxNotCoinbase);
}

#[test]
fn reject_orphan_and_old_timestamp() {
    let mut n = Net::new();
    let mut b = n.block(None, vec![], n.miner_a.lock(), n.easy);
    b.header.prev_hash = [7; 32];
    let b = remine(b);
    assert_rejected_unchanged(&mut n, b, |e| matches!(e, BlockError::Orphan { .. }));

    let mut b = n.block(None, vec![], n.miner_a.lock(), n.easy);
    b.header.timestamp = T0; // equal to genesis = median
    let b = remine(b);
    assert_rejected_unchanged(&mut n, b, |e| matches!(e, BlockError::TimestampTooOld { .. }));
}

#[test]
fn longer_lower_work_branch_loses_to_shorter_higher_work() {
    let mut n = Net::new();
    let g = n.cm.tip();
    // Branch L: 3 blocks at 8 zero bits  -> 3 * 256  = 768 work
    let mut parent = g;
    let mut long = vec![];
    for _ in 0..3 {
        let b = n.block(Some(parent), vec![], n.miner_a.lock(), target_from_zero_bits(8));
        parent = b.hash();
        n.cm.submit_block(b.clone()).unwrap();
        long.push(b.hash());
    }
    assert_eq!(n.cm.tip(), long[2]);
    assert_eq!(n.cm.height(), 3);
    // Branch S: 2 blocks at 9 zero bits -> 2 * 512 = 1024 work (> 768)
    let s1 = n.block(Some(g), vec![], n.miner_b.lock(), target_from_zero_bits(9));
    assert_eq!(n.cm.submit_block(s1.clone()).unwrap(), Outcome::SideBranch); // 512 < 768
    let s2 = n.block(Some(s1.hash()), vec![], n.miner_b.lock(), target_from_zero_bits(9));
    let out = n.cm.submit_block(s2.clone()).unwrap();
    assert_eq!(out, Outcome::Reorganized { disconnected: vec![long[2], long[1], long[0]], connected: vec![s1.hash(), s2.hash()] });
    assert_eq!(n.cm.tip(), s2.hash());
    assert_eq!(n.cm.height(), 2, "fewer blocks but more work");
    assert_eq!(n.cm.ledger().balance(&n.miner_a.pkh()), 0);
    assert_eq!(n.cm.ledger().balance(&n.miner_b.pkh()), 10_000);
}

#[test]
fn equal_work_keeps_first_seen() {
    let mut n = Net::new();
    let g = n.cm.tip();
    let a = n.block(Some(g), vec![], n.miner_a.lock(), n.easy);
    let b = n.block(Some(g), vec![], n.miner_b.lock(), n.easy);
    assert_eq!(n.cm.submit_block(a.clone()).unwrap(), Outcome::Extended);
    assert_eq!(n.cm.submit_block(b).unwrap(), Outcome::SideBranch);
    assert_eq!(n.cm.tip(), a.hash());
}

/// Rebuild the UTXO set from scratch along a list of blocks.
fn replay(blocks: &[&Block], genesis: &Block) -> Hash32 {
    let mut l = Ledger::new();
    l.apply_coinbase(&genesis.txs[0]).unwrap();
    for b in blocks {
        for t in &b.txs[1..] {
            l.apply_with_policy(t, false).unwrap();
        }
        l.apply_coinbase(&b.txs[0]).unwrap();
    }
    l.utxo_commitment()
}

#[test]
fn reorg_produces_correct_utxo_set() {
    let mut n = Net::new();
    let g = n.cm.tip();
    let genesis = n.cm.get(&g).unwrap().block.clone();

    // Branch A: Alice pays Bob 1000 in A1, then A2 empty
    let pay_bob = n.pay(&n.alice, &n.bob, 1000, 5);
    let a1 = n.block(None, vec![pay_bob.clone()], n.miner_a.lock(), n.easy);
    n.cm.submit_block(a1.clone()).unwrap();
    let a2 = n.block(None, vec![], n.miner_a.lock(), n.easy);
    n.cm.submit_block(a2.clone()).unwrap();
    assert_eq!(n.cm.ledger().balance(&n.bob.pkh()), 1000);

    // Branch B (from genesis): Alice instead pays miner_b 3000 — conflicts with pay_bob.
    let mut l = Ledger::new();
    l.apply_coinbase(&genesis.txs[0]).unwrap();
    let pay_mb = build_payment(&l, &n.alice, n.miner_b.lock(), 3000, 7).unwrap();
    let ts = n.ts();
    let b1 = n.cm.mine_block(Some(g), vec![pay_mb], 7, n.miner_b.lock(), n.easy, ts).0;
    assert_eq!(n.cm.submit_block(b1.clone()).unwrap(), Outcome::SideBranch);
    let b2 = n.block(Some(b1.hash()), vec![], n.miner_b.lock(), n.easy);
    assert_eq!(n.cm.submit_block(b2.clone()).unwrap(), Outcome::SideBranch);
    let b3 = n.block(Some(b2.hash()), vec![], n.miner_b.lock(), n.easy);
    let out = n.cm.submit_block(b3.clone()).unwrap();
    assert!(matches!(out, Outcome::Reorganized { .. }));

    assert_eq!(n.cm.ledger().utxo_commitment(), replay(&[&b1, &b2, &b3], &genesis));
    assert_eq!(n.cm.ledger().balance(&n.bob.pkh()), 0, "stale payment undone");
    assert_eq!(n.cm.ledger().balance(&n.miner_b.pkh()), 3000 + 3 * 5000 + 7);
    assert_eq!(n.cm.ledger().balance(&n.alice.pkh()), 5000 - 3007);
    // the stale tx conflicts with the new chain and cannot be re-applied
    assert!(n.cm.ledger().check(&pay_bob).is_err());
    assert_eq!(n.cm.block_txs(&[a1.hash(), a2.hash()]), vec![pay_bob]);
}

#[test]
fn failed_reorg_leaves_active_chain_intact() {
    let mut n = Net::new();
    let g = n.cm.tip();
    let a1 = n.block(None, vec![], n.miner_a.lock(), n.easy);
    n.cm.submit_block(a1.clone()).unwrap();
    let utxo_before = n.cm.ledger().utxo_commitment();

    // Competing branch whose second block contains a tx spending a nonexistent output.
    let b1 = n.block(Some(g), vec![], n.miner_b.lock(), n.easy);
    n.cm.submit_block(b1.clone()).unwrap();
    let mut bogus = n.pay(&n.alice, &n.bob, 10, 0);
    bogus.inputs[0].prevout.txid = [0xab; 32];
    let b2 = n.block(Some(b1.hash()), vec![bogus], n.miner_b.lock(), n.easy);
    let e = n.cm.submit_block(b2.clone()).unwrap_err();
    assert!(matches!(e, BlockError::InvalidTransaction { .. }), "{e}");
    assert_eq!(n.cm.tip(), a1.hash());
    assert_eq!(n.cm.ledger().utxo_commitment(), utxo_before);
    // children of the invalid block are refused immediately
    let b3 = n.block(Some(b2.hash()), vec![], n.miner_b.lock(), n.easy);
    assert_eq!(n.cm.submit_block(b3).unwrap_err(), BlockError::InvalidAncestor);
    assert_eq!(n.cm.submit_block(b2).unwrap_err(), BlockError::KnownInvalid);
}

#[test]
fn deep_reorg_and_back() {
    let mut n = Net::new();
    let g = n.cm.tip();
    let mut pa = g;
    for _ in 0..4 {
        let b = n.block(Some(pa), vec![], n.miner_a.lock(), n.easy);
        pa = b.hash();
        n.cm.submit_block(b).unwrap();
    }
    let mut pb = g;
    for _ in 0..5 {
        let b = n.block(Some(pb), vec![], n.miner_b.lock(), n.easy);
        pb = b.hash();
        n.cm.submit_block(b).unwrap();
    }
    assert_eq!(n.cm.tip(), pb);
    for _ in 0..2 {
        let b = n.block(Some(pa), vec![], n.miner_a.lock(), n.easy);
        pa = b.hash();
        n.cm.submit_block(b).unwrap();
    }
    assert_eq!(n.cm.tip(), pa);
    assert_eq!(n.cm.height(), 6);
    assert_eq!(n.cm.ledger().balance(&n.miner_b.pkh()), 0);
    assert_eq!(n.cm.ledger().balance(&n.miner_a.pkh()), 6 * 5000);
}
