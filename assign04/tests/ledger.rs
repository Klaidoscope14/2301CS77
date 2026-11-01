use utxo::*;

struct World {
    ledger: Ledger,
    alice: WalletKey,
    bob: WalletKey,
    carol: WalletKey,
    funding: Transaction,
}

/// Alice controls outputs worth 40 and 70 (the assignment's scenario).
fn world() -> World {
    let alice = WalletKey::from_label("alice");
    let bob = WalletKey::from_label("bob");
    let carol = WalletKey::from_label("carol");
    let mut ledger = Ledger::new();
    let funding = genesis(vec![TxOut { value: 40, lock: alice.lock() }, TxOut { value: 70, lock: alice.lock() }], 0);
    ledger.apply_coinbase(&funding).unwrap();
    World { ledger, alice, bob, carol, funding }
}

fn op(tx: &Transaction, vout: u32) -> OutPoint {
    OutPoint { txid: tx.txid(), vout }
}

/// Build an unsigned tx spending `inputs`, then sign each input with `key`.
fn manual(w: &World, inputs: &[OutPoint], outputs: Vec<TxOut>, key: &WalletKey) -> Transaction {
    let mut tx = Transaction {
        version: 1,
        inputs: inputs.iter().map(|o| TxIn { prevout: *o, witness: EMPTY_WITNESS }).collect(),
        outputs,
        lock_time: 0,
    };
    for (i, o) in inputs.iter().enumerate() {
        let spent = w.ledger.get(o).copied().unwrap_or(TxOut { value: 0, lock: key.lock() });
        tx.sign_input(i, &spent, &key.key);
    }
    tx
}

fn assert_rejected_unchanged(w: &mut World, tx: &Transaction, check: impl Fn(&Reject) -> bool) {
    let before = w.ledger.clone();
    let err = w.ledger.apply(tx).unwrap_err();
    assert!(check(&err), "unexpected rejection: {err}");
    assert_eq!(w.ledger, before, "state changed after rejection");
}

// ---------------------------------------------------------------- happy paths

#[test]
fn t01_scenario_alice_pays_bob_85_fee_2() {
    let mut w = world();
    let tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    assert_eq!(tx.inputs.len(), 2);
    assert_eq!(tx.outputs[0], TxOut { value: 85, lock: w.bob.lock() });
    assert_eq!(tx.outputs[1], TxOut { value: 23, lock: w.alice.lock() });
    let (fee, _) = w.ledger.apply(&tx).unwrap();
    assert_eq!(fee, 2);
    assert_eq!(w.ledger.balance(&w.bob.pkh()), 85);
    assert_eq!(w.ledger.balance(&w.alice.pkh()), 23);
    assert_eq!(w.ledger.total_value(), 108);
}

#[test]
fn t02_same_signed_tx_twice_pays_once() {
    let mut w = world();
    let tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    w.ledger.apply(&tx).unwrap();
    assert_rejected_unchanged(&mut w, &tx, |e| matches!(e, Reject::DuplicateTransaction(_)));
    assert_eq!(w.ledger.balance(&w.bob.pkh()), 85);
}

#[test]
fn t03_largest_first_is_deterministic() {
    let w = world();
    let a = build_payment(&w.ledger, &w.alice, w.bob.lock(), 30, 1).unwrap();
    let b = build_payment(&w.ledger, &w.alice, w.bob.lock(), 30, 1).unwrap();
    assert_eq!(a, b);
    // largest-first: the 70 output alone covers 31
    assert_eq!(a.inputs.len(), 1);
    assert_eq!(a.inputs[0].prevout, op(&w.funding, 1));
    assert_eq!(a.outputs[1].value, 39);
}

#[test]
fn t04_exact_amount_has_no_change_output() {
    let mut w = world();
    let tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 68, 2).unwrap();
    assert_eq!(tx.outputs.len(), 1);
    assert_eq!(w.ledger.apply(&tx).unwrap().0, 2);
}

#[test]
fn t05_insufficient_funds_in_builder() {
    let w = world();
    assert_eq!(
        build_payment(&w.ledger, &w.alice, w.bob.lock(), 109, 2),
        Err(BuildError::InsufficientFunds { available: 110, needed: 111 })
    );
}

#[test]
fn t06_chain_of_payments() {
    let mut w = world();
    let t1 = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    w.ledger.apply(&t1).unwrap();
    let t2 = build_payment(&w.ledger, &w.bob, w.carol.lock(), 50, 1).unwrap();
    w.ledger.apply(&t2).unwrap();
    assert_eq!(w.ledger.balance(&w.carol.pkh()), 50);
    assert_eq!(w.ledger.balance(&w.bob.pkh()), 34);
    assert_eq!(w.ledger.total_value(), 107);
}

#[test]
fn t07_txid_excludes_witness() {
    let w = world();
    let mut tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    let id = tx.txid();
    tx.inputs[0].witness.signature[0] ^= 1;
    assert_eq!(tx.txid(), id);
    tx.outputs[0].value += 1;
    assert_ne!(tx.txid(), id);
}

// ---------------------------------------------------------------- rejections

#[test]
fn t08_reject_nonexistent_input() {
    let mut w = world();
    let ghost = OutPoint { txid: [9; 32], vout: 0 };
    let tx = manual(&w, &[ghost], vec![TxOut { value: 1, lock: w.bob.lock() }], &w.alice);
    assert_rejected_unchanged(&mut w, &tx, |e| matches!(e, Reject::MissingInput { index: 0, .. }));
}

#[test]
fn t09_reject_output_index_out_of_range() {
    let mut w = world();
    let tx = manual(&w, &[op(&w.funding, 2)], vec![TxOut { value: 1, lock: w.bob.lock() }], &w.alice);
    assert_rejected_unchanged(&mut w, &tx, |e| matches!(e, Reject::MissingInput { .. }));
}

#[test]
fn t10_reject_repeated_outpoint_in_one_tx() {
    let mut w = world();
    let o = op(&w.funding, 0);
    let tx = manual(&w, &[o, o], vec![TxOut { value: 79, lock: w.bob.lock() }], &w.alice);
    assert_rejected_unchanged(&mut w, &tx, |e| matches!(e, Reject::DuplicateInput { first: 0, second: 1, .. }));
}

#[test]
fn t11_reject_second_spend_of_consumed_output() {
    let mut w = world();
    let t1 = manual(&w, &[op(&w.funding, 0)], vec![TxOut { value: 39, lock: w.bob.lock() }], &w.alice);
    w.ledger.apply(&t1).unwrap();
    // different tx (pays carol) spending the same outpoint
    let t2 = manual(&w, &[op(&w.funding, 0)], vec![TxOut { value: 39, lock: w.carol.lock() }], &w.alice);
    assert_rejected_unchanged(&mut w, &t2, |e| matches!(e, Reject::AlreadySpent { index: 0, .. }));
}

#[test]
fn t12_reject_bad_signature() {
    let mut w = world();
    let mut tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    tx.inputs[1].witness.signature[10] ^= 0x40;
    assert_rejected_unchanged(&mut w, &tx, |e| matches!(e, Reject::BadSignature { index: 1 }));
}

#[test]
fn t13_reject_signature_from_wrong_key() {
    let mut w = world();
    // Mallory (bob) tries to spend Alice's output with his own key.
    let tx = manual(&w, &[op(&w.funding, 0)], vec![TxOut { value: 40, lock: w.bob.lock() }], &w.bob);
    assert_rejected_unchanged(&mut w, &tx, |e| matches!(e, Reject::WrongKey { index: 0 }));
}

#[test]
fn t14_reject_tampered_output_after_signing() {
    let mut w = world();
    let mut tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    tx.outputs[0].lock = w.carol.lock(); // redirect payment
    assert_rejected_unchanged(&mut w, &tx, |e| matches!(e, Reject::BadSignature { index: 0 }));
}

#[test]
fn t15_reject_excessive_creation_of_value() {
    let mut w = world();
    let tx = manual(&w, &[op(&w.funding, 0)], vec![TxOut { value: 41, lock: w.bob.lock() }], &w.alice);
    assert_rejected_unchanged(&mut w, &tx, |e| *e == Reject::ValueCreation { inputs: 40, outputs: 41 });
}

#[test]
fn t16_reject_incorrect_change_too_large() {
    let mut w = world();
    let ins = [op(&w.funding, 0), op(&w.funding, 1)];
    // 85 to bob + 24 change + fee 2 = 111 > 110
    let tx = manual(
        &w,
        &ins,
        vec![TxOut { value: 85, lock: w.bob.lock() }, TxOut { value: 26, lock: w.alice.lock() }],
        &w.alice,
    );
    assert_rejected_unchanged(&mut w, &tx, |e| matches!(e, Reject::ValueCreation { .. }));
}

#[test]
fn t17_reject_incorrect_change_missing() {
    let mut w = world();
    w.ledger.max_fee = 10;
    // forgot the change output: 25 units would silently become fee
    let ins = [op(&w.funding, 0), op(&w.funding, 1)];
    let tx = manual(&w, &ins, vec![TxOut { value: 85, lock: w.bob.lock() }], &w.alice);
    assert_rejected_unchanged(&mut w, &tx, |e| *e == Reject::FeeTooHigh { fee: 25, max_fee: 10 });
}

#[test]
fn t18_reject_zero_value_output() {
    let mut w = world();
    let tx = manual(
        &w,
        &[op(&w.funding, 0)],
        vec![TxOut { value: 39, lock: w.bob.lock() }, TxOut { value: 0, lock: w.bob.lock() }],
        &w.alice,
    );
    assert_rejected_unchanged(&mut w, &tx, |e| *e == Reject::ZeroValueOutput { index: 1 });
}

#[test]
fn t19_reject_overflowing_values() {
    let mut w = world();
    let tx = manual(
        &w,
        &[op(&w.funding, 0)],
        vec![TxOut { value: u64::MAX, lock: w.bob.lock() }, TxOut { value: 2, lock: w.bob.lock() }],
        &w.alice,
    );
    assert_rejected_unchanged(&mut w, &tx, |e| matches!(e, Reject::OutputAboveMaxMoney { index: 0, .. }));
    let tx = manual(
        &w,
        &[op(&w.funding, 0)],
        vec![TxOut { value: MAX_MONEY, lock: w.bob.lock() }, TxOut { value: MAX_MONEY, lock: w.bob.lock() }],
        &w.alice,
    );
    assert_rejected_unchanged(&mut w, &tx, |e| *e == Reject::OutputSumOverflow);
}

#[test]
fn t20_reject_negative_value_at_parse_time() {
    let w = world();
    let tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    let json = tx.to_json().replacen("\"value\": 85", "\"value\": -85", 1);
    assert!(json.contains("-85"));
    let err = Transaction::from_json(&json).unwrap_err();
    assert!(err.contains("malformed transaction JSON"), "{err}");
    // and a value > u64::MAX
    let json = tx.to_json().replacen("\"value\": 85", "\"value\": 18446744073709551616", 1);
    assert!(Transaction::from_json(&json).is_err());
}

#[test]
fn t21_reject_no_inputs_and_no_outputs() {
    let mut w = world();
    let free_money = genesis(vec![TxOut { value: 5, lock: w.bob.lock() }], 99);
    assert_rejected_unchanged(&mut w, &free_money, |e| *e == Reject::NoInputs);
    let tx = manual(&w, &[op(&w.funding, 0)], vec![], &w.alice);
    assert_rejected_unchanged(&mut w, &tx, |e| *e == Reject::NoOutputs);
}

#[test]
fn t22_failure_midway_leaves_state_unchanged() {
    let mut w = world();
    // input 0 is fine, input 1 has a bad signature: nothing may be consumed
    let mut tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    tx.inputs[1].witness.signature[0] ^= 1;
    let before = outpoints(&w.ledger);
    assert!(w.ledger.apply(&tx).is_err());
    assert_eq!(outpoints(&w.ledger), before);
    // and the honest version still works afterwards
    let good = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    w.ledger.apply(&good).unwrap();
}

// ---------------------------------------------------------------- undo & persistence

#[test]
fn t23_undo_restores_previous_state() {
    let mut w = world();
    let before = w.ledger.clone();
    let tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    let (_, undo) = w.ledger.apply(&tx).unwrap();
    w.ledger.undo(&undo);
    assert_eq!(w.ledger, before);
}

#[test]
fn t24_persist_and_reload_is_identical() {
    let mut w = world();
    let tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    w.ledger.apply(&tx).unwrap();
    let path = std::env::temp_dir().join(format!("utxo-snap-{}.json", std::process::id()));
    w.ledger.save(&path).unwrap();
    let back = Ledger::load(&path).unwrap();
    assert_eq!(back, w.ledger);
    assert_eq!(back.utxo_commitment(), w.ledger.utxo_commitment());
    // reloaded ledger still rejects the replay
    let mut back = back;
    assert!(matches!(back.apply(&tx), Err(Reject::DuplicateTransaction(_))));
    std::fs::remove_file(path).ok();
}

#[test]
fn t25_tampered_snapshot_is_detected() {
    let w = world();
    let mut s = w.ledger.to_snapshot();
    s.utxos[0].output.value += 1000;
    assert!(Ledger::from_snapshot(&s).unwrap_err().contains("commitment"));
}

#[test]
fn t26_json_roundtrip_preserves_txid() {
    let w = world();
    let tx = build_payment(&w.ledger, &w.alice, w.bob.lock(), 85, 2).unwrap();
    let back = Transaction::from_json(&tx.to_json()).unwrap();
    assert_eq!(back.txid(), tx.txid());
    assert_eq!(back, tx);
}
