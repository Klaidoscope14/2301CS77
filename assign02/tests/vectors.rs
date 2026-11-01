//! Checks the committed test vectors and the CLI end to end.

use merkle::*;
use std::process::Command;

#[test]
fn committed_vectors_hold() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors/vectors.json")).unwrap();
    let cases: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let leaves: Vec<String> = serde_json::from_value(c["leaves"].clone()).unwrap();
        let root = parse_hash(c["root"].as_str().unwrap()).unwrap();
        assert_eq!(merkle_root(&leaves), root);
        for (i, p) in c["proofs"].as_array().unwrap().iter().enumerate() {
            let proof = Proof::from_json(&p.to_string()).unwrap();
            verify(leaves[i].as_bytes(), &proof, &root).unwrap();
        }
    }
}

#[test]
fn empty_root_is_sha256_of_nothing() {
    assert_eq!(to_hex(&empty_root()), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

#[test]
fn cli_root_prove_verify_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_merkle");
    let dir = std::env::temp_dir().join(format!("merkle-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let leaves = dir.join("tx.txt");
    std::fs::write(&leaves, "tx0\ntx1\ntx2\ntx3\ntx4\n").unwrap();
    let proof = dir.join("p.json");

    let out = Command::new(bin).args(["root"]).arg(&leaves).output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let root = stdout.lines().find_map(|l| l.strip_prefix("root: ")).unwrap().to_string();

    let ok = Command::new(bin).args(["prove", "--index", "2", "--out"]).arg(&proof).arg(&leaves).status().unwrap();
    assert!(ok.success());

    let v = Command::new(bin).args(["verify", "--leaf", "tx2", "--root", &root, "--proof"]).arg(&proof).output().unwrap();
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));

    let bad = Command::new(bin).args(["verify", "--leaf", "tx3", "--root", &root, "--proof"]).arg(&proof).output().unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("INVALID"));
    std::fs::remove_dir_all(dir).ok();
}
