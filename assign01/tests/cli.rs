use std::io::Write;
use std::process::Command;

fn hashlab(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hashlab")).args(args).output().unwrap();
    (
        out.status.success(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn field<'a>(out: &'a str, key: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}: ")))
        .unwrap_or_else(|| panic!("no {key} in {out}"))
}

#[test]
fn text_mode_reports_length_hex_and_base64() {
    let (ok, out, _) = hashlab(&["text", "abc"]);
    assert!(ok);
    assert_eq!(field(&out, "bytes"), "3");
    assert_eq!(
        field(&out, "sha256"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(field(&out, "sha256_base64"), "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
}

#[test]
fn text_counts_utf8_bytes_not_chars() {
    let (_, out, _) = hashlab(&["text", "café"]);
    assert_eq!(field(&out, "bytes"), "5");
}

#[test]
fn hex_mode_matches_text_mode() {
    let (_, a, _) = hashlab(&["text", "abc"]);
    let (_, b, _) = hashlab(&["hex", "616263"]);
    assert_eq!(a, b);
}

#[test]
fn malformed_hex_is_rejected() {
    for bad in ["abc", "zz", "00 11", "0x0g", "--"] {
        let (ok, _, err) = hashlab(&["hex", bad]);
        assert!(!ok, "{bad} accepted");
        assert!(err.contains("malformed hex") || err.contains("error"), "{err}");
    }
}

#[test]
fn trailing_newline_is_distinguished() {
    let (_, a, _) = hashlab(&["text", "Alice pays Bob 10"]);
    let (_, b, _) = hashlab(&["text", "Alice pays Bob 10\n"]);
    assert_eq!(field(&a, "bytes"), "17");
    assert_eq!(field(&b, "bytes"), "18");
    assert_ne!(field(&a, "sha256"), field(&b, "sha256"));
}

#[test]
fn file_mode_matches_system_shasum() {
    let dir = std::env::temp_dir().join(format!("hashlab-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sample.bin");
    let mut f = std::fs::File::create(&path).unwrap();
    for i in 0..300_000u32 {
        f.write_all(&i.to_le_bytes()).unwrap();
    }
    drop(f);
    let (ok, out, _) = hashlab(&["file", path.to_str().unwrap()]);
    assert!(ok);
    assert_eq!(field(&out, "bytes"), "1200000");
    // Independent check against the OS utility when available.
    if let Ok(o) = Command::new("shasum").args(["-a", "256"]).arg(&path).output() {
        let reference = String::from_utf8(o.stdout).unwrap();
        assert_eq!(field(&out, "sha256"), reference.split_whitespace().next().unwrap());
    }
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn missing_file_is_an_error() {
    let (ok, _, err) = hashlab(&["file", "/definitely/not/here"]);
    assert!(!ok);
    assert!(err.contains("/definitely/not/here"));
}

#[test]
fn avalanche_output() {
    let (ok, out, _) = hashlab(&["avalanche", "--text", "Alice pays Bob 10", "--bit", "7"]);
    assert!(ok);
    let n: u32 = field(&out, "changed_bits_in_digest").parse().unwrap();
    assert!(n > 0 && n <= 256);
    let (ok, _, _) = hashlab(&["avalanche", "--text", "A", "--bit", "8"]);
    assert!(!ok, "out-of-range bit must fail");
}

#[test]
fn canonical_json_is_order_and_whitespace_independent() {
    let dir = std::env::temp_dir().join(format!("hashlab-json-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("a.json");
    let b = dir.join("b.json");
    std::fs::write(&a, "{\n  \"to\": \"bob\",\n  \"from\": \"alice\",\n  \"amount\": 10\n}\n").unwrap();
    std::fs::write(&b, r#"{"amount":10,"from":"alice","to":"bob"}"#).unwrap();
    let (_, oa, _) = hashlab(&["canonical-json", "--show", a.to_str().unwrap()]);
    let (_, ob, _) = hashlab(&["canonical-json", "--show", b.to_str().unwrap()]);
    assert_eq!(oa, ob);
    assert_eq!(field(&oa, "canonical"), r#"{"amount":10,"from":"alice","to":"bob"}"#);
    std::fs::remove_dir_all(dir).ok();
}
