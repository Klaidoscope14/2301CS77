//! hashlab: byte-exact SHA-256 diagnostics.
//!
//! SHA-256 itself comes from the `sha2` crate (RustCrypto). This crate only
//! deals with getting the *bytes* right: decoding inputs, streaming files,
//! canonicalising JSON and measuring the avalanche effect.

use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read};

/// Buffer size used when streaming files. Memory use stays O(BUF_SIZE)
/// regardless of file size.
pub const BUF_SIZE: usize = 64 * 1024;

pub type Digest32 = [u8; 32];

pub fn sha256(data: &[u8]) -> Digest32 {
    Sha256::digest(data).into()
}

/// Hash any reader incrementally. Returns (digest, total bytes read).
pub fn sha256_reader<R: Read>(mut reader: R) -> io::Result<(Digest32, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BUF_SIZE];
    let mut total: u64 = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().into(), total))
}

pub fn to_hex(d: &[u8]) -> String {
    hex::encode(d)
}

pub fn to_base64(d: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(d)
}

/// Report printed by the text/hex/file modes.
pub struct Report {
    pub bytes: u64,
    pub digest: Digest32,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "bytes: {}", self.bytes)?;
        writeln!(f, "sha256: {}", to_hex(&self.digest))?;
        write!(f, "sha256_base64: {}", to_base64(&self.digest))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum HexError {
    OddLength(usize),
    InvalidChar { index: usize, ch: char },
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HexError::OddLength(n) => write!(f, "malformed hex: odd number of digits ({n})"),
            HexError::InvalidChar { index, ch } => {
                write!(f, "malformed hex: invalid character {ch:?} at position {index}")
            }
        }
    }
}

impl std::error::Error for HexError {}

/// Strict hex decoder. Accepts an optional `0x`/`0X` prefix and upper or
/// lower case digits. Rejects whitespace, separators and odd lengths.
pub fn parse_hex(s: &str) -> Result<Vec<u8>, HexError> {
    let (body, offset) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(rest) => (rest, 2),
        None => (s, 0),
    };
    for (i, ch) in body.char_indices() {
        if !ch.is_ascii_hexdigit() {
            return Err(HexError::InvalidChar { index: i + offset, ch });
        }
    }
    if body.len() % 2 != 0 {
        return Err(HexError::OddLength(body.len()));
    }
    Ok(hex::decode(body).expect("validated above"))
}

/// Flip one bit. Bit 0 is the most significant bit of byte 0, bit 7 the
/// least significant bit of byte 0, bit 8 the MSB of byte 1, and so on.
pub fn flip_bit(data: &[u8], bit: usize) -> Result<Vec<u8>, String> {
    let nbits = data.len() * 8;
    if bit >= nbits {
        return Err(format!("bit {bit} out of range: input has {nbits} bits (0..{nbits})"));
    }
    let mut out = data.to_vec();
    out[bit / 8] ^= 0x80 >> (bit % 8);
    Ok(out)
}

pub fn hamming(a: &Digest32, b: &Digest32) -> u32 {
    a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones()).sum()
}

pub struct Avalanche {
    pub original: Digest32,
    pub flipped: Digest32,
    pub changed_bits: u32,
}

pub fn avalanche(data: &[u8], bit: usize) -> Result<Avalanche, String> {
    let flipped_input = flip_bit(data, bit)?;
    let original = sha256(data);
    let flipped = sha256(&flipped_input);
    Ok(Avalanche { original, flipped, changed_bits: hamming(&original, &flipped) })
}

// ---------------------------------------------------------------------------
// Canonical JSON
// ---------------------------------------------------------------------------

/// JSON value restricted to what can be serialised unambiguously.
#[derive(Debug, Clone, PartialEq)]
pub enum Canon {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<Canon>),
    Object(BTreeMap<String, Canon>),
}

/// Parse JSON text into a [`Canon`] value, rejecting duplicate keys and
/// non-integer numbers.
pub fn parse_canonical(text: &str) -> Result<Canon, String> {
    let mut de = serde_json::Deserializer::from_str(text);
    let v = <Canon as serde::Deserialize>::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(v)
}

/// Serialise according to the rules in README.md (sorted keys, no
/// whitespace, minimal escaping, integers only).
pub fn to_canonical_string(v: &Canon) -> String {
    let mut out = String::new();
    write_canon(v, &mut out);
    out
}

/// Top-level entry: input must be a JSON object.
pub fn canonical_json(text: &str) -> Result<String, String> {
    let v = parse_canonical(text)?;
    if !matches!(v, Canon::Object(_)) {
        return Err("canonical-json: top-level value must be a JSON object".into());
    }
    Ok(to_canonical_string(&v))
}

fn write_canon(v: &Canon, out: &mut String) {
    match v {
        Canon::Null => out.push_str("null"),
        Canon::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Canon::Int(i) => out.push_str(&i.to_string()),
        Canon::Str(s) => write_str(s, out),
        Canon::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canon(item, out);
            }
            out.push(']');
        }
        Canon::Object(map) => {
            // BTreeMap<String,_> iterates in byte-wise (= code point) order.
            out.push('{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write_canon(val, out);
            }
            out.push('}');
        }
    }
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl<'de> serde::Deserialize<'de> for Canon {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Canon;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON value with integer-only numbers")
            }
            fn visit_unit<E>(self) -> Result<Canon, E> {
                Ok(Canon::Null)
            }
            fn visit_bool<E>(self, b: bool) -> Result<Canon, E> {
                Ok(Canon::Bool(b))
            }
            fn visit_i64<E>(self, i: i64) -> Result<Canon, E> {
                Ok(Canon::Int(i as i128))
            }
            fn visit_u64<E>(self, u: u64) -> Result<Canon, E> {
                Ok(Canon::Int(u as i128))
            }
            fn visit_f64<E: serde::de::Error>(self, f: f64) -> Result<Canon, E> {
                Err(E::custom(format!(
                    "non-integer or out-of-range number {f} not allowed in canonical JSON"
                )))
            }
            fn visit_str<E>(self, s: &str) -> Result<Canon, E> {
                Ok(Canon::Str(s.to_owned()))
            }
            fn visit_string<E>(self, s: String) -> Result<Canon, E> {
                Ok(Canon::Str(s))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Canon, A::Error> {
                let mut v = Vec::new();
                while let Some(item) = a.next_element()? {
                    v.push(item);
                }
                Ok(Canon::Array(v))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Canon, A::Error> {
                let mut m = BTreeMap::new();
                while let Some((k, v)) = a.next_entry::<String, Canon>()? {
                    if m.contains_key(&k) {
                        return Err(serde::de::Error::custom(format!("duplicate key {k:?}")));
                    }
                    m.insert(k, v);
                }
                Ok(Canon::Object(m))
            }
        }
        d.deserialize_any(V)
    }
}

// ---------------------------------------------------------------------------
// "Looks the same, hashes differently" demonstrations
// ---------------------------------------------------------------------------

pub struct LookalikePair {
    pub title: &'static str,
    pub a_label: &'static str,
    pub a: Vec<u8>,
    pub b_label: &'static str,
    pub b: Vec<u8>,
}

pub fn lookalike_pairs() -> Vec<LookalikePair> {
    use unicode_normalization::UnicodeNormalization;
    let cafe = "caf\u{e9}"; // precomposed é (U+00E9)
    let cafe_nfd: String = cafe.nfd().collect(); // e + U+0301 combining acute
    vec![
        LookalikePair {
            title: "newline differences",
            a_label: "\"Alice pays Bob 10\"",
            a: b"Alice pays Bob 10".to_vec(),
            b_label: "\"Alice pays Bob 10\\n\" (LF, what `echo` adds)",
            b: b"Alice pays Bob 10\n".to_vec(),
        },
        LookalikePair {
            title: "LF versus CRLF line ending",
            a_label: "\"line1\\nline2\"",
            a: b"line1\nline2".to_vec(),
            b_label: "\"line1\\r\\nline2\"",
            b: b"line1\r\nline2".to_vec(),
        },
        LookalikePair {
            title: "Unicode normalization (NFC vs NFD)",
            a_label: "\"café\" NFC (U+00E9)",
            a: cafe.as_bytes().to_vec(),
            b_label: "\"café\" NFD (e + U+0301)",
            b: cafe_nfd.into_bytes(),
        },
        LookalikePair {
            title: "integer versus string",
            a_label: "{\"amount\":10}",
            a: br#"{"amount":10}"#.to_vec(),
            b_label: "{\"amount\":\"10\"}",
            b: br#"{"amount":"10"}"#.to_vec(),
        },
        LookalikePair {
            title: "key order (raw bytes; canonical-json removes this difference)",
            a_label: "{\"from\":\"alice\",\"to\":\"bob\"}",
            a: br#"{"from":"alice","to":"bob"}"#.to_vec(),
            b_label: "{\"to\":\"bob\",\"from\":\"alice\"}",
            b: br#"{"to":"bob","from":"alice"}"#.to_vec(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(to_base64(&sha256(b"abc")), "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
    }

    #[test]
    fn hex_parsing() {
        assert_eq!(parse_hex("00ff").unwrap(), vec![0, 255]);
        assert_eq!(parse_hex("0xABcd").unwrap(), vec![0xab, 0xcd]);
        assert_eq!(parse_hex("").unwrap(), Vec::<u8>::new());
        assert_eq!(parse_hex("abc"), Err(HexError::OddLength(3)));
        assert!(matches!(parse_hex("zz"), Err(HexError::InvalidChar { index: 0, .. })));
        assert!(matches!(parse_hex("00 ff"), Err(HexError::InvalidChar { index: 2, .. })));
        assert!(parse_hex("0x0x00").is_err());
    }

    #[test]
    fn streaming_matches_one_shot() {
        let data: Vec<u8> = (0..(3 * BUF_SIZE + 17)).map(|i| (i * 31) as u8).collect();
        let (d, n) = sha256_reader(&data[..]).unwrap();
        assert_eq!(n, data.len() as u64);
        assert_eq!(d, sha256(&data));
    }

    #[test]
    fn bit_flipping() {
        assert_eq!(flip_bit(&[0x00], 0).unwrap(), vec![0x80]);
        assert_eq!(flip_bit(&[0x00], 7).unwrap(), vec![0x01]);
        assert_eq!(flip_bit(&[0x00, 0x00], 8).unwrap(), vec![0x00, 0x80]);
        assert!(flip_bit(&[0x00], 8).is_err());
        assert!(flip_bit(&[], 0).is_err());
    }

    #[test]
    fn avalanche_is_roughly_half() {
        let mut total = 0;
        let msg = b"Alice pays Bob 10";
        for bit in 0..msg.len() * 8 {
            let a = avalanche(msg, bit).unwrap();
            assert!(a.changed_bits > 0);
            total += a.changed_bits;
        }
        let mean = total as f64 / (msg.len() * 8) as f64;
        assert!((110.0..146.0).contains(&mean), "mean {mean}");
    }

    #[test]
    fn canonical_json_rules() {
        let a = canonical_json("{ \"b\": 1,\n \"a\": [true, null, \"x\"] }").unwrap();
        let b = canonical_json("{\"a\":[true,null,\"x\"],\"b\":1}").unwrap();
        assert_eq!(a, b);
        assert_eq!(a, r#"{"a":[true,null,"x"],"b":1}"#);
        // nested objects sorted too
        assert_eq!(canonical_json(r#"{"z":{"y":1,"x":2}}"#).unwrap(), r#"{"z":{"x":2,"y":1}}"#);
        // escaping
        assert_eq!(
            canonical_json("{\"k\":\"q\\\"\\u0001\\u00e9\\n\"}").unwrap(),
            "{\"k\":\"q\\\"\\u0001\u{e9}\\n\"}"
        );
        // big integers kept exactly
        assert_eq!(
            canonical_json(r#"{"n":18446744073709551615,"m":-9223372036854775808}"#).unwrap(),
            r#"{"m":-9223372036854775808,"n":18446744073709551615}"#
        );
    }

    #[test]
    fn canonical_json_rejections() {
        assert!(canonical_json(r#"{"a":1,"a":2}"#).unwrap_err().contains("duplicate"));
        assert!(canonical_json(r#"{"a":1.5}"#).is_err());
        assert!(canonical_json(r#"{"a":1e3}"#).is_err());
        assert!(canonical_json(r#"[1,2]"#).is_err());
        assert!(canonical_json(r#"{"a":1} trailing"#).is_err());
        assert!(canonical_json(r#"{"a":1,}"#).is_err());
    }

    #[test]
    fn lookalikes_really_differ() {
        for p in lookalike_pairs() {
            assert_ne!(p.a, p.b, "{}", p.title);
            assert_ne!(sha256(&p.a), sha256(&p.b), "{}", p.title);
        }
    }
}
