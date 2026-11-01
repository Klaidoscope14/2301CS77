use p2p::protocol::*;
use p2p::sim::{SimConfig, run};

#[tokio::test]
async fn frame_roundtrip_and_limits() {
    let (mut a, mut b) = tokio::io::duplex(1 << 16);
    send(&mut a, &Message::Ping { nonce: 42 }).await.unwrap();
    let bytes = read_frame(&mut b).await.unwrap();
    assert_eq!(decode(&bytes).unwrap(), Message::Ping { nonce: 42 });

    use tokio::io::AsyncWriteExt;
    a.write_all(&((MAX_MESSAGE_SIZE as u32) + 1).to_be_bytes())
        .await
        .unwrap();
    assert!(matches!(
        read_frame(&mut b).await,
        Err(FrameError::TooLarge(_))
    ));

    let (mut a, mut b) = tokio::io::duplex(64);
    a.write_all(&0u32.to_be_bytes()).await.unwrap();
    assert!(matches!(read_frame(&mut b).await, Err(FrameError::Empty)));

    let (mut a, mut b) = tokio::io::duplex(64);
    a.write_all(&10u32.to_be_bytes()).await.unwrap();
    a.write_all(b"abc").await.unwrap();
    drop(a); // truncated payload
    assert!(matches!(read_frame(&mut b).await, Err(FrameError::Eof)));
}

#[test]
fn decode_rejects_bad_messages() {
    assert!(matches!(
        decode(b"{\"v\":2,\"msg\":{\"type\":\"verack\"}}"),
        Err(DecodeError::UnsupportedVersion(2))
    ));
    assert!(matches!(
        decode(b"{\"v\":1,\"msg\":{\"type\":\"teleport\"}}"),
        Err(DecodeError::Malformed(_))
    ));
    assert!(matches!(
        decode(b"{\"v\":1,\"msg\":{\"type\":\"ping\",\"nonce\":1,\"x\":2}}"),
        Err(DecodeError::Malformed(_))
    ));
    assert!(matches!(
        decode(b"\xff\xfe"),
        Err(DecodeError::Malformed(_))
    ));
    let id = "00".repeat(32);
    let items: Vec<String> = (0..=MAX_INV_ITEMS)
        .map(|_| format!("{{\"kind\":\"tx\",\"id\":\"{id}\"}}"))
        .collect();
    let big = format!(
        "{{\"v\":1,\"msg\":{{\"type\":\"inv\",\"items\":[{}]}}}}",
        items.join(",")
    );
    assert!(matches!(
        decode(big.as_bytes()),
        Err(DecodeError::Malformed(_))
    ));
    let bad_id = "{\"v\":1,\"msg\":{\"type\":\"inv\",\"items\":[{\"kind\":\"tx\",\"id\":\"zz\"}]}}";
    assert!(matches!(
        decode(bad_id.as_bytes()),
        Err(DecodeError::Malformed(_))
    ));
    // round trip of every simple message type
    for m in [
        Message::Verack,
        Message::GetAddr,
        Message::Pong { nonce: 7 },
        Message::error("x", "y"),
        Message::Addr {
            addrs: vec!["127.0.0.1:1".into()],
        },
    ] {
        assert_eq!(decode(&encode(&m)).unwrap(), m);
    }
}

/// The full experiment: discovery, relay, hostile peers, partition and convergence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_node_partition_converges() {
    let log = std::env::temp_dir().join(format!("p2p-test-{}.jsonl", std::process::id()));
    let r = run(SimConfig {
        zero_bits: 10,
        log_path: Some(log.clone()),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(r.converged, "{}", r.narrative);
    assert!(!r.narrative.contains("TIMEOUT"), "{}", r.narrative);
    let tip = r.final_status[0].tip;
    assert!(r.final_status.iter().all(|s| s.tip == tip && s.height == 5));
    let c = |e: &str| r.event_counts.get(e).copied().unwrap_or(0);
    assert_eq!(c("peer_banned"), 2, "mallory and flooder");
    assert!(c("reorg") >= 2, "both side-A nodes reorganise");
    assert!(c("mempool_readd") >= 1, "stale tx reconsidered");
    assert!(c("rate_limited") > 0 && c("malformed_message") >= 3 && c("malformed_frame") == 1);

    // every log line is structured JSON with the required fields
    let text = std::fs::read_to_string(&log).unwrap();
    for line in text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        for k in ["ts", "node", "peer", "object", "event"] {
            assert!(v.get(k).is_some(), "missing {k} in {line}");
        }
    }
    std::fs::remove_file(log).ok();
}
