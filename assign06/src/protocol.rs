//! Wire protocol: versioned JSON messages in length-prefixed frames.
//!
//! Frame = `u32 big-endian payload length` ‖ `payload` (UTF-8 JSON).
//! A length of 0 or above [`MAX_MESSAGE_SIZE`] is rejected *before* any
//! payload is read, so a peer cannot make us allocate arbitrary memory.

use chain::Block;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use utxo::{Hash32, Transaction};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_MESSAGE_SIZE: usize = 2 * 1024 * 1024;
pub const MAX_INV_ITEMS: usize = 500;
pub const MAX_ADDRS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvKind {
    Tx,
    Block,
}

/// Inventory item: an object announced by its ID only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inv {
    pub kind: InvKind,
    #[serde(with = "utxo::hexbytes")]
    pub id: Hash32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    /// Handshake, step 1 (both sides send it).
    Version {
        protocol: u32,
        node_id: String,
        listen_addr: String,
        best_height: u64,
        #[serde(with = "utxo::hexbytes")]
        tip: Hash32,
    },
    /// Handshake, step 2.
    Verack,
    /// Peer discovery.
    GetAddr,
    Addr {
        addrs: Vec<String>,
    },
    /// Announce objects by ID; the receiver requests only what it lacks.
    Inv {
        items: Vec<Inv>,
    },
    GetData {
        items: Vec<Inv>,
    },
    Tx {
        tx: Transaction,
    },
    Block {
        block: Block,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    Error {
        code: String,
        message: String,
    },
}

impl Message {
    pub fn name(&self) -> &'static str {
        match self {
            Message::Version { .. } => "version",
            Message::Verack => "verack",
            Message::GetAddr => "getaddr",
            Message::Addr { .. } => "addr",
            Message::Inv { .. } => "inv",
            Message::GetData { .. } => "getdata",
            Message::Tx { .. } => "tx",
            Message::Block { .. } => "block",
            Message::Ping { .. } => "ping",
            Message::Pong { .. } => "pong",
            Message::Error { .. } => "error",
        }
    }

    pub fn error(code: &str, message: impl Into<String>) -> Message {
        Message::Error {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Every message on the wire is wrapped with the protocol version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub v: u32,
    pub msg: Message,
}

#[derive(Debug)]
pub enum FrameError {
    Eof,
    Io(std::io::Error),
    TooLarge(usize),
    Empty,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Eof => write!(f, "connection closed"),
            FrameError::Io(e) => write!(f, "io error: {e}"),
            FrameError::TooLarge(n) => {
                write!(f, "frame of {n} bytes exceeds maximum {MAX_MESSAGE_SIZE}")
            }
            FrameError::Empty => write!(f, "zero-length frame"),
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum DecodeError {
    Malformed(String),
    UnsupportedVersion(u32),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Malformed(e) => write!(f, "malformed message: {e}"),
            DecodeError::UnsupportedVersion(v) => write!(f, "unsupported protocol version {v}"),
        }
    }
}

pub fn encode(msg: &Message) -> Vec<u8> {
    serde_json::to_vec(&Envelope {
        v: PROTOCOL_VERSION,
        msg: msg.clone(),
    })
    .expect("serialisable")
}

pub fn decode(payload: &[u8]) -> Result<Message, DecodeError> {
    let env: Envelope =
        serde_json::from_slice(payload).map_err(|e| DecodeError::Malformed(e.to_string()))?;
    if env.v != PROTOCOL_VERSION {
        return Err(DecodeError::UnsupportedVersion(env.v));
    }
    let too_many = match &env.msg {
        Message::Inv { items } | Message::GetData { items } => items.len() > MAX_INV_ITEMS,
        Message::Addr { addrs } => addrs.len() > MAX_ADDRS,
        _ => false,
    };
    if too_many {
        return Err(DecodeError::Malformed("too many items".into()));
    }
    Ok(env.msg)
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>, FrameError> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(FrameError::Eof),
        Err(e) => return Err(FrameError::Io(e)),
    }
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 {
        return Err(FrameError::Empty);
    }
    if n > MAX_MESSAGE_SIZE {
        return Err(FrameError::TooLarge(n));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            FrameError::Eof
        } else {
            FrameError::Io(e)
        }
    })?;
    Ok(buf)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> std::io::Result<()> {
    assert!(
        !payload.is_empty() && payload.len() <= MAX_MESSAGE_SIZE,
        "oversized outgoing frame"
    );
    w.write_all(&(payload.len() as u32).to_be_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await
}

pub async fn send<W: AsyncWrite + Unpin>(w: &mut W, msg: &Message) -> std::io::Result<()> {
    write_frame(w, &encode(msg)).await
}
