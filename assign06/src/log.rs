//! Structured JSON-lines logging: `{ts, node, peer, object, event, detail}`.

use serde_json::{Value, json};
use std::io::Write;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Logger {
    node: String,
    sink: Arc<Mutex<Box<dyn Write + Send>>>,
    echo: bool,
}

pub fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

impl Logger {
    /// Shared sink (e.g. one file for every node in a simulation).
    pub fn new(node: &str, sink: Arc<Mutex<Box<dyn Write + Send>>>, echo: bool) -> Self {
        Logger {
            node: node.to_string(),
            sink,
            echo,
        }
    }

    pub fn stdout(node: &str) -> Self {
        Self::new(
            node,
            Arc::new(Mutex::new(Box::new(std::io::stdout()))),
            false,
        )
    }

    pub fn file(path: &std::path::Path) -> std::io::Result<Arc<Mutex<Box<dyn Write + Send>>>> {
        let f = std::fs::File::create(path)?;
        Ok(Arc::new(Mutex::new(Box::new(std::io::BufWriter::new(f)))))
    }

    pub fn log(&self, peer: Option<&str>, object: Option<&[u8; 32]>, event: &str, detail: Value) {
        // Built by hand so the fields always appear in this order.
        let s = format!(
            "{{\"ts\":{},\"node\":{},\"peer\":{},\"object\":{},\"event\":{},\"detail\":{}}}",
            now_ms(),
            json!(self.node),
            json!(peer),
            json!(object.map(hex::encode)),
            json!(event),
            detail
        );
        if self.echo {
            println!("{s}");
        }
        if let Ok(mut w) = self.sink.lock() {
            let _ = writeln!(w, "{s}");
        }
    }

    pub fn flush(&self) {
        if let Ok(mut w) = self.sink.lock() {
            let _ = w.flush();
        }
    }
}
