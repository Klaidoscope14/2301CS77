use clap::{Args, Parser, Subcommand};
use hashlab::*;
use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "hashlab", version, about = "Byte-exact SHA-256 diagnostics")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Hash the UTF-8 bytes of a text argument (no trailing newline is added)
    Text { text: String },
    /// Hash raw bytes given as hexadecimal (optional 0x prefix)
    Hex { hex: String },
    /// Hash a file, streamed in 64 KiB chunks ("-" reads stdin)
    File { path: PathBuf },
    /// Flip one input bit and report the Hamming distance between digests
    Avalanche {
        #[command(flatten)]
        input: AvalancheInput,
        /// Bit index; bit 0 is the most significant bit of the first byte
        #[arg(long)]
        bit: usize,
    },
    /// Canonicalise a JSON object and hash its UTF-8 bytes ("-" reads stdin)
    CanonicalJson {
        path: PathBuf,
        /// Also print the canonical serialisation
        #[arg(long)]
        show: bool,
    },
    /// Show visually similar inputs that have different bytes and hashes
    Lookalikes,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct AvalancheInput {
    #[arg(long)]
    text: Option<String>,
    #[arg(long)]
    hex: Option<String>,
    #[arg(long)]
    file: Option<PathBuf>,
}

fn open(path: &PathBuf) -> io::Result<Box<dyn Read>> {
    if path.as_os_str() == "-" {
        Ok(Box::new(io::stdin().lock()))
    } else {
        Ok(Box::new(File::open(path)?))
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Text { text } => {
            let b = text.as_bytes();
            println!("{}", Report { bytes: b.len() as u64, digest: sha256(b) });
        }
        Cmd::Hex { hex } => {
            let b = parse_hex(&hex).map_err(|e| e.to_string())?;
            println!("{}", Report { bytes: b.len() as u64, digest: sha256(&b) });
        }
        Cmd::File { path } => {
            let r = open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let (digest, bytes) = sha256_reader(r).map_err(|e| e.to_string())?;
            println!("{}", Report { bytes, digest });
        }
        Cmd::Avalanche { input, bit } => {
            let data = if let Some(t) = input.text {
                t.into_bytes()
            } else if let Some(h) = input.hex {
                parse_hex(&h).map_err(|e| e.to_string())?
            } else {
                let p = input.file.unwrap();
                std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?
            };
            let a = avalanche(&data, bit)?;
            println!("input_bytes: {}", data.len());
            println!("flipped_bit: {bit} (byte {}, mask 0x{:02x})", bit / 8, 0x80u8 >> (bit % 8));
            println!("sha256_original: {}", to_hex(&a.original));
            println!("sha256_flipped:  {}", to_hex(&a.flipped));
            println!("changed_bits_in_digest: {}", a.changed_bits);
        }
        Cmd::CanonicalJson { path, show } => {
            let mut text = String::new();
            open(&path)
                .and_then(|mut r| r.read_to_string(&mut text))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let canon = canonical_json(&text)?;
            if show {
                println!("canonical: {canon}");
            }
            let b = canon.as_bytes();
            println!("{}", Report { bytes: b.len() as u64, digest: sha256(b) });
        }
        Cmd::Lookalikes => {
            for p in lookalike_pairs() {
                println!("== {}", p.title);
                for (label, bytes) in [(p.a_label, &p.a), (p.b_label, &p.b)] {
                    println!("  {label}");
                    println!("    bytes ({}): {}", bytes.len(), to_hex(bytes));
                    println!("    sha256:     {}", to_hex(&sha256(bytes)));
                }
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
