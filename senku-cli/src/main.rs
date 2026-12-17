use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use senku::{Config, Engine};
use serde_json::Value;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "senku-cli", version, about = "senku sync engine CLI (milestone M0)")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a sync node and listen for incoming sessions
    Serve {
        #[arg(long)]
        db: PathBuf,
        #[arg(long, default_value = "0.0.0.0:0")]
        addr: String,
        #[arg(long, default_value = "senku")]
        name: String,
        /// disable mDNS announcement/browsing (manual connect only)
        #[arg(long)]
        no_mdns: bool,
        /// depot mode (spec 11, M4): always-online peer with the HTTP bridge
        /// enabled on --bridge (default 0.0.0.0:8791)
        #[arg(long)]
        depot: bool,
        /// serve the HTTP bridge (TLS + Bearer) on this address
        #[arg(long)]
        bridge: Option<String>,
        /// also serve plain HTTP on this address for LAN clients that
        /// reject the self-signed cert (Android); same Bearer token
        #[arg(long)]
        bridge_http: Option<String>,
        /// keep reconnecting to a depot at this address (async catch-up)
        #[arg(long)]
        depot_addr: Option<String>,
    },
    /// Write a document locally (value is JSON; plain strings are accepted)
    Put {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        collection: String,
        #[arg(long)]
        doc: String,
        #[arg(long)]
        value: String,
    },
    /// Read a document as JSON (prints null if absent)
    Get {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        collection: String,
        #[arg(long)]
        doc: String,
    },
    /// Delete a document (tombstone, syncs like any other op)
    Delete {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        collection: String,
        #[arg(long)]
        doc: String,
    },
    /// One-shot bidirectional sync with a peer (ip:port)
    Sync {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        peer: String,
    },
    /// Engine status as JSON
    Status {
        #[arg(long)]
        db: PathBuf,
    },
    /// List recorded conflicts (LWW losers are never dropped silently)
    Conflicts {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        collection: Option<String>,
    },
    /// SQLite integrity check
    Check {
        #[arg(long)]
        db: PathBuf,
    },
    /// Print this device's pairing payload (and a scannable QR)
    Pair {
        #[arg(long)]
        db: PathBuf,
        /// print only the JSON payload, no QR art (for piping to add-peer)
        #[arg(long)]
        payload: bool,
    },
    /// Enroll a device from its pairing payload / QR string
    AddPeer {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        qr: String,
    },
    /// Revoke a device: deny it everywhere the revoke op reaches
    Revoke {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        device: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Folder mode: watch a directory of .md files and sync it with paired
    /// devices (collection "files", doc = relative path, body = CRDT text)
    Folder {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value = "0.0.0.0:0")]
        addr: String,
        #[arg(long, default_value = "senku-folder")]
        name: String,
        #[arg(long)]
        no_mdns: bool,
        /// keep reconnecting to a depot at this address (async catch-up)
        #[arg(long)]
        depot_addr: Option<String>,
        /// serve the HTTP bridge (TLS + Bearer) on this address
        #[arg(long)]
        bridge: Option<String>,
        /// also serve plain HTTP on this address (LAN clients, same token)
        #[arg(long)]
        bridge_http: Option<String>,
    },
    /// Trim the journal up to the watermark of all recently seen peers
    /// (spec 11, M4). Safe: anyone below the watermark catches up via snapshot.
    Compact { #[arg(long)] db: PathBuf },
    /// Print bridge connection material: token and TLS fingerprint
    BridgeInfo { #[arg(long)] db: PathBuf },
}

fn open_local(db: &PathBuf) -> Result<Engine> {
    Ok(Engine::open(db, Config::default()).context("open engine")?)
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Serve { db, addr, name, no_mdns, depot, bridge, bridge_http, depot_addr } => {
            let addr = addr
                .parse::<std::net::SocketAddr>()
                .context("invalid --addr, expected ip:port")?;
            let bridge_addr = match &bridge {
                Some(b) => Some(b.parse::<std::net::SocketAddr>().context("invalid --bridge")?),
                None if depot => Some("0.0.0.0:8791".parse().unwrap()),
                None => None,
            };
            let depot_target = depot_addr
                .as_deref()
                .map(|d| d.parse::<std::net::SocketAddr>().context("invalid --depot-addr"))
                .transpose()?;
            let bridge_http_addr = bridge_http
                .as_deref()
                .map(|b| b.parse::<std::net::SocketAddr>().context("invalid --bridge-http"))
                .transpose()?;
            let engine = Engine::open(
                &db,
                Config {
                    device_name: name,
                    listen: Some(addr),
                    discover: !no_mdns,
                    depot: depot_target,
                    bridge: bridge_addr,
                    bridge_http: bridge_http_addr,
                },
            )
            .context("open engine")?;
            let bound = engine.local_addr().context("listener missing")?;
            println!("listening on {bound}");
            println!("device {}", engine.device_id_hex());
            if let Some(b) = bridge_addr {
                let info = engine.bridge_info().context("bridge material")?;
                println!("bridge https://{b} (tls fp {})", info.tls_fingerprint);
                if let Some(h) = &engine.bridge_endpoint().context("bridge material")?.and_then(|e| e.http_addr) {
                    println!("bridge http://{h} (LAN only, no TLS)");
                }
                println!("bridge token {}", info.token);
            }
            if depot {
                println!("depot mode: always-online peer");
            }
            if let Some(d) = depot_target {
                println!("catching up via depot {d}");
            }
            if no_mdns {
                println!("mdns disabled; peers can connect manually to this address");
            } else {
                println!("mdns announcing _senku._tcp.local. (find paired peers automatically)");
            }
            tokio::signal::ctrl_c().await.context("wait for ctrl-c")?;
            Ok(())
        }
        Command::Put { db, collection, doc, value } => {
            let engine = open_local(&db)?;
            let parsed = serde_json::from_str::<Value>(&value)
                .unwrap_or_else(|_| Value::String(value.clone()));
            engine.put(&collection, &doc, parsed).context("put")?;
            Ok(())
        }
        Command::Get { db, collection, doc } => {
            let engine = open_local(&db)?;
            match engine.get(&collection, &doc).context("get")? {
                Some(v) => println!("{}", serde_json::to_string_pretty(&v)?),
                None => println!("null"),
            }
            Ok(())
        }
        Command::Delete { db, collection, doc } => {
            let engine = open_local(&db)?;
            engine.delete(&collection, &doc).context("delete")?;
            Ok(())
        }
        Command::Sync { db, peer } => {
            let engine = open_local(&db)?;
            let stats = engine
                .sync_once(&peer)
                .await
                .with_context(|| format!("sync with {peer} failed"))?;
            println!("{}", serde_json::to_string_pretty(&stats)?);
            Ok(())
        }
        Command::Status { db } => {
            let engine = open_local(&db)?;
            println!("{}", serde_json::to_string_pretty(&engine.status()?)?);
            Ok(())
        }
        Command::Conflicts { db, collection } => {
            let engine = open_local(&db)?;
            for c in engine.list_conflicts(collection.as_deref())? {
                println!(
                    "{}",
                    serde_json::json!({
                        "id": c.id,
                        "collection": c.collection,
                        "doc_id": c.doc_id,
                        "reason": c.reason,
                        "ts": c.ts,
                        "state": String::from_utf8_lossy(&c.state),
                    })
                );
            }
            Ok(())
        }
        Command::Check { db } => {
            let engine = open_local(&db)?;
            println!("{}", engine.integrity_check()?);
            Ok(())
        }
        Command::Pair { db, payload } => {
            let engine = open_local(&db)?;
            let qr = engine.pair_qr().context("build pairing payload")?;
            println!("{qr}");
            if !payload {
                let code = qrcode::QrCode::with_error_correction_level(
                    qr.as_bytes(),
                    qrcode::EcLevel::L,
                )
                .context("render QR")?;
                let art = code
                    .render::<char>()
                    .dark_color('#')
                    .light_color(' ')
                    .build();
                println!("{art}");
            }
            Ok(())
        }
        Command::AddPeer { db, qr } => {
            let engine = open_local(&db)?;
            engine.add_peer(&qr).context("add peer")?;
            println!("peer added");
            Ok(())
        }
        Command::Revoke { db, device, reason } => {
            let engine = open_local(&db)?;
            engine.revoke_peer(&device, &reason).context("revoke peer")?;
            println!("revocation recorded; it spreads to other devices via sync");
            Ok(())
        }
        Command::Folder { db, dir, addr, name, no_mdns, depot_addr, bridge, bridge_http } => {
            let addr = addr
                .parse::<std::net::SocketAddr>()
                .context("invalid --addr, expected ip:port")?;
            let depot_target = depot_addr
                .as_deref()
                .map(|d| d.parse::<std::net::SocketAddr>().context("invalid --depot-addr"))
                .transpose()?;
            let bridge_addr = bridge
                .as_deref()
                .map(|b| b.parse::<std::net::SocketAddr>().context("invalid --bridge"))
                .transpose()?;
            let bridge_http_addr = bridge_http
                .as_deref()
                .map(|b| b.parse::<std::net::SocketAddr>().context("invalid --bridge-http"))
                .transpose()?;
            let engine = std::sync::Arc::new(Engine::open(
                &db,
                Config {
                    device_name: name,
                    listen: Some(addr),
                    discover: !no_mdns,
                    depot: depot_target,
                    bridge: bridge_addr,
                    bridge_http: bridge_http_addr,
                },
            )
            .context("open engine")?);
            let bound = engine.local_addr().context("listener missing")?;
            println!("watching {} (*.md)", dir.display());
            println!("listening on {bound}");
            println!("device {}", engine.device_id_hex());
            let _folder = senku::FolderSync::start(engine, &dir).context("start folder sync")?;
            if let Some(d) = depot_target {
                println!("catching up via depot {d}");
            }
            if no_mdns {
                println!("mdns disabled; peers can connect manually to this address");
            } else {
                println!("mdns announcing _senku._tcp.local.");
            }
            tokio::signal::ctrl_c().await.context("wait for ctrl-c")?;
            std::process::exit(0);
        }
        Command::Compact { db } => {
            let engine = open_local(&db)?;
            let stats = engine.compact().context("compact")?;
            println!("{}", serde_json::to_string_pretty(&stats)?);
            Ok(())
        }
        Command::BridgeInfo { db } => {
            let engine = open_local(&db)?;
            let info = engine.bridge_info().context("bridge material")?;
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                "token": info.token,
                "tls_fingerprint": info.tls_fingerprint,
            }))?);
            Ok(())
        }
    }
}
