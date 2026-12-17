use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::db::{self, Db};
use crate::error::{Error, Result};
use crate::identity::{self, Identity};
use crate::merge::{self, Envelope};
use crate::oplog::{self, Op, OpKind};
pub use crate::oplog::PeerInfo;
use crate::proto::WireOp;
use crate::sync;

#[derive(Debug, Clone)]
pub struct Config {
    pub device_name: String,
    pub listen: Option<SocketAddr>,
    /// Announce `_senku._tcp.local.` and auto-connect to discovered paired
    /// peers (M2). Requires `listen`.
    pub discover: bool,
    /// Keep reconnecting to a depot at this address (spec 11, M4): an
    /// always-online peer for asynchronous catch-up.
    pub depot: Option<SocketAddr>,
    /// Serve the HTTP bridge (TLS, Bearer) on this address (spec 9.2, M4).
    pub bridge: Option<SocketAddr>,
    /// Plain-HTTP bridge listener for LAN clients that cannot accept the
    /// self-signed TLS certificate (Android). Same routes and Bearer auth;
    /// ops stay end-to-end signed, only transport encryption is dropped.
    pub bridge_http: Option<SocketAddr>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            device_name: "senku".into(),
            listen: None,
            discover: false,
            depot: None,
            bridge: None,
            bridge_http: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Local,
    Network,
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub collection: String,
    pub doc_id: String,
    pub origin: Origin,
}

pub type ChangeCallback = Arc<dyn Fn(&Change) + Send + Sync + 'static>;

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize)]
pub struct SyncStats {
    pub sent: u64,
    pub received: u64,
    pub applied: u64,
    /// ops dropped because of failed signature / unknown or revoked author
    pub rejected: u64,
}

/// A service seen via mDNS browsing (spec 11, M2: status shows found peers).
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredPeer {
    pub instance: String,
    pub device_id: Option<String>,
    pub name: Option<String>,
    pub addr: String,
    pub seen: u64,
}

/// A running HTTPS bridge endpoint (spec 9.2): what a bridge client needs
/// to connect — Obsidian mobile in stage A/B (spec 10.4).
#[derive(Debug, Clone, Serialize)]
pub struct BridgeEndpoint {
    pub addr: String,
    /// plain-HTTP listener (LAN-only mode for phones that reject the
    /// self-signed cert), when configured
    pub http_addr: Option<String>,
    pub token: String,
    pub tls_fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub device_id: String,
    pub device_name: String,
    pub listen: Option<SocketAddr>,
    pub peers: Vec<PeerInfo>,
    /// devices discovered through mDNS
    pub discovered: Vec<DiscoveredPeer>,
    /// device_ids with an open live-push connection
    pub live: Vec<String>,
    /// journal truncation marks per author (spec 7.2)
    pub compacted: BTreeMap<String, u64>,
    pub pending_ops: u64,
    pub last_sync: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
pub struct CompactionStats {
    pub pruned: u64,
    pub authors: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConflictInfo {
    pub id: i64,
    pub collection: String,
    pub doc_id: String,
    pub state: Vec<u8>,
    pub reason: Option<String>,
    pub ts: Option<u64>,
}

struct Subscription {
    #[allow(dead_code)] // kept for the future unsubscribe(id) call
    id: u64,
    collection: String,
    cb: ChangeCallback,
}

#[derive(Default)]
struct SyncMark {
    synced_seq: Option<u64>,
    last_sync: Option<u64>,
}

pub(crate) struct Inner {
    pub(crate) db: Db,
    pub(crate) device_id: Vec<u8>,
    pub(crate) device_name: String,
    pub(crate) keys: Identity,
    subs: Mutex<Vec<Subscription>>,
    sync_mark: Mutex<SyncMark>,
    /// fan-out of freshly created local ops to live links
    pub(crate) outbound: broadcast::Sender<Arc<WireOp>>,
    /// open live-push connections: peer device hex -> task
    links: Mutex<BTreeMap<String, tokio::task::JoinHandle<()>>>,
    /// services seen via mDNS, keyed by instance name
    pub(crate) discovered: Mutex<BTreeMap<String, DiscoveredPeer>>,
    /// runtime handle captured at open, used to spawn the post-pairing
    /// auto-connect from non-async call sites (bridge handlers, FFI)
    rt: Option<tokio::runtime::Handle>,
    shutdown: AtomicBool,
}

pub struct Engine {
    pub(crate) inner: Arc<Inner>,
    listener_task: Option<tokio::task::JoinHandle<()>>,
    discovery_task: Option<tokio::task::JoinHandle<()>>,
    depot_task: Option<tokio::task::JoinHandle<()>>,
    local_addr: Option<SocketAddr>,
    bridge_addr: Option<SocketAddr>,
    bridge_http_addr: Option<SocketAddr>,
}

/// Opening with `config.listen` set requires an active tokio runtime: the
/// accept loop is spawned as a background task (spec 9.1).
impl Engine {
    pub fn open(path: impl AsRef<Path>, config: Config) -> Result<Engine> {
        let db = Db::open(path.as_ref())?;
        let (device_id, device_name, keys) = bootstrap_identity(&db, &config.device_name)?;
        bootstrap_counters(&db, &device_id)?;

        let (outbound, _) = broadcast::channel(1024);
        let rt = tokio::runtime::Handle::try_current().ok();
        let inner = Arc::new(Inner {
            db,
            device_id,
            device_name,
            keys,
            subs: Mutex::new(Vec::new()),
            sync_mark: Mutex::new(SyncMark::default()),
            outbound,
            links: Mutex::new(BTreeMap::new()),
            discovered: Mutex::new(BTreeMap::new()),
            rt,
            shutdown: AtomicBool::new(false),
        });

        let (listener_task, local_addr) = match config.listen {
            None => (None, None),
            Some(addr) => {
                let std_listener = std::net::TcpListener::bind(addr)?;
                let actual = std_listener.local_addr()?;
                std_listener.set_nonblocking(true)?;
                let listener = TcpListener::from_std(std_listener)?;
                let task = tokio::spawn(sync::accept_loop(inner.clone(), listener));
                let _pump = tokio::spawn(sync::external_op_pump(inner.clone()));
                (Some(task), Some(actual))
            }
        };
        let discovery_task = match (config.discover, local_addr) {
            (true, Some(addr)) => Some(crate::discovery::spawn(inner.clone(), addr.port())?),
            _ => None,
        };
        let depot_task = config.depot.map(|addr| {
            let inner = inner.clone();
            tokio::spawn(async move { depot_loop(inner, addr).await })
        });
        let bridge_addr = match config.bridge {
            Some(addr) => Some(crate::bridge::spawn(inner.clone(), addr)?),
            None => None,
        };
        let bridge_http_addr = match config.bridge_http {
            Some(addr) => Some(crate::bridge::spawn_plain(inner.clone(), addr)?),
            None => None,
        };
        Ok(Engine {
            inner,
            listener_task,
            discovery_task,
            depot_task,
            local_addr,
            bridge_addr,
            bridge_http_addr,
        })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    pub fn device_id_hex(&self) -> String {
        hex::encode(&self.inner.device_id)
    }

    pub fn put(&self, collection: &str, doc_id: &str, value: serde_json::Value) -> Result<()> {
        let payload = serde_json::to_vec(&serde_json::json!({ "value": value }))?;
        self.inner.local_op(collection, doc_id, OpKind::LwwPut, payload)
    }

    /// Replace the text of a CRDT document (spec 6.3, M3). Only the delta
    /// between the current and the new content travels as a `crdt_update`.
    /// A no-op when the text is already equal.
    pub fn put_text(&self, collection: &str, doc_id: &str, text: &str) -> Result<()> {
        let update = self.inner.db.with(|c| {
            let doc = load_crdt_doc(c, collection, doc_id)?;
            Ok(doc.set_text(text)?)
        })?;
        if update.is_empty() {
            return Ok(());
        }
        self.inner.local_op(collection, doc_id, OpKind::CrdtUpdate, update)
    }

    /// Ids of all live documents in a collection, sorted.
    pub fn list_docs(&self, collection: &str) -> Result<Vec<String>> {
        self.inner.db.with(|c| {
            let mut stmt = c.prepare(
                "SELECT doc_id FROM docs WHERE collection = ?1 AND deleted = 0 ORDER BY doc_id",
            )?;
            let rows = stmt.query_map([collection], |r| r.get::<_, String>(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
        })
    }

    /// Current text of a CRDT document; None when absent or deleted.
    pub fn get_text(&self, collection: &str, doc_id: &str) -> Result<Option<String>> {
        self.inner.db.with(|c| {
            let row = current_doc_state(c, collection, doc_id)?;
            match row {
                Some((state, false)) if crate::crdt::is_crdt_state(&state) => {
                    Ok(Some(crate::crdt::CrdtDoc::from_state(&state)?.text()))
                }
                _ => Ok(None),
            }
        })
    }

    /// Set a string field of a CRDT document (title/frontmatter-style, spec
    /// 10.2); travels as part of the same CRDT update stream.
    pub fn put_field(&self, collection: &str, doc_id: &str, key: &str, value: &str) -> Result<()> {
        let update = self.inner.db.with(|c| {
            let doc = load_crdt_doc(c, collection, doc_id)?;
            Ok(doc.set_field(key, value)?)
        })?;
        self.inner.local_op(collection, doc_id, OpKind::CrdtUpdate, update)
    }

    pub fn get_field(&self, collection: &str, doc_id: &str, key: &str) -> Result<Option<String>> {
        self.inner.db.with(|c| {
            let row = current_doc_state(c, collection, doc_id)?;
            match row {
                Some((state, false)) if crate::crdt::is_crdt_state(&state) => {
                    Ok(crate::crdt::CrdtDoc::from_state(&state)?.field(key))
                }
                _ => Ok(None),
            }
        })
    }

    pub fn delete(&self, collection: &str, doc_id: &str) -> Result<()> {
        self.inner.local_op(collection, doc_id, OpKind::DocDelete, b"{}".to_vec())
    }

    pub fn get(&self, collection: &str, doc_id: &str) -> Result<Option<serde_json::Value>> {
        self.inner.db.with(|c| {
            let row: Option<(Vec<u8>, i64)> = c
                .query_row(
                    "SELECT state, deleted FROM docs WHERE collection = ?1 AND doc_id = ?2",
                    params![collection, doc_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match row {
                None => Ok(None),
                Some((_state, deleted)) if deleted != 0 => Ok(None),
                Some((state, _)) => {
                    let env: Envelope = serde_json::from_slice(&state)?;
                    Ok(Some(env.value))
                }
            }
        })
    }

    /// Register a callback for changes to `collection`, both local and
    /// arriving over the network (spec 9.1 `subscribe`). Callbacks run on the
    /// thread that applies the change and must not call back into the engine.
    pub fn subscribe(&self, collection: &str, cb: ChangeCallback) -> u64 {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        self.inner
            .subs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(Subscription { id, collection: collection.to_string(), cb });
        id
    }

    pub fn status(&self) -> Result<Status> {
        let mut st = self.inner.status_base()?;
        st.listen = self.local_addr;
        Ok(st)
    }

    /// Bridge material for pairing strings: Bearer token + TLS fingerprint.
    pub fn bridge_info(&self) -> Result<crate::bridge::BridgeInfo> {
        crate::bridge::bridge_material(&self.inner)
    }

    /// Local address the HTTP bridge is serving on (if configured).
    pub fn bridge_addr(&self) -> Option<SocketAddr> {
        self.bridge_addr
    }

    /// Connection info for bridge clients (spec 9.2, 10.4): listen address,
    /// bearer token and the TLS certificate fingerprint. `None` when no
    /// bridge is running.
    pub fn bridge_endpoint(&self) -> Result<Option<BridgeEndpoint>> {
        let Some(addr) = self.bridge_addr else { return Ok(None) };
        let info = crate::bridge::bridge_material(&self.inner)?;
        Ok(Some(BridgeEndpoint {
            addr: addr.to_string(),
            http_addr: self.bridge_http_addr.map(|a| a.to_string()),
            token: info.token,
            tls_fingerprint: info.tls_fingerprint,
        }))
    }

    /// All ops of this device in wire JSON form — the building block for
    /// bridge clients (POST /push bodies, spec 9.2).
    pub fn export_ops(&self) -> Result<Vec<serde_json::Value>> {
        self.inner.db.with(|c| {
            let upto = oplog::max_seq(c, &self.inner.device_id)?;
            let ops = oplog::ops_range(c, &self.inner.device_id, 1, upto, 100_000)?;
            ops.iter()
                .map(|op| Ok(serde_json::to_value(&crate::proto::WireOp::from_op(op)?)?))
                .collect()
        })
    }

    /// One-shot bidirectional sync session against a paired peer (spec 7.1);
    /// the connection closes with DONE afterwards.
    pub async fn sync_once(&self, addr: impl tokio::net::ToSocketAddrs) -> Result<SyncStats> {
        let stream = tokio::net::TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        sync::run_session(self.inner.clone(), stream, sync::Role::Client, false).await
    }

    /// Connect to a peer and keep the session open (spec 7.1 step 7, 9.1):
    /// after the exchange, new local ops are pushed to the peer immediately.
    /// Also the manual fallback when mDNS is unavailable (Android hotspots).
    pub async fn connect(&self, addr: impl tokio::net::ToSocketAddrs) -> Result<SyncStats> {
        self.inner.clone().connect(addr).await
    }

    /// QR payload for pairing this device into another one: {v, name, pubkey,
    /// token} (spec 8.2).
    pub fn pair_qr(&self) -> Result<String> {
        identity::build_pairing_payload(&self.inner.device_name, &self.inner.keys.pubkey())
    }

    /// Enroll the device described by a QR payload: its pubkey joins the
    /// allow-list (paired tier). Until this happens the peer gets DENY.
    pub fn add_peer(&self, qr_payload: &str) -> Result<()> {
        self.inner.add_peer_inner(qr_payload)
    }

    /// Revoke a lost device (spec 8.7): mark locally and emit a signed
    /// `peer_revoke` op that travels to every device via regular sync.
    /// Historical ops of the revoked device stay in the journal.
    pub fn revoke_peer(&self, device_id_hex: &str, reason: &str) -> Result<()> {
        let dev = hex::decode(device_id_hex)
            .map_err(|_| Error::InvalidOp("bad device_id hex".into()))?;
        if dev.len() != 32 {
            return Err(Error::InvalidOp("device_id must be 32 bytes".into()));
        }
        if dev == self.inner.device_id {
            return Err(Error::InvalidOp("cannot revoke this device".into()));
        }
        let payload = serde_json::to_vec(&oplog::RevokePayload {
            device_id: device_id_hex.to_string(),
            reason: reason.to_string(),
        })?;
        self.inner.local_op("peers", device_id_hex, OpKind::PeerRevoke, payload)?;
        // the revoke op travels to live links by itself; each live task sees
        // the revocation in the journal and tears its link down (spec 8.7)
        Ok(())
    }

    pub fn list_conflicts(&self, collection: Option<&str>) -> Result<Vec<ConflictInfo>> {
        self.inner.db.with(|c| {
            let mut stmt = c.prepare(
                "SELECT id, collection, doc_id, state, reason, ts FROM conflicts
                 WHERE (?1 IS NULL OR collection = ?1) ORDER BY id",
            )?;
            let rows = stmt.query_map(params![collection], |r| {
                Ok(ConflictInfo {
                    id: r.get(0)?,
                    collection: r.get(1)?,
                    doc_id: r.get(2)?,
                    state: r.get(3)?,
                    reason: r.get(4)?,
                    ts: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
                })
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
        })
    }

    pub fn op_count(&self) -> Result<u64> {
        self.inner.db.with(|c| oplog::op_count(c))
    }

    /// Compaction (spec 11, M4): trim the journal up to the watermark of all
    /// paired peers seen within `stale_after`. Silent devices fall outside
    /// the watermark and catch up via snapshot on return — that is what
    /// makes trimming safe (spec 7.2).
    pub fn compact_stale_after(&self, stale_after: std::time::Duration) -> Result<CompactionStats> {
        let seen_after = (now_secs().saturating_sub(stale_after.as_secs())) as i64;
        self.inner.db.with_tx(|c| {
            let summary = oplog::summary(c)?;
            let mut upto = oplog::compact_upto(c)?;
            let mut chains = oplog::compact_chains(c)?;
            let mut stats = CompactionStats { pruned: 0, authors: 0 };
            for (dev_hex, entry) in &summary {
                let Some(watermark) =
                    oplog::peer_progress_watermark(c, &hex::decode(dev_hex).unwrap_or_default(), seen_after)?
                else {
                    continue;
                };
                let old = upto.get(dev_hex).copied().unwrap_or(0);
                let cutoff = watermark.min(entry.last_seq);
                if cutoff > old {
                    let chain = oplog::chain_at(c, &hex::decode(dev_hex).unwrap_or_default(), cutoff)?;
                    let pruned = oplog::prune_ops(c, &hex::decode(dev_hex).unwrap_or_default(), cutoff)?;
                    upto.insert(dev_hex.clone(), cutoff);
                    chains.insert(dev_hex.clone(), hex::encode(chain));
                    stats.pruned += pruned;
                    stats.authors += 1;
                }
            }
            oplog::set_compaction(c, &upto, &chains)?;
            Ok(stats)
        })
    }

    /// Compaction with a one-week staleness horizon.
    pub fn compact(&self) -> Result<CompactionStats> {
        self.compact_stale_after(std::time::Duration::from_secs(7 * 24 * 3600))
    }

    pub fn integrity_check(&self) -> Result<String> {
        self.inner.db.with(|c| {
            Ok(c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))?)
        })
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        if let Some(task) = &self.listener_task {
            task.abort();
        }
        if let Some(task) = &self.discovery_task {
            task.abort();
        }
        if let Some(task) = &self.depot_task {
            task.abort();
        }
        let links = self.inner.links.lock().unwrap_or_else(|p| p.into_inner());
        for task in links.values() {
            task.abort();
        }
    }
}

/// Background catch-up against a depot (spec 11, M4): keep a live session to
/// the depot address, reconnecting after failures and idle periods. Repeated
/// sessions are harmless: ops are idempotent and the link registry replaces
/// the previous channel.
async fn depot_loop(inner: Arc<Inner>, addr: SocketAddr) {
    loop {
        if inner.is_shutdown() {
            return;
        }
        if let Err(e) = inner.clone().connect(addr).await {
            eprintln!("[senku] depot {addr} unreachable: {e}");
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        } else {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    }
}

impl Inner {
    /// Live session as the connecting side; consumes the Arc because the
    /// session (and its live link task) outlives the caller's stack frame.
    pub(crate) async fn connect(self: Arc<Self>, addr: impl tokio::net::ToSocketAddrs) -> Result<SyncStats> {
        let stream = tokio::net::TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        sync::run_session(self, stream, sync::Role::Client, true).await
    }

    fn local_op(&self, collection: &str, doc_id: &str, kind: OpKind, payload: Vec<u8>) -> Result<()> {
        let device_id = self.device_id.clone();
        let keys = &self.keys;
        let (change, wire) = self.db.with_tx(|c| {
            let seq = next_local_seq(c, &device_id)?;
            let lamport = next_lamport(c)?;
            let mut op = Op {
                device_id: device_id.clone(),
                seq,
                lamport,
                ts: now_secs(),
                collection: collection.to_string(),
                doc_id: doc_id.to_string(),
                kind,
                payload,
                sig: Vec::new(),
            };
            op.sig = keys.sign(&op.canonical_bytes());
            if !oplog::append_op(c, &op)? {
                return Err(Error::Protocol(format!("op_id collision: {}", op.op_id())));
            }
            db::meta_set_u64(c, "local_seq", seq)?;
            db::meta_set_u64(c, "lamport", lamport)?;
            let change = apply_op_effects(c, &op, Origin::Local)?;
            Ok((change, WireOp::from_op(&op)?))
        })?;
        if let Some(change) = change {
            self.notify(std::slice::from_ref(&change));
        }
        // live-push: fresh local ops leave immediately (spec 7.1 step 7)
        if self.outbound.receiver_count() > 0 {
            let _ = self.outbound.send(Arc::new(wire));
        }
        Ok(())
    }

    /// Apply a batch of remote ops: validate, verify signature, append to the
    /// journal (skip duplicates by op_id), apply effects. Atomic per batch.
    /// Returns (applied, rejected).
    pub(crate) fn apply_remote(&self, ops: &[WireOp]) -> Result<(usize, usize)> {
        let (applied, rejected, changes) = self.db.with_tx(|c| {
            let mut applied = 0usize;
            let mut rejected = 0usize;
            let mut changes = Vec::new();
            for wire in ops {
                let op = match wire.to_op() {
                    Ok(op) => op,
                    Err(e) => {
                        eprintln!("[senku] dropping malformed op: {e}");
                        rejected += 1;
                        continue;
                    }
                };
                if let Err(reason) = verify_op(c, &self.device_id, &op) {
                    eprintln!("[senku] rejected op {}: {reason}", op.op_id());
                    rejected += 1;
                    continue;
                }
                if !oplog::append_op(c, &op)? {
                    continue;
                }
                db::meta_max_u64(c, "lamport", op.lamport)?;
                // effects first: a peer_announce must create the registry row
                // (with pubkey) before note_peer_progress touches it
                if let Some(change) = apply_op_effects(c, &op, Origin::Network)? {
                    changes.push(change);
                }
                oplog::note_peer_progress(c, &op.device_id, op.seq, op.ts)?;
                applied += 1;
            }
            Ok((applied, rejected, changes))
        })?;
        self.notify(&changes);
        Ok((applied, rejected))
    }

    pub(crate) fn status_base(&self) -> Result<Status> {
        let mark = self.sync_mark.lock().unwrap_or_else(|p| p.into_inner());
        let local_seq_mark = mark.synced_seq.unwrap_or(0);
        let last_sync = mark.last_sync;
        drop(mark);
        self.db.with(|c| {
            let peers = oplog::list_peers(c)?;
            let local_seq = db::meta_u64(c, "local_seq")?.unwrap_or(0);
            let discovered = self
                .discovered
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .values()
                .cloned()
                .collect::<Vec<_>>();
            let live = self
                .links
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .filter(|(_, t)| !t.is_finished())
                .map(|(d, _)| d.clone())
                .collect::<Vec<_>>();
            let compacted = oplog::compact_upto(c)?;
            Ok(Status {
                device_id: hex::encode(&self.device_id),
                device_name: self.device_name.clone(),
                listen: None,
                peers,
                discovered,
                live,
                compacted,
                pending_ops: local_seq.saturating_sub(local_seq_mark),
                last_sync,
            })
        })
    }

    /// Pairing enrollment usable from the bridge (no Engine handle needed).
    pub(crate) fn add_peer_inner(self: &Arc<Self>, qr_payload: &str) -> Result<()> {
        let p = identity::parse_pairing(qr_payload)?;
        let pubkey = hex::decode(&p.pubkey)
            .map_err(|_| Error::InvalidOp("bad pubkey hex".into()))?;
        let device_id = identity::device_id_of(&pubkey);
        self.db
            .with_tx(|c| oplog::add_paired_peer(c, &device_id, &pubkey, &p.name))?;
        self.connect_if_discovered(&hex::encode(&device_id));
        Ok(())
    }

    /// Pairing usually happens after mDNS already resolved the peer, and
    /// resolved events do not re-fire for running instances — kick the live
    /// connection here if we know where the peer is (spec 8.2).
    fn connect_if_discovered(self: &Arc<Self>, device_hex: &str) {
        if !self.should_dial(device_hex) || self.has_live_link(device_hex) {
            return;
        }
        let Some(addr) = self
            .discovered
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .find(|d| d.device_id.as_deref() == Some(device_hex))
            .and_then(|d| d.addr.parse::<std::net::SocketAddr>().ok())
        else {
            return;
        };
        let Some(rt) = &self.rt else { return };
        let inner = self.clone();
        rt.spawn(async move {
            if let Err(e) = inner.connect(addr).await {
                eprintln!("[senku] connect after pair to {addr} failed: {e}");
            }
        });
    }

    /// Status as JSON for the bridge.
    pub(crate) fn status_json(&self) -> Result<serde_json::Value> {
        serde_json::to_value(self.status_base()?).map_err(Into::into)
    }

    pub(crate) fn mark_synced(&self) {
        let local_seq = self
            .db
            .with(|c| db::meta_u64(c, "local_seq"))
            .unwrap_or(None)
            .unwrap_or(0);
        let mut mark = self.sync_mark.lock().unwrap_or_else(|p| p.into_inner());
        mark.synced_seq = Some(mark.synced_seq.unwrap_or(0).max(local_seq));
        mark.last_sync = Some(now_secs());
    }

    fn notify(&self, changes: &[Change]) {
        if changes.is_empty() {
            return;
        }
        let subs = self.subs.lock().unwrap_or_else(|p| p.into_inner());
        for change in changes {
            for sub in subs.iter() {
                if sub.collection == change.collection {
                    (sub.cb)(change);
                }
            }
        }
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    pub(crate) fn register_link(&self, device: &str, task: tokio::task::JoinHandle<()>) {
        let mut links = self.links.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(old) = links.insert(device.to_string(), task) {
            old.abort();
        }
    }

    pub(crate) fn remove_link(&self, device: &str) {
        self.links.lock().unwrap_or_else(|p| p.into_inner()).remove(device);
    }

    pub(crate) fn has_live_link(&self, device: &str) -> bool {
        self.links
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(device)
            .map(|t| !t.is_finished())
            .unwrap_or(false)
    }

    #[allow(dead_code)] // available for tests and future explicit teardown
    pub(crate) fn close_links_to(&self, device_hex: &str) {
        let mut links = self.links.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(task) = links.remove(device_hex) {
            task.abort();
        }
    }

    /// Deterministic dialer for automatic connections: the side with the
    /// smaller device_id dials, the other side listens. Without this, two
    /// peers that pair simultaneously open two sessions and each side's
    /// newer registration tears down the other session's local end.
    pub(crate) fn should_dial(&self, peer_hex: &str) -> bool {
        hex::encode(&self.device_id).as_str() < peer_hex
    }

    pub(crate) fn note_discovered(&self, peer: DiscoveredPeer) {
        self.discovered
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(peer.instance.clone(), peer);
    }

    pub(crate) fn remove_discovered(&self, instance: &str) {
        self.discovered.lock().unwrap_or_else(|p| p.into_inner()).remove(instance);
    }
}

/// Signature check for an incoming op. `meta`/peer_announce ops are
/// self-certifying (signed by the key they introduce, device_id must equal
/// SHA-256(pubkey)); everything else is verified against the author's key in
/// the peer registry, and revoked authors are rejected (spec 8.4, 8.7).
fn verify_op(conn: &Connection, own_device_id: &[u8], op: &Op) -> std::result::Result<(), String> {
    if op.kind == OpKind::Meta {
        let p: oplog::MetaPayload = serde_json::from_slice(&op.payload)
            .map_err(|e| format!("bad meta payload: {e}"))?;
        if p.action != oplog::ACTION_PEER_ANNOUNCE {
            return Err(format!("unknown meta action: {}", p.action));
        }
        let pubkey = hex::decode(&p.pubkey).map_err(|_| "bad announce pubkey".to_string())?;
        if pubkey.len() != 32 {
            return Err("announce pubkey must be 32 bytes".into());
        }
        if identity::device_id_of(&pubkey) != op.device_id[..] {
            return Err("announce device_id does not match pubkey".into());
        }
        return identity::verify_sig(&pubkey, &op.canonical_bytes(), &op.sig)
            .map_err(|e| format!("signature check failed: {e}"));
    }
    if op.device_id == own_device_id {
        // our own op echoed back; verified when it was created
        return Ok(());
    }
    if op.kind == OpKind::CrdtUpdate && !crate::crdt::CrdtDoc::update_decodes(&op.payload) {
        return Err("crdt payload does not decode".into());
    }
    let Some(pubkey) = oplog::pubkey_of_device(conn, &op.device_id) else {
        return Err("author not in peer registry".into());
    };
    if oplog::is_revoked(conn, &op.device_id) {
        return Err("author is revoked".into());
    }
    identity::verify_sig(&pubkey, &op.canonical_bytes(), &op.sig)
        .map_err(|e| format!("signature check failed: {e}"))
}

fn apply_op_effects(conn: &Connection, op: &Op, origin: Origin) -> Result<Option<Change>> {
    match op.kind {
        OpKind::LwwPut | OpKind::DocDelete | OpKind::CrdtUpdate => {
            merge_apply(conn, op)?;
            Ok(Some(Change {
                collection: op.collection.clone(),
                doc_id: op.doc_id.clone(),
                origin,
            }))
        }
        OpKind::PeerRevoke => {
            let p: oplog::RevokePayload = serde_json::from_slice(&op.payload)?;
            let dev = hex::decode(&p.device_id)
                .map_err(|_| Error::InvalidOp("bad revoke target hex".into()))?;
            oplog::mark_revoked(conn, &dev, op.ts)?;
            Ok(None)
        }
        OpKind::Meta => {
            let p: oplog::MetaPayload = serde_json::from_slice(&op.payload)?;
            if p.action == oplog::ACTION_PEER_ANNOUNCE {
                let pubkey = hex::decode(&p.pubkey)
                    .map_err(|_| Error::InvalidOp("bad announce pubkey hex".into()))?;
                oplog::upsert_known_peer(conn, &op.device_id, &pubkey, &p.name)?;
            }
            Ok(None)
        }
    }
}

fn merge_apply(conn: &Connection, op: &Op) -> Result<()> {
    if op.kind == OpKind::CrdtUpdate {
        return merge_apply_crdt(conn, op);
    }
    let current: Option<(Vec<u8>, i64)> = conn
        .query_row(
            "SELECT state, deleted FROM docs WHERE collection = ?1 AND doc_id = ?2",
            params![&op.collection, &op.doc_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match &current {
        Some((bytes, _)) if crate::crdt::is_crdt_state(bytes) => {
            // LWW op against a CRDT document: a delete tombstones it, a put
            // switches the doc back to LWW parking the CRDT state
            if op.kind == OpKind::DocDelete {
                mark_doc_deleted(conn, op)?;
            } else {
                insert_conflict(conn, op, "crdt_state_replaced_by_lww", bytes.clone())?;
                write_state(conn, op, None)?;
            }
            return Ok(());
        }
        _ => {}
    }
    let current_env = match &current {
        Some((bytes, _)) => Some(serde_json::from_slice::<Envelope>(bytes)?),
        None => None,
    };
    match merge::decide(op, current_env.as_ref()) {
        merge::Decision::Write => write_state(conn, op, None)?,
        merge::Decision::WriteParkingOld(old) => write_state(conn, op, Some(old))?,
        merge::Decision::ParkIncoming => {
            insert_conflict(conn, op, "lww_superseded", op.payload.clone())?
        }
    }
    Ok(())
}

/// CRDT merge (spec 11, M3): updates from any number of devices apply
/// losslessly; there is no loser and no conflict copy.
fn merge_apply_crdt(conn: &Connection, op: &Op) -> Result<()> {
    let doc = load_crdt_doc(conn, &op.collection, &op.doc_id)?;
    doc.apply_update(&op.payload)?;
    let state = doc.save_state();
    conn.execute(
        "INSERT INTO docs(collection, doc_id, state, deleted, updated_at)
         VALUES(?1, ?2, ?3, 0, ?4)
         ON CONFLICT(collection, doc_id) DO UPDATE SET
           state = excluded.state, deleted = 0, updated_at = excluded.updated_at",
        params![&op.collection, &op.doc_id, &state, op.ts as i64],
    )?;
    Ok(())
}

fn mark_doc_deleted(conn: &Connection, op: &Op) -> Result<()> {
    conn.execute(
        "UPDATE docs SET deleted = 1, updated_at = ?3 WHERE collection = ?1 AND doc_id = ?2",
        params![&op.collection, &op.doc_id, op.ts as i64],
    )?;
    Ok(())
}

fn current_doc_state(
    conn: &Connection,
    collection: &str,
    doc_id: &str,
) -> Result<Option<(Vec<u8>, bool)>> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT state, deleted FROM docs WHERE collection = ?1 AND doc_id = ?2",
        params![collection, doc_id],
        |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)? != 0)),
    )
    .optional()
    .map_err(Into::into)
}

fn load_crdt_doc(conn: &Connection, collection: &str, doc_id: &str) -> Result<crate::crdt::CrdtDoc> {
    match current_doc_state(conn, collection, doc_id)? {
        Some((state, _)) if crate::crdt::is_crdt_state(&state) => {
            crate::crdt::CrdtDoc::from_state(&state)
        }
        _ => Ok(crate::crdt::CrdtDoc::new()),
    }
}

fn write_state(conn: &Connection, op: &Op, park: Option<Vec<u8>>) -> Result<()> {
    if let Some(old) = park {
        insert_conflict(conn, op, "lww_concurrent_tie", old)?;
    }
    let value = merge::op_value(op)?;
    let env = Envelope {
        lamport: op.lamport,
        device: hex::encode(&op.device_id),
        value,
    };
    let state = serde_json::to_vec(&env)?;
    let deleted = matches!(op.kind, OpKind::DocDelete);
    conn.execute(
        "INSERT INTO docs(collection, doc_id, state, deleted, updated_at)
         VALUES(?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(collection, doc_id) DO UPDATE SET
           state = excluded.state, deleted = excluded.deleted, updated_at = excluded.updated_at",
        params![&op.collection, &op.doc_id, &state, deleted as i64, op.ts as i64],
    )?;
    Ok(())
}

fn insert_conflict(conn: &Connection, op: &Op, reason: &str, state: Vec<u8>) -> Result<()> {
    conn.execute(
        "INSERT INTO conflicts(collection, doc_id, state, reason, ts) VALUES(?1, ?2, ?3, ?4, ?5)",
        params![&op.collection, &op.doc_id, &state, reason, op.ts as i64],
    )?;
    Ok(())
}

fn next_local_seq(conn: &Connection, device_id: &[u8]) -> Result<u64> {
    let current = match db::meta_u64(conn, "local_seq")? {
        Some(v) => v,
        None => oplog::max_seq(conn, device_id)?,
    };
    Ok(current + 1)
}

fn next_lamport(conn: &Connection) -> Result<u64> {
    let current = match db::meta_u64(conn, "lamport")? {
        Some(v) => v,
        None => oplog::max_lamport(conn)?,
    };
    Ok(current + 1)
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Load or create the device identity. A fresh identity self-announces as its
/// very first journal op (signed, self-certifying), so every peer that later
/// receives this journal learns the key and can verify all following ops.
fn bootstrap_identity(db: &Db, config_name: &str) -> Result<(Vec<u8>, String, Identity)> {
    db.with_tx(|c| {
        let restored = matches!(db::meta_get(c, "device_privkey")?, Some(seed) if seed.len() == 32);
        let identity = if restored {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&db::meta_get(c, "device_privkey")?.unwrap_or_default());
            let noise = match db::meta_get(c, "noise_static")? {
                Some(n) if n.len() == 32 => n,
                _ => {
                    let mut fresh = [0u8; 32];
                    identity::fill_random(&mut fresh)?;
                    db::meta_set(c, "noise_static", &fresh)?;
                    fresh.to_vec()
                }
            };
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&noise);
            Identity::restore(seed, arr)
        } else {
            let id = identity::Identity::generate()?;
            db::meta_set(c, "device_privkey", &id.seed())?;
            db::meta_set(c, "device_pubkey", &id.pubkey())?;
            db::meta_set(c, "noise_static", &id.noise_static())?;
            id
        };
        let device_id = identity.device_id().to_vec();
        // M0 databases carry an entropy-based device_id; replace it with the
        // key-derived one (spec 8.1)
        if db::meta_get(c, "device_id")? != Some(device_id.clone()) {
            db::meta_set(c, "device_id", &device_id)?;
        }
        let name = if restored {
            match db::meta_get(c, "device_name")? {
                Some(n) => String::from_utf8_lossy(&n).to_string(),
                None => config_name.to_string(),
            }
        } else {
            db::meta_set(c, "device_name", config_name.as_bytes())?;
            config_name.to_string()
        };

        if oplog::max_seq(c, &device_id)? == 0 {
            let seq = next_local_seq(c, &device_id)?;
            let lamport = next_lamport(c)?;
            let payload = serde_json::to_vec(&oplog::MetaPayload {
                action: oplog::ACTION_PEER_ANNOUNCE.to_string(),
                device_id: hex::encode(&device_id),
                pubkey: hex::encode(identity.pubkey()),
                name: name.clone(),
            })?;
            let mut op = Op {
                device_id: device_id.clone(),
                seq,
                lamport,
                ts: now_secs(),
                collection: "peers".into(),
                doc_id: hex::encode(&device_id),
                kind: OpKind::Meta,
                payload,
                sig: Vec::new(),
            };
            op.sig = identity.sign(&op.canonical_bytes());
            if !oplog::append_op(c, &op)? {
                return Err(Error::Protocol("announce op collision".into()));
            }
            db::meta_set_u64(c, "local_seq", seq)?;
            db::meta_set_u64(c, "lamport", lamport)?;
            // register our own key in the peers registry, same as remote
            // application would, so revocation of this device is trackable
            apply_op_effects(c, &op, Origin::Local)?;
        }
        Ok((device_id, name, identity))
    })
}

fn bootstrap_counters(db: &Db, device_id: &[u8]) -> Result<()> {
    db.with_tx(|c| {
        if db::meta_u64(c, "local_seq")?.is_none() {
            db::meta_set_u64(c, "local_seq", oplog::max_seq(c, device_id)?)?;
        }
        if db::meta_u64(c, "lamport")?.is_none() {
            db::meta_set_u64(c, "lamport", oplog::max_lamport(c)?)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use serde_json::json;

    fn engine_in_dir(dir: &tempfile::TempDir) -> Engine {
        Engine::open(
            dir.path().join("t.db"),
            Config { device_name: "t".into(), ..Default::default() },
        )
        .unwrap()
    }

    /// A foreign author with its own identity; announce introduces its key.
    fn announce_of(id: &Identity, seq: u64, lamport: u64) -> Op {
        let payload = serde_json::to_vec(&oplog::MetaPayload {
            action: oplog::ACTION_PEER_ANNOUNCE.to_string(),
            device_id: hex::encode(id.device_id()),
            pubkey: hex::encode(id.pubkey()),
            name: "author".into(),
        })
        .unwrap();
        let mut op = Op {
            device_id: id.device_id().to_vec(),
            seq,
            lamport,
            ts: 1,
            collection: "peers".into(),
            doc_id: hex::encode(id.device_id()),
            kind: OpKind::Meta,
            payload,
            sig: Vec::new(),
        };
        op.sig = id.sign(&op.canonical_bytes());
        op
    }

    fn signed_put_of(id: &Identity, seq: u64, lamport: u64, doc: &str, body: &str) -> Op {
        let mut op = Op {
            device_id: id.device_id().to_vec(),
            seq,
            lamport,
            ts: 1,
            collection: "notes".into(),
            doc_id: doc.into(),
            kind: OpKind::LwwPut,
            payload: serde_json::to_vec(&serde_json::json!({ "value": body })).unwrap(),
            sig: Vec::new(),
        };
        op.sig = id.sign(&op.canonical_bytes());
        op
    }

    #[test]
    fn put_get_delete_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        assert_eq!(e.get("notes", "a.md").unwrap(), None);
        e.put("notes", "a.md", json!({"text": "hello"})).unwrap();
        assert_eq!(e.get("notes", "a.md").unwrap(), Some(json!({"text": "hello"})));
        e.put("notes", "a.md", json!({"text": "v2"})).unwrap();
        assert_eq!(e.get("notes", "a.md").unwrap(), Some(json!({"text": "v2"})));
        e.delete("notes", "a.md").unwrap();
        assert_eq!(e.get("notes", "a.md").unwrap(), None);
        e.put("notes", "a.md", json!({"text": "back"})).unwrap();
        assert_eq!(e.get("notes", "a.md").unwrap(), Some(json!({"text": "back"})));
    }

    #[test]
    fn counters_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let device_hex = {
            let e = engine_in_dir(&dir);
            e.put("notes", "a.md", json!(1)).unwrap();
            e.put("notes", "b.md", json!(2)).unwrap();
            // announce + 2 puts
            assert_eq!(e.op_count().unwrap(), 3);
            e.device_id_hex()
        };
        let e2 = engine_in_dir(&dir);
        assert_eq!(e2.device_id_hex(), device_hex, "identity must persist");
        e2.put("notes", "c.md", json!(3)).unwrap();
        assert_eq!(e2.op_count().unwrap(), 4);
        assert_eq!(e2.get("notes", "a.md").unwrap(), Some(json!(1)));
    }

    #[test]
    fn subscribe_fires_on_local_change() {
        use std::sync::atomic::AtomicUsize;
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        let hits = Arc::new(AtomicUsize::new(0));
        let origins: Arc<Mutex<Vec<Origin>>> = Arc::new(Mutex::new(Vec::new()));
        let (h, o) = (hits.clone(), origins.clone());
        e.subscribe("notes", Arc::new(move |c| {
            h.fetch_add(1, Ordering::SeqCst);
            o.lock().unwrap().push(c.origin);
        }));
        e.put("notes", "a.md", json!(1)).unwrap();
        e.put("other", "x", json!(1)).unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(*origins.lock().unwrap(), vec![Origin::Local]);
    }

    #[test]
    fn fresh_engine_announces_itself() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        assert_eq!(e.op_count().unwrap(), 1, "announce must be the first op");
        let st = e.status().unwrap();
        let self_row = st.peers.iter().find(|p| p.device_id == e.device_id_hex());
        let self_row = self_row.expect("own key sits in the peers registry");
        assert!(!self_row.paired, "self row is known-tier only");
    }

    #[test]
    fn signed_remote_op_applies_and_dup_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        let author = Identity::generate().unwrap();
        let ann = announce_of(&author, 1, 1);
        let op = signed_put_of(&author, 2, 5, "n.md", "42");
        let ann_w = WireOp::from_op(&ann).unwrap();
        let op_w = WireOp::from_op(&op).unwrap();
        let (applied, rejected) = e.inner.apply_remote(&[ann_w, op_w.clone()]).unwrap();
        assert_eq!((applied, rejected), (2, 0));
        assert_eq!(e.get("notes", "n.md").unwrap(), Some(json!("42")));
        let (applied2, _) = e.inner.apply_remote(&[op_w]).unwrap();
        assert_eq!(applied2, 0);
        assert_eq!(e.op_count().unwrap(), 3);
        // the announce recorded the author in the known tier (plus our own
        // self-registry row from bootstrap)
        let peers = e.status().unwrap().peers;
        let author_row = peers
            .iter()
            .find(|p| p.device_id == hex::encode(author.device_id()))
            .expect("author in registry");
        assert!(!author_row.paired);
    }

    #[test]
    fn bad_signature_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        let author = Identity::generate().unwrap();
        let ann = announce_of(&author, 1, 1);
        let mut op = signed_put_of(&author, 2, 2, "n.md", "evil");
        op.sig[3] ^= 0xFF;
        let (applied, rejected) = e
            .inner
            .apply_remote(&[WireOp::from_op(&ann).unwrap(), WireOp::from_op(&op).unwrap()])
            .unwrap();
        assert_eq!((applied, rejected), (1, 1));
        assert_eq!(e.get("notes", "n.md").unwrap(), None);
    }

    #[test]
    fn unknown_author_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        let stranger = Identity::generate().unwrap();
        let op = signed_put_of(&stranger, 1, 1, "n.md", "stranger");
        let (applied, rejected) = e.inner.apply_remote(&[WireOp::from_op(&op).unwrap()]).unwrap();
        assert_eq!((applied, rejected), (0, 1));
    }

    #[test]
    fn revoked_author_rejected_but_history_stays() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        let author = Identity::generate().unwrap();
        let ann = announce_of(&author, 1, 1);
        let op1 = signed_put_of(&author, 2, 2, "n.md", "old");
        let op2 = signed_put_of(&author, 3, 9, "n.md", "new");
        let (applied, _) = e
            .inner
            .apply_remote(&[
                WireOp::from_op(&ann).unwrap(),
                WireOp::from_op(&op1).unwrap(),
            ])
            .unwrap();
        assert_eq!(applied, 2);
        assert_eq!(e.get("notes", "n.md").unwrap(), Some(json!("old")));

        e.inner
            .db
            .with(|c| oplog::mark_revoked(c, &author.device_id(), 99))
            .unwrap();
        let (applied2, rejected2) =
            e.inner.apply_remote(&[WireOp::from_op(&op2).unwrap()]).unwrap();
        assert_eq!((applied2, rejected2), (0, 1));
        // pre-revoke op is untouched (spec 8.7)
        assert_eq!(e.get("notes", "n.md").unwrap(), Some(json!("old")));
    }

    #[test]
    fn forged_announce_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        let attacker = Identity::generate().unwrap();
        let victim = Identity::generate().unwrap();
        // announce claims the victim's identity but is signed by the attacker
        let payload = serde_json::to_vec(&oplog::MetaPayload {
            action: oplog::ACTION_PEER_ANNOUNCE.to_string(),
            device_id: hex::encode(victim.device_id()),
            pubkey: hex::encode(victim.pubkey()),
            name: "victim".into(),
        })
        .unwrap();
        let mut op = Op {
            device_id: victim.device_id().to_vec(),
            seq: 1,
            lamport: 1,
            ts: 1,
            collection: "peers".into(),
            doc_id: hex::encode(victim.device_id()),
            kind: OpKind::Meta,
            payload,
            sig: Vec::new(),
        };
        op.sig = attacker.sign(&op.canonical_bytes());
        let (applied, rejected) = e.inner.apply_remote(&[WireOp::from_op(&op).unwrap()]).unwrap();
        assert_eq!((applied, rejected), (0, 1));
        let peers = e.status().unwrap().peers;
        assert!(!peers.iter().any(|p| p.device_id == hex::encode(victim.device_id())));
    }

    #[test]
    fn revoke_peer_writes_op_and_marks_locally() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        let target = Identity::generate().unwrap();
        e.add_peer(&identity::build_pairing_payload("phone", &target.pubkey()).unwrap())
            .unwrap();
        let before = e.op_count().unwrap();
        e.revoke_peer(&hex::encode(target.device_id()), "lost").unwrap();
        assert_eq!(e.op_count().unwrap(), before + 1);
        let peers = e.status().unwrap().peers;
        let target_row = peers
            .iter()
            .find(|p| p.device_id == hex::encode(target.device_id()))
            .expect("target row");
        assert!(target_row.revoked);
    }

    #[test]
    fn remote_loser_is_parked_not_applied() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        e.put("notes", "a.md", json!("local-newer")).unwrap();
        let env_lamport = e.inner.db.with(|c| db::meta_u64(c, "lamport")).unwrap().unwrap();

        let author = Identity::generate().unwrap();
        let ann = announce_of(&author, 1, 1);
        // stale remote op: lamport below the local winner
        let stale = signed_put_of(&author, 2, env_lamport.saturating_sub(1).max(1), "a.md", "remote-stale");
        let (applied, rejected) = e
            .inner
            .apply_remote(&[WireOp::from_op(&ann).unwrap(), WireOp::from_op(&stale).unwrap()])
            .unwrap();
        assert_eq!((applied, rejected), (2, 0));
        assert_eq!(e.get("notes", "a.md").unwrap(), Some(json!("local-newer")));
        let conflicts = e.list_conflicts(Some("notes")).unwrap();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].reason.as_deref(), Some("lww_superseded"));
    }
}

#[cfg(test)]
mod canonical_tests {
    use super::*;
    use crate::identity::Identity;
    use crate::proto::WireOp;

    /// Struct-serialized payloads must byte-match the canonical (sorted-key)
    /// JSON form after a wire roundtrip — signatures depend on it.
    #[test]
    fn announce_payload_is_canonical_after_roundtrip() {
        let id = Identity::generate().unwrap();
        let payload = serde_json::to_vec(&oplog::MetaPayload {
            action: oplog::ACTION_PEER_ANNOUNCE.to_string(),
            device_id: hex::encode(id.device_id()),
            name: "author".into(),
            pubkey: hex::encode(id.pubkey()),
        })
        .unwrap();
        let mut op = Op {
            device_id: id.device_id().to_vec(),
            seq: 1,
            lamport: 1,
            ts: 1,
            collection: "peers".into(),
            doc_id: hex::encode(id.device_id()),
            kind: OpKind::Meta,
            payload,
            sig: Vec::new(),
        };
        op.sig = id.sign(&op.canonical_bytes());
        let wire = WireOp::from_op(&op).unwrap();
        let back = wire.to_op().unwrap();
        assert_eq!(op.canonical_bytes(), back.canonical_bytes());
        assert!(crate::identity::verify_sig(&id.pubkey(), &back.canonical_bytes(), &back.sig).is_ok());
    }
}
