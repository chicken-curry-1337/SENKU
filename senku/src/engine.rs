use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use crate::db::{self, Db};
use crate::error::{Error, Result};
use crate::merge::{self, Envelope};
use crate::oplog::{self, Op, OpKind};
pub use crate::oplog::PeerInfo;
use crate::proto::WireOp;
use crate::sync;

#[derive(Debug, Clone)]
pub struct Config {
    pub device_name: String,
    pub listen: Option<SocketAddr>,
}

impl Default for Config {
    fn default() -> Self {
        Config { device_name: "senku".into(), listen: None }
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
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub device_id: String,
    pub device_name: String,
    pub listen: Option<SocketAddr>,
    pub peers: Vec<PeerInfo>,
    pub pending_ops: u64,
    pub last_sync: Option<u64>,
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
    subs: Mutex<Vec<Subscription>>,
    sync_mark: Mutex<SyncMark>,
}

pub struct Engine {
    inner: Arc<Inner>,
    listener_task: Option<tokio::task::JoinHandle<()>>,
    local_addr: Option<SocketAddr>,
}

/// Opening with `config.listen` set requires an active tokio runtime: the
/// accept loop is spawned as a background task (spec 9.1).
impl Engine {
    pub fn open(path: impl AsRef<Path>, config: Config) -> Result<Engine> {
        let db = Db::open(path.as_ref())?;
        let (device_id, device_name) = bootstrap_device(&db, &config.device_name)?;
        bootstrap_counters(&db, &device_id)?;

        let inner = Arc::new(Inner {
            db,
            device_id,
            device_name,
            subs: Mutex::new(Vec::new()),
            sync_mark: Mutex::new(SyncMark::default()),
        });

        let (listener_task, local_addr) = match config.listen {
            None => (None, None),
            Some(addr) => {
                let std_listener = std::net::TcpListener::bind(addr)?;
                let actual = std_listener.local_addr()?;
                std_listener.set_nonblocking(true)?;
                let listener = TcpListener::from_std(std_listener)?;
                let task = tokio::spawn(sync::accept_loop(inner.clone(), listener));
                (Some(task), Some(actual))
            }
        };
        Ok(Engine { inner, listener_task, local_addr })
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
        self.inner.subs.lock().unwrap_or_else(|p| p.into_inner()).push(Subscription {
            id,
            collection: collection.to_string(),
            cb,
        });
        id
    }

    pub fn status(&self) -> Result<Status> {
        self.inner.db.with(|c| {
            let peers = oplog::list_peers(c)?;
            let local_seq = db::meta_u64(c, "local_seq")?.unwrap_or(0);
            let mark = self.inner.sync_mark.lock().unwrap_or_else(|p| p.into_inner());
            Ok(Status {
                device_id: hex::encode(&self.inner.device_id),
                device_name: self.inner.device_name.clone(),
                listen: self.local_addr,
                peers,
                pending_ops: local_seq.saturating_sub(mark.synced_seq.unwrap_or(0)),
                last_sync: mark.last_sync,
            })
        })
    }

    /// One-shot bidirectional sync session against a peer (spec 7.1).
    pub async fn sync_once(&self, addr: impl tokio::net::ToSocketAddrs) -> Result<SyncStats> {
        let stream = tokio::net::TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        sync::run_session(self.inner.clone(), stream, sync::Role::Client).await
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

    pub fn integrity_check(&self) -> Result<String> {
        self.inner.db.with(|c| {
            Ok(c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))?)
        })
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(task) = &self.listener_task {
            task.abort();
        }
    }
}

impl Inner {
    fn local_op(&self, collection: &str, doc_id: &str, kind: OpKind, payload: Vec<u8>) -> Result<()> {
        let device_id = self.device_id.clone();
        self.db.with_tx(move |c| {
            let seq = next_local_seq(c, &device_id)?;
            let lamport = next_lamport(c)?;
            let op = Op {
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
            if !oplog::append_op(c, &op)? {
                return Err(Error::Protocol(format!("op_id collision: {}", op.op_id())));
            }
            db::meta_set_u64(c, "local_seq", seq)?;
            db::meta_set_u64(c, "lamport", lamport)?;
            merge_apply(c, &op)?;
            Ok(())
        })?;
        self.notify(&[Change {
            collection: collection.to_string(),
            doc_id: doc_id.to_string(),
            origin: Origin::Local,
        }]);
        Ok(())
    }

    /// Apply a batch of remote ops: validate, append to the journal (skip
    /// duplicates by op_id), merge into docs, update peer progress. Atomic
    /// per batch. Returns how many ops were new.
    pub(crate) fn apply_remote(&self, ops: &[WireOp]) -> Result<usize> {
        let (applied, changes) = self.db.with_tx(|c| {
            let mut applied = 0usize;
            let mut changes = Vec::new();
            for wire in ops {
                let op = match wire.to_op() {
                    Ok(op) => op,
                    Err(e) => {
                        eprintln!("[senku] dropping invalid op: {e}");
                        continue;
                    }
                };
                if !oplog::append_op(c, &op)? {
                    continue;
                }
                db::meta_max_u64(c, "lamport", op.lamport)?;
                oplog::note_peer_progress(c, &op.device_id, op.seq, op.ts)?;
                merge_apply(c, &op)?;
                applied += 1;
                changes.push(Change {
                    collection: op.collection.clone(),
                    doc_id: op.doc_id.clone(),
                    origin: Origin::Network,
                });
            }
            Ok((applied, changes))
        })?;
        self.notify(&changes);
        Ok(applied)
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
}

fn merge_apply(conn: &Connection, op: &Op) -> Result<()> {
    let current: Option<(Vec<u8>, i64)> = conn
        .query_row(
            "SELECT state, deleted FROM docs WHERE collection = ?1 AND doc_id = ?2",
            params![&op.collection, &op.doc_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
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

fn bootstrap_device(db: &Db, config_name: &str) -> Result<(Vec<u8>, String)> {
    db.with_tx(|c| {
        if let Some(bytes) = db::meta_get(c, "device_id")? {
            let name = match db::meta_get(c, "device_name")? {
                Some(n) => String::from_utf8_lossy(&n).to_string(),
                None => config_name.to_string(),
            };
            return Ok((bytes, name));
        }
        // M0 identity: hash of local entropy. M1 replaces this with
        // SHA-256(ed25519 pubkey), which is the same shape (spec 8.1).
        let id = random_device_id();
        db::meta_set(c, "device_id", &id)?;
        db::meta_set(c, "device_name", config_name.as_bytes())?;
        Ok((id, config_name.to_string()))
    })
}

fn random_device_id() -> Vec<u8> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut seed = Vec::with_capacity(96);
    if let Ok(host) = std::env::var("HOSTNAME") {
        seed.extend_from_slice(host.as_bytes());
    }
    seed.extend_from_slice(&std::process::id().to_le_bytes());
    seed.extend_from_slice(&now_secs().to_le_bytes());
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    seed.extend_from_slice(&nanos.to_le_bytes());
    seed.extend_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    Sha256::digest(&seed).to_vec()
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
    use serde_json::json;

    fn engine_in_dir(dir: &tempfile::TempDir) -> Engine {
        Engine::open(dir.path().join("t.db"), Config { device_name: "t".into(), listen: None })
            .unwrap()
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
        // put after delete revives the doc
        e.put("notes", "a.md", json!({"text": "back"})).unwrap();
        assert_eq!(e.get("notes", "a.md").unwrap(), Some(json!({"text": "back"})));
    }

    #[test]
    fn counters_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let e = engine_in_dir(&dir);
            e.put("notes", "a.md", json!(1)).unwrap();
            e.put("notes", "b.md", json!(2)).unwrap();
            assert_eq!(e.op_count().unwrap(), 2);
        }
        let e2 = engine_in_dir(&dir);
        e2.put("notes", "c.md", json!(3)).unwrap();
        assert_eq!(e2.op_count().unwrap(), 3);
        assert_eq!(e2.get("notes", "a.md").unwrap(), Some(json!(1)));
    }

    #[test]
    fn subscribe_fires_on_local_change() {
        use std::sync::atomic::AtomicUsize;
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        let hits = Arc::new(AtomicUsize::new(0));
        let origins: Arc<Mutex<Vec<Origin>>> = Arc::new(Mutex::new(Vec::new()));
        let h2 = hits.clone();
        let o2 = origins.clone();
        e.subscribe("notes", Arc::new(move |c| {
            h2.fetch_add(1, Ordering::SeqCst);
            o2.lock().unwrap().push(c.origin);
        }));
        e.put("notes", "a.md", json!(1)).unwrap();
        e.put("other", "x", json!(1)).unwrap(); // different collection
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(*origins.lock().unwrap(), vec![Origin::Local]);
    }

    #[test]
    fn remote_loser_is_parked_not_applied() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        e.put("notes", "a.md", json!("local-newer")).unwrap();
        let env_lamport = e.inner.db.with(|c| db::meta_u64(c, "lamport")).unwrap().unwrap();

        // a stale remote op (lamport far below the local winner)
        let stale = Op {
            device_id: vec![9; 32],
            seq: 1,
            lamport: env_lamport.saturating_sub(1).max(1),
            ts: 1,
            collection: "notes".into(),
            doc_id: "a.md".into(),
            kind: OpKind::LwwPut,
            payload: serde_json::to_vec(&json!({ "value": "remote-stale" })).unwrap(),
            sig: Vec::new(),
        };
        let wire = WireOp::from_op(&stale).unwrap();
        let applied = e.inner.apply_remote(&[wire]).unwrap();
        assert_eq!(applied, 1);
        assert_eq!(e.get("notes", "a.md").unwrap(), Some(json!("local-newer")));
        let conflicts = e.list_conflicts(Some("notes")).unwrap();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].reason.as_deref(), Some("lww_superseded"));
        assert_eq!(conflicts[0].doc_id, "a.md");
    }

    #[test]
    fn remote_dup_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_in_dir(&dir);
        let op = Op {
            device_id: vec![3; 32],
            seq: 1,
            lamport: 1,
            ts: 5,
            collection: "notes".into(),
            doc_id: "n.md".into(),
            kind: OpKind::LwwPut,
            payload: serde_json::to_vec(&json!({ "value": 42 })).unwrap(),
            sig: Vec::new(),
        };
        let wire = WireOp::from_op(&op).unwrap();
        assert_eq!(e.inner.apply_remote(&[wire.clone()]).unwrap(), 1);
        assert_eq!(e.inner.apply_remote(&[wire]).unwrap(), 0);
        assert_eq!(e.get("notes", "n.md").unwrap(), Some(json!(42)));
        assert_eq!(e.op_count().unwrap(), 1);
    }
}
