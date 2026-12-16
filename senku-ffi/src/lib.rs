//! FFI facade over the senku engine (spec 5, M5): a synchronous API for
//! Swift / Kotlin / Python hosts. The facade owns a private tokio runtime,
//! so embedding needs no async infrastructure on the host side.

use std::sync::Arc;

use senku::{Change, Config, Engine, Origin, SyncStats};

uniffi::setup_scaffolding!();

#[derive(uniffi::Error, thiserror::Error, Debug)]
pub enum SenkuError {
    #[error("{msg}")]
    Engine { msg: String },
}

impl From<serde_json::Error> for SenkuError {
    fn from(e: serde_json::Error) -> Self {
        SenkuError::Engine { msg: e.to_string() }
    }
}

impl From<senku::Error> for SenkuError {
    fn from(e: senku::Error) -> Self {
        SenkuError::Engine { msg: e.to_string() }
    }
}

/// Live-change notifications delivered into the host language.
#[uniffi::export(callback_interface)]
pub trait ChangeCallback: Send + Sync + 'static {
    fn on_change(&self, collection: String, doc_id: String, origin: String);
}

#[derive(uniffi::Record)]
pub struct SyncResult {
    pub sent: u64,
    pub received: u64,
    pub applied: u64,
    pub rejected: u64,
}

impl From<SyncStats> for SyncResult {
    fn from(s: SyncStats) -> Self {
        SyncResult { sent: s.sent, received: s.received, applied: s.applied, rejected: s.rejected }
    }
}

#[derive(uniffi::Object)]
pub struct NotesEngine {
    engine: Engine,
    runtime: tokio::runtime::Runtime,
}

fn origin_name(origin: Origin) -> String {
    match origin {
        Origin::Local => "local".into(),
        Origin::Network => "network".into(),
    }
}

#[uniffi::export]
impl NotesEngine {
    /// Open (or create) a local database. Instant and fully offline. The
    /// engine always accepts incoming sync sessions; when `discover` is
    /// true it also announces itself and finds paired peers via mDNS.
    #[uniffi::constructor]
    pub fn open(path: String, name: String, discover: bool) -> Result<Self, SenkuError> {
        let runtime = tokio::runtime::Runtime::new()
            .map_err(|e| SenkuError::Engine { msg: format!("runtime: {e}") })?;
        let engine = runtime.block_on(async {
            let listen = Some("0.0.0.0:0".parse().expect("valid addr"));
            Engine::open(
                &path,
                Config { device_name: name, listen, discover, ..Default::default() },
            )
        })?;
        Ok(NotesEngine { engine, runtime })
    }

    pub fn device_id(&self) -> String {
        self.engine.device_id_hex()
    }

    /// Pairing payload to show as a QR on this device (spec 8.2).
    pub fn pair_qr(&self) -> Result<String, SenkuError> {
        Ok(self.engine.pair_qr()?)
    }

    /// Enroll the device described by a pairing payload.
    pub fn add_peer(&self, qr: String) -> Result<(), SenkuError> {
        Ok(self.engine.add_peer(&qr)?)
    }

    /// Replace the text of a note (CRDT merge, character-level).
    pub fn put_text(&self, doc: String, text: String) -> Result<(), SenkuError> {
        Ok(self.engine.put_text("notes", &doc, &text)?)
    }

    pub fn get_text(&self, doc: String) -> Result<Option<String>, SenkuError> {
        Ok(self.engine.get_text("notes", &doc)?)
    }

    pub fn delete(&self, doc: String) -> Result<(), SenkuError> {
        Ok(self.engine.delete("notes", &doc)?)
    }

    /// All live note ids, sorted.
    pub fn list_docs(&self) -> Result<Vec<String>, SenkuError> {
        Ok(self.engine.list_docs("notes")?)
    }

    /// Connect to a peer and keep the session open (live push both ways).
    pub fn connect(&self, addr: String) -> Result<SyncResult, SenkuError> {
        let stats = self.runtime.block_on(self.engine.connect(&addr))?;
        Ok(stats.into())
    }

    /// One-shot sync with a peer, then disconnect.
    pub fn sync_once(&self, addr: String) -> Result<SyncResult, SenkuError> {
        let stats = self.runtime.block_on(self.engine.sync_once(&addr))?;
        Ok(stats.into())
    }

    /// Engine status as a JSON string (peers, discovered, live links, …).
    pub fn status_json(&self) -> Result<String, SenkuError> {
        serde_json::to_string_pretty(&self.engine.status()?).map_err(Into::into)
    }

    /// Subscribe to note changes, local and from the network.
    pub fn subscribe(&self, callback: Box<dyn ChangeCallback>) {
        self.engine.subscribe(
            "notes",
            Arc::new(move |change: &Change| {
                callback.on_change(
                    change.collection.clone(),
                    change.doc_id.clone(),
                    origin_name(change.origin),
                );
            }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(dir: &tempfile::TempDir) -> NotesEngine {
        NotesEngine::open(
            dir.path().join("n.db").to_string_lossy().to_string(),
            "t".into(),
            false,
        )
        .unwrap()
    }

    #[test]
    fn offline_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine(&dir);
        assert!(!e.device_id().is_empty());
        e.put_text("a.md".into(), "hello".into()).unwrap();
        assert_eq!(e.get_text("a.md".into()).unwrap().as_deref(), Some("hello"));
        e.put_text("a.md".into(), "hello world".into()).unwrap();
        e.put_text("b.md".into(), "second".into()).unwrap();
        assert_eq!(e.list_docs().unwrap(), vec!["a.md".to_string(), "b.md".to_string()]);
        e.delete("a.md".into()).unwrap();
        assert_eq!(e.list_docs().unwrap(), vec!["b.md".to_string()]);
        assert!(e.pair_qr().unwrap().starts_with("{\"v\":1"));
    }

    #[derive(Default)]
    struct Hits {
        count: std::sync::atomic::AtomicUsize,
        events: std::sync::Mutex<Vec<String>>,
    }

    struct SharedHits(Arc<Hits>);

    impl ChangeCallback for SharedHits {
        fn on_change(&self, _collection: String, doc_id: String, origin: String) {
            self.0.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.0.events.lock().unwrap().push(format!("{doc_id}/{origin}"));
        }
    }

    #[test]
    fn subscribe_fires_on_local_changes() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine(&dir);
        let hits = Arc::new(Hits::default());
        e.subscribe(Box::new(SharedHits(hits.clone())));
        e.put_text("x.md".into(), "v".into()).unwrap();
        assert_eq!(hits.count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(*hits.events.lock().unwrap(), vec!["x.md/local".to_string()]);
    }
}
