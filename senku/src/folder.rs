//! Mode 2 "folder" (spec 3, 11 M3): a thin daemon over the engine that maps
//! every `.md` file under a directory to a CRDT document
//! `("files", <relative path>)` and keeps both directions in sync:
//!
//! * disk -> engine: a `notify` watcher (debounced) turns file edits into
//!   `crdt_update` deltas;
//! * engine -> disk: the `files` subscription writes arriving documents back
//!   to files. Loop protection is content comparison — an event for a file
//!   whose content already matches the document emits no op.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use notify::{RecursiveMode, Watcher};

use crate::engine::{Change, Engine, Origin};
use crate::error::{Error, Result};

pub const COLLECTION: &str = "files";
const DEBOUNCE: Duration = Duration::from_millis(150);

pub struct FolderSync {
    engine: Arc<Engine>,
    root: PathBuf,
    _watcher: notify::RecommendedWatcher,
}

impl FolderSync {
    pub fn start(engine: Arc<Engine>, root: impl AsRef<Path>) -> Result<FolderSync> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        let fs = FolderSync { engine: engine.clone(), root: root.clone(), _watcher: setup_watcher(&engine, &root)? };
        fs.subscribe_network_to_disk();
        fs.scan_initial()?;
        Ok(fs)
    }

    /// folder -> engine: upload every .md file whose content differs from
    /// its document (new files included)
    fn scan_initial(&self) -> Result<()> {
        for rel in self.md_files_under(&self.root)? {
            self.upsert_from_disk(&rel);
        }
        Ok(())
    }

    /// engine -> disk: network changes write/remove files
    fn subscribe_network_to_disk(&self) {
        let engine = self.engine.clone();
        let root = self.root.clone();
        self.engine.subscribe(
            COLLECTION,
            Arc::new(move |change: &Change| {
                if change.origin != Origin::Network {
                    return;
                }
                let path = root.join(&change.doc_id);
                match engine.get_text(COLLECTION, &change.doc_id) {
                    Ok(Some(text)) => {
                        if let Some(parent) = path.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        let _ = std::fs::write(&path, text);
                    }
                    Ok(None) => {
                        let _ = std::fs::remove_file(&path);
                    }
                    Err(e) => eprintln!("[senku] folder write-back of {} failed: {e}", change.doc_id),
                }
            }),
        );
    }

    fn upsert_from_disk(&self, rel: &str) {
        upsert(&self.engine, &self.root, rel);
    }

    fn md_files_under(&self, dir: &Path) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(current) = stack.pop() {
            for entry in std::fs::read_dir(&current)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
                    if let Ok(rel) = path.strip_prefix(&self.root) {
                        // doc ids use forward slashes regardless of the OS
                        out.push(rel.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
        Ok(out)
    }
}

fn rel_of(root: &Path, path: &Path) -> Option<String> {
    if path.extension().and_then(|e| e.to_str()) != Some("md") {
        return None;
    }
    let rel = path.strip_prefix(root).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    Some(rel.to_string_lossy().replace('\\', "/"))
}

fn setup_watcher(engine: &Arc<Engine>, root: &Path) -> Result<notify::RecommendedWatcher> {
    let (tx, rx) = mpsc::channel::<String>();
    let watcher_root = root.to_path_buf();
    let mut watcher = notify::recommended_watcher(move |res: std::result::Result<notify::Event, notify::Error>| {
        if let Ok(event) = res {
            for path in &event.paths {
                if let Some(rel) = rel_of(&watcher_root, path) {
                    tx.send(rel).ok();
                }
            }
        }
    })
    .map_err(|e| Error::Protocol(format!("file watcher: {e}")))?;
    watcher
        .watch(root, RecursiveMode::Recursive)
        .map_err(|e| Error::Protocol(format!("watch {root:?}: {e}")))?;

    let engine = engine.clone();
    let root = root.to_path_buf();
    std::thread::spawn(move || {
        let mut pending: BTreeSet<String> = BTreeSet::new();
        loop {
            match rx.recv_timeout(DEBOUNCE) {
                Ok(rel) => {
                    pending.insert(rel);
                    // drain everything already queued
                    while let Ok(more) = rx.try_recv() {
                        pending.insert(more);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            for rel in std::mem::take(&mut pending) {
                if root.join(&rel).exists() {
                    upsert(&engine, &root, &rel);
                } else {
                    match engine.get_text(COLLECTION, &rel) {
                        Ok(Some(_)) => {
                            if let Err(e) = engine.delete(COLLECTION, &rel) {
                                eprintln!("[senku] folder delete of {rel} failed: {e}");
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    });
    Ok(watcher)
}

fn upsert(engine: &Arc<Engine>, root: &Path, rel: &str) {
    let path = root.join(rel);
    let Ok(bytes) = std::fs::read(&path) else { return };
    let Ok(content) = String::from_utf8(bytes) else {
        eprintln!("[senku] skipping non-utf8 file {rel}");
        return;
    };
    match engine.get_text(COLLECTION, rel) {
        Ok(Some(current)) if current == content => {}
        Ok(_) => {
            if let Err(e) = engine.put_text(COLLECTION, rel, &content) {
                eprintln!("[senku] folder upload of {rel} failed: {e}");
            }
        }
        Err(e) => eprintln!("[senku] folder read of {rel} failed: {e}"),
    }
}
