//! senku as a native Node.js module (spec 10.1): the Obsidian desktop plugin
//! loads the engine directly instead of running a separate daemon. Documents
//! map onto the "files" collection, doc_id = vault-relative path, body =
//! CRDT text (spec 10.2).

use napi::bindgen_prelude::*;
use napi::JsFunction;
use napi::threadsafe_function::{ErrorStrategy, ThreadsafeFunction, ThreadsafeFunctionCallMode};
use senku::{Change, Config, Engine, Origin, SyncStats};
use std::sync::Arc;

#[macro_use]
extern crate napi_derive;

/// The engine plus the tokio runtime its background tasks live on. Field
/// order matters: the engine is dropped first and takes its tasks with it.
#[napi]
pub struct NotesNode {
    engine: Engine,
    runtime: tokio::runtime::Runtime,
}

#[napi(object)]
pub struct SyncResult {
    pub sent: u32,
    pub received: u32,
    pub applied: u32,
    pub rejected: u32,
}

fn e(err: senku::Error) -> napi::Error {
    napi::Error::new(Status::GenericFailure, format!("{err}"))
}

fn stats_of(s: SyncStats) -> SyncResult {
    SyncResult {
        sent: s.sent as u32,
        received: s.received as u32,
        applied: s.applied as u32,
        rejected: s.rejected as u32,
    }
}

#[napi(object, js_name = "BridgeInfo")]
pub struct BridgeInfoJs {
    pub addr: String,
    /// plain-HTTP listener URL host:port (LAN mode for phones that reject
    /// the self-signed cert), null when disabled
    pub http_addr: Option<String>,
    pub token: String,
    pub tls_fingerprint: String,
}

#[napi]
impl NotesNode {    /// Open (or create) a local database. Instant and fully offline. The
    /// engine always accepts incoming sync sessions; when `discover` is
    /// true it also announces itself and finds paired peers via mDNS.
    #[napi(factory)]
    pub fn open(path: String, name: String, discover: bool) -> Result<Self> {
        let runtime = tokio::runtime::Runtime::new()
            .map_err(|err| napi::Error::new(Status::GenericFailure, format!("runtime: {err}")))?;
        let engine = runtime.block_on(async {
            let listen = Some("0.0.0.0:0".parse().expect("valid addr"));
            Engine::open(
                &path,
                Config { device_name: name, listen, discover, ..Default::default() },
            )
        })
        .map_err(e)?;
        Ok(NotesNode { engine, runtime })
    }

    /// Same as `open`, plus an HTTPS bridge on `bridge_port` (spec 9.2,
    /// 10.4): mobile Obsidian (no Node, no sockets) connects to it as an
    /// HTTP client. `http_port` adds a plain-HTTP listener on the LAN for
    /// phones whose network stack rejects the self-signed certificate
    /// (Android): same Bearer auth, ops stay end-to-end signed. 0/undefined
    /// disables it. Call `bridgeInfo()` for the URLs and token.
    #[napi(factory, js_name = "openWithBridge")]
    pub fn open_with_bridge(
        path: String,
        name: String,
        discover: bool,
        bridge_port: u16,
        http_port: Option<u16>,
    ) -> Result<Self> {
        let runtime = tokio::runtime::Runtime::new()
            .map_err(|err| napi::Error::new(Status::GenericFailure, format!("runtime: {err}")))?;
        let engine = runtime.block_on(async {
            let listen = Some("0.0.0.0:0".parse().expect("valid addr"));
            let bridge = Some(format!("0.0.0.0:{bridge_port}").parse().expect("valid addr"));
            let bridge_http = http_port
                .filter(|p| *p > 0)
                .map(|p| format!("0.0.0.0:{p}").parse().expect("valid addr"));
            Engine::open(
                &path,
                Config { device_name: name, listen, discover, bridge, bridge_http, ..Default::default() },
            )
        })
        .map_err(e)?;
        Ok(NotesNode { engine, runtime })
    }

    /// Bridge endpoint info (`null` when no bridge is running).
    #[napi(js_name = "bridgeInfo")]
    pub fn bridge_info(&self) -> Result<Option<BridgeInfoJs>> {
        let info = self.engine.bridge_endpoint().map_err(e)?;
        Ok(info.map(|i| BridgeInfoJs {
            addr: i.addr,
            http_addr: i.http_addr,
            token: i.token,
            tls_fingerprint: i.tls_fingerprint,
        }))
    }

    #[napi(getter)]
    pub fn device_id(&self) -> String {
        self.engine.device_id_hex()
    }

    /// The local listen address ("ip:port"), for manual `connect` from the
    /// other device when mDNS is unavailable (restricted multicast).
    #[napi(getter)]
    pub fn addr(&self) -> String {
        self.engine
            .status()
            .map(|s| s.listen.map(|a| a.to_string()).unwrap_or_default())
            .unwrap_or_default()
    }

    /// Pairing payload to show as a QR on this device (spec 8.2, 10.3).
    #[napi(js_name = "pairQr")]
    pub fn pair_qr(&self) -> Result<String> {
        self.engine.pair_qr().map_err(e)
    }

    /// Enroll the device described by a pairing payload.
    #[napi(js_name = "addPeer")]
    pub fn add_peer(&self, qr: String) -> Result<()> {
        self.engine.add_peer(&qr).map_err(e)
    }

    /// Replace the text of a document (CRDT merge, character-level).
    #[napi(js_name = "putText")]
    pub fn put_text(&self, doc: String, text: String) -> Result<()> {
        self.engine.put_text("files", &doc, &text).map_err(e)
    }

    #[napi(js_name = "getText")]
    pub fn get_text(&self, doc: String) -> Result<Option<String>> {
        self.engine.get_text("files", &doc).map_err(e)
    }

    #[napi(js_name = "delete")]
    pub fn delete(&self, doc: String) -> Result<()> {
        self.engine.delete("files", &doc).map_err(e)
    }

    /// Ids of all live documents, sorted.
    #[napi(js_name = "listDocs")]
    pub fn list_docs(&self) -> Result<Vec<String>> {
        self.engine.list_docs("files").map_err(e)
    }

    /// One-shot sync session plus a live link that stays open (spec 7.1).
    #[napi]
    pub fn connect(&self, addr: String) -> Result<SyncResult> {
        let stats = self.runtime.block_on(self.engine.sync_once(addr)).map_err(e)?;
        Ok(stats_of(stats))
    }

    /// Status (peers, discovered, live links, pending ops) as a JSON string.
    #[napi(js_name = "statusJson")]
    pub fn status_json(&self) -> Result<String> {
        let status = self.engine.status().map_err(e)?;
        serde_json::to_string_pretty(&status)
            .map_err(|err| napi::Error::new(Status::GenericFailure, format!("json: {err}")))
    }

    /// Structural conflicts ("deleted vs edited" and friends) as a JSON
    /// string; ordinary text edits never appear here, CRDT merges them
    /// (spec 10.3).
    #[napi(js_name = "listConflicts")]
    pub fn list_conflicts(&self) -> Result<String> {
        let list = self.engine.list_conflicts(Some("files")).map_err(e)?;
        let rows: Vec<serde_json::Value> = list
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.id,
                    "collection": c.collection,
                    "doc_id": c.doc_id,
                    "reason": c.reason,
                    "ts": c.ts,
                })
            })
            .collect();
        serde_json::to_string(&serde_json::Value::Array(rows))
            .map_err(|err| napi::Error::new(Status::GenericFailure, format!("json: {err}")))
    }

    /// Live change notifications for the "files" collection: callback gets
    /// `(collection, docId, origin)` where origin is "local" or "network".
    /// Fired on edits and deletes, from local actions and remote sync alike
    /// (spec 10.6, reverse flow).
    #[napi(js_name = "subscribe")]
    pub fn subscribe(&self, callback: JsFunction) -> Result<()> {
        let tsfn: ThreadsafeFunction<(String, String, String), ErrorStrategy::Fatal> =
            callback.create_threadsafe_function(0, |ctx| {
                let (collection, doc, origin) = ctx.value;
                Ok(vec![collection, doc, origin])
            })?;
        self.engine.subscribe(
            "files",
            Arc::new(move |c: &Change| {
                let origin = match c.origin {
                    Origin::Local => "local",
                    Origin::Network => "network",
                };
                tsfn.call(
                    (c.collection.clone(), c.doc_id.clone(), origin.to_string()),
                    ThreadsafeFunctionCallMode::Blocking,
                );
            }),
        );
        Ok(())
    }
}

