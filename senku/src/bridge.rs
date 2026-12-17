//! HTTP bridge (spec 9.2, 8.6): REST over the same engine for clients
//! without sockets (mobile Obsidian & co). TLS with a self-signed
//! certificate whose SHA-256 fingerprint is pinned in the bridge pairing
//! string; every request needs the Bearer token generated at first start.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::engine::Inner;
use crate::error::{Error, Result};

type HttpResult<T> = std::result::Result<T, (StatusCode, String)>;
use crate::identity;
use crate::oplog;
use crate::proto::WireOp;

pub(crate) const PROTOCOL: u32 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct BridgeInfo {
    pub token: String,
    /// SHA-256 of the certificate DER, hex — pin this in the client
    pub tls_fingerprint: String,
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

/// Load or create the bridge token and self-signed certificate (meta).
pub(crate) fn bridge_material(inner: &Inner) -> Result<BridgeInfo> {
    inner.db.with_tx(|c| {
        let token = match crate::db::meta_get(c, "bridge_token")? {
            Some(t) => String::from_utf8_lossy(&t).to_string(),
            None => {
                let t = identity::random_hex(32)?;
                crate::db::meta_set(c, "bridge_token", t.as_bytes())?;
                t
            }
        };
        let (cert_der, key_der) = match (
            crate::db::meta_get(c, "bridge_cert")?,
            crate::db::meta_get(c, "bridge_key")?,
        ) {
            (Some(cert), Some(key)) if !cert.is_empty() && !key.is_empty() => (cert, key),
            _ => {
                let rcgen::CertifiedKey { cert, signing_key } =
                    rcgen::generate_simple_self_signed(vec!["senku-bridge".into()])
                        .map_err(|e| Error::Crypto(format!("self-signed cert: {e}")))?;
                let cert_der = cert.der().to_vec();
                let key_der = signing_key.serialize_der();
                crate::db::meta_set(c, "bridge_cert", &cert_der)?;
                crate::db::meta_set(c, "bridge_key", &key_der)?;
                (cert_der, key_der)
            }
        };
        let fingerprint = hex::encode(Sha256::digest(&cert_der));
        Ok(BridgeInfo { token, tls_fingerprint: fingerprint, cert_der, key_der })
    })
}

/// Bind the requested address, falling back to an ephemeral port when it
/// is taken (two vaults with the plugin in one Obsidian, a stale process):
/// a busy port must not kill the engine — bridgeInfo/QR show the real one.
fn bind_with_fallback(addr: SocketAddr) -> Result<std::net::TcpListener> {
    match std::net::TcpListener::bind(addr) {
        Ok(l) => Ok(l),
        Err(e) => {
            eprintln!("[senku] bridge bind {addr} failed ({e}); using an ephemeral port");
            std::net::TcpListener::bind(("0.0.0.0", 0))
                .map_err(|e2| Error::Protocol(format!("bridge bind fallback: {e2}")))
        }
    }
}

pub(crate) fn spawn(inner: Arc<Inner>, addr: SocketAddr) -> Result<SocketAddr> {
    let info = bridge_material(&inner)?;
    let token = info.token.clone();
    let app = router(inner, token);

    // bind synchronously so the real (possibly ephemeral) port is known
    // without blocking on the runtime
    let listener = bind_with_fallback(addr)?;
    let bound = listener
        .local_addr()
        .map_err(|e| Error::Protocol(format!("bridge local_addr: {e}")))?;

    tokio::spawn(async move {
        let tls = match axum_server::tls_rustls::RustlsConfig::from_der(
            vec![info.cert_der],
            info.key_der,
        )
        .await
        {
            Ok(tls) => tls,
            Err(e) => {
                eprintln!("[senku] bridge tls config failed: {e}");
                return;
            }
        };
        let server = match axum_server::from_tcp_rustls(listener, tls) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[senku] bridge listener failed: {e}");
                return;
            }
        };
        if let Err(e) = server.serve(app.into_make_service()).await {
            eprintln!("[senku] bridge stopped: {e}");
        }
    });
    Ok(bound)
}

/// Plain-HTTP listener for LAN clients that cannot accept the self-signed
/// TLS certificate (Obsidian mobile's requestUrl on Android rejects it,
/// even for CAs installed into the system store). Same routes, same Bearer
/// token; phone ops stay end-to-end signed (ed25519), so integrity and
/// authenticity hold — only transport encryption is given up, which is why
/// this listener is meant for the home LAN.
pub(crate) fn spawn_plain(inner: Arc<Inner>, addr: SocketAddr) -> Result<SocketAddr> {
    let info = bridge_material(&inner)?;
    let app = router(inner, info.token);

    let listener = bind_with_fallback(addr)?;
    let bound = listener
        .local_addr()
        .map_err(|e| Error::Protocol(format!("bridge local_addr: {e}")))?;

    tokio::spawn(async move {
        let server = match axum_server::from_tcp(listener) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[senku] plain bridge listener failed: {e}");
                return;
            }
        };
        if let Err(e) = server.serve(app.into_make_service()).await {
            eprintln!("[senku] plain bridge stopped: {e}");
        }
    });
    Ok(bound)
}

/// Routes + Bearer auth shared by the TLS and plain-HTTP listeners.
fn router(inner: Arc<Inner>, token: String) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/pull", post(pull))
        .route("/push", post(push))
        .route("/pair", post(pair))
        .route("/snapshot", get(snapshot))
        .layer(axum::middleware::from_fn(move |req, next| {
            let token = token.clone();
            async move { auth(req, next, &token).await }
        }))
        .with_state(inner)
}

async fn auth(
    req: axum::extract::Request,
    next: axum::middleware::Next,
    token: &str,
) -> axum::response::Response {
    let ok = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|v| v == format!("Bearer {token}"))
        .unwrap_or(false);
    if !ok {
        return (StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response();
    }
    next.run(req).await
}

use axum::response::IntoResponse;

async fn status(State(inner): State<Arc<Inner>>) -> HttpResult<Json<Value>> {
    let st = inner.status_json().map_err(er)?;
    Ok(Json(json!({
        "protocol": PROTOCOL,
        "engine": st,
    })))
}

#[derive(Deserialize)]
struct PullRequest {
    have: Option<std::collections::BTreeMap<String, u64>>,
    cursor: Option<Value>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Range {
    device: String,
    from: u64,
    to: u64,
}

async fn pull(
    State(inner): State<Arc<Inner>>,
    Json(req): Json<PullRequest>,
) -> HttpResult<Json<Value>> {
    let ranges: Vec<Range> = if let Some(cursor) = req.cursor {
        serde_json::from_value(cursor).map_err(|e| er(Error::Json(e)))?
    } else {
        let have = req.have.unwrap_or_default();
        inner
            .db
            .with(|c| {
                let summary = oplog::summary(c)?;
                let upto = oplog::compact_upto(c)?;
                let mut out = Vec::new();
                for (dev, entry) in &summary {
                    let from = have.get(dev).copied().unwrap_or(0) + 1;
                    let cu = upto.get(dev).copied().unwrap_or(0);
                    let from = from.max(cu + 1); // tail only: pre-watermark ops are gone
                    if entry.last_seq >= from {
                        out.push(Range { device: dev.clone(), from, to: entry.last_seq });
                    }
                }
                Ok::<_, Error>(out)
            })
            .map_err(er)?
    };

    let mut ops: Vec<Value> = Vec::new();
    let mut rest = ranges;
    let mut budget = 500usize;
    while budget > 0 && !rest.is_empty() {
        let r = &mut rest[0];
        let dev = hex::decode(&r.device).map_err(|_| er(Error::Protocol("bad hex".into())))?;
        let batch = inner
            .db
            .with(|c| oplog::ops_range(c, &dev, r.from, r.to, budget))
            .map_err(er)?;
        let Some(last) = batch.last().map(|o| o.seq) else {
            rest.remove(0);
            continue;
        };
        for op in batch {
            let wire = WireOp::from_op(&op).map_err(er)?;
            ops.push(serde_json::to_value(&wire).map_err(|e| er(Error::Json(e)))?);
            budget -= 1;
        }
        r.from = last + 1;
        if r.from > r.to {
            rest.remove(0);
        }
    }
    let cursor = if rest.is_empty() { Value::Null } else { serde_json::to_value(&rest).unwrap() };
    Ok(Json(json!({ "ops": ops, "cursor": cursor })))
}

async fn push(
    State(inner): State<Arc<Inner>>,
    Json(body): Json<Value>,
) -> HttpResult<Json<Value>> {
    let ops: Vec<WireOp> = body
        .get("ops")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| er(Error::Json(e)))?
        .unwrap_or_default();
    let (applied, rejected) = inner.apply_remote(&ops).map_err(er)?;
    Ok(Json(json!({ "applied": applied, "rejected": rejected })))
}

async fn pair(
    State(inner): State<Arc<Inner>>,
    Json(body): Json<Value>,
) -> HttpResult<Json<Value>> {
    let qr = body
        .get("qr_payload")
        .and_then(|v| v.as_str())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "qr_payload missing".to_string()))?
        .to_string();
    inner.add_peer_inner(&qr).map_err(er)?;
    Ok(Json(json!({
        "ok": true,
        "device_id": hex::encode(&inner.device_id),
        "pubkey": hex::encode(inner.keys.pubkey()),
        "name": inner.device_name,
    })))
}

async fn snapshot(
    State(inner): State<Arc<Inner>>,
) -> HttpResult<Json<Value>> {
    let body = crate::snapshot::build(&inner).map_err(er)?;
    let bytes = serde_json::to_vec(&body).map_err(|e| er(Error::Json(e)))?;
    Ok(Json(json!({ "snapshot": hex::encode(bytes) })))
}

fn er(e: Error) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}
