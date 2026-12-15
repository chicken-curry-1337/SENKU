//! M4 acceptance (spec 11): journal stays bounded via compaction; a new
//! device bootstraps from a compacted journal through SNAPSHOT; a device
//! silent past the watermark catches up with snapshot + tail; a depot
//! reconnect loop delivers asynchronous catch-up; the HTTP bridge serves
//! /status /pull /push /pair over TLS with a Bearer token.
use serde_json::{json, Value};
use senku::{Config, Engine};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

fn open(dir: &tempfile::TempDir, name: &str, listen: bool) -> senku::Result<Engine> {
    let cfg = Config {
        device_name: name.to_string(),
        listen: if listen { Some("127.0.0.1:0".parse().unwrap()) } else { None },
        ..Default::default()
    };
    Engine::open(dir.path().join("senku.db"), cfg)
}

fn pair(a: &Engine, b: &Engine) {
    a.add_peer(&b.pair_qr().unwrap()).unwrap();
    b.add_peer(&a.pair_qr().unwrap()).unwrap();
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !cond() {
        if std::time::Instant::now() > deadline {
            panic!("timeout waiting for: {what}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test]
async fn compaction_bounds_journal_and_bootstraps_new_devices() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "depot", true).unwrap();
    let b = open(&dir_b, "laptop", false).unwrap();
    pair(&a, &b);

    for i in 0..20 {
        a.put("notes", &format!("note-{i}.md"), json!({"i": i})).unwrap();
    }
    b.sync_once(a.local_addr().unwrap()).await.unwrap();
    let before = a.op_count().unwrap();

    // B is fresh (synced seconds ago): compaction trims to its watermark
    let stats = a.compact().unwrap();
    assert!(stats.pruned > 0, "compaction must prune");
    assert!(a.op_count().unwrap() < before, "journal stays bounded");
    assert_eq!(a.get("notes", "note-19.md").unwrap(), Some(json!({"i": 19})), "docs survive");

    // a brand-new device with the already-compacted journal bootstraps
    // through SNAPSHOT (spec 11, M4)
    let c = open(&dir_c, "phone", false).unwrap();
    pair(&a, &c);
    c.sync_once(a.local_addr().unwrap()).await.unwrap();
    for i in 0..20 {
        assert_eq!(
            c.get("notes", &format!("note-{i}.md")).unwrap(),
            Some(json!({"i": i})),
            "doc {i} must arrive via snapshot"
        );
    }
    let compacted = c.status().unwrap().compacted;
    assert_eq!(
        compacted.get(&a.device_id_hex()).copied().unwrap_or(0),
        21, // announce + 20 puts
        "the base must be installed on the receiver"
    );

    // tail ops continue past the base on both sides without chain breaks
    a.put("notes", "note-20.md", json!({"i": 20})).unwrap();
    c.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(c.get("notes", "note-20.md").unwrap(), Some(json!({"i": 20})));
}

#[tokio::test]
async fn stale_device_catches_up_with_snapshot_and_tail() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "desktop", true).unwrap();
    let b = open(&dir_b, "laptop", false).unwrap();
    pair(&a, &b);

    for i in 0..5 {
        a.put("notes", &format!("early-{i}.md"), json!({"i": i})).unwrap();
    }
    b.sync_once(a.local_addr().unwrap()).await.unwrap();

    // laptop goes dark; the desktop keeps working and compacts everything
    for i in 5..10 {
        a.put("notes", &format!("late-{i}.md"), json!({"i": i})).unwrap();
    }
    std::thread::sleep(Duration::from_millis(1100));
    let stats = a.compact_stale_after(Duration::ZERO).unwrap();
    assert!(stats.pruned > 0, "stale peers fall outside the watermark");

    // the returning laptop is below the watermark: snapshot + (empty) tail
    b.sync_once(a.local_addr().unwrap()).await.unwrap();
    for i in 0..10 {
        let doc = if i < 5 { format!("early-{i}.md") } else { format!("late-{i}.md") };
        assert_eq!(
            b.get("notes", &doc).unwrap(),
            Some(json!({"i": i})),
            "{doc} must arrive via snapshot"
        );
    }
    let compacted = b.status().unwrap().compacted;
    assert!(*compacted.get(&a.device_id_hex()).unwrap_or(&0) >= 11);
}

#[tokio::test(flavor = "multi_thread")]
async fn depot_reconnect_loop_delivers_async_catchup() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = Arc::new(open(&dir_a, "depot", true).unwrap());
    for i in 0..5 {
        a.put("notes", &format!("d-{i}.md"), json!({"i": i})).unwrap();
    }
    let a_addr = a.local_addr().unwrap();
    let qr = a.pair_qr().unwrap();
    let a2 = a.clone();
    let server = tokio::spawn(async move {
        let _ = a2;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let _ = server;
    let qr_a = qr;

    let b = {
        let dir_b = dir_b;
        let cfg = Config {
            device_name: "laptop".into(),
            depot: Some(a_addr),
            ..Default::default()
        };
        Engine::open(dir_b.path().join("senku.db"), cfg).unwrap()
    };
    b.add_peer(&qr_a).unwrap();
    a.add_peer(&b.pair_qr().unwrap()).unwrap();

    wait_for("depot loop pulls the journal", || b.op_count().unwrap() > 0);
    wait_for("docs arrive via depot", || b.get("notes", "d-4.md").unwrap() == Some(json!({"i": 4})));
}

// --- bridge over TLS ---

fn tls_client(cert_der: Vec<u8>) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(cert_der)).unwrap();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config).into()
}

async fn https(
    connector: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&str>,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = connector.connect("senku-bridge".try_into().unwrap(), tcp).await.unwrap();
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: senku-bridge\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status: u16 = text.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

#[tokio::test(flavor = "multi_thread")]
async fn bridge_serves_status_pair_push_pull_over_tls() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = Engine::open(
        dir_a.path().join("a.db"),
        Config {
            device_name: "desktop-bridge".into(),
            listen: Some("127.0.0.1:0".parse().unwrap()),
            bridge: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        },
    )
    .unwrap();
    let b = open(&dir_b, "phone", false).unwrap();
    a.put("notes", "bridge-doc.md", json!({"v": 42})).unwrap();

    let addr = a.bridge_addr().expect("bridge listening");
    let info = a.bridge_info().unwrap();
    let connector = tls_client(info.cert_der.clone());

    // no token -> 401
    let (status, _) = https(&connector, addr, "GET", "/status", "wrong", None).await;
    assert_eq!(status, 401, "bad bearer must be rejected");

    // status
    let (status, body) = https(&connector, addr, "GET", "/status", &info.token, None).await;
    assert_eq!(status, 200);
    let st: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(st["protocol"], 1);
    assert_eq!(st["engine"]["device_id"], a.device_id_hex());

    // pair the phone through the bridge (spec 9.2 /pair)
    let qr = b.pair_qr().unwrap();
    let (status, body) = https(
        &connector,
        addr,
        "POST",
        "/pair",
        &info.token,
        Some(&format!("{{\"qr_payload\": {}}}", Value::String(qr))),
    )
    .await;
    assert_eq!(status, 200, "pair failed: {body}");
    let paired: Value = serde_json::from_str(&body).unwrap();
    let bridge_pubkey = paired["pubkey"].as_str().expect("pubkey in pair response");
    let bridge_qr = format!(
        "{{\"v\":1,\"name\":\"bridge\",\"pubkey\":\"{bridge_pubkey}\",\"token\":\"bridge\"}}"
    );
    b.add_peer(&bridge_qr).unwrap();

    // push the phone's ops (signed) through /push
    b.put("notes", "from-phone.md", json!({"phone": true})).unwrap();
    let ops = b.export_ops().unwrap();
    let push_body = serde_json::to_string(&json!({ "ops": ops })).unwrap();
    let (status, body) = https(&connector, addr, "POST", "/push", &info.token, Some(&push_body)).await;
    assert_eq!(status, 200, "push failed: {body}");
    let pushed: Value = serde_json::from_str(&body).unwrap();
    assert!(pushed["applied"].as_u64().unwrap() >= 2, "announce + put must apply: {pushed}");
    assert_eq!(
        a.get("notes", "from-phone.md").unwrap(),
        Some(json!({"phone": true})),
        "pushed op must reach the engine"
    );

    // pull everything the bridge knows
    let (status, body) = https(
        &connector,
        addr,
        "POST",
        "/pull",
        &info.token,
        Some("{\"have\":{}}"),
    )
    .await;
    assert_eq!(status, 200);
    let pulled: Value = serde_json::from_str(&body).unwrap();
    let ops = pulled["ops"].as_array().unwrap();
    assert!(ops.len() >= 3, "bridge must serve its journal: {pulled}");
    assert!(ops.iter().any(|op| op["doc_id"] == "bridge-doc.md"));
    assert!(pulled["cursor"].is_null(), "everything fits one batch");

    // snapshot endpoint exists for compacted depots
    let (status, body) = https(&connector, addr, "GET", "/snapshot", &info.token, None).await;
    assert_eq!(status, 200);
    let snap: Value = serde_json::from_str(&body).unwrap();
    assert!(!snap["snapshot"].as_str().unwrap().is_empty());
}
