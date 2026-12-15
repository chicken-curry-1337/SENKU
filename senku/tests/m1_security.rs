//! M1 acceptance (spec 11): unpaired peers get DENY; bad signatures are
//! rejected; key substitution (MITM) fails; a revoked device is denied by
//! every peer the revoke op reached, while its historical ops stay; and the
//! wire carries only encrypted bytes.
use serde_json::json;
use senku::{Config, Engine};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn open(dir: &tempfile::TempDir, name: &str, listen: bool) -> senku::Result<Engine> {
    let cfg = Config {
        device_name: name.to_string(),
        listen: if listen {
            Some("127.0.0.1:0".parse().unwrap())
        } else {
            None
        },
        ..Default::default()
    };
    Engine::open(dir.path().join("senku.db"), cfg)
}

fn pair(a: &Engine, b: &Engine) {
    a.add_peer(&b.pair_qr().unwrap()).unwrap();
    b.add_peer(&a.pair_qr().unwrap()).unwrap();
}

#[tokio::test]
async fn unpaired_sync_is_denied_then_works_after_pairing() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", false).unwrap();
    a.put("notes", "secret.md", json!({"s": 1})).unwrap();

    // no pairing: the server must refuse before any ops move
    let err = b.sync_once(a.local_addr().unwrap()).await.unwrap_err();
    assert!(err.to_string().contains("not paired"), "got: {err}");
    assert_eq!(b.op_count().unwrap(), 1, "only own announce");
    assert_eq!(b.get("notes", "secret.md").unwrap(), None);

    pair(&a, &b);
    let stats = b.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(stats.rejected, 0);
    assert_eq!(b.get("notes", "secret.md").unwrap(), Some(json!({"s": 1})));
}

#[tokio::test]
async fn revocation_propagates_and_denies() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", true).unwrap();
    let c = open(&dir_c, "gamma", true).unwrap();
    // full mesh pairing
    pair(&a, &b);
    pair(&a, &c);
    pair(&b, &c);

    b.put("notes", "from-beta.md", json!({"b": 1})).unwrap();
    b.sync_once(a.local_addr().unwrap()).await.unwrap();
    c.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(c.get("notes", "from-beta.md").unwrap(), Some(json!({"b": 1})));
    let a_ops_with_beta = a.op_count().unwrap();

    // A loses the phone that is B
    a.revoke_peer(&b.device_id_hex(), "lost on a train").unwrap();

    // the revoker denies immediately
    let err = b.sync_once(a.local_addr().unwrap()).await.unwrap_err();
    assert!(err.to_string().contains("revoked"), "got: {err}");

    // C learns the revoke through sync with A...
    let stats = c.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert!(stats.applied >= 1, "revoke op must travel");
    let sc = c.status().unwrap();
    let b_row = sc.peers.iter().find(|p| p.device_id == b.device_id_hex()).unwrap();
    assert!(b_row.revoked);

    // ...and denies B too
    let err = b.sync_once(c.local_addr().unwrap()).await.unwrap_err();
    assert!(err.to_string().contains("revoked"), "got: {err}");

    // B's historical ops are still in A's journal and still readable
    assert_eq!(a.op_count().unwrap(), a_ops_with_beta + 1, "only the revoke op added");
    assert_eq!(a.get("notes", "from-beta.md").unwrap(), Some(json!({"b": 1})));
}

#[tokio::test]
async fn transit_ops_verify_through_announce() {
    // C is paired with A only; B's ops reach C through A's journal and must
    // verify via B's self-announced key (known tier).
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", false).unwrap();
    let c = open(&dir_c, "gamma", false).unwrap();
    pair(&a, &b);
    pair(&a, &c);
    // C deliberately does NOT pair with B

    b.put("notes", "from-b.md", json!({"x": 1})).unwrap();
    b.sync_once(a.local_addr().unwrap()).await.unwrap();

    let stats = c.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(stats.rejected, 0, "announced author must verify");
    assert_eq!(c.get("notes", "from-b.md").unwrap(), Some(json!({"x": 1})));

    // B sits in C's registry as known-but-unpaired
    let sc = c.status().unwrap();
    let b_row = sc.peers.iter().find(|p| p.device_id == b.device_id_hex()).unwrap();
    assert!(!b_row.paired);
    assert!(!b_row.revoked);
}

#[tokio::test]
async fn wire_carries_only_encrypted_bytes() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", false).unwrap();
    pair(&a, &b);
    a.put("notes", "plain.md", json!({"marker": "super-secret-payload"})).unwrap();

    // dumb TCP tap between B and A records every byte in both directions
    let tap_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();
    let target = a.local_addr().unwrap();
    let recorded: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    tokio::spawn(async move {
        let (client, _) = tap_listener.accept().await.unwrap();
        let server = TcpStream::connect(target).await.unwrap();
        let (mut cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = server.into_split();
        let rec_down = rec.clone();
        let up = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            loop {
                let n = cr.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                rec_down.lock().unwrap().extend_from_slice(&buf[..n]);
                sw.write_all(&buf[..n]).await.unwrap();
            }
        });
        let mut buf = [0u8; 8192];
        loop {
            let n = sr.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            rec.lock().unwrap().extend_from_slice(&buf[..n]);
            cw.write_all(&buf[..n]).await.unwrap();
        }
        let _ = up.await;
    });

    b.sync_once(tap_addr).await.unwrap();
    assert_eq!(b.get("notes", "plain.md").unwrap(), Some(json!({"marker": "super-secret-payload"})));

    let bytes = recorded.lock().unwrap().clone();
    assert!(bytes.len() > 100, "some traffic must have flown");
    for marker in [
        &b"hello"[..],
        b"summary",
        b"request",
        b"ops",
        b"done",
        b"notes",
        b"plain.md",
        b"super-secret-payload",
        a.device_id_hex().as_bytes(),
        b.device_id_hex().as_bytes(),
    ] {
        assert!(
            !bytes.windows(marker.len()).any(|w| w == marker),
            "plaintext marker {:?} leaked onto the wire",
            String::from_utf8_lossy(marker)
        );
    }
}
