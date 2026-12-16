//! M2 acceptance (spec 11): manual connect works without mDNS; edits on a
//! live link reach the peer's `subscribe` callback within seconds, in both
//! directions, without polling; a dropped link converges on the next
//! connect; revocation cuts live links; mDNS discovery auto-connects paired
//! peers.
use serde_json::json;
use senku::{Change, Config, Engine};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

fn open(dir: &tempfile::TempDir, name: &str, listen: bool, discover: bool) -> senku::Result<Engine> {
    let cfg = Config {
        device_name: name.to_string(),
        listen: if listen {
            Some("0.0.0.0:0".parse().unwrap())
        } else {
            None
        },
        discover,
        ..Default::default()
    };
    Engine::open(dir.path().join("senku.db"), cfg)
}

fn pair(a: &Engine, b: &Engine) {
    a.add_peer(&b.pair_qr().unwrap()).unwrap();
    b.add_peer(&a.pair_qr().unwrap()).unwrap();
}

type Changes = mpsc::UnboundedReceiver<Change>;

fn subscribe(e: &Engine) -> Changes {
    let (tx, rx) = mpsc::unbounded_channel();
    e.subscribe(
        "notes",
        Arc::new(move |c: &Change| {
            tx.send(c.clone()).ok();
        }),
    );
    rx
}

/// Next change that came over the network (local echoes of our own puts are
/// also delivered to subscribers and must be skipped here).
async fn next_change(rx: &mut Changes, what: &str) -> Change {
    loop {
        let c = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect(what)
            .expect(what);
        if c.origin == senku::Origin::Network {
            return c;
        }
    }
}

#[tokio::test]
async fn manual_connect_and_live_push_both_directions() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    // no mDNS anywhere: manual connect is the fallback path (spec 4.1)
    let a = open(&dir_a, "alpha", true, false).unwrap();
    let b = open(&dir_b, "beta", false, false).unwrap();
    pair(&a, &b);

    let stats = b.connect(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(stats.rejected, 0);
    // the live link shows up in status
    let sb = b.status().unwrap();
    assert!(sb.live.contains(&a.device_id_hex()));

    let mut rx_a = subscribe(&a);
    let mut rx_b = subscribe(&b);

    b.put("notes", "from-b.md", json!({"who": "b"})).unwrap();
    let change = next_change(&mut rx_a, "edit on b must reach a's callback").await;
    assert_eq!(change.doc_id, "from-b.md");
    assert_eq!(a.get("notes", "from-b.md").unwrap(), Some(json!({"who": "b"})));

    a.put("notes", "from-a.md", json!({"who": "a"})).unwrap();
    let change = next_change(&mut rx_b, "edit on a must reach b's callback").await;
    assert_eq!(change.doc_id, "from-a.md");
    assert_eq!(b.get("notes", "from-a.md").unwrap(), Some(json!({"who": "a"})));

    // steady state: nothing pending after pushes settled
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(a.get("notes", "from-b.md").unwrap(), b.get("notes", "from-b.md").unwrap());
}

#[tokio::test]
async fn dropped_live_link_converges_on_reconnect() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true, false).unwrap();
    {
        let b = open(&dir_b, "beta", false, false).unwrap();
        pair(&a, &b);
        b.connect(a.local_addr().unwrap()).await.unwrap();
        b.put("notes", "early.md", json!({"n": 1})).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(a.get("notes", "early.md").unwrap(), Some(json!({"n": 1})));
        // dropping the engine cuts its links
    }
    // a keeps working while b is gone
    a.put("notes", "while-away.md", json!({"n": 2})).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    // b comes back from the same database and reconnects
    let b2 = open(&dir_b, "beta", false, false).unwrap();
    b2.connect(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(b2.get("notes", "early.md").unwrap(), Some(json!({"n": 1})));
    assert_eq!(b2.get("notes", "while-away.md").unwrap(), Some(json!({"n": 2})));
    assert_eq!(b2.op_count().unwrap(), a.op_count().unwrap());
}

#[tokio::test]
async fn revocation_cuts_live_links() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true, false).unwrap();
    let b = open(&dir_b, "beta", false, false).unwrap();
    pair(&a, &b);
    b.connect(a.local_addr().unwrap()).await.unwrap();
    b.put("notes", "pre.md", json!(1)).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    a.revoke_peer(&b.device_id_hex(), "gone").unwrap();

    // a's registry no longer has a live link to b
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let st = a.status().unwrap();
        if !st.live.contains(&b.device_id_hex()) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "a still holds a live link to b");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // b learned about its own revocation through the live push
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let st = b.status().unwrap();
        let me = st.peers.iter().find(|p| p.device_id == b.device_id_hex());
        if me.map(|p| p.revoked).unwrap_or(false) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "b never saw its own revocation");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // pre-revoke data stays on a
    assert_eq!(a.get("notes", "pre.md").unwrap(), Some(json!(1)));
}

#[tokio::test(flavor = "multi_thread")]
async fn mdns_discovery_autoconnects_paired_peers() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true, true).unwrap();
    let b = open(&dir_b, "beta", true, true).unwrap();
    pair(&a, &b);

    let mut rx_a = subscribe(&a);
    // both sides browse+announce on _senku._tcp.local. and must find each
    // other, auto-connect, and form a live link without any manual address
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let connected = b.status().unwrap().live.contains(&a.device_id_hex())
            || a.status().unwrap().live.contains(&b.device_id_hex());
        if connected {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "mDNS did not connect the peers in 30s; discovered: {:?} / {:?}",
            a.status().unwrap().discovered,
            b.status().unwrap().discovered
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    b.put("notes", "via-mdns.md", json!({"ok": true})).unwrap();
    let change = next_change(&mut rx_a, "edit must flow over the discovered link").await;
    assert_eq!(change.doc_id, "via-mdns.md");
}

/// Regression (found by the M5 demo): both apps run and discover each other
/// before the user pairs them. Resolved events do not re-fire for running
/// instances, so `add_peer` itself must connect using the mDNS cache.
#[tokio::test]
async fn pairing_after_discovery_connects() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true, true).unwrap();
    let b = open(&dir_b, "beta", true, true).unwrap();
    let mut rx_b = subscribe(&b);

    // phase 1: mDNS resolves both directions, nobody is paired yet
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let seen = a.status().unwrap().discovered.iter().any(|d| {
            d.device_id.as_deref() == Some(&b.device_id_hex())
        });
        if seen {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "a never discovered b; discovered: {:?}",
            a.status().unwrap().discovered
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // phase 2: mutual pairing, like showing each other's QR codes (spec 8);
    // resolved events do not re-fire, so the pairing itself must connect
    b.add_peer(&a.pair_qr().unwrap()).unwrap();
    a.add_peer(&b.pair_qr().unwrap()).unwrap();

    a.put("notes", "late-pair.md", json!({"n": 1})).unwrap();
    let change = next_change(&mut rx_b, "edit must reach the late-paired peer").await;
    assert_eq!(change.doc_id, "late-pair.md");
    assert_eq!(
        b.get("notes", "late-pair.md").unwrap(),
        Some(json!({"n": 1}))
    );
}
