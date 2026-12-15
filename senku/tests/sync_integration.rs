use serde_json::{json, Value};
use senku::{Config, Engine, Origin, SyncStats};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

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
async fn concurrent_edits_converge_and_park_loser() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", false).unwrap();
    pair(&a, &b);

    // offline edits of the same doc on both devices before any sync
    a.put("notes", "plan.md", json!({"v": "from-alpha"})).unwrap();
    b.put("notes", "plan.md", json!({"v": "from-beta"})).unwrap();

    let stats = b.sync_once(a.local_addr().unwrap()).await.unwrap();
    // each journal holds announce + put at this point
    assert_eq!(stats.received, 2);
    assert_eq!(stats.sent, 2);
    assert_eq!(stats.applied, 2);
    assert_eq!(stats.rejected, 0);

    let va = a.get("notes", "plan.md").unwrap();
    let vb = b.get("notes", "plan.md").unwrap();
    assert_eq!(va, vb, "states must converge");

    // winner is deterministic: both lamports are 2, higher device_id wins
    let expected = if a.device_id_hex() > b.device_id_hex() {
        json!({"v": "from-alpha"})
    } else {
        json!({"v": "from-beta"})
    };
    assert_eq!(va, Some(expected));

    // the losing value is parked in conflicts on both sides, never dropped
    assert!(!a.list_conflicts(Some("notes")).unwrap().is_empty());
    assert!(!b.list_conflicts(Some("notes")).unwrap().is_empty());

    // peers know about each other
    let sb = b.status().unwrap();
    assert!(sb.peers.iter().any(|p| p.device_id == a.device_id_hex() && p.paired));
}

#[tokio::test]
async fn second_sync_is_idempotent_and_delete_propagates() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", false).unwrap();
    pair(&a, &b);

    a.put("notes", "1.md", json!({"n": 1})).unwrap();
    a.put("notes", "2.md", json!({"n": 2})).unwrap();

    let s1 = b.sync_once(a.local_addr().unwrap()).await.unwrap();
    // announce + 2 puts travel
    assert_eq!(s1.received, 3);
    assert_eq!(b.get("notes", "1.md").unwrap(), Some(json!({"n": 1})));
    assert_eq!(b.get("notes", "2.md").unwrap(), Some(json!({"n": 2})));

    // nothing changed on either side: second sync moves zero ops
    let s2 = b.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(s2, SyncStats { sent: 0, received: 0, applied: 0, rejected: 0 });

    // delete on the server side reaches the client on the next sync
    a.delete("notes", "1.md").unwrap();
    let s3 = b.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(s3.received, 1);
    assert_eq!(b.get("notes", "1.md").unwrap(), None);
    assert_eq!(b.get("notes", "2.md").unwrap(), Some(json!({"n": 2})));
    assert_eq!(a.op_count().unwrap(), b.op_count().unwrap());
}

#[tokio::test]
async fn subscribe_sees_network_changes_without_polling() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", false).unwrap();
    pair(&a, &b);

    let hits = Arc::new(AtomicUsize::new(0));
    let origins: Arc<Mutex<Vec<Origin>>> = Arc::new(Mutex::new(Vec::new()));
    let (h, o) = (hits.clone(), origins.clone());
    a.subscribe(
        "notes",
        Arc::new(move |c| {
            h.fetch_add(1, Ordering::SeqCst);
            o.lock().unwrap().push(c.origin);
        }),
    );

    b.put("notes", "remote.md", json!({"r": true})).unwrap();
    b.sync_once(a.local_addr().unwrap()).await.unwrap();

    assert_eq!(a.get("notes", "remote.md").unwrap(), Some(json!({"r": true})));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(*origins.lock().unwrap() == vec![Origin::Network]);
}

#[tokio::test]
async fn edits_from_both_sides_merge_in_one_session() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", false).unwrap();
    pair(&a, &b);

    // different docs on each side, one shared doc edited on both
    a.put("notes", "only-a.md", json!({"src": "a"})).unwrap();
    b.put("notes", "only-b.md", json!({"src": "b"})).unwrap();
    a.put("notes", "shared.md", json!({"v": 1})).unwrap();
    // b's edit of shared.md happens after a's op arrived via a first sync
    b.sync_once(a.local_addr().unwrap()).await.unwrap();
    b.put("notes", "shared.md", json!({"v": 2})).unwrap();

    let s = b.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(s.received, 0, "a has nothing new for b");
    // a already has b's announce and first put; only the new edit travels
    assert_eq!(s.sent, 1);

    assert_eq!(a.get("notes", "only-b.md").unwrap(), Some(json!({"src": "b"})));
    assert_eq!(a.get("notes", "shared.md").unwrap(), Some(json!({"v": 2})));
    assert_eq!(b.get("notes", "only-a.md").unwrap(), Some(json!({"src": "a"})));
    assert_eq!(a.op_count().unwrap(), b.op_count().unwrap());
}

#[tokio::test]
async fn status_reports_pending_ops() {
    let dir = tempfile::tempdir().unwrap();
    let e = open(&dir, "solo", false).unwrap();
    e.put("notes", "1.md", json!(1)).unwrap();
    e.put("notes", "2.md", json!(2)).unwrap();
    let st = e.status().unwrap();
    // announce + 2 unsent puts
    assert_eq!(st.pending_ops, 3);
    assert_eq!(st.last_sync, None);
    // only our own registry row — no peers yet, nothing discovered, no links
    assert_eq!(st.peers.len(), 1);
    assert_eq!(st.peers[0].device_id, e.device_id_hex());
    assert!(st.discovered.is_empty());
    assert!(st.live.is_empty());
    let _unused: Option<Value> = None;
}
