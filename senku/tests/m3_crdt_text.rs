//! M3 acceptance (spec 11): the same line of a text document edited offline
//! on two devices -> after sync BOTH edits are visible, merged character by
//! character, with no conflict copies; plus the folder-mode daemon.
use senku::{Config, Engine, FolderSync};
use std::sync::Arc;
use std::time::Duration;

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
async fn same_line_offline_edits_merge_char_by_char() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", false).unwrap();
    pair(&a, &b);

    a.put_text("files", "notes/plan.md", "one two three").unwrap();
    b.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(b.get_text("files", "notes/plan.md").unwrap().as_deref(), Some("one two three"));

    // offline: the SAME line edited differently on both devices
    a.put_text("files", "notes/plan.md", "ONE two three").unwrap();
    b.put_text("files", "notes/plan.md", "one two THREE").unwrap();

    b.sync_once(a.local_addr().unwrap()).await.unwrap();

    let ta = a.get_text("files", "notes/plan.md").unwrap();
    let tb = b.get_text("files", "notes/plan.md").unwrap();
    assert_eq!(ta, tb, "texts must converge");
    assert_eq!(ta.as_deref(), Some("ONE two THREE"), "both edits visible, char-level merge");
    // no conflict copies for text (spec 11, M3)
    assert!(a.list_conflicts(Some("files")).unwrap().is_empty());
    assert!(b.list_conflicts(Some("files")).unwrap().is_empty());
}

#[tokio::test]
async fn crdt_text_lifecycle_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let e = open(&dir, "solo", false).unwrap();
    assert_eq!(e.get_text("files", "a.md").unwrap(), None);
    e.put_text("files", "a.md", "hello").unwrap();
    e.put_text("files", "a.md", "hello world").unwrap();
    assert_eq!(e.get_text("files", "a.md").unwrap().as_deref(), Some("hello world"));
    // identical put is a no-op (no empty ops in the journal)
    let before = e.op_count().unwrap();
    e.put_text("files", "a.md", "hello world").unwrap();
    assert_eq!(e.op_count().unwrap(), before);
    e.delete("files", "a.md").unwrap();
    assert_eq!(e.get_text("files", "a.md").unwrap(), None);
    // recreate after delete
    e.put_text("files", "a.md", "back").unwrap();
    assert_eq!(e.get_text("files", "a.md").unwrap().as_deref(), Some("back"));
}

#[tokio::test]
async fn fields_travel_with_the_document() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", false).unwrap();
    pair(&a, &b);

    a.put_text("files", "doc.md", "body").unwrap();
    a.put_field("files", "doc.md", "title", "The Plan").unwrap();
    b.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(b.get_text("files", "doc.md").unwrap().as_deref(), Some("body"));
    assert_eq!(b.get_field("files", "doc.md", "title").unwrap().as_deref(), Some("The Plan"));
}

#[tokio::test]
async fn crdt_ops_relay_through_a_third_device() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let a = open(&dir_a, "alpha", true).unwrap();
    let b = open(&dir_b, "beta", false).unwrap();
    let c = open(&dir_c, "gamma", false).unwrap();
    pair(&a, &b);
    pair(&a, &c);

    b.put_text("files", "relay.md", "from beta").unwrap();
    b.sync_once(a.local_addr().unwrap()).await.unwrap();
    c.sync_once(a.local_addr().unwrap()).await.unwrap();
    assert_eq!(c.get_text("files", "relay.md").unwrap().as_deref(), Some("from beta"));
}

#[tokio::test(flavor = "multi_thread")]
async fn folder_mode_syncs_and_merges_files() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let notes_a = dir_a.path().join("notes");
    let notes_b = dir_b.path().join("notes");

    let a = Arc::new(open(&dir_a, "alpha", true).unwrap());
    let b = Arc::new(open(&dir_b, "beta", false).unwrap());
    pair(&a, &b);
    let _fa = FolderSync::start(a.clone(), &notes_a).unwrap();
    let _fb = FolderSync::start(b.clone(), &notes_b).unwrap();
    b.connect(a.local_addr().unwrap()).await.unwrap();

    // file created in folder A appears in folder B
    let file_a = notes_a.join("hello.md");
    std::fs::write(&file_a, "# hello\nfirst version\n").unwrap();
    wait_for("file appears in folder B", || {
        std::fs::read_to_string(notes_b.join("hello.md"))
            .ok()
            .is_some_and(|s| s.contains("first version"))
    });

    // concurrent edits of the SAME line in both folders -> merged
    std::fs::write(&file_a, "# HELLO\nfirst version\n").unwrap();
    let file_b = notes_b.join("hello.md");
    // make sure B has settled before editing it
    wait_for("folder B caught up with the rename edit", || {
        std::fs::read_to_string(&file_b).ok().is_some_and(|s| s.contains("HELLO"))
    });
    std::fs::write(&file_b, "# HELLO\nFIRST version\n").unwrap();

    wait_for("merged content in folder A", || {
        std::fs::read_to_string(&file_a)
            .ok()
            .is_some_and(|s| s == "# HELLO\nFIRST version\n")
    });
    let in_b = std::fs::read_to_string(&file_b).unwrap();
    let in_a = std::fs::read_to_string(&file_a).unwrap();
    assert_eq!(in_a, in_b, "both folders converge to the merged file");
    assert!(a.list_conflicts(Some("files")).unwrap().is_empty());

    // deletion propagates
    std::fs::remove_file(&file_a).unwrap();
    wait_for("file removed from folder B", || !file_b.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn folder_mode_downloads_existing_files_to_a_new_device() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let notes_a = dir_a.path().join("notes");
    let notes_b = dir_b.path().join("notes");
    std::fs::create_dir_all(&notes_a).unwrap();
    std::fs::write(notes_a.join("seed.md"), "seeded content\n").unwrap();

    let a = Arc::new(open(&dir_a, "alpha", true).unwrap());
    let _fa = FolderSync::start(a.clone(), &notes_a).unwrap();
    assert_eq!(
        a.get_text("files", "seed.md").unwrap().as_deref(),
        Some("seeded content\n"),
        "initial scan uploads existing files"
    );

    let b = Arc::new(open(&dir_b, "beta", false).unwrap());
    pair(&a, &b);
    let _fb = FolderSync::start(b.clone(), &notes_b).unwrap();
    b.connect(a.local_addr().unwrap()).await.unwrap();

    wait_for("new device receives the seeded file", || {
        std::fs::read_to_string(notes_b.join("seed.md"))
            .ok()
            .is_some_and(|s| s.contains("seeded content"))
    });
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    while !cond() {
        if std::time::Instant::now() > deadline {
            panic!("timeout waiting for: {what}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
