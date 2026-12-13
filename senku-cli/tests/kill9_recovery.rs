//! M0 acceptance: `kill -9` in the middle of a sync must not corrupt
//! anything; a restart and a fresh sync session converge (spec 11, M0).
use serde_json::json;
use senku::{Config, Engine};
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_senku-cli");
const DOCS: u64 = 3000;

#[tokio::test]
async fn kill9_mid_sync_recovers_and_resyncs() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let db_a = dir.path().join("a.db");
    let db_b = dir.path().join("b.db");

    {
        let a = Engine::open(&db_a, Config::default())?;
        for i in 0..DOCS {
            a.put("notes", &format!("note-{i}.md"), json!({"i": i, "body": "lorem ipsum dolor sit amet"}))?;
        }
        assert_eq!(a.op_count()?, DOCS);
    }

    let mut server = Command::new(BIN)
        .args(["serve", "--db"])
        .arg(&db_a)
        .args(["--addr", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // keep the pipe reader alive for the whole test: dropping it early makes
    // the child's next println! die on SIGPIPE and kills the server
    let server_stdout = server.stdout.take().expect("piped stdout");
    let addr = read_listening_addr(server_stdout);

    // first sync, killed hard at some point mid-flight (or after it finishes —
    // both outcomes must be handled; the assertion below only checks the end
    // state after a follow-up sync)
    let mut client = Command::new(BIN)
        .args(["sync", "--db"])
        .arg(&db_b)
        .args(["--peer", &addr])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    client.kill()?;
    let _ = client.wait()?;

    // reopen B (WAL recovery after SIGKILL happens inside SQLite) and finish
    let b = Engine::open(&db_b, Config::default())?;
    let _stats = tokio::time::timeout(Duration::from_secs(120), b.sync_once(&addr))
        .await
        .map_err(|_| anyhow::anyhow!("resync timed out"))??;

    for i in 0..DOCS {
        let got = b.get("notes", &format!("note-{i}.md"))?;
        assert_eq!(
            got,
            Some(json!({"i": i, "body": "lorem ipsum dolor sit amet"})),
            "doc {i} missing or wrong after recovery"
        );
    }
    assert_eq!(b.op_count()?, DOCS, "full journal must arrive");
    assert_eq!(b.integrity_check()?, "ok");

    let a2 = Engine::open(&db_a, Config::default())?;
    assert_eq!(a2.integrity_check()?, "ok");
    assert_eq!(a2.op_count()?, b.op_count()?);

    server.kill()?;
    let _ = server.wait()?;
    Ok(())
}

fn read_listening_addr(stdout: std::process::ChildStdout) -> String {
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read listening line");
    // drain the second startup line ("device ...")
    let mut device_line = String::new();
    reader.read_line(&mut device_line).ok();
    std::mem::forget(reader);
    line.trim()
        .strip_prefix("listening on ")
        .expect("unexpected serve output")
        .to_string()
}
