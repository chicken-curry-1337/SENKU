use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::{Connection, TransactionBehavior};

use crate::error::{Error, Result};

// Schema versions are applied strictly in order; never DROP, only extend (spec 15.6).
const MIGRATIONS: &[&str] = &[
    // v1: initial schema (spec 6.1)
    "
    CREATE TABLE meta (
      key   TEXT PRIMARY KEY,
      value BLOB
    );

    CREATE TABLE ops (
      op_id     TEXT PRIMARY KEY,
      device_id BLOB    NOT NULL,
      lamport   INTEGER NOT NULL,
      ts        INTEGER NOT NULL,
      collection TEXT   NOT NULL,
      doc_id    TEXT    NOT NULL,
      kind      TEXT    NOT NULL,
      payload   BLOB    NOT NULL,
      sig       BLOB    NOT NULL
    );

    CREATE INDEX idx_ops_doc ON ops(collection, doc_id);
    CREATE INDEX idx_ops_dev ON ops(device_id);

    CREATE TABLE docs (
      collection TEXT NOT NULL,
      doc_id     TEXT NOT NULL,
      state      BLOB NOT NULL,
      deleted    INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL,
      PRIMARY KEY (collection, doc_id)
    );

    CREATE TABLE conflicts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      collection TEXT NOT NULL, doc_id TEXT NOT NULL,
      state BLOB NOT NULL, reason TEXT, ts INTEGER
    );

    CREATE TABLE peers (
      device_id BLOB PRIMARY KEY,
      pubkey    BLOB NOT NULL DEFAULT x'',
      name      TEXT,
      last_seq  INTEGER NOT NULL DEFAULT 0,
      last_seen INTEGER,
      revoked   INTEGER NOT NULL DEFAULT 0,
      revoked_at INTEGER
    );
    ",
    // v2: pairing tier — paired devices may open connections; keys learned
    // from peer_announce ops (paired = 0) only make their ops verifiable
    "
    ALTER TABLE peers ADD COLUMN paired INTEGER NOT NULL DEFAULT 0;
    ",
    // v3: what each peer has seen of each author's journal (delivered in
    // SUMMARY of every session) — the watermark compaction trims to
    "
    CREATE TABLE peer_progress (
      peer   BLOB NOT NULL,
      author BLOB NOT NULL,
      last_seq INTEGER NOT NULL,
      PRIMARY KEY (peer, author)
    );
    ",
];

pub(crate) struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    pub(crate) fn open(path: &Path) -> Result<Db> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub(crate) fn open_in_memory() -> Result<Db> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Db> {
        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        migrate(&conn)?;
        Ok(Db { conn: Mutex::new(conn) })
    }

    pub(crate) fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self.lock_conn()?;
        f(&conn)
    }

    pub(crate) fn with_tx<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| Error::Protocol("database mutex poisoned".into()))
    }
}

fn migrate(conn: &Connection) -> Result<()> {
    let meta_tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='meta'",
        [],
        |r| r.get(0),
    )?;
    let has_meta = meta_tables > 0;
    let mut version: i64 = 0;
    if has_meta {
        if let Some(bytes) = meta_get(conn, "schema_version")? {
            version = String::from_utf8_lossy(&bytes).trim().parse().unwrap_or(0);
        }
    }
    for (idx, sql) in MIGRATIONS.iter().enumerate().skip(version as usize) {
        let next = (idx + 1) as i64;
        conn.execute_batch(sql)?;
        meta_set(conn, "schema_version", next.to_string().as_bytes())?;
        version = next;
    }
    debug_assert_eq!(version, MIGRATIONS.len() as i64);
    Ok(())
}

pub(crate) fn meta_get(conn: &Connection, key: &str) -> Result<Option<Vec<u8>>> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT value FROM meta WHERE key = ?1",
        [key],
        |r| r.get::<_, Vec<u8>>(0),
    )
    .optional()
    .map_err(Into::into)
}

pub(crate) fn meta_set(conn: &Connection, key: &str, value: &[u8]) -> Result<()> {
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        rusqlite::params![key, value],
    )?;
    Ok(())
}

pub(crate) fn meta_u64(conn: &Connection, key: &str) -> Result<Option<u64>> {
    match meta_get(conn, key)? {
        None => Ok(None),
        Some(bytes) => {
            let s = String::from_utf8_lossy(&bytes).trim().to_string();
            Ok(Some(s.parse().map_err(|_| {
                Error::Protocol(format!("meta key {key} is not a number"))
            })?))
        }
    }
}

pub(crate) fn meta_set_u64(conn: &Connection, key: &str, value: u64) -> Result<()> {
    meta_set(conn, key, value.to_string().as_bytes())
}

pub(crate) fn meta_max_u64(conn: &Connection, key: &str, value: u64) -> Result<()> {
    let bumped = meta_u64(conn, key)?.unwrap_or(0).max(value);
    meta_set_u64(conn, key, bumped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_creates_schema_and_is_reopenable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        {
            let db = Db::open(&path).unwrap();
            db.with(|c| {
                let v = meta_get(c, "schema_version").unwrap().unwrap();
                assert_eq!(String::from_utf8_lossy(&v).trim(), "3");
                for table in ["ops", "docs", "conflicts", "peers", "peer_progress"] {
                    let n: i64 = c
                        .query_row(
                            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                            [table],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert_eq!(n, 1, "table {table} missing");
                }
                Ok(())
            })
            .unwrap();
        }
        let db2 = Db::open(&path).unwrap();
        db2.with(|c| {
            let v = meta_get(c, "schema_version").unwrap().unwrap();
            assert_eq!(String::from_utf8_lossy(&v).trim(), "3");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn meta_u64_roundtrip() {
        let db = Db::open_in_memory().unwrap();
        db.with(|c| {
            assert_eq!(meta_u64(c, "x").unwrap(), None);
            meta_set_u64(c, "x", 7).unwrap();
            assert_eq!(meta_u64(c, "x").unwrap(), Some(7));
            meta_max_u64(c, "x", 3).unwrap();
            assert_eq!(meta_u64(c, "x").unwrap(), Some(7));
            meta_max_u64(c, "x", 9).unwrap();
            assert_eq!(meta_u64(c, "x").unwrap(), Some(9));
            Ok(())
        })
        .unwrap();
    }
}
