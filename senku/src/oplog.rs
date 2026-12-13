use std::collections::BTreeMap;

use rusqlite::{params, Connection, Row};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    LwwPut,
    DocDelete,
}

impl OpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            OpKind::LwwPut => "lww_put",
            OpKind::DocDelete => "doc_delete",
        }
    }

    pub fn parse(s: &str) -> Result<OpKind> {
        match s {
            "lww_put" => Ok(OpKind::LwwPut),
            "doc_delete" => Ok(OpKind::DocDelete),
            other => Err(Error::InvalidOp(format!("unknown op kind: {other}"))),
        }
    }
}

/// One append-only journal entry; `seq` is embedded in `op_id` as
/// "<device_id_hex>:<seq>" (spec 6.1) and kept as a field for convenience.
#[derive(Debug, Clone)]
pub struct Op {
    pub device_id: Vec<u8>,
    pub seq: u64,
    pub lamport: u64,
    pub ts: u64,
    pub collection: String,
    pub doc_id: String,
    pub kind: OpKind,
    /// Canonical JSON bytes: serde_json sorts object keys, so the same value
    /// serializes identically on every device (required for chain hashing).
    pub payload: Vec<u8>,
    pub sig: Vec<u8>,
}

impl Op {
    pub fn op_id(&self) -> String {
        format!("{}:{}", hex::encode(&self.device_id), self.seq)
    }

    /// Deterministic byte form of everything except the signature; this is
    /// what will be signed in M1 and what feeds the author hash chain (7.2).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(b"senku.op.1");
        put_field(&mut buf, &self.device_id);
        buf.extend_from_slice(&self.lamport.to_le_bytes());
        buf.extend_from_slice(&self.ts.to_le_bytes());
        put_field(&mut buf, self.collection.as_bytes());
        put_field(&mut buf, self.doc_id.as_bytes());
        put_field(&mut buf, self.kind.as_str().as_bytes());
        put_field(&mut buf, &self.payload);
        buf
    }
}

fn put_field(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&(field.len() as u32).to_le_bytes());
    buf.extend_from_slice(field);
}

/// Author hash chain at the tip of a device's journal (spec 7.2):
/// chain(seq) = H(chain(seq-1) || canonical(op)), chain(0) is a fixed constant.
pub fn chain_zero() -> [u8; 32] {
    let h = Sha256::digest(b"senku.chain.0");
    let mut out = [0u8; 32];
    out.copy_from_slice(&h);
    out
}

fn chain_step(prev: &[u8; 32], op: &Op) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(op.canonical_bytes());
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SummaryEntry {
    pub last_seq: u64,
    pub count: u64,
    pub chain: String,
}

const OPS_COLUMNS: &str =
    "op_id, device_id, lamport, ts, collection, doc_id, kind, payload, sig";

const SEQ_EXPR: &str = "CAST(substr(op_id, instr(op_id, ':') + 1) AS INTEGER)";

fn row_to_op(row: &Row<'_>) -> Result<Op> {
    let op_id: String = row.get(0)?;
    let (_, seq_str) = op_id
        .rsplit_once(':')
        .ok_or_else(|| Error::InvalidOp(format!("malformed op_id: {op_id}")))?;
    Ok(Op {
        device_id: row.get(1)?,
        seq: seq_str.parse().map_err(|_| Error::InvalidOp(format!("malformed seq in op_id: {op_id}")))?,
        lamport: row.get::<_, i64>(2)? as u64,
        ts: row.get::<_, i64>(3)? as u64,
        collection: row.get(4)?,
        doc_id: row.get(5)?,
        kind: OpKind::parse(&row.get::<_, String>(6)?)?,
        payload: row.get(7)?,
        sig: row.get(8)?,
    })
}

// row_to_op failures are carried through rusqlite as a conversion error;
// unwrap them back into the concrete senku error.
fn map_row_err(e: rusqlite::Error) -> Error {
    match e {
        rusqlite::Error::FromSqlConversionFailure(_, _, inner) => {
            match inner.downcast::<Error>() {
                Ok(concrete) => *concrete,
                Err(other) => Error::Protocol(format!("op row conversion failed: {other}")),
            }
        }
        other => other.into(),
    }
}

fn row_via_rusqlite(row: &Row<'_>) -> rusqlite::Result<Op> {
    row_to_op(row).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Null, Box::new(e))
    })
}

/// INSERT OR IGNORE; returns false when the op was already in the journal
/// (idempotent redelivery, spec 7.1).
pub(crate) fn append_op(conn: &Connection, op: &Op) -> Result<bool> {
    conn.execute(
        "INSERT OR IGNORE INTO ops(op_id, device_id, lamport, ts, collection, doc_id, kind, payload, sig)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            op.op_id(),
            &op.device_id,
            op.lamport as i64,
            op.ts as i64,
            &op.collection,
            &op.doc_id,
            op.kind.as_str(),
            &op.payload,
            &op.sig,
        ],
    )?;
    Ok(conn.changes() > 0)
}

pub(crate) fn ops_range(
    conn: &Connection,
    device_id: &[u8],
    from_seq: u64,
    to_seq: u64,
    limit: usize,
) -> Result<Vec<Op>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {OPS_COLUMNS} FROM ops
         WHERE device_id = ?1 AND {SEQ_EXPR} BETWEEN ?2 AND ?3
         ORDER BY {SEQ_EXPR} LIMIT ?4"
    ))?;
    let rows = stmt.query_map(
        params![device_id, from_seq as i64, to_seq as i64, limit as i64],
        row_via_rusqlite,
    )?;
    rows.collect::<std::result::Result<Vec<_>, _>>().map_err(map_row_err)
}

pub(crate) fn max_seq(conn: &Connection, device_id: &[u8]) -> Result<u64> {
    let mut stmt = conn.prepare(&format!(
        "SELECT COALESCE(MAX({SEQ_EXPR}), 0) FROM ops WHERE device_id = ?1"
    ))?;
    let max: i64 = stmt.query_row([device_id], |r| r.get(0))?;
    Ok(max as u64)
}

pub(crate) fn max_lamport(conn: &Connection) -> Result<u64> {
    let max: i64 = conn.query_row("SELECT COALESCE(MAX(lamport), 0) FROM ops", [], |r| r.get(0))?;
    Ok(max as u64)
}

pub(crate) fn op_count(conn: &Connection) -> Result<u64> {
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM ops", [], |r| r.get(0))?;
    Ok(n as u64)
}

/// Per-device {last_seq, count, chain} for the SUMMARY message; the chain is
/// folded in seq order, so arrival order on this device does not matter.
pub(crate) fn summary(conn: &Connection) -> Result<BTreeMap<String, SummaryEntry>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {OPS_COLUMNS} FROM ops ORDER BY device_id, {SEQ_EXPR}"
    ))?;
    let rows = stmt.query_map([], row_via_rusqlite)?;

    struct Acc {
        last_seq: u64,
        count: u64,
        chain: [u8; 32],
    }
    let mut accs: BTreeMap<Vec<u8>, Acc> = BTreeMap::new();
    for row in rows {
        let op = row.map_err(map_row_err)?;
        let acc = accs
            .entry(op.device_id.clone())
            .or_insert(Acc { last_seq: 0, count: 0, chain: chain_zero() });
        acc.chain = chain_step(&acc.chain, &op);
        acc.last_seq = acc.last_seq.max(op.seq);
        acc.count += 1;
    }

    Ok(accs
        .into_iter()
        .map(|(dev, acc)| {
            (
                hex::encode(dev),
                SummaryEntry {
                    last_seq: acc.last_seq,
                    count: acc.count,
                    chain: hex::encode(acc.chain),
                },
            )
        })
        .collect())
}

pub(crate) fn upsert_peer_hello(
    conn: &Connection,
    device_id: &[u8],
    name: &str,
    ts: u64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO peers(device_id, pubkey, name, last_seq, last_seen)
         VALUES(?1, x'', ?2, 0, ?3)
         ON CONFLICT(device_id) DO UPDATE SET name = excluded.name, last_seen = excluded.last_seen",
        params![device_id, name, ts as i64],
    )?;
    Ok(())
}

pub(crate) fn note_peer_progress(
    conn: &Connection,
    device_id: &[u8],
    seq: u64,
    ts: u64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO peers(device_id, pubkey, name, last_seq, last_seen)
         VALUES(?1, x'', NULL, ?2, ?3)
         ON CONFLICT(device_id) DO UPDATE
         SET last_seq = MAX(last_seq, excluded.last_seq), last_seen = excluded.last_seen",
        params![device_id, seq as i64, ts as i64],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerInfo {
    pub device_id: String,
    pub name: Option<String>,
    pub last_seq: u64,
    pub last_seen: Option<u64>,
    pub revoked: bool,
}

pub(crate) fn list_peers(conn: &Connection) -> Result<Vec<PeerInfo>> {
    let mut stmt =
        conn.prepare("SELECT device_id, name, last_seq, last_seen, revoked FROM peers")?;
    let rows = stmt.query_map([], |r| {
        Ok(PeerInfo {
            device_id: hex::encode(r.get::<_, Vec<u8>>(0)?),
            name: r.get(1)?,
            last_seq: r.get::<_, i64>(2)? as u64,
            last_seen: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
            revoked: r.get::<_, i64>(4)? != 0,
        })
    })?;
    rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_op(seq: u64, lamport: u64, body: &str) -> Op {
        Op {
            device_id: vec![0xAA; 32],
            seq,
            lamport,
            ts: 1_700_000_000 + seq,
            collection: "notes".into(),
            doc_id: format!("doc-{seq}.md"),
            kind: OpKind::LwwPut,
            payload: serde_json::to_vec(&serde_json::json!({ "value": body })).unwrap(),
            sig: Vec::new(),
        }
    }

    #[test]
    fn append_is_idempotent() {
        let db = crate::db::Db::open_in_memory().unwrap();
        db.with(|c| {
            let op = test_op(1, 1, "hello");
            assert!(append_op(c, &op).unwrap());
            assert!(!append_op(c, &op).unwrap());
            assert_eq!(op_count(c).unwrap(), 1);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn ranges_are_exclusive_of_already_seen() {
        let db = crate::db::Db::open_in_memory().unwrap();
        db.with(|c| {
            for seq in 1..=5 {
                append_op(c, &test_op(seq, seq, "x")).unwrap();
            }
            assert_eq!(max_seq(c, &vec![0xAA; 32]).unwrap(), 5);
            assert_eq!(ops_range(c, &vec![0xAA; 32], 1, 3, 10).unwrap().len(), 3);
            assert_eq!(ops_range(c, &vec![0xAA; 32], 6, 9, 10).unwrap().len(), 0);
            let limited = ops_range(c, &vec![0xAA; 32], 1, 5, 2).unwrap();
            assert_eq!(limited.len(), 2);
            assert_eq!(limited[0].seq, 1);
            assert_eq!(limited[1].seq, 2);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn canonical_bytes_are_stable_and_sensitive() {
        let a = test_op(1, 1, "hello");
        let b = test_op(1, 1, "hello");
        assert_eq!(a.canonical_bytes(), b.canonical_bytes());
        let mut c = test_op(1, 1, "hello");
        c.lamport += 1;
        assert_ne!(a.canonical_bytes(), c.canonical_bytes());
        // payload is canonical JSON: key order in the source must not matter
        let mut d = test_op(1, 1, "hello");
        d.payload = br#"{"zz":1,"aa":2}"#.to_vec();
        let mut e = test_op(1, 1, "hello");
        e.payload = br#"{"aa":2,"zz":1}"#.to_vec();
        assert_ne!(d.canonical_bytes(), e.canonical_bytes(), "raw payload bytes differ");
        let d_val: serde_json::Value = serde_json::from_slice(&d.payload).unwrap();
        let e_val: serde_json::Value = serde_json::from_slice(&e.payload).unwrap();
        d.payload = serde_json::to_vec(&d_val).unwrap();
        e.payload = serde_json::to_vec(&e_val).unwrap();
        assert_eq!(d.canonical_bytes(), e.canonical_bytes(), "re-serialized canonical form matches");
    }

    #[test]
    fn chain_is_order_independent() {
        let forward = crate::db::Db::open_in_memory().unwrap();
        let shuffled = crate::db::Db::open_in_memory().unwrap();
        forward
            .with(|c| {
                for seq in 1..=4 {
                    append_op(c, &test_op(seq, seq * 10, "x")).unwrap();
                }
                Ok(())
            })
            .unwrap();
        shuffled
            .with(|c| {
                for seq in [4u64, 1, 3, 2] {
                    append_op(c, &test_op(seq, seq * 10, "x")).unwrap();
                }
                Ok(())
            })
            .unwrap();
        let sf = forward.with(|c| summary(c)).unwrap();
        let ss = shuffled.with(|c| summary(c)).unwrap();
        assert_eq!(sf, ss);
        let entry = sf.values().next().unwrap();
        assert_eq!(entry.last_seq, 4);
        assert_eq!(entry.count, 4);
    }

    #[test]
    fn peer_progress_monotonic() {
        let db = crate::db::Db::open_in_memory().unwrap();
        let dev = vec![0xBB; 32];
        db.with(|c| {
            upsert_peer_hello(c, &dev, "phone", 100).unwrap();
            note_peer_progress(c, &dev, 5, 101).unwrap();
            note_peer_progress(c, &dev, 3, 102).unwrap();
            let peers = list_peers(c).unwrap();
            assert_eq!(peers.len(), 1);
            assert_eq!(peers[0].name.as_deref(), Some("phone"));
            assert_eq!(peers[0].last_seq, 5);
            assert_eq!(peers[0].last_seen, Some(102));
            Ok(())
        })
        .unwrap();
    }
}
