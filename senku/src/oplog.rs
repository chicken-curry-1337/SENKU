use std::collections::BTreeMap;

use rusqlite::{params, Connection, Row};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    LwwPut,
    DocDelete,
    /// Binary CRDT-document update, yrs/yjs v1 format (spec 6.2, M3). The
    /// payload is raw update bytes, not JSON.
    CrdtUpdate,
    /// Service ops (spec 6.2): peer_announce key distribution
    Meta,
    /// Device revocation (spec 8.7)
    PeerRevoke,
}

impl OpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            OpKind::LwwPut => "lww_put",
            OpKind::DocDelete => "doc_delete",
            OpKind::CrdtUpdate => "crdt_update",
            OpKind::Meta => "meta",
            OpKind::PeerRevoke => "peer_revoke",
        }
    }

    pub fn parse(s: &str) -> Result<OpKind> {
        match s {
            "lww_put" => Ok(OpKind::LwwPut),
            "doc_delete" => Ok(OpKind::DocDelete),
            "crdt_update" => Ok(OpKind::CrdtUpdate),
            "meta" => Ok(OpKind::Meta),
            "peer_revoke" => Ok(OpKind::PeerRevoke),
            other => Err(Error::InvalidOp(format!("unknown op kind: {other}"))),
        }
    }
}

pub(crate) const ACTION_PEER_ANNOUNCE: &str = "peer_announce";

/// Payload of a `meta` op (kind = peer_announce): self-certifying key
/// registry entry — the op is signed by the very key it announces, so
/// device_id must equal SHA-256(pubkey).
/// Fields stay in alphabetical order: struct serialization must match the
/// canonical (sorted) JSON form used for signatures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct MetaPayload {
    pub action: String,
    pub device_id: String,
    pub name: String,
    pub pubkey: String,
}

/// Payload of a `peer_revoke` op (spec 6.2, 8.7).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RevokePayload {
    pub device_id: String,
    #[serde(default)]
    pub reason: String,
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
/// After compaction the fold starts from the stored chain base and last_seq
/// never falls below compact_upto (spec 7.2).
pub(crate) fn summary(conn: &Connection) -> Result<BTreeMap<String, SummaryEntry>> {
    let upto = compact_upto(conn)?;
    let chains = compact_chains(conn)?;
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
        let dev_hex = hex::encode(&op.device_id);
        let base_seq = upto.get(&dev_hex).copied().unwrap_or(0);
        let base_chain = chains
            .get(&dev_hex)
            .and_then(|c| hex::decode(c).ok())
            .and_then(|b| b.try_into().ok())
            .unwrap_or_else(chain_zero);
        let acc = accs
            .entry(op.device_id.clone())
            .or_insert(Acc { last_seq: base_seq, count: 0, chain: base_chain });
        acc.chain = chain_step(&acc.chain, &op);
        acc.last_seq = acc.last_seq.max(op.seq);
        acc.count += 1;
    }
    // fully-compacted authors have no ops rows left, but peers still need to
    // learn their watermark (and request a snapshot below it)
    for (dev_hex, seq) in &upto {
        if *seq == 0 {
            continue;
        }
        let Ok(dev) = hex::decode(dev_hex) else { continue };
        accs.entry(dev).or_insert_with(|| Acc {
            last_seq: *seq,
            count: 0,
            chain: chains
                .get(dev_hex)
                .and_then(|c| hex::decode(c).ok())
                .and_then(|b| b.try_into().ok())
                .unwrap_or_else(chain_zero),
        });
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

// --- compaction support (spec 6.1 meta keys, 7.2) ---

pub(crate) fn compact_upto(conn: &Connection) -> Result<BTreeMap<String, u64>> {
    Ok(match crate::db::meta_get(conn, "compact_upto")? {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => BTreeMap::new(),
    })
}

pub(crate) fn compact_chains(conn: &Connection) -> Result<BTreeMap<String, String>> {
    Ok(match crate::db::meta_get(conn, "compact_chain")? {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => BTreeMap::new(),
    })
}

pub(crate) fn set_compaction(
    conn: &Connection,
    upto: &BTreeMap<String, u64>,
    chains: &BTreeMap<String, String>,
) -> Result<()> {
    crate::db::meta_set(conn, "compact_upto", &serde_json::to_vec(upto)?)?;
    crate::db::meta_set(conn, "compact_chain", &serde_json::to_vec(chains)?)?;
    Ok(())
}

/// Author chain value at `seq`, folding from the stored compaction base.
pub(crate) fn chain_at(conn: &Connection, author: &[u8], seq: u64) -> Result<[u8; 32]> {
    let author_hex = hex::encode(author);
    let upto = compact_upto(conn)?;
    let chains = compact_chains(conn)?;
    let mut chain: [u8; 32] = chains
        .get(&author_hex)
        .and_then(|c| hex::decode(c).ok())
        .and_then(|b| b.try_into().ok())
        .unwrap_or_else(chain_zero);
    let from = upto.get(&author_hex).copied().unwrap_or(0) + 1;
    let mut cursor = from;
    while cursor <= seq {
        let ops = ops_range(conn, author, cursor, seq, 500)?;
        let Some(last) = ops.last().map(|o| o.seq) else { break };
        for op in &ops {
            chain = chain_step(&chain, op);
        }
        cursor = last + 1;
    }
    Ok(chain)
}

/// Delete an author's ops up to `seq` (inclusive); returns how many went.
pub(crate) fn prune_ops(conn: &Connection, author: &[u8], seq: u64) -> Result<u64> {
    let deleted = conn.execute(
        &format!(
            "DELETE FROM ops WHERE device_id = ?1 AND {SEQ_EXPR} <= ?2"
        ),
        params![author, seq as i64],
    )? as u64;
    Ok(deleted)
}

/// Record what the peer has of every author's journal, as delivered in its
/// SUMMARY (spec 7.1 step 2) — the input for compaction watermarks.
pub(crate) fn record_peer_progress(
    conn: &Connection,
    peer: &[u8],
    counts: &BTreeMap<String, SummaryEntry>,
) -> Result<()> {
    for (author_hex, entry) in counts {
        let Ok(author) = hex::decode(author_hex) else { continue };
        conn.execute(
            "INSERT INTO peer_progress(peer, author, last_seq) VALUES(?1, ?2, ?3)
             ON CONFLICT(peer, author) DO UPDATE SET last_seq = MAX(last_seq, excluded.last_seq)",
            params![peer, author, entry.last_seq as i64],
        )?;
    }
    Ok(())
}

/// Watermark for an author: the minimum last_seq that every paired,
/// non-revoked, recently-seen peer has of that author's journal. Returns
/// None only when there are no paired peers at all (nothing to compact
/// against); peers that exist but went silent are excluded and simply catch
/// up via snapshot — that is what makes trimming safe (spec 7.2).
pub(crate) fn peer_progress_watermark(
    conn: &Connection,
    author: &[u8],
    seen_after: i64,
) -> Result<Option<u64>> {
    let paired: i64 = conn.query_row(
        "SELECT COUNT(*) FROM peers WHERE paired = 1 AND revoked = 0",
        [],
        |r| r.get(0),
    )?;
    if paired == 0 {
        return Ok(None);
    }
    let min: Option<i64> = conn.query_row(
        "SELECT MIN(pp.last_seq) FROM peer_progress pp
         JOIN peers p ON p.device_id = pp.peer
         WHERE pp.author = ?1 AND p.paired = 1 AND p.revoked = 0
           AND p.last_seen IS NOT NULL AND p.last_seen >= ?2",
        params![author, seen_after],
        |r| r.get(0),
    )?;
    Ok(Some(min.map(|v| v as u64).unwrap_or(u64::MAX)))
}

pub(crate) fn upsert_peer_hello(
    conn: &Connection,
    device_id: &[u8],
    pubkey: &[u8],
    name: &str,
    ts: u64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO peers(device_id, pubkey, name, last_seq, last_seen, paired)
         VALUES(?1, ?2, ?3, 0, ?4, 1)
         ON CONFLICT(device_id) DO UPDATE SET name = excluded.name, last_seen = excluded.last_seen",
        params![device_id, pubkey, name, ts as i64],
    )?;
    Ok(())
}

/// QR ceremony result: paired tier, connection allowed (spec 8.2).
pub(crate) fn add_paired_peer(
    conn: &Connection,
    device_id: &[u8],
    pubkey: &[u8],
    name: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO peers(device_id, pubkey, name, paired)
         VALUES(?1, ?2, ?3, 1)
         ON CONFLICT(device_id) DO UPDATE SET
           paired = 1, pubkey = excluded.pubkey, name = excluded.name",
        params![device_id, pubkey, name],
    )?;
    Ok(())
}

/// Key learned from a peer_announce op: ops become verifiable, connections
/// still require pairing. Never overwrites an existing row.
pub(crate) fn upsert_known_peer(
    conn: &Connection,
    device_id: &[u8],
    pubkey: &[u8],
    name: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO peers(device_id, pubkey, name, paired)
         VALUES(?1, ?2, ?3, 0)
         ON CONFLICT(device_id) DO NOTHING",
        params![device_id, pubkey, name],
    )?;
    Ok(())
}

/// Returns (device_id, paired, revoked) for the peers row with this pubkey.
pub(crate) fn peer_by_pubkey(conn: &Connection, pubkey: &[u8]) -> Result<Option<(Vec<u8>, bool, bool)>> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT device_id, paired, revoked FROM peers WHERE pubkey = ?1",
        [pubkey],
        |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)? != 0,
                r.get::<_, i64>(2)? != 0,
            ))
        },
    )
    .optional()
    .map_err(Into::into)
}

pub(crate) fn pubkey_of_device(conn: &Connection, device_id: &[u8]) -> Option<Vec<u8>> {
    conn.query_row(
        "SELECT pubkey FROM peers WHERE device_id = ?1 AND length(pubkey) = 32",
        [device_id],
        |r| r.get::<_, Vec<u8>>(0),
    )
    .ok()
}

pub(crate) fn mark_revoked(conn: &Connection, device_id: &[u8], ts: u64) -> Result<()> {
    conn.execute(
        "UPDATE peers SET revoked = 1, revoked_at = ?2 WHERE device_id = ?1",
        params![device_id, ts as i64],
    )?;
    Ok(())
}

pub(crate) fn is_revoked(conn: &Connection, device_id: &[u8]) -> bool {
    conn.query_row(
        "SELECT revoked FROM peers WHERE device_id = ?1",
        [device_id],
        |r| r.get::<_, i64>(0),
    )
    .map(|v| v != 0)
    .unwrap_or(false)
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
    pub paired: bool,
    pub revoked: bool,
}

pub(crate) fn list_peers(conn: &Connection) -> Result<Vec<PeerInfo>> {
    let mut stmt = conn.prepare(
        "SELECT device_id, name, last_seq, last_seen, paired, revoked FROM peers",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(PeerInfo {
            device_id: hex::encode(r.get::<_, Vec<u8>>(0)?),
            name: r.get(1)?,
            last_seq: r.get::<_, i64>(2)? as u64,
            last_seen: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
            paired: r.get::<_, i64>(4)? != 0,
            revoked: r.get::<_, i64>(5)? != 0,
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
        let pubk = vec![0xCC; 32];
        db.with(|c| {
            add_paired_peer(c, &dev, &pubk, "phone").unwrap();
            note_peer_progress(c, &dev, 5, 101).unwrap();
            note_peer_progress(c, &dev, 3, 102).unwrap();
            let peers = list_peers(c).unwrap();
            assert_eq!(peers.len(), 1);
            assert_eq!(peers[0].name.as_deref(), Some("phone"));
            assert_eq!(peers[0].last_seq, 5);
            assert_eq!(peers[0].last_seen, Some(102));
            assert!(peers[0].paired);
            assert!(peer_by_pubkey(c, &pubk).unwrap().is_some());
            assert!(is_revoked(c, &dev) == false);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn known_peer_never_overwrites_paired_or_revoked() {
        let db = crate::db::Db::open_in_memory().unwrap();
        let dev = vec![0x11; 32];
        let pubk = vec![0x22; 32];
        db.with(|c| {
            add_paired_peer(c, &dev, &pubk, "laptop").unwrap();
            // late announce for the same device must not downgrade the row
            upsert_known_peer(c, &dev, &pubk, "impostor-name").unwrap();
            let peers = list_peers(c).unwrap();
            assert_eq!(peers.len(), 1);
            assert!(peers[0].paired);
            assert_eq!(peers[0].name.as_deref(), Some("laptop"));
            mark_revoked(c, &dev, 7).unwrap();
            upsert_known_peer(c, &dev, &pubk, "zombie").unwrap();
            assert!(is_revoked(c, &dev));
            assert_eq!(list_peers(c).unwrap().len(), 1);
            Ok(())
        })
        .unwrap();
    }
}
