//! Snapshot-bootstrap (spec 7.2): the answer to requests below a compaction
//! watermark. The giver dumps its docs and peer registry plus the
//! `{author: [seq, chain]}` base at the truncation mark and signs the whole
//! body; the receiver merges it and continues with normal op exchange.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::engine::Inner;
use crate::error::{Error, Result};
use crate::identity;
use crate::merge::Envelope;
use crate::oplog;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BaseEntry {
    pub seq: u64,
    pub chain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SnapDoc {
    pub collection: String,
    pub doc_id: String,
    /// raw docs.state blob (LWW envelope JSON or CRDT state with magic), hex
    pub state: String,
    pub deleted: bool,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SnapPeer {
    pub device_id: String,
    pub pubkey: String,
    pub name: Option<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SnapshotBody {
    pub base: BTreeMap<String, BaseEntry>,
    pub docs: Vec<SnapDoc>,
    pub peers: Vec<SnapPeer>,
    pub v: u32,
    /// ed25519 signature by the giver over the canonical form of everything
    /// above, hex
    pub sig: String,
}

fn canonical_bytes(body: &SnapshotBody) -> Result<Vec<u8>> {
    let mut value = serde_json::to_value(body)?;
    if let serde_json::Value::Object(map) = &mut value {
        map.remove("sig");
    }
    Ok(serde_json::to_vec(&value)?)
}

pub(crate) fn build(inner: &Inner) -> Result<SnapshotBody> {
    let (docs, peers, upto, chains) = inner.db.with(|c| {
        let docs = {
            let mut stmt = c.prepare(
                "SELECT collection, doc_id, state, deleted, updated_at FROM docs
                 ORDER BY collection, doc_id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(SnapDoc {
                    collection: r.get(0)?,
                    doc_id: r.get(1)?,
                    state: hex::encode(r.get::<_, Vec<u8>>(2)?),
                    deleted: r.get::<_, i64>(3)? != 0,
                    updated_at: r.get::<_, i64>(4)? as u64,
                })
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let peers = {
            let mut stmt = c.prepare(
                "SELECT device_id, pubkey, name, revoked FROM peers
                 WHERE length(pubkey) = 32 ORDER BY device_id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(SnapPeer {
                    device_id: hex::encode(r.get::<_, Vec<u8>>(0)?),
                    pubkey: hex::encode(r.get::<_, Vec<u8>>(1)?),
                    name: r.get(2)?,
                    revoked: r.get::<_, i64>(3)? != 0,
                })
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let upto = oplog::compact_upto(c)?;
        let chains = oplog::compact_chains(c)?;
        Ok::<_, crate::error::Error>((docs, peers, upto, chains))
    })?;
    let base = upto
        .into_iter()
        .map(|(dev, seq)| {
            let chain = chains.get(&dev).cloned().unwrap_or_default();
            (dev, BaseEntry { seq, chain })
        })
        .collect();
    let mut body = SnapshotBody { base, docs, peers, v: 1, sig: String::new() };
    body.sig = hex::encode(inner.keys.sign(&canonical_bytes(&body)?));
    Ok(body)
}

/// Verify the giver's signature and merge the snapshot: docs by LWW-key or
/// CRDT state merge, peer registry with revoked flags, base raised (never
/// lowered). Runs in one transaction.
pub(crate) fn apply(inner: &Inner, body: &SnapshotBody, giver_device_hex: &str) -> Result<()> {
    inner.db.with_tx(|c| {
        // trust: the snapshot is accepted like the giver's ops (spec 7.2.4)
        let giver = hex::decode(giver_device_hex)
            .map_err(|_| Error::Protocol("bad giver device id".into()))?;
        let Some(pubkey) = oplog::pubkey_of_device(c, &giver) else {
            return Err(Error::Protocol("snapshot giver not in peer registry".into()));
        };
        let sig = hex::decode(&body.sig)
            .map_err(|_| Error::Protocol("bad snapshot signature hex".into()))?;
        identity::verify_sig(&pubkey, &canonical_bytes(body)?, &sig)
            .map_err(|e| Error::Protocol(format!("snapshot signature check failed: {e}")))?;

        for doc in &body.docs {
            merge_snap_doc(c, doc)?;
        }
        for peer in &body.peers {
            merge_snap_peer(c, peer)?;
        }
        raise_base(c, body)?;
        Ok(())
    })
}

fn merge_snap_doc(c: &rusqlite::Connection, snap: &SnapDoc) -> Result<()> {
    use rusqlite::OptionalExtension;
    let snap_state = hex::decode(&snap.state)
        .map_err(|_| Error::Protocol("bad doc state hex in snapshot".into()))?;
    let current: Option<(Vec<u8>, bool)> = c
        .query_row(
            "SELECT state, deleted FROM docs WHERE collection = ?1 AND doc_id = ?2",
            [&snap.collection, &snap.doc_id],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
        )
        .optional()?;
    match current {
        None => {
            c.execute(
                "INSERT INTO docs(collection, doc_id, state, deleted, updated_at)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    &snap.collection,
                    &snap.doc_id,
                    &snap_state,
                    snap.deleted as i64,
                    snap.updated_at as i64
                ],
            )?;
        }
        Some((local_state, _local_deleted)) => {
            let snap_is_crdt = crate::crdt::is_crdt_state(&snap_state);
            let local_is_crdt = crate::crdt::is_crdt_state(&local_state);
            if snap_is_crdt && local_is_crdt {
                // CRDT states merge losslessly
                let doc = crate::crdt::CrdtDoc::from_state(&local_state)?;
                let payload = crate::crdt::state_payload(&snap_state)
                    .ok_or_else(|| Error::Protocol("bad crdt snapshot state".into()))?;
                doc.apply_update(payload)?;
                let merged = doc.save_state();
                c.execute(
                    "UPDATE docs SET state = ?3, updated_at = ?4 WHERE collection = ?1 AND doc_id = ?2",
                    rusqlite::params![&snap.collection, &snap.doc_id, merged, snap.updated_at as i64],
                )?;
            } else if snap_is_crdt && !local_is_crdt {
                // snapshot is the newer kind of doc; park the LWW envelope
                c.execute(
                    "INSERT INTO conflicts(collection, doc_id, state, reason, ts)
                     VALUES(?1, ?2, ?3, 'snapshot_replaced_lww', ?4)",
                    rusqlite::params![&snap.collection, &snap.doc_id, local_state, snap.updated_at as i64],
                )?;
                c.execute(
                    "UPDATE docs SET state = ?3, deleted = ?4, updated_at = ?5
                     WHERE collection = ?1 AND doc_id = ?2",
                    rusqlite::params![&snap.collection, &snap.doc_id, snap_state, snap.deleted as i64, snap.updated_at as i64],
                )?;
            } else if !snap_is_crdt && local_is_crdt {
                // local CRDT state wins: it is at least as expressive
            } else {
                // LWW vs LWW: the higher (lamport, device) key wins
                let snap_env: Envelope = serde_json::from_slice(&snap_state)?;
                let local_env: Envelope = serde_json::from_slice(&local_state)?;
                if snap_env.key() > local_env.key() {
                    c.execute(
                        "UPDATE docs SET state = ?3, deleted = ?4, updated_at = ?5
                         WHERE collection = ?1 AND doc_id = ?2",
                        rusqlite::params![&snap.collection, &snap.doc_id, snap_state, snap.deleted as i64, snap.updated_at as i64],
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn merge_snap_peer(c: &rusqlite::Connection, snap: &SnapPeer) -> Result<()> {
    let Ok(dev) = hex::decode(&snap.device_id) else { return Ok(()) };
    let Ok(pubkey) = hex::decode(&snap.pubkey) else { return Ok(()) };
    if pubkey.len() != 32 {
        return Ok(());
    }
    // pairing decisions stay local; revoked flags propagate (spec 8.7, 7.2)
    c.execute(
        "INSERT INTO peers(device_id, pubkey, name, revoked, revoked_at, paired)
         VALUES(?1, ?2, ?3, ?4, NULL, 0)
         ON CONFLICT(device_id) DO UPDATE SET
           revoked = MAX(revoked, excluded.revoked),
           name = COALESCE(excluded.name, name)",
        rusqlite::params![dev, pubkey, snap.name, snap.revoked as i64],
    )?;
    Ok(())
}

fn raise_base(c: &rusqlite::Connection, body: &SnapshotBody) -> Result<()> {
    let mut upto = oplog::compact_upto(c)?;
    let mut chains = oplog::compact_chains(c)?;
    for (author, entry) in &body.base {
        let ours = upto.get(author).copied().unwrap_or(0);
        if entry.seq > ours {
            upto.insert(author.clone(), entry.seq);
            chains.insert(author.clone(), entry.chain.clone());
        }
    }
    oplog::set_compaction(c, &upto, &chains)?;
    Ok(())
}
