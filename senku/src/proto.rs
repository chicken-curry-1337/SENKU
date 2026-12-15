use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{Error, Result};
use crate::oplog::{Op, OpKind};

pub(crate) const PROTOCOL_VERSION: u32 = 1;
const MAX_FRAME: usize = 64 * 1024 * 1024;

/// Wire form of a journal op. Payload travels as a JSON value (re-serialized
/// to canonical bytes on arrival); `sig` and `device_id` are hex strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WireOp {
    pub op_id: String,
    pub device_id: String,
    pub lamport: u64,
    pub ts: u64,
    pub collection: String,
    pub doc_id: String,
    pub kind: String,
    pub payload: serde_json::Value,
    pub sig: String,
}

impl WireOp {
    pub(crate) fn from_op(op: &Op) -> Result<WireOp> {
        // CRDT payloads are binary update bytes; JSON cannot carry them, so
        // they travel hex-encoded and are signed/hashed as raw bytes
        let payload = if op.kind == crate::oplog::OpKind::CrdtUpdate {
            serde_json::Value::String(hex::encode(&op.payload))
        } else {
            serde_json::from_slice(&op.payload)?
        };
        Ok(WireOp {
            op_id: op.op_id(),
            device_id: hex::encode(&op.device_id),
            lamport: op.lamport,
            ts: op.ts,
            collection: op.collection.clone(),
            doc_id: op.doc_id.clone(),
            kind: op.kind.as_str().to_string(),
            payload,
            sig: hex::encode(&op.sig),
        })
    }

    pub(crate) fn to_op(&self) -> Result<Op> {
        let device_id = hex::decode(&self.device_id)
            .map_err(|_| Error::InvalidOp("bad device_id hex".into()))?;
        if device_id.len() != 32 {
            return Err(Error::InvalidOp("device_id must be 32 bytes".into()));
        }
        let (dev_hex, seq_str) = self
            .op_id
            .rsplit_once(':')
            .ok_or_else(|| Error::InvalidOp(format!("malformed op_id: {}", self.op_id)))?;
        if dev_hex != self.device_id {
            return Err(Error::InvalidOp(format!(
                "op_id does not match device_id: {}",
                self.op_id
            )));
        }
        let seq: u64 = seq_str
            .parse()
            .map_err(|_| Error::InvalidOp(format!("malformed seq in op_id: {}", self.op_id)))?;
        if seq == 0 {
            return Err(Error::InvalidOp("seq must be >= 1".into()));
        }
        if self.lamport == 0 {
            return Err(Error::InvalidOp("lamport must be >= 1".into()));
        }
        let sig = if self.sig.is_empty() {
            Vec::new()
        } else {
            hex::decode(&self.sig).map_err(|_| Error::InvalidOp("bad sig hex".into()))?
        };
        let kind = OpKind::parse(&self.kind)?;
        let payload = if kind == OpKind::CrdtUpdate {
            match self.payload.as_str() {
                Some(hexstr) => hex::decode(hexstr)
                    .map_err(|_| Error::InvalidOp("bad crdt update hex".into()))?,
                None => return Err(Error::InvalidOp("crdt_update payload must be a string".into())),
            }
        } else {
            serde_json::to_vec(&self.payload)?
        };
        Ok(Op {
            device_id,
            seq,
            lamport: self.lamport,
            ts: self.ts,
            collection: self.collection.clone(),
            doc_id: self.doc_id.clone(),
            kind,
            payload,
            sig,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Need {
    pub device: String,
    pub from_seq: u64,
    pub to_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum Msg {
    Hello {
        device_id: String,
        /// ed25519 pubkey, hex
        pubkey: String,
        name: String,
        protocol: u32,
        /// ed25519 signature over the Noise handshake hash, hex
        sig: String,
    },
    Deny {
        reason: String,
    },
    Summary {
        counts: BTreeMap<String, crate::oplog::SummaryEntry>,
    },
    Request {
        need: Vec<Need>,
    },
    Ops {
        ops: Vec<WireOp>,
    },
    /// One UTF-8 chunk of the serialized SnapshotBody (spec 7.2), sent when a
    /// requested range falls below the compaction watermark.
    SnapshotChunk {
        idx: u32,
        total: u32,
        data: String,
    },
    OpsEnd,
    Done,
    /// Client asks to keep the session open after the exchange: new local ops
    /// travel immediately as `Ops` messages, no REQUEST needed (spec 7.1.7)
    Live,
}

pub(crate) async fn write_frame<W>(w: &mut W, bytes: &[u8]) -> Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    let len = u32::try_from(bytes.len())
        .map_err(|_| Error::Protocol("message exceeds frame limit".into()))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(bytes).await?;
    Ok(())
}

pub(crate) async fn read_frame<R>(r: &mut R) -> Result<Vec<u8>>
where
    R: AsyncReadExt + Unpin,
{
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(Error::Protocol(format!("frame too large: {len} bytes")));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
pub(crate) async fn write_msg<W, M>(w: &mut W, m: &M) -> Result<()>
where
    W: AsyncWriteExt + Unpin,
    M: Serialize,
{
    write_frame(w, &serde_json::to_vec(m)?).await
}

#[cfg(test)]
pub(crate) async fn read_msg<R, M>(r: &mut R) -> Result<M>
where
    R: AsyncReadExt + Unpin,
    M: serde::de::DeserializeOwned,
{
    let buf = read_frame(r).await?;
    Ok(serde_json::from_slice(&buf)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_op(seq: u64) -> Op {
        Op {
            device_id: vec![7; 32],
            seq,
            lamport: seq * 3,
            ts: 1_700_000_000,
            collection: "notes".into(),
            doc_id: "a.md".into(),
            kind: OpKind::LwwPut,
            payload: serde_json::to_vec(&serde_json::json!({ "value": { "b": 1, "a": 2 } }))
                .unwrap(),
            sig: vec![1, 2, 3],
        }
    }

    #[test]
    fn wire_op_roundtrip_is_payload_stable() {
        let op = sample_op(4);
        let wire = WireOp::from_op(&op).unwrap();
        let back = wire.to_op().unwrap();
        assert_eq!(back.canonical_bytes(), op.canonical_bytes());
        assert_eq!(back.op_id(), op.op_id());
    }

    #[test]
    fn wire_op_rejects_bad_ids() {
        let mut wire = WireOp::from_op(&sample_op(1)).unwrap();
        wire.op_id = "deadbeef".into();
        assert!(wire.to_op().is_err());

        let mut wire = WireOp::from_op(&sample_op(1)).unwrap();
        wire.device_id = "zz".into();
        assert!(wire.to_op().is_err());

        let mut wire = WireOp::from_op(&sample_op(1)).unwrap();
        wire.lamport = 0;
        assert!(wire.to_op().is_err());
    }

    #[tokio::test]
    async fn frame_roundtrip() {
        let msg = Msg::Request {
            need: vec![Need { device: "abcd".into(), from_seq: 1, to_seq: 9 }],
        };
        let mut buf = Vec::new();
        write_msg(&mut buf, &msg).await.unwrap();
        // trailing garbage must not matter
        buf.extend_from_slice(b"!!");
        let mut cursor = std::io::Cursor::new(buf);
        let back: Msg = read_msg(&mut cursor).await.unwrap();
        assert!(matches!(back, Msg::Request { .. }));
    }
}
