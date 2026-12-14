use serde::{Deserialize, Serialize};

use crate::oplog::{Op, OpKind};

/// Stored form of a document's current LWW state (docs.state). Holds the
/// ordering key of the winning op plus its value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct Envelope {
    pub lamport: u64,
    /// device_id of the winning op, hex
    pub device: String,
    pub value: serde_json::Value,
}

impl Envelope {
    pub fn key(&self) -> (u64, Vec<u8>) {
        (self.lamport, hex::decode(&self.device).unwrap_or_default())
    }
}

#[derive(Debug)]
pub(crate) enum Decision {
    /// Op wins (or the doc does not exist yet): write new state.
    Write,
    /// Op wins a concurrent tie (equal lamports, higher device_id): write new
    /// state, but park the superseded envelope in `conflicts` first.
    WriteParkingOld(Vec<u8>),
    /// Op loses: keep the current state, park the incoming payload.
    ParkIncoming,
}

/// LWW comparison by (lamport, device_id), deterministic on all devices
/// (spec 6.2). Strictly-greater lamport is treated as a causal successor
/// (normal editing); equal lamports with different authors is the concurrent
/// race — the loser is parked either way so nothing is dropped silently.
pub(crate) fn decide(op: &Op, current: Option<&Envelope>) -> Decision {
    let Some(cur) = current else {
        return Decision::Write;
    };
    let (cur_lamport, cur_device) = cur.key();
    match (op.lamport, op.device_id.as_slice()).cmp(&(cur_lamport, cur_device.as_slice())) {
        std::cmp::Ordering::Equal => Decision::Write,
        std::cmp::Ordering::Less => Decision::ParkIncoming,
        std::cmp::Ordering::Greater => {
            if op.lamport == cur.lamport {
                Decision::WriteParkingOld(
                    serde_json::to_vec(cur).unwrap_or_default(),
                )
            } else {
                Decision::Write
            }
        }
    }
}

pub(crate) fn op_value(op: &Op) -> serde_json::Result<serde_json::Value> {
    match op.kind {
        // service kinds never reach the docs table; CRDT text has its own path
        OpKind::DocDelete | OpKind::Meta | OpKind::PeerRevoke | OpKind::CrdtUpdate => {
            Ok(serde_json::Value::Null)
        }
        OpKind::LwwPut => {
            let payload: serde_json::Value = serde_json::from_slice(&op.payload)?;
            Ok(payload
                .get("value")
                .cloned()
                .unwrap_or(serde_json::Value::Null))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(lamport: u64, device: u8, body: &str) -> Op {
        Op {
            device_id: vec![device; 32],
            seq: 1,
            lamport,
            ts: 1,
            collection: "notes".into(),
            doc_id: "d".into(),
            kind: OpKind::LwwPut,
            payload: serde_json::to_vec(&serde_json::json!({ "value": body })).unwrap(),
            sig: Vec::new(),
        }
    }

    fn env(lamport: u64, device: u8, body: &str) -> Envelope {
        Envelope {
            lamport,
            device: hex::encode(vec![device; 32]),
            value: serde_json::json!(body),
        }
    }

    #[test]
    fn fresh_doc_writes() {
        assert!(matches!(decide(&op(1, 1, "a"), None), Decision::Write));
    }

    #[test]
    fn causal_successor_writes_without_parking() {
        let d = decide(&op(5, 1, "new"), Some(&env(3, 1, "old")));
        assert!(matches!(d, Decision::Write));
        let d = decide(&op(5, 2, "new"), Some(&env(3, 1, "old")));
        assert!(matches!(d, Decision::Write));
    }

    #[test]
    fn concurrent_tie_parks_old_state() {
        let cur = env(4, 1, "old");
        let d = decide(&op(4, 2, "new"), Some(&cur));
        match d {
            Decision::WriteParkingOld(bytes) => {
                let parked: Envelope = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(parked, cur);
            }
            other => panic!("expected WriteParkingOld, got {other:?}"),
        }
    }

    #[test]
    fn loser_is_parked() {
        let d = decide(&op(3, 2, "late"), Some(&env(4, 1, "new")));
        assert!(matches!(d, Decision::ParkIncoming));
        let d = decide(&op(4, 1, "late"), Some(&env(4, 2, "new")));
        assert!(matches!(d, Decision::ParkIncoming));
    }

    /// Applying the same op set in any order must converge to the same state.
    #[test]
    fn fold_is_order_independent() {
        let ops = vec![
            op(1, 1, "a1"),
            op(1, 2, "b1"),
            op(2, 1, "a2"),
            op(2, 2, "b2"),
            op(3, 3, "c3"),
        ];
        let fold = |order: &[usize]| -> Envelope {
            let mut state: Option<Envelope> = None;
            for &i in order {
                let o = &ops[i];
                match decide(o, state.as_ref()) {
                    Decision::Write | Decision::WriteParkingOld(_) => {
                        state = Some(Envelope {
                            lamport: o.lamport,
                            device: hex::encode(&o.device_id),
                            value: serde_json::to_value(op_value(o).unwrap()).unwrap(),
                        });
                    }
                    Decision::ParkIncoming => {}
                }
            }
            state.unwrap()
        };
        let a = fold(&[0, 1, 2, 3, 4]);
        let b = fold(&[4, 3, 2, 1, 0]);
        let c = fold(&[1, 3, 0, 4, 2]);
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert_eq!(a.lamport, 3);
        assert_eq!(a.value, serde_json::json!("c3"));
    }
}
