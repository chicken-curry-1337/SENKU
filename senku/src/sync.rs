use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

use crate::engine::{Inner, SyncStats};
use crate::error::{Error, Result};
use crate::oplog::{self, SummaryEntry};
use crate::proto::{self, Msg, Need, WireOp, PROTOCOL_VERSION};

const BATCH: usize = 500;
const SESSION_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Client,
    Server,
}

pub(crate) async fn accept_loop(inner: Arc<Inner>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let inner = inner.clone();
                tokio::spawn(async move {
                    stream.set_nodelay(true).ok();
                    if let Err(e) = run_session(inner, stream, Role::Server).await {
                        eprintln!("[senku] session ended with error: {e}");
                    }
                });
            }
            Err(e) => {
                eprintln!("[senku] accept error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// One sync conversation (spec 7.1). Client speaks first; both sides exchange
/// summaries, both request what they lack, both answer with op batches, then
/// the client confirms with DONE and closes. Every received op goes through
/// the same validate -> append -> merge path, so redelivery is harmless.
pub(crate) async fn run_session(
    inner: Arc<Inner>,
    stream: TcpStream,
    role: Role,
) -> Result<SyncStats> {
    let (mut r, mut w) = stream.into_split();
    let mut stats = SyncStats::default();

    if role == Role::Client {
        proto::write_msg(&mut w, &hello_msg(&inner)).await?;
        expect_hello(&inner, &mut r, &mut w).await?;
        write_summary(&inner, &mut w).await?;
        let peer = expect_summary(&mut r).await?;
        send_request(&inner, &mut w, &peer).await?;
        receive_ops(&inner, &mut r, &mut w, &mut stats).await?;
        let need = expect_request(&mut r).await?;
        serve_need(&inner, &mut w, &need, &mut stats).await?;
        expect_done(&mut r).await?;
    } else {
        expect_hello(&inner, &mut r, &mut w).await?;
        proto::write_msg(&mut w, &hello_msg(&inner)).await?;
        write_summary(&inner, &mut w).await?;
        let peer = expect_summary(&mut r).await?;
        let need = expect_request(&mut r).await?;
        serve_need(&inner, &mut w, &need, &mut stats).await?;
        send_request(&inner, &mut w, &peer).await?;
        receive_ops(&inner, &mut r, &mut w, &mut stats).await?;
        proto::write_msg(&mut w, &Msg::Done).await?;
    }

    inner.mark_synced();
    Ok(stats)
}

fn hello_msg(inner: &Inner) -> Msg {
    Msg::Hello {
        device_id: hex::encode(&inner.device_id),
        name: inner.device_name.clone(),
        protocol: PROTOCOL_VERSION,
    }
}

async fn expect_hello(
    inner: &Inner,
    r: &mut OwnedReadHalf,
    w: &mut OwnedWriteHalf,
) -> Result<()> {
    let msg = expect_msg(r).await?;
    match msg {
        Msg::Hello { device_id, name, protocol } => {
            let dev = hex::decode(&device_id)
                .map_err(|_| Error::Protocol("bad device_id in HELLO".into()))?;
            if protocol != PROTOCOL_VERSION {
                deny(w, &format!("unsupported protocol version {protocol}")).await;
                return Err(Error::Protocol(format!(
                    "peer speaks protocol {protocol}, we speak {PROTOCOL_VERSION}"
                )));
            }
            if dev == inner.device_id {
                deny(w, "cannot sync with yourself").await;
                return Err(Error::Protocol("self connection".into()));
            }
            // M0: peers are recorded on sight; M1 gates this on the allow-list.
            let ts = crate::engine::now_secs();
            inner
                .db
                .with(|c| oplog::upsert_peer_hello(c, &dev, &name, ts))?;
            Ok(())
        }
        Msg::Deny { reason } => Err(Error::Protocol(format!("denied by peer: {reason}"))),
        other => Err(Error::Protocol(format!("expected HELLO, got {other:?}"))),
    }
}

async fn deny(w: &mut OwnedWriteHalf, reason: &str) {
    let _ = proto::write_msg(w, &Msg::Deny { reason: reason.to_string() }).await;
}

async fn write_summary(inner: &Inner, w: &mut OwnedWriteHalf) -> Result<()> {
    let counts = inner.db.with(|c| oplog::summary(c))?;
    proto::write_msg(w, &Msg::Summary { counts }).await
}

async fn expect_summary(r: &mut OwnedReadHalf) -> Result<BTreeMap<String, SummaryEntry>> {
    match expect_msg::<Msg>(r).await? {
        Msg::Summary { counts } => Ok(counts),
        Msg::Deny { reason } => Err(Error::Protocol(format!("denied by peer: {reason}"))),
        other => Err(Error::Protocol(format!("expected SUMMARY, got {other:?}"))),
    }
}

async fn expect_request(r: &mut OwnedReadHalf) -> Result<Vec<Need>> {
    match expect_msg::<Msg>(r).await? {
        Msg::Request { need } => Ok(need),
        other => Err(Error::Protocol(format!("expected REQUEST, got {other:?}"))),
    }
}

async fn expect_done(r: &mut OwnedReadHalf) -> Result<()> {
    match expect_msg::<Msg>(r).await? {
        Msg::Done => Ok(()),
        other => Err(Error::Protocol(format!("expected DONE, got {other:?}"))),
    }
}

/// What we lack from the peer's summary. Same counters but a different chain
/// means diverged histories — re-request the whole range instead of merging
/// blindly (spec 7.1 step 2).
fn compute_need(
    inner: &Inner,
    peer: &BTreeMap<String, SummaryEntry>,
) -> Result<Vec<Need>> {
    let mine = inner.db.with(|c| oplog::summary(c))?;
    let mut need = Vec::new();
    for (dev, entry) in peer {
        let my_last = mine.get(dev).map(|m| m.last_seq).unwrap_or(0);
        let mut from = my_last + 1;
        if my_last == entry.last_seq && my_last > 0 {
            if let Some(m) = mine.get(dev) {
                if m.chain != entry.chain {
                    eprintln!(
                        "[senku] chain mismatch with device {dev}: re-requesting from scratch"
                    );
                    from = 1;
                }
            }
        }
        if entry.last_seq >= from {
            need.push(Need { device: dev.clone(), from_seq: from, to_seq: entry.last_seq });
        }
    }
    Ok(need)
}

async fn send_request(
    inner: &Inner,
    w: &mut OwnedWriteHalf,
    peer: &BTreeMap<String, SummaryEntry>,
) -> Result<()> {
    let need = compute_need(inner, peer)?;
    proto::write_msg(w, &Msg::Request { need }).await
}

async fn serve_need(
    inner: &Inner,
    w: &mut OwnedWriteHalf,
    need: &[Need],
    stats: &mut SyncStats,
) -> Result<()> {
    for n in need {
        let dev = hex::decode(&n.device)
            .map_err(|_| Error::Protocol("bad device hex in REQUEST".into()))?;
        let mut from = n.from_seq.max(1);
        loop {
            let batch = inner
                .db
                .with(|c| oplog::ops_range(c, &dev, from, n.to_seq, BATCH))?;
            let Some(last_seq) = batch.last().map(|op| op.seq) else {
                break;
            };
            let wire = batch
                .iter()
                .map(WireOp::from_op)
                .collect::<Result<Vec<_>>>()?;
            proto::write_msg(w, &Msg::Ops { ops: wire }).await?;
            stats.sent += batch.len() as u64;
            from = last_seq + 1;
        }
    }
    proto::write_msg(w, &Msg::OpsEnd).await
}

async fn receive_ops(
    inner: &Inner,
    r: &mut OwnedReadHalf,
    _w: &mut OwnedWriteHalf,
    stats: &mut SyncStats,
) -> Result<()> {
    loop {
        match expect_msg::<Msg>(r).await? {
            Msg::Ops { ops } => {
                stats.received += ops.len() as u64;
                stats.applied += inner.apply_remote(&ops)? as u64;
            }
            Msg::OpsEnd => return Ok(()),
            other => {
                return Err(Error::Protocol(format!(
                    "expected OPS or OPS_END, got {other:?}"
                )))
            }
        }
    }
}

async fn expect_msg<M: serde::de::DeserializeOwned>(r: &mut OwnedReadHalf) -> Result<M> {
    match tokio::time::timeout(SESSION_TIMEOUT, proto::read_msg(r)).await {
        Ok(res) => res,
        Err(_) => Err(Error::Protocol("session timed out".into())),
    }
}
