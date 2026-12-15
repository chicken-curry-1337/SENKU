use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

use crate::engine::{Inner, SyncStats};
use crate::error::{Error, Result};
use crate::identity;
use crate::oplog::{self, SummaryEntry};
use crate::proto::{self, Msg, Need, WireOp, PROTOCOL_VERSION};

const BATCH: usize = 500;
/// Noise caps a single message at 65535 bytes; keep encrypted payloads well
/// under that and batch ops by accumulated size as well as count. The
/// accumulation cap leaves room for JSON separators and the message wrapper.
const NOISE_MAX_PLAINTEXT: usize = 60_000;
const OPS_BATCH_BYTES: usize = 56_000;
const SESSION_TIMEOUT: Duration = Duration::from_secs(120);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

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
                    if let Err(e) = run_session(inner, stream, Role::Server, false).await {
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

/// Ops written by other processes against the same database (e.g. one-shot
/// `senku-cli put` while a daemon serves) never pass through this engine's
/// local_op, so they would miss the live-push fan-out. This pump picks them
/// up from the journal and broadcasts them; receivers dedupe by op_id.
pub(crate) async fn external_op_pump(inner: Arc<Inner>) {
    let own = inner.device_id.clone();
    let mut pushed = inner
        .db
        .with(|c| crate::db::meta_u64(c, "local_seq"))
        .unwrap_or(None)
        .unwrap_or(0);
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if inner.is_shutdown() {
            return;
        }
        if inner.outbound.receiver_count() == 0 {
            continue;
        }
        let current = inner
            .db
            .with(|c| crate::db::meta_u64(c, "local_seq"))
            .unwrap_or(None)
            .unwrap_or(0);
        if current <= pushed {
            continue;
        }
        let ops = inner
            .db
            .with(|c| crate::oplog::ops_range(c, &own, pushed + 1, current, 10_000));
        match ops {
            Ok(ops) => {
                for op in ops {
                    if let Ok(wire) = WireOp::from_op(&op) {
                        let _ = inner.outbound.send(Arc::new(wire));
                    }
                }
                pushed = current;
            }
            Err(e) => eprintln!("[senku] external op pump: {e}"),
        }
    }
}

/// Encrypted message channel: Noise_XX transport over the TCP stream. Every
/// byte on the wire, including HELLO, is AEAD-encrypted (spec 8.3, 8.6).
struct Channel {
    read: OwnedReadHalf,
    write: OwnedWriteHalf,
    noise: snow::TransportState,
}

impl Channel {
    async fn write_msg<M: serde::Serialize>(&mut self, m: &M) -> Result<()> {
        let plaintext = serde_json::to_vec(m)?;
        if plaintext.len() > NOISE_MAX_PLAINTEXT {
            return Err(Error::Protocol(format!(
                "message of {} bytes exceeds the Noise per-message limit",
                plaintext.len()
            )));
        }
        let mut frame = vec![0u8; plaintext.len() + 64];
        let n = self.noise.write_message(&plaintext, &mut frame)?;
        proto::write_frame(&mut self.write, &frame[..n]).await
    }

    async fn read_msg<M: serde::de::DeserializeOwned>(&mut self) -> Result<M> {
        let frame = proto::read_frame(&mut self.read).await?;
        let mut plaintext = vec![0u8; frame.len()];
        let n = self.noise.read_message(&frame, &mut plaintext)?;
        Ok(serde_json::from_slice(&plaintext[..n])?)
    }
}

/// Noise_XX handshake (spec 8.3). Static keys are persistent per device; the
/// identity binding happens right after: each side signs the handshake hash
/// with its ed25519 key inside HELLO, and the receiver checks that key
/// against its allow-list — a man in the middle cannot forge that signature,
/// so key substitution fails even though the attacker completes both
/// handshakes.
async fn noise_handshake(
    stream: TcpStream,
    role: Role,
    static_key: &[u8; 32],
) -> Result<(Channel, [u8; 32])> {
    let params: snow::params::NoiseParams = NOISE_PARAMS
        .parse()
        .map_err(|e| Error::Protocol(format!("bad noise params: {e}")))?;
    let builder = snow::Builder::new(params).local_private_key(static_key);
    let (mut r, mut w) = stream.into_split();
    let mut buf = vec![0u8; 8192];

    async fn read_frame_timeout(r: &mut OwnedReadHalf) -> Result<Vec<u8>> {
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, proto::read_frame(r)).await {
            Ok(res) => res,
            Err(_) => Err(Error::Protocol("handshake timed out".into())),
        }
    }

    let state = match role {
        Role::Client => {
            let mut hs = builder.build_initiator()?;
            let n = hs.write_message(&[], &mut buf)?;
            proto::write_frame(&mut w, &buf[..n]).await?;
            let frame = read_frame_timeout(&mut r).await?;
            hs.read_message(&frame, &mut buf)?;
            let n = hs.write_message(&[], &mut buf)?;
            proto::write_frame(&mut w, &buf[..n]).await?;
            hs
        }
        Role::Server => {
            let mut hs = builder.build_responder()?;
            let frame = read_frame_timeout(&mut r).await?;
            hs.read_message(&frame, &mut buf)?;
            let n = hs.write_message(&[], &mut buf)?;
            proto::write_frame(&mut w, &buf[..n]).await?;
            let frame = read_frame_timeout(&mut r).await?;
            hs.read_message(&frame, &mut buf)?;
            hs
        }
    };
    let mut hash = [0u8; 32];
    hash.copy_from_slice(state.get_handshake_hash());
    let noise = state.into_transport_mode()?;
    Ok((Channel { read: r, write: w, noise }, hash))
}

/// One sync conversation (spec 7.1) inside a Noise_XX channel. Client speaks
/// first; both sides exchange signed HELLOs, summaries, both request what
/// they lack, both answer with op batches. The client then sends the final
/// word: `Done` closes, `Live` keeps the channel open for immediate op
/// pushes (spec 7.1 step 7). Every received op goes through the same
/// validate -> verify-signature -> append -> merge path, so redelivery is
/// harmless.
pub(crate) async fn run_session(
    inner: Arc<Inner>,
    stream: TcpStream,
    role: Role,
    live: bool,
) -> Result<SyncStats> {
    let (mut ch, handshake_hash) =
        noise_handshake(stream, role, &inner.keys.noise_static()).await?;
    let mut stats = SyncStats::default();

    if role == Role::Client {
        ch.write_msg(&hello_msg(&inner, &handshake_hash)).await?;
        let peer_device = expect_hello(&inner, &mut ch, &handshake_hash).await?;
        write_summary(&inner, &mut ch).await?;
        let peer = expect_summary(&mut ch).await?;
        record_progress(&inner, &peer_device, &peer);
        send_request(&inner, &mut ch, &peer).await?;
        receive_ops(&inner, &mut ch, &peer_device, &mut stats).await?;
        let need = expect_request(&mut ch).await?;
        serve_need(&inner, &mut ch, &need, &mut stats).await?;
        // the client picks the final word; the server echoes it back as an
        // ack, so by the time sync returns, the peer has applied everything
        let final_word = if live { Msg::Live } else { Msg::Done };
        ch.write_msg(&final_word).await?;
        expect_echo(&mut ch, &final_word).await?;
        if live {
            spawn_live(inner.clone(), ch, peer_device);
        }
    } else {
        let peer_device = expect_hello(&inner, &mut ch, &handshake_hash).await?;
        ch.write_msg(&hello_msg(&inner, &handshake_hash)).await?;
        write_summary(&inner, &mut ch).await?;
        let peer = expect_summary(&mut ch).await?;
        record_progress(&inner, &peer_device, &peer);
        let need = expect_request(&mut ch).await?;
        serve_need(&inner, &mut ch, &need, &mut stats).await?;
        send_request(&inner, &mut ch, &peer).await?;
        receive_ops(&inner, &mut ch, &peer_device, &mut stats).await?;
        match expect_msg::<Msg>(&mut ch).await? {
            Msg::Done => {
                ch.write_msg(&Msg::Done).await?;
            }
            Msg::Live => {
                ch.write_msg(&Msg::Live).await?;
                spawn_live(inner.clone(), ch, peer_device);
            }
            other => {
                return Err(Error::Protocol(format!("expected DONE or LIVE, got {other:?}")))
            }
        }
    }

    inner.mark_synced();
    Ok(stats)
}

/// Live-push loop (spec 7.1 step 7): outbound local ops go out immediately
/// as `Ops`; inbound `Ops` are processed exactly like a session batch. The
/// loop ends on any error, on the peer's graceful close, or when either side
/// of the link turns out revoked; the next session then starts from
/// HELLO/SUMMARY again.
async fn run_live(
    inner: Arc<Inner>,
    mut ch: Channel,
    peer_device: String,
    mut rx: tokio::sync::broadcast::Receiver<Arc<WireOp>>,
) {
    let peer = hex::decode(&peer_device).unwrap_or_default();
    let revoked = || {
        inner
            .db
            .with(|c| {
                Ok(oplog::is_revoked(c, &peer) || oplog::is_revoked(c, &inner.device_id))
            })
            .unwrap_or(false)
    };
    // catch revocations even on an otherwise idle link
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                if revoked() {
                    break;
                }
            }
            outbound = rx.recv() => {
                match outbound {
                    Ok(op) => {
                        if ch
                            .write_msg(&Msg::Ops { ops: vec![(*op).clone()] })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        // a freshly written peer_revoke lands in the journal
                        // before the broadcast; check after flushing it out
                        if revoked() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        eprintln!(
                            "[senku] live link to {peer_device} lagged by {n} ops; reconnecting"
                        );
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            inbound = ch.read_msg::<Msg>() => {
                match inbound {
                    Ok(Msg::Ops { ops }) => {
                        if inner.apply_remote(&ops).is_err() {
                            break;
                        }
                        if revoked() {
                            break;
                        }
                    }
                    Ok(Msg::Done) | Ok(Msg::Live) => break, // graceful close
                    Ok(other) => {
                        eprintln!("[senku] live link to {peer_device}: unexpected {other:?}");
                        break;
                    }
                    Err(e) => {
                        eprintln!("[senku] live link to {peer_device} ended: {e}");
                        break;
                    }
                }
            }
        }
    }
    inner.remove_link(&peer_device);
}

fn spawn_live(inner: Arc<Inner>, ch: Channel, peer_device: String) {
    if inner.is_shutdown() {
        return;
    }
    let rx = inner.outbound.subscribe();
    let inner_for_task = inner.clone();
    let device_for_task = peer_device.clone();
    let task = tokio::spawn(async move {
        run_live(inner_for_task, ch, device_for_task, rx).await;
    });
    inner.register_link(&peer_device, task);
}

pub(crate) struct HelloData {
    pub device_id: String,
    pub pubkey: String,
    pub name: String,
    pub protocol: u32,
    pub sig: String,
}

fn hello_msg(inner: &Inner, handshake_hash: &[u8; 32]) -> Msg {
    Msg::Hello {
        device_id: hex::encode(&inner.device_id),
        pubkey: hex::encode(inner.keys.pubkey()),
        name: inner.device_name.clone(),
        protocol: PROTOCOL_VERSION,
        sig: hex::encode(inner.keys.sign(handshake_hash)),
    }
}

/// Validate the peer's HELLO and record it; returns the peer's device_id hex.
async fn expect_hello(inner: &Inner, ch: &mut Channel, handshake_hash: &[u8; 32]) -> Result<String> {
    match expect_msg::<Msg>(ch).await? {
        Msg::Hello { device_id, pubkey, name, protocol, sig } => {
            let hello = HelloData { device_id, pubkey, name, protocol, sig };
            if let Err(reason) = validate_hello(inner, &hello, handshake_hash) {
                let _ = ch
                    .write_msg(&Msg::Deny { reason: reason.clone() })
                    .await;
                return Err(Error::Protocol(format!("peer rejected: {reason}")));
            }
            let dev = hex::decode(&hello.device_id)
                .map_err(|_| Error::Protocol("bad device_id hex in HELLO".into()))?;
            let pub_bytes = hex::decode(&hello.pubkey)
                .map_err(|_| Error::Protocol("bad pubkey hex in HELLO".into()))?;
            let ts = crate::engine::now_secs();
            inner
                .db
                .with(|c| oplog::upsert_peer_hello(c, &dev, &pub_bytes, &hello.name, ts))?;
            Ok(hello.device_id)
        }
        Msg::Deny { reason } => Err(Error::Protocol(format!("denied by peer: {reason}"))),
        other => Err(Error::Protocol(format!("expected HELLO, got {other:?}"))),
    }
}

/// Allow-list check (spec 8.2, 8.3, 8.7): protocol version, identity binding
/// (device_id = SHA-256(pubkey)), handshake-transcript signature, pairing
/// state and revocation.
pub(crate) fn validate_hello(
    inner: &Inner,
    h: &HelloData,
    handshake_hash: &[u8; 32],
) -> std::result::Result<(), String> {
    if h.protocol != PROTOCOL_VERSION {
        return Err(format!("unsupported protocol version {}", h.protocol));
    }
    let pubkey = hex::decode(&h.pubkey).map_err(|_| "bad pubkey hex".to_string())?;
    if pubkey.len() != 32 {
        return Err("pubkey must be 32 bytes".into());
    }
    if hex::encode(identity::device_id_of(&pubkey)) != h.device_id {
        return Err("device_id does not match pubkey".into());
    }
    if pubkey == inner.keys.pubkey() {
        return Err("cannot sync with yourself".into());
    }
    let sig = hex::decode(&h.sig).map_err(|_| "bad signature hex".to_string())?;
    identity::verify_sig(&pubkey, handshake_hash, &sig)
        .map_err(|_| "handshake signature check failed".to_string())?;

    let claimed_dev = hex::decode(&h.device_id).map_err(|_| "bad device_id hex".to_string())?;
    let row = inner.db.with(|c| oplog::peer_by_pubkey(c, &pubkey));
    match row {
        Ok(Some((row_dev, paired, revoked))) => {
            if revoked {
                Err("device is revoked".into())
            } else if !paired {
                Err("device is not paired".into())
            } else if row_dev != claimed_dev {
                Err("peer registry is inconsistent".into())
            } else {
                Ok(())
            }
        }
        Ok(None) => Err("device is not paired".into()),
        Err(e) => Err(e.to_string()),
    }
}

async fn write_summary(inner: &Inner, ch: &mut Channel) -> Result<()> {
    let counts = inner.db.with(|c| oplog::summary(c))?;
    ch.write_msg(&Msg::Summary { counts }).await
}

async fn expect_summary(ch: &mut Channel) -> Result<BTreeMap<String, SummaryEntry>> {
    match expect_msg::<Msg>(ch).await? {
        Msg::Summary { counts } => Ok(counts),
        Msg::Deny { reason } => Err(Error::Protocol(format!("denied by peer: {reason}"))),
        other => Err(Error::Protocol(format!("expected SUMMARY, got {other:?}"))),
    }
}

async fn expect_request(ch: &mut Channel) -> Result<Vec<Need>> {
    match expect_msg::<Msg>(ch).await? {
        Msg::Request { need } => Ok(need),
        other => Err(Error::Protocol(format!("expected REQUEST, got {other:?}"))),
    }
}

/// Wait for the server's echo of the final word (DONE or LIVE ack).
async fn expect_echo(ch: &mut Channel, expected: &Msg) -> Result<()> {
    let same = |m: &Msg| match (m, expected) {
        (Msg::Done, Msg::Done) | (Msg::Live, Msg::Live) => true,
        _ => false,
    };
    match expect_msg::<Msg>(ch).await? {
        m if same(&m) => Ok(()),
        Msg::Deny { reason } => Err(Error::Protocol(format!("denied by peer: {reason}"))),
        other => Err(Error::Protocol(format!("expected final-word echo, got {other:?}"))),
    }
}

/// What we lack from the peer's summary. Same counters but a different chain
/// means diverged histories — re-request the whole range instead of merging
/// blindly (spec 7.1 step 2).
fn compute_need(inner: &Inner, peer: &BTreeMap<String, SummaryEntry>) -> Result<Vec<Need>> {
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
    ch: &mut Channel,
    peer: &BTreeMap<String, SummaryEntry>,
) -> Result<()> {
    let need = compute_need(inner, peer)?;
    ch.write_msg(&Msg::Request { need }).await
}

async fn flush_batch(
    ch: &mut Channel,
    batch: &mut Vec<WireOp>,
    stats: &mut SyncStats,
) -> Result<()> {
    let count = batch.len() as u64;
    ch.write_msg(&Msg::Ops { ops: std::mem::take(batch) }).await?;
    stats.sent += count;
    Ok(())
}

async fn serve_need(
    inner: &Inner,
    ch: &mut Channel,
    need: &[Need],
    stats: &mut SyncStats,
) -> Result<()> {
    let mut batch: Vec<WireOp> = Vec::new();
    let mut batch_bytes = 0usize;
    let mut snapshot_sent = false;
    for n in need {
        let dev = hex::decode(&n.device)
            .map_err(|_| Error::Protocol("bad device hex in REQUEST".into()))?;
        let compact_upto = inner
            .db
            .with(|c| oplog::compact_upto(c))?
            .get(&n.device)
            .copied()
            .unwrap_or(0);
        let mut from = n.from_seq.max(1);
        if from <= compact_upto {
            // the range is below the watermark: the journal is gone, answer
            // with a signed snapshot and continue with the tail (spec 7.1-3)
            if !snapshot_sent {
                send_snapshot(inner, ch).await?;
                snapshot_sent = true;
            }
            from = compact_upto + 1;
        }
        loop {
            let ops = inner
                .db
                .with(|c| oplog::ops_range(c, &dev, from, n.to_seq, BATCH))?;
            let Some(last_seq) = ops.last().map(|op| op.seq) else {
                break;
            };
            for op in ops {
                let wire = WireOp::from_op(&op)?;
                let size = serde_json::to_vec(&wire)?.len();
                if !batch.is_empty()
                    && (batch_bytes + size > OPS_BATCH_BYTES || batch.len() >= BATCH)
                {
                    flush_batch(ch, &mut batch, stats).await?;
                    batch_bytes = 0;
                }
                batch_bytes += size;
                batch.push(wire);
            }
            from = last_seq + 1;
        }
    }
    if !batch.is_empty() {
        flush_batch(ch, &mut batch, stats).await?;
    }
    ch.write_msg(&Msg::OpsEnd).await
}

/// Serialize the signed snapshot and send it in Noise-safe chunks.
async fn send_snapshot(inner: &Inner, ch: &mut Channel) -> Result<()> {
    let body = crate::snapshot::build(inner)?;
    let bytes = serde_json::to_vec(&body)?;
    const SNAP_CHUNK: usize = 24_000;
    let total = bytes.len().div_ceil(SNAP_CHUNK).max(1) as u32;
    for (idx, piece) in bytes.chunks(SNAP_CHUNK).enumerate() {
        let msg = Msg::SnapshotChunk {
            idx: idx as u32,
            total,
            data: String::from_utf8(piece.to_vec())
                .map_err(|_| Error::Protocol("snapshot chunk not utf8".into()))?,
        };
        ch.write_msg(&msg).await?;
    }
    if bytes.is_empty() {
        // defensive: an empty body still needs its (empty) first chunk
        ch.write_msg(&Msg::SnapshotChunk { idx: 0, total: 1, data: String::new() }).await?;
    }
    Ok(())
}

fn record_progress(inner: &Inner, peer_device_hex: &str, counts: &BTreeMap<String, SummaryEntry>) {
    if let Ok(peer) = hex::decode(peer_device_hex) {
        if let Err(e) = inner
            .db
            .with(|c| oplog::record_peer_progress(c, &peer, counts))
        {
            eprintln!("[senku] failed to record peer progress: {e}");
        }
    }
}

async fn receive_ops(
    inner: &Inner,
    ch: &mut Channel,
    peer_device: &str,
    stats: &mut SyncStats,
) -> Result<()> {
    let mut snap_chunks: BTreeMap<u32, String> = BTreeMap::new();
    let mut snap_total: Option<u32> = None;
    loop {
        match expect_msg::<Msg>(ch).await? {
            Msg::Ops { ops } => {
                stats.received += ops.len() as u64;
                let (applied, rejected) = inner.apply_remote(&ops)?;
                stats.applied += applied as u64;
                stats.rejected += rejected as u64;
            }
            Msg::SnapshotChunk { idx, total, data } => {
                if snap_total.is_some_and(|t| t != total) {
                    return Err(Error::Protocol("inconsistent snapshot chunks".into()));
                }
                snap_total = Some(total);
                snap_chunks.insert(idx, data);
                if snap_chunks.len() == total as usize {
                    let mut bytes = Vec::new();
                    for (_, piece) in snap_chunks.range(0..total) {
                        bytes.extend_from_slice(piece.as_bytes());
                    }
                    let body: crate::snapshot::SnapshotBody = serde_json::from_slice(&bytes)?;
                    crate::snapshot::apply(inner, &body, peer_device)?;
                    snap_chunks.clear();
                    snap_total = None;
                }
            }
            Msg::OpsEnd => return Ok(()),
            other => {
                return Err(Error::Protocol(format!(
                    "expected OPS, SNAPSHOT_CHUNK or OPS_END, got {other:?}"
                )))
            }
        }
    }
}

async fn expect_msg<M: serde::de::DeserializeOwned>(ch: &mut Channel) -> Result<M> {
    match tokio::time::timeout(SESSION_TIMEOUT, ch.read_msg::<M>()).await {
        Ok(res) => res,
        Err(_) => Err(Error::Protocol("session timed out".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Config, Engine};
    use crate::identity::Identity;

    fn engine() -> Engine {
        let dir = tempfile::tempdir().unwrap();
        Engine::open(dir.path().join("t.db"), Config::default()).unwrap()
    }

    fn hello_of(id: &Identity, name: &str, hh: &[u8; 32]) -> HelloData {
        HelloData {
            device_id: hex::encode(id.device_id()),
            pubkey: hex::encode(id.pubkey()),
            name: name.into(),
            protocol: PROTOCOL_VERSION,
            sig: hex::encode(id.sign(hh)),
        }
    }

    #[test]
    fn validate_hello_rejects_forged_signature() {
        let e = engine();
        let victim = Identity::generate().unwrap();
        let attacker = Identity::generate().unwrap();
        let hh = [7u8; 32];
        // MITM: claims the victim's identity, signs with its own key
        let mut forged = hello_of(&victim, "victim", &[0u8; 32]);
        forged.sig = hex::encode(attacker.sign(&hh));
        let err = validate_hello(&e.inner, &forged, &hh).unwrap_err();
        assert!(err.contains("signature"), "got: {err}");
    }

    #[test]
    fn validate_hello_rejects_identity_mismatch() {
        let e = engine();
        let id = Identity::generate().unwrap();
        let hh = [1u8; 32];
        let mut hello = hello_of(&id, "x", &hh);
        hello.device_id = hex::encode([9u8; 32]); // id does not match pubkey
        let err = validate_hello(&e.inner, &hello, &hh).unwrap_err();
        assert!(err.contains("does not match"), "got: {err}");
    }

    #[test]
    fn validate_hello_requires_pairing_and_accepts_paired() {
        let e = engine();
        let visitor = Identity::generate().unwrap();
        let hh = [3u8; 32];
        let hello = hello_of(&visitor, "visitor", &hh);
        let err = validate_hello(&e.inner, &hello, &hh).unwrap_err();
        assert!(err.contains("not paired"), "got: {err}");

        let qr = crate::identity::build_pairing_payload("visitor", &visitor.pubkey()).unwrap();
        e.add_peer(&qr).unwrap();
        assert!(validate_hello(&e.inner, &hello, &hh).is_ok());

        // revoked after pairing
        e.inner
            .db
            .with(|c| oplog::mark_revoked(c, &visitor.device_id(), 1))
            .unwrap();
        let err = validate_hello(&e.inner, &hello, &hh).unwrap_err();
        assert!(err.contains("revoked"), "got: {err}");
    }
}
