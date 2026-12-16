//! mDNS discovery (spec 5, 11 M2): announce `_senku._tcp.local.` with the
//! device_id in TXT properties, browse for other instances, and auto-connect
//! to discovered peers that are paired and not revoked. Manual
//! `connect(ip:port)` remains the fallback for networks where multicast is
//! filtered (spec 4, Android hotspots).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use rusqlite::OptionalExtension;

use crate::engine::{now_secs, DiscoveredPeer, Inner};
use crate::error::{Error, Result};

const SERVICE_TYPE: &str = "_senku._tcp.local.";
/// minimum pause between auto-connect attempts to the same device
const SYNC_BACKOFF: Duration = Duration::from_secs(10);

pub(crate) fn spawn(inner: Arc<Inner>, port: u16) -> Result<tokio::task::JoinHandle<()>> {
    let daemon = ServiceDaemon::new().map_err(|e| Error::Protocol(format!("mDNS daemon: {e}")))?;
    let device_hex = hex::encode(&inner.device_id);
    let instance = format!("senku-{}", &device_hex[..8]);
    let host = format!("{instance}.local.");
    let mut props = HashMap::new();
    props.insert("device_id".to_string(), device_hex.clone());
    props.insert("name".to_string(), inner.device_name.clone());
    // announce the primary interface address plus loopback: same-host peers
    // (and multicast-restricted networks) resolve and connect via lo0, real
    // LAN peers use the primary address
    let primary = primary_ip();
    let mut ips = vec![primary];
    if !primary.is_loopback() {
        ips.push(IpAddr::from([127, 0, 0, 1]));
    }
    let info = ServiceInfo::new(SERVICE_TYPE, &instance, &host, &ips[..], port, props)
        .map_err(|e| Error::Protocol(format!("mDNS service info: {e}")))?;
    daemon
        .register(info)
        .map_err(|e| Error::Protocol(format!("mDNS register: {e}")))?;
    let receiver = daemon
        .browse(SERVICE_TYPE)
        .map_err(|e| Error::Protocol(format!("mDNS browse: {e}")))?;
    Ok(tokio::spawn(discovery_loop(inner, daemon, receiver)))
}

async fn discovery_loop(
    inner: Arc<Inner>,
    daemon: ServiceDaemon,
    receiver: mdns_sd::Receiver<ServiceEvent>,
) {
    let mut attempts: HashMap<String, Instant> = HashMap::new();
    while let Ok(event) = receiver.recv_async().await {
        if inner.is_shutdown() {
            break;
        }
        match event {
            ServiceEvent::ServiceResolved(info) => {
                handle_resolved(&inner, *info, &mut attempts);
            }
            ServiceEvent::ServiceRemoved(_, fullname) => {
                // fullname is "<instance>._senku._tcp.local."
                let instance = fullname
                    .strip_suffix(&format!(".{SERVICE_TYPE}"))
                    .unwrap_or(&fullname)
                    .to_string();
                inner.remove_discovered(&instance);
            }
            _ => {}
        }
    }
    let _ = daemon.shutdown();
}

fn handle_resolved(inner: &Arc<Inner>, info: mdns_sd::ResolvedService, attempts: &mut HashMap<String, Instant>) {
    let device_hex = match info.get_property_val_str("device_id") {
        Some(d) => d.to_string(),
        None => return,
    };
    let my_hex = hex::encode(&inner.device_id);
    if device_hex == my_hex {
        return;
    }
    let Some(addr) = candidate_addresses(&info).first().map(|a| a.to_string()) else {
        return;
    };
    let instance = instance_of(&info.get_fullname());
    inner.note_discovered(DiscoveredPeer {
        instance: instance.clone(),
        device_id: Some(device_hex.clone()),
        name: info.get_property_val_str("name").map(str::to_string),
        addr,
        seen: now_secs(),
    });

    // auto-connect only to paired, non-revoked peers (spec 8.2)
    let peer_state = inner.db.with(|c| {
        Ok(c.query_row(
            "SELECT paired, revoked FROM peers WHERE device_id = ?1 AND length(pubkey) = 32",
            [hex::decode(&device_hex).unwrap_or_default()],
            |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, i64>(1)? != 0)),
        )
        .optional()?)
    });
    let Ok(Some((paired, revoked))) = peer_state else { return };
    if !paired || revoked || inner.has_live_link(&device_hex) {
        return;
    }
    // dial only from the smaller device_id: two peers pairing and resolving
    // simultaneously must not open two sessions that tear each other down
    if !inner.should_dial(&device_hex) {
        return;
    }
    let last = attempts.get(&device_hex).copied().unwrap_or_else(|| Instant::now() - 2 * SYNC_BACKOFF);
    if last.elapsed() < SYNC_BACKOFF {
        return;
    }
    attempts.insert(device_hex.clone(), Instant::now());
    let inner = inner.clone();
    let addrs = candidate_addresses(&info);
    tokio::spawn(async move {
        for addr in addrs {
            match inner.clone().connect(addr).await {
                Ok(_) => return,
                Err(e) => eprintln!("[senku] auto-connect to {addr} failed: {e}"),
            }
        }
    });
}

/// Resolved addresses ordered for connection attempts: real network first,
/// loopback last (the peer may be on the same machine).
fn candidate_addresses(info: &mdns_sd::ResolvedService) -> Vec<SocketAddr> {
    let mut ips: Vec<IpAddr> = info.get_addresses().iter().map(|a| a.to_ip_addr()).collect();
    ips.sort_by_key(|ip| ip.is_loopback());
    let port = info.get_port();
    ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
}

fn instance_of(fullname: &str) -> String {
    fullname
        .strip_suffix(&format!(".{SERVICE_TYPE}"))
        .unwrap_or(fullname)
        .to_string()
}

/// Best-effort primary interface address for the announcement: a UDP
/// "connect" only picks a route, no packet is sent. Falls back to loopback.
fn primary_ip() -> IpAddr {
    let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") else {
        return IpAddr::from([127, 0, 0, 1]);
    };
    if sock.connect("8.8.8.8:80").is_err() {
        return IpAddr::from([127, 0, 0, 1]);
    }
    match sock.local_addr() {
        Ok(a) => a.ip(),
        Err(_) => IpAddr::from([127, 0, 0, 1]),
    }
}
