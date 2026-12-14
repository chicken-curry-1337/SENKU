# senku

Embeddable P2P sync engine — "SQLite for synchronization". Each device keeps a
local SQLite database as the source of truth; peers exchange small oplog
deltas directly over TCP and merge deterministically. No mandatory server.

Full roadmap and protocol spec: [`docs/senku-spec.md`](docs/senku-spec.md).

**Status: milestone M1** — local core + manual-address sync + security:

- append-only oplog in SQLite (WAL), `schema_version` migrations
- LWW merge by `(lamport, device_id)`; losing values are parked in the
  `conflicts` table, never dropped silently
- sync protocol from the spec (§7): `HELLO / SUMMARY / REQUEST / OPS / OPS_END
  / DONE` over one TCP connection, idempotent redelivery, author hash chains
  in summaries to detect diverged histories
- device identity: ed25519 keypair, `device_id = SHA-256(pubkey)`; every op is
  signed, every incoming op's signature is verified (§8)
- encrypted channel: Noise_XX (snow) — every byte on the wire is AEAD-encrypted
- pairing via QR payload `{v, name, pubkey, token}`; unpaired peers get DENY
- peer registry travels with the journal: each device self-announces its key
  as its first op (signed, self-certifying), so ops relayed through a third
  device still verify
- revocation: `revoke_peer()` emits a signed `peer_revoke` op; peers that
  receive it deny the revoked device, its historical ops stay
- API: `open / put / get / delete / subscribe / status / pair_qr / add_peer /
  revoke_peer / sync_once`
- crash safety: `kill -9` mid-sync is recovered by SQLite WAL; a new session
  resumes from the last applied op

Not yet (later milestones, see spec §11): mDNS discovery and live-push (M2),
CRDT text via `yrs` (M3), depot/relay/compaction (M4).

## Build and test

```
cargo build --release
cargo test --workspace
```

## CLI

```
senku-cli serve    --db a.db --addr 127.0.0.1:7001 [--name laptop]
senku-cli pair     --db a.db [--payload]     # pairing payload + QR art
senku-cli add-peer --db b.db --qr '<payload from pair>'
senku-cli put      --db a.db --collection notes --doc plan.md --value '{"v":1}'
senku-cli get      --db a.db --collection notes --doc plan.md
senku-cli delete   --db a.db --collection notes --doc plan.md
senku-cli sync     --db b.db --peer 127.0.0.1:7001
senku-cli status   --db a.db                  # peers, paired/revoked flags
senku-cli revoke   --db a.db --device <device_id hex> [--reason lost]
senku-cli conflicts --db a.db [--collection notes]
senku-cli check    --db a.db        # SQLite integrity check
```

`--value` is parsed as JSON; a plain string is stored as a JSON string.

## Trying it by hand (two processes, one machine)

```
cargo build
CLI=./target/debug/senku-cli
$CLI pair --db /tmp/b.db --payload > /tmp/qr-b
$CLI add-peer --db /tmp/a.db --qr "$(cat /tmp/qr-b)"       # and vice versa
$CLI serve --db /tmp/a.db --addr 127.0.0.1:7001 &
$CLI put --db /tmp/a.db --collection notes --doc plan.md --value '{"v":"a"}'
$CLI sync  --db /tmp/b.db --peer 127.0.0.1:7001
$CLI get   --db /tmp/b.db --collection notes --doc plan.md   # {"v":"a"}
$CLI conflicts --db /tmp/a.db   # losing values parked here
```

Devices must be paired before any traffic is accepted; without pairing the
peer answers DENY.

For LAN sync, run `serve` with `--addr 0.0.0.0:7001` and point `sync` at the
machine's IP. Automatic discovery arrives in M2.

## Library API

```rust
let engine = senku::Engine::open("notes.db", senku::Config::default())?;
engine.put("notes", "plan.md", serde_json::json!({"v": 1}))?;
engine.subscribe("notes", std::sync::Arc::new(|c: &senku::Change| {
    println!("{} {} changed via {:?}", c.collection, c.doc_id, c.origin);
}));
// in a tokio runtime:
let stats = engine.sync_once("192.168.1.20:7001").await?;
```

Writes are local and instant; the network never blocks the caller.

## Repository layout

```
senku/          core library (db, oplog, LWW merge, protocol, engine API)
senku-cli/      CLI binary: serve / put / get / delete / sync / status
docs/           specification (source of truth for milestones)
```
