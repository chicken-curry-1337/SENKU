# senku

Embeddable P2P sync engine — "SQLite for synchronization". Each device keeps a
local SQLite database as the source of truth; peers exchange small oplog
deltas directly over TCP and merge deterministically. No mandatory server.

Full roadmap and protocol spec: [`docs/senku-spec.md`](docs/senku-spec.md).

**Status: milestone M0** — local core + manual-address sync:

- append-only oplog in SQLite (WAL), `schema_version` migrations
- LWW merge by `(lamport, device_id)`; losing values are parked in the
  `conflicts` table, never dropped silently
- sync protocol from the spec (§7): `HELLO / SUMMARY / REQUEST / OPS / OPS_END
  / DONE` over one TCP connection, batches of 500, idempotent redelivery,
  author hash chains in summaries to detect diverged histories
- API: `open / put / get / delete / subscribe / status`
- crash safety: `kill -9` mid-sync is recovered by SQLite WAL; a new session
  resumes from the last applied op

Not yet (later milestones, see spec §11): authentication and Noise encryption
(M1 — `HELLO` is currently not verified), mDNS discovery (M2), CRDT text via
`yrs` (M3).

## Build and test

```
cargo build --release
cargo test --workspace
```

## CLI

```
senku-cli serve   --db a.db --addr 127.0.0.1:7001 [--name laptop]
senku-cli put     --db a.db --collection notes --doc plan.md --value '{"v":1}'
senku-cli get     --db a.db --collection notes --doc plan.md
senku-cli delete  --db a.db --collection notes --doc plan.md
senku-cli sync    --db b.db --peer 127.0.0.1:7001
senku-cli status  --db a.db
senku-cli conflicts --db a.db [--collection notes]
senku-cli check   --db a.db        # SQLite integrity check
```

`--value` is parsed as JSON; a plain string is stored as a JSON string.

## Trying it by hand (two processes, one machine)

```
cargo build
./target/debug/senku-cli serve --db /tmp/a.db --addr 127.0.0.1:7001 &
./target/debug/senku-cli put --db /tmp/a.db --collection notes --doc plan.md --value '{"v":"a"}'
./target/debug/senku-cli put --db /tmp/b.db --collection notes --doc plan.md --value '{"v":"b"}'
./target/debug/senku-cli sync  --db /tmp/b.db --peer 127.0.0.1:7001
./target/debug/senku-cli get   --db /tmp/a.db --collection notes --doc plan.md   # == b.db
./target/debug/senku-cli conflicts --db /tmp/a.db   # losing value parked here
```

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
