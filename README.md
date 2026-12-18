# senku

Embeddable P2P sync engine — "SQLite for synchronization". Each device keeps a
local SQLite database as the source of truth; peers exchange small oplog
deltas directly over TCP and merge deterministically. No mandatory server.

The name is a backronym: **S**ync **E**very **N**ode, **K**eep **U**pdated —
and a nod to Senku Ishigami (Dr. Stone), who rebuilds civilization from
records, much like snapshot-bootstrap rebuilds a replica from the depot.

Full roadmap and protocol spec: [`docs/senku-spec.md`](docs/senku-spec.md).

**Status: milestone M5.2** — Obsidian plugin (desktop and Android) on top of
the finished core; embedding bindings, depot, HTTP bridge, compaction:

- append-only oplog in SQLite (WAL), `schema_version` migrations
- LWW merge by `(lamport, device_id)`; losing values are parked in the
  `conflicts` table, never dropped silently
- **CRDT text (M3):** documents can be `yrs` (Yjs-compatible) documents — a
  `content` text plus a `fields` map; edits travel as binary `crdt_update`
  deltas, merge character-by-character with no conflicts and no copies
- sync protocol from the spec (§7): `HELLO / SUMMARY / REQUEST / OPS / OPS_END
  / DONE / LIVE` over one TCP connection, idempotent redelivery, author hash
  chains in summaries to detect diverged histories
- device identity: ed25519 keypair, `device_id = SHA-256(pubkey)`; every op is
  signed, every incoming op's signature is verified (§8)
- encrypted channel: Noise_XX (snow) — every byte on the wire is AEAD-encrypted
- pairing via QR payload `{v, name, pubkey, token}`; unpaired peers get DENY
- peer registry travels with the journal: each device self-announces its key
  as its first op (signed, self-certifying), so ops relayed through a third
  device still verify
- revocation: `revoke_peer()` emits a signed `peer_revoke` op; peers that
  receive it deny the revoked device, its historical ops stay
- **mDNS discovery (M2):** announces `_senku._tcp.local.` and auto-connects to
  discovered paired peers; `status()` lists discovered peers and live links
- **live push (M2):** `connect()` keeps the session open — new local ops
  travel to the peer immediately and fire its `subscribe` callbacks, no
  polling; a dropped link converges on the next connect
- **folder mode (M3):** `senku-cli folder --db X --dir NOTES` watches a
  directory of `.md` files and syncs them between machines (relative path =
  document id, body = CRDT text)
- `connect(ip:port)` manual fallback for networks where multicast is filtered
- API: `open / put / get / put_text / get_text / put_field / get_field /
  delete / subscribe / status / pair_qr / add_peer / revoke_peer / connect /
  sync_once`
- crash safety: `kill -9` mid-sync is recovered by SQLite WAL; a new session
  resumes from the last applied op

- **depot mode (M4):** `serve --depot` = always-online peer with the bridge;
  clients pass `--depot-addr ip:port` and keep reconnecting in the background
- **HTTP bridge (M4):** HTTPS (self-signed, fingerprint pinned) + Bearer
  token; `/status /pull /push /pair /snapshot` for clients without sockets
- **compaction (M4):** `senku-cli compact` trims the journal to the watermark
  of recently seen peers; anyone below it bootstraps via a signed SNAPSHOT
- **embedding facade (M5):** `senku-ffi` wraps the engine with its own tokio
  runtime and live-update callbacks; uniffi bindings for Swift, Python and
  Kotlin in `bindings/`
- **Obsidian plugin (M5.2):** desktop runs the engine as a NAPI module, the
  phone a pure-TS yjs engine over the bridge; QR pairing, boot reconcile,
  structural-conflicts view (section below)

Not yet (later milestones, see spec §11): libp2p relay for peers in different
networks without port forwarding (deferred from M4 — needs a public-IP relay
host) and BLE transport (M6). Browser/WASM bindings from the M5 plan were
deliberately dropped — see the embedding section.

## Build and test

```
cargo build --release
cargo test --workspace
```

## CLI

```
senku-cli serve    --db a.db [--addr 0.0.0.0:0] [--name laptop] [--no-mdns] \
                   [--depot] [--bridge 0.0.0.0:8791] [--depot-addr ip:port]
senku-cli folder   --db a.db --dir ~/Notes [--depot-addr ip:port] [--bridge ...]
senku-cli compact  --db a.db        # trim journal to peer watermark
senku-cli bridge-info --db a.db     # token + TLS fingerprint
senku-cli pair     --db a.db [--payload]     # pairing payload + QR art
senku-cli add-peer --db b.db --qr '<payload from pair>'
senku-cli put      --db a.db --collection notes --doc plan.md --value '{"v":1}'
senku-cli get      --db a.db --collection notes --doc plan.md
senku-cli delete   --db a.db --collection notes --doc plan.md
senku-cli sync     --db b.db --peer 127.0.0.1:7001   # one-shot
senku-cli status   --db a.db                  # peers, discovered, live links
senku-cli revoke   --db a.db --device <device_id hex> [--reason lost]
senku-cli conflicts --db a.db [--collection notes]
senku-cli check    --db a.db        # SQLite integrity check
```

`--value` is parsed as JSON; a plain string is stored as a JSON string.
`serve` announces itself over mDNS and auto-connects to paired peers found in
the network; edits flow between the daemons immediately (live push). Passing
`--no-mdns` keeps just the listener — connect manually with `sync`/`connect`.

## Trying it by hand (two processes, one machine)

```
cargo build
CLI=./target/debug/senku-cli
$CLI pair --db /tmp/b.db --payload > /tmp/qr-b
$CLI add-peer --db /tmp/a.db --qr "$(cat /tmp/qr-b)"       # and vice versa
$CLI serve --db /tmp/a.db --name laptop &
$CLI serve --db /tmp/b.db --name desktop &
sleep 3                                                      # mDNS finds them
$CLI put --db /tmp/b.db --collection notes --doc plan.md --value '{"v":"b"}'
$CLI get --db /tmp/a.db --collection notes --doc plan.md   # {"v":"b"} seconds later
```

## Trying the folder mode (two machines, or two dirs on one)

```
cargo build
CLI=./target/debug/senku-cli
mkdir -p /tmp/notes-a /tmp/notes-b
echo -e "# shopping\n- milk" > /tmp/notes-a/list.md
$CLI pair --db /tmp/a.db --payload > /tmp/qr-a
$CLI pair --db /tmp/b.db --payload > /tmp/qr-b
$CLI add-peer --db /tmp/a.db --qr "$(cat /tmp/qr-b)"
$CLI add-peer --db /tmp/b.db --qr "$(cat /tmp/qr-a)"
$CLI folder --db /tmp/a.db --dir /tmp/notes-a &
$CLI folder --db /tmp/b.db --dir /tmp/notes-b &
sleep 3                            # list.md appears in notes-b
echo -e "# shopping\n- oat milk" > /tmp/notes-a/list.md
echo -e "# shopping\n- milk\n- rye bread" > /tmp/notes-b/list.md
sleep 3                            # both dirs now hold the merged file
```

Edits made offline on both sides merge character-by-character — both changes
survive, there are no conflict copies for text.

On a real Wi-Fi LAN this is the whole setup — no addresses, no config. Devices
must be paired first; unpaired peers get DENY.

For LAN sync, run `serve` with `--addr 0.0.0.0:7001` and point `sync` at the
machine's IP — the manual fallback for networks where multicast is filtered.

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

## Embedding from other languages (M5)

The `senku-ffi` crate wraps the engine in a small facade — its own tokio
runtime, a `NotesEngine` object, and a callback interface for live updates —
and exposes it through uniffi 0.33. Generated bindings for Swift, Python and
Kotlin live in `bindings/`.

```
# Swift: terminal notes demo, run it on two machines (or two terminals)
sh demo/build-swift.sh
./target/demo/notes-demo /tmp/notes-a.db alice
./target/demo/notes-demo /tmp/notes-b.db bob
# `pair` on both, `add` each code on the other — they connect over mDNS
# and every edit merges live (see ⟳ lines)

# Python: self-checking two-engine scenario over a real TCP session
cargo build -p senku-ffi
python3 demo/python/notes.py

# regenerate bindings after changing the facade
uniffi-bindgen generate --library target/debug/libsenku_ffi.dylib \
    --language swift -o bindings/swift      # also: python, kotlin
```

JavaScript/WASM bindings are deliberately not shipped: the core relies on
TCP sockets, SQLite and mDNS, none of which exist under wasm32, and browser
P2P is a non-goal (spec 2). JS clients sync through the HTTPS bridge
(`serve --bridge`).

## Obsidian plugin (M5.2)

The flagship scene (spec 10): `senku-node` builds the engine as a NAPI
module and `obsidian-plugin/` is a TypeScript plugin on top. `.md` files map
onto the `files` collection (doc id = vault-relative path, body = CRDT
text); `.obsidian/` and the engine's own database never sync; network
changes write back into the vault with an own-write guard against event
loops. Desktop loads the native module; mobile (no Node, no sockets) runs a
pure-TS engine — yjs for the same CRDT format, ed25519 signing in JS —
over the HTTPS bridge the desktop plugin serves.

Phones pair by scanning a QR («senku: Pair phone via QR»): the camera
opens an `obsidian://` deep link that fills the settings and pairs in one
step. Android rejects the bridge's self-signed TLS certificate in
`requestUrl`, so the bridge also serves plain HTTP on the LAN (default port
8792, configurable/disable-able in settings): same Bearer token, operations
stay end-to-end signed — only transport encryption is traded away, which is
fine on a home network and the reason the port is documented as LAN-only.

Enabling the plugin on an existing vault is safe: at boot the plugin
reconciles both sides — a fresh engine imports the whole vault, a fresh
second device materializes the engine's documents, and files added while
the plugin was off get imported. Disk content the engine has never seen is
never clobbered by a remote version: it is pushed as a local edit first,
so it survives the merge and propagates. A rebooted phone rebuilds its
volatile doc state from the bridge's signed snapshot before importing.

### Install (no toolchain on target machines)

Build once, or grab the ready artifacts from `dist/` (universal macOS
binary — Apple Silicon and Intel):

```
dist/obsidian-senku-plugin-macos.zip   # unzip into
                                       # <vault>/.obsidian/plugins/, enable
dist/senku-cli-macos.zip               # standalone CLI: folder sync, depot
```

Windows/Linux: no prebuilt native binary yet — rebuild the plugin on the
target OS. `npm run build:native` emits the platform file into `native/`
(e.g. `senku-node.win32-x64-msvc.node`), and the generated loader picks the
right one per platform; everything else in the plugin is plain TypeScript.
On Windows this needs Rust with the MSVC target and VS Build Tools.

Rebuilding from source:

```
cd obsidian-plugin
npm install && npm run build      # native module (napi build) + main.js
npm test                          # two-vault smoke
node --experimental-strip-types --no-warnings test/mobile-android.mjs
sh test/bridge-stage-a.sh         # engines synced via HTTPS bridge only
```

### Pairing

Desktops: command palette → "senku: Show pairing QR" on one machine,
"senku: Connect to device…" on the other, then in the opposite direction.
On a shared Wi-Fi the engines find each other over mDNS; the status bar
shows sync state. Structural conflicts (delete vs edit) are listed by
"senku: Show conflicts"; text edits never appear — CRDT merges them.

Android/iOS: on the desktop run "senku: Show bridge info" (URL + token),
enter them in the phone plugin's settings, then "senku: Pair with bridge".
The phone keeps its own keypair and CRDT journal inside the plugin folder,
verifies the desktop's signatures, and its offline edits merge
character-by-character on reconnect (spec 10.4 stage B, proven by
`test/mobile-android.mjs`).

## Repository layout

```
senku/            core library (db, oplog, LWW/CRDT merge, protocol, engine API)
senku-cli/        CLI binary: serve / folder / pair / sync / status / …
senku-ffi/        embedding facade (uniffi): NotesEngine + live callbacks
senku-node/       NAPI module for Node/Electron (Obsidian desktop)
obsidian-plugin/  TypeScript plugin: vault mapping, QR pairing, conflicts
bindings/         generated Swift / Python / Kotlin bindings
demo/             notes demo: Swift terminal app + Python scenario
docs/             specification (source of truth for milestones)
```
