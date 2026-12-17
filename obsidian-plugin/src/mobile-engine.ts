// Mobile sync engine (spec 10.4): Obsidian's mobile sandbox has no Node, no
// TCP and no mDNS — so the phone is an HTTP client to the desktop bridge,
// running a full CRDT in pure TypeScript. This module has zero obsidian
// imports and runs identically in Node (tests) and on the phone:
//
// - local ed25519 identity (@noble/curves), deviceId = SHA-256(pubkey)
// - one Y.Doc per file, text root "content" — binary-compatible with yrs
//   in the Rust core (same v1 update format)
// - local edits become signed crdt_update ops (canonical byte format of
//   the core, "senku.op.1"), pushed via POST /push
// - remote ops are signature-verified, applied to the Y.Doc and written
//   back through the vault adapter
//
// State (identity, per-device seq/lamport, peers, pending ops) lives in a
// JSON journal inside the plugin folder (spec 10.4 stage Б).

import * as Y from "yjs";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";

export interface Op {
  op_id: string;
  device_id: string;
  lamport: number;
  ts: number;
  collection: string;
  doc_id: string;
  kind: string;
  payload: unknown;
  sig: string;
}

export interface BridgeLike {
  status(): Promise<Record<string, unknown>>;
  pull(have: Record<string, number>, cursor?: unknown): Promise<{ ops: Op[]; cursor?: unknown }>;
  push(ops: Op[]): Promise<{ applied: number; rejected: number }>;
  snapshot(): Promise<{ snapshot: string }>;
  pair(qrPayload: string): Promise<{ device_id: string; pubkey: string; name: string }>;
}

export interface VaultAdapter {
  readFile(path: string): Promise<string | null>;
  writeFile(path: string, text: string): Promise<void>;
  deleteFile(path: string): Promise<void>;
}

export interface Journal {
  seq: number;
  lamport: number;
  have: Record<string, number>;
  peers: Record<string, { pubkey: string; name: string }>;
  pending: Op[];
  /// device id of the bridge host this phone paired with — the signer of
  /// snapshots we accept (set by pair())
  bridgeDevice?: string;
}

interface Store {
  load(): Journal;
  save(j: Journal): void;
}

const hex = (b: Uint8Array): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (s: string): Uint8Array => {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < s.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
};

/// The core's CRDT state prefix (crdt.rs): NUL + "senku-crdt-v1" + a yjs
/// v1 update. LWW envelope blobs carry no yjs form and are skipped.
const CRDT_MAGIC = "senku-crdt-v1";
function isCrdtState(b: Uint8Array): boolean {
  if (b[0] !== 0) return false;
  for (let i = 0; i < CRDT_MAGIC.length; i++) {
    if (b[i + 1] !== CRDT_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

/// Exact copy of Op::canonical_bytes in the Rust core (oplog.rs): the
/// signature covers "senku.op.1" + length-prefixed fields, with the CRDT
/// payload as raw bytes (the wire form hex-encodes it, signing does not).
function canonicalBytes(op: {
  deviceId: Uint8Array;
  lamport: number;
  ts: number;
  collection: string;
  docId: string;
  kind: string;
  payload: Uint8Array;
}): Uint8Array {
  const enc = new TextEncoder();
  const out: number[] = [];
  const pushBytes = (b: Uint8Array | string) => {
    const bytes = typeof b === "string" ? enc.encode(b) : b;
    out.push(bytes.length & 0xff, (bytes.length >>> 8) & 0xff, (bytes.length >>> 16) & 0xff, (bytes.length >>> 24) & 0xff);
    for (const byte of bytes) out.push(byte);
  };
  const pushU64 = (n: number) => {
    // plain math, no BigInt literals: they are not transpilable and old
    // Android WebViews choke on them; values here stay below 2^53
    let rest = n;
    for (let i = 0; i < 8; i++) {
      out.push(rest % 256);
      rest = Math.floor(rest / 256);
    }
  };
  for (const c of "senku.op.1") out.push(c.charCodeAt(0));
  pushBytes(op.deviceId);
  pushU64(op.lamport);
  pushU64(op.ts);
  pushBytes(op.collection);
  pushBytes(op.docId);
  pushBytes(op.kind);
  pushBytes(op.payload);
  return new Uint8Array(out);
}

/// Canonical JSON for non-CRDT payloads and snapshot bodies: object keys
/// sorted at every level (arrays recurse into their elements), compact —
/// byte-identical to serde_json's Value serialization (BTreeMap keys).
function canonicalJson(value: unknown): Uint8Array {
  const sort = (v: unknown): unknown => {
    if (v === null || typeof v !== "object") return v;
    if (Array.isArray(v)) return v.map(sort);
    const entries = Object.entries(v as Record<string, unknown>).sort(([a], [b]) =>
      a < b ? -1 : a > b ? 1 : 0,
    );
    return Object.fromEntries(entries.map(([k, val]) => [k, sort(val)]));
  };
  return new TextEncoder().encode(JSON.stringify(sort(value)));
}

export class MobileEngine {
  readonly deviceId: string;
  private priv: Uint8Array;
  private pub: Uint8Array;
  private j: Journal;
  private store: Store;
  private bridge: BridgeLike;
  private vault: VaultAdapter;
  private docs = new Map<string, Y.Doc>();
  private vaultSync: ((path: string, text: string | null) => Promise<void>) | null = null;
  /// suppress push-back of our own vault writes while applying remote ops
  private applying = new Set<string>();
  /// paths whose disk content this engine has already accounted for —
  /// used to spot disk content it never saw before overwriting it
  private seen = new Set<string>();

  constructor(
    opts: { identity?: { pub: string; sec: string } },
    store: Store,
    bridge: BridgeLike,
    vault: VaultAdapter,
  ) {
    if (opts.identity) {
      this.pub = unhex(opts.identity.pub);
      this.priv = unhex(opts.identity.sec);
    } else {
      this.priv = ed25519.utils.randomSecretKey();
      this.pub = ed25519.getPublicKey(this.priv);
    }
    this.deviceId = hex(sha256(this.pub));
    this.store = store;
    this.bridge = bridge;
    this.vault = vault;
    this.j = store.load();
  }

  /// Persisted form of this device's identity (boot-time stability).
  exportIdentity(): { pub: string; sec: string } {
    return { pub: hex(this.pub), sec: hex(this.priv) };
  }

  /// Pairing payload to register this phone on the desktop bridge.
  pairingPayload(name: string): string {
    return JSON.stringify({ v: 1, name, pubkey: hex(this.pub), token: hex(ed25519.utils.randomSecretKey().slice(0, 16)) });
  }

  /// Register this phone on the bridge and remember the desktop's identity
  /// so we can verify its ops and snapshots. Returns the desktop device id.
  async pair(qrPayloadOfThisPhone: string, myName: string): Promise<string> {
    const desktop = await this.bridge.pair(qrPayloadOfThisPhone);
    this.j.peers[desktop.device_id] = { pubkey: desktop.pubkey, name: desktop.name };
    this.j.bridgeDevice = desktop.device_id;
    this.save();
    return desktop.device_id;
  }

  /// Vault writes flow in here; a changed text is diffed into the doc's
  /// Y.Text and the resulting update becomes a signed pending op. Callers
  /// that proxy vault events should skip paths where `isApplying` is set
  /// (our own write-back); direct calls are never ignored.
  async onLocalEdit(path: string, text: string): Promise<void> {
    this.seen.add(path);
    const doc = this.docFor(path);
    const ytext = doc.getText("content");
    const current = ytext.toString();
    if (current === text) return;
    const update = this.mutateTo(ytext, current, text);
    this.enqueueOp(path, "crdt_update", update);
  }

  async onLocalDelete(path: string): Promise<void> {
    this.seen.add(path);
    this.docs.delete(path);
    this.enqueueOp(path, "doc_delete", new TextEncoder().encode("{}"));
  }

  /// True while a remote change is being written into the vault for `path`.
  isApplying(path: string): boolean {
    return this.applying.has(path);
  }

  /// Pull remote ops, verify, merge, write files back. Then push pending.
  async sync(): Promise<{ pulled: number; applied: number; rejected: number }> {
    let pulled = 0;
    let cursor: unknown = undefined;
    const batches: Op[][] = [];
    do {
      const resp = await this.bridge.pull(this.j.have, cursor);
      batches.push(resp.ops);
      cursor = resp.cursor ?? null;
    } while (cursor);
    let applied = 0;
    let rejected = 0;
    for (const ops of batches) {
      pulled += ops.length;
      for (const op of ops) {
        const ok = await this.applyRemote(op);
        if (ok) applied++;
        else rejected++;
      }
    }
    this.save();
    if (this.j.pending.length) {
      const r = await this.bridge.push(this.j.pending);
      if (r.applied + r.rejected === this.j.pending.length) this.j.pending = [];
      else {
        // partial: drop what the server counts as handled is unknowable
        // without per-op acks; retry everything next round (ops are
        // idempotent on the server via op_id dedup)
      }
      applied += r.applied;
      rejected += r.rejected;
      this.save();
    }
    return { pulled, applied, rejected };
  }

  /// Subscribe to merged texts (for tests and the plugin's UI).
  onVaultSync(cb: (path: string, text: string | null) => Promise<void>): void {
    this.vaultSync = cb;
  }

  textOf(path: string): string | null {
    const doc = this.docs.get(path);
    return doc ? doc.getText("content").toString() : null;
  }

  private async applyRemote(op: Op): Promise<boolean> {
    if (op.device_id === this.deviceId) {
      this.noteHave(op);
      return true; // our own op echoed back
    }
    if (!this.verifyOp(op)) return false;
    if (op.collection !== "files") {
      this.noteHave(op);
      return true;
    }
    if (op.kind === "crdt_update") {
      const doc = this.docFor(op.doc_id);
      Y.applyUpdate(doc, unhex(op.payload as string));
      const text = doc.getText("content").toString();
      await this.writeBack(op.doc_id, text);
      this.noteHave(op); // only after the effect landed: a failed write
      // must not mark the op as seen, or it would never be retried
      return true;
    }
    if (op.kind === "doc_delete") {
      this.docs.delete(op.doc_id);
      await this.writeBack(op.doc_id, null);
      this.noteHave(op);
      return true;
    }
    if (op.kind === "lww_put" && typeof op.payload === "string") {
      await this.writeBack(op.doc_id, op.payload);
      this.noteHave(op);
      return true;
    }
    if (op.kind === "meta") {
      // peer_announce self-registers unknown authors (core does the same)
      const p = op.payload as { action?: string; name?: string; pubkey?: string };
      if (p?.action === "peer_announce" && p.pubkey) {
        this.j.peers[op.device_id] = { pubkey: p.pubkey, name: p.name ?? "?" };
      }
      this.noteHave(op);
      return true;
    }
    this.noteHave(op);
    return true;
  }

  private verifyOp(op: Op): boolean {
    let peer = this.j.peers[op.device_id];
    if (!peer && op.kind === "meta") {
      const p = op.payload as { action?: string; name?: string; pubkey?: string };
      if (p?.action === "peer_announce" && p.pubkey) {
        peer = { pubkey: p.pubkey, name: p.name ?? "?" };
        this.j.peers[op.device_id] = peer;
      }
    }
    if (!peer) return false; // unknown author: ignore
    const payload =
      op.kind === "crdt_update" ? unhex(op.payload as string) : canonicalJson(op.payload);
    const bytes = canonicalBytes({
      deviceId: unhex(op.device_id),
      lamport: op.lamport,
      ts: op.ts,
      collection: op.collection,
      docId: op.doc_id,
      kind: op.kind,
      payload,
    });
    return ed25519.verify(unhex(op.sig), bytes, unhex(peer.pubkey));
  }

  private noteHave(op: Op): void {
    const seq = Number(op.op_id.split(":").pop());
    if (seq > (this.j.have[op.device_id] ?? 0)) this.j.have[op.device_id] = seq;
    if (op.lamport > this.j.lamport) this.j.lamport = op.lamport;
  }

  private docFor(path: string): Y.Doc {
    let doc = this.docs.get(path);
    if (!doc) {
      doc = new Y.Doc();
      doc.getText("content");
      this.docs.set(path, doc);
    }
    return doc;
  }

  /// Replace ytext content with `next` using a common prefix/suffix diff —
  /// the same strategy as the Rust core's put_text, so updates stay small.
  private mutateTo(ytext: Y.Text, current: string, next: string): Uint8Array {
    const doc = ytext.doc!;
    const updates: Uint8Array[] = [];
    const sub = doc.on("update", (u) => updates.push(u));
    try {
      let start = 0;
      while (start < current.length && start < next.length && current[start] === next[start]) start++;
      let endCur = current.length;
      let endNext = next.length;
      while (endCur > start && endNext > start && current[endCur - 1] === next[endNext - 1]) {
        endCur--;
        endNext--;
      }
      if (endCur > start) ytext.delete(start, endCur - start);
      if (endNext > start) ytext.insert(start, next.slice(start, endNext));
    } finally {
      doc.off("update", sub);
    }
    return Y.mergeUpdates(updates);
  }

  private enqueueOp(docId: string, kind: "crdt_update" | "doc_delete", payload: Uint8Array): void {
    this.j.seq += 1;
    this.j.lamport = Math.max(this.j.lamport, 0) + 1;
    const ts = Math.floor(Date.now() / 1000);
    const bytes = canonicalBytes({
      deviceId: unhex(this.deviceId),
      lamport: this.j.lamport,
      ts,
      collection: "files",
      docId,
      kind,
      payload,
    });
    const sig = ed25519.sign(bytes, this.priv);
    this.j.pending.push({
      op_id: `${this.deviceId}:${this.j.seq}`,
      device_id: this.deviceId,
      lamport: this.j.lamport,
      ts,
      collection: "files",
      doc_id: docId,
      kind,
      payload: kind === "crdt_update" ? hex(payload) : JSON.parse(new TextDecoder().decode(payload)),
      sig: hex(sig),
    });
    this.save();
  }

  /// Rebuild doc state from a bridge snapshot (spec 7.2, the HTTP flavor
  /// of snapshot-bootstrap — the phone's Y.Docs are in-memory only, so a
  /// rebooted phone with a current `have` map gets no ops from /pull and
  /// must rebuild from full state). The giver's signature is verified
  /// against the identity stored at pairing; CRDT doc states apply as yjs
  /// v1 updates. Idempotent; returns the number of live docs applied.
  async applySnapshot(hexBody: string): Promise<number> {
    const body = JSON.parse(new TextDecoder().decode(unhex(hexBody)));
    const giver = this.j.peers[this.j.bridgeDevice ?? ""];
    if (!giver) throw new Error("snapshot giver unknown (not paired with this bridge?)");
    const { sig, ...rest } = body;
    if (!ed25519.verify(unhex(sig), canonicalJson(rest), unhex(giver.pubkey))) {
      throw new Error("snapshot signature check failed");
    }
    let applied = 0;
    for (const d of body.docs ?? []) {
      if (d.collection !== "files" || d.deleted) continue;
      const state = unhex(d.state);
      if (!isCrdtState(state)) continue;
      Y.applyUpdate(this.docFor(d.doc_id), state.slice(1 + CRDT_MAGIC.length));
      this.seen.add(d.doc_id);
      applied++;
    }
    for (const p of body.peers ?? []) {
      if (p.device_id && p.pubkey && !this.j.peers[p.device_id]) {
        this.j.peers[p.device_id] = { pubkey: p.pubkey, name: p.name ?? "?" };
      }
    }
    this.save();
    return applied;
  }

  /// Create vault files for docs the disk lacks (a fresh phone after a
  /// snapshot bootstrap); files that already exist are left to writeBack's
  /// merge path. Returns the number of files created.
  async applyDocsToVault(): Promise<number> {
    let created = 0;
    for (const [path, doc] of this.docs) {
      if ((await this.vault.readFile(path)) !== null) continue;
      const text = doc.getText("content").toString();
      await this.writeBack(path, text);
      created++;
    }
    return created;
  }

  private async writeBack(path: string, text: string | null): Promise<void> {
    this.applying.add(path);
    try {
      const old = await this.vault.readFile(path);
      if (text === null) {
        if (old !== null) await this.vault.deleteFile(path);
      } else if (old !== text) {
        if (old !== null && !this.seen.has(path)) {
          // the disk copy holds content the engine never saw (a file from
          // before senku was installed, or an edit made while we were
          // off) — push it as a local op so it merges instead of being
          // clobbered by the remote state
          await this.onLocalEdit(path, old);
          text = this.textOf(path) ?? text;
        }
        if (old !== text) await this.vault.writeFile(path, text);
      }
      if (this.vaultSync) await this.vaultSync(path, text);
      this.seen.add(path);
    } finally {
      setTimeout(() => this.applying.delete(path), 250);
    }
  }

  private save(): void {
    this.store.save(this.j);
  }
}
