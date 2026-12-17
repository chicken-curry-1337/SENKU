// M5.2 mobile proof (spec 10.4): the exact code that runs inside Obsidian
// on Android — a pure-TS CRDT engine (yjs + ed25519 in JS) talking to the
// Rust engine over the HTTPS bridge. Pairing via /pair, pulls, signed
// pushes, character-level merge in both directions, phone-offline edits
// included. Run with NODE_TLS_REJECT_UNAUTHORIZED=0 (self-signed bridge
// cert is trusted via its fingerprint, printed by bridgeInfo).

import assert from "node:assert";
import { readFileSync, writeFileSync, rmSync, mkdirSync, existsSync } from "node:fs";

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

const { NotesNode } = await import("../native/index.js");
const { MobileEngine } = await import("../src/mobile-engine.ts");
const { BridgeClient } = await import("../src/bridge.ts");

const tmp = "/tmp/senku-mobile";
rmSync(tmp, { recursive: true, force: true });
mkdirSync(tmp, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- desktop: Rust engine with a bridge, one existing note ----
// TLS listener + the plain-HTTP one for phones (Android's requestUrl
// rejects the self-signed cert — the phone talks over http, same token)
const PORT = 8795;
const HTTP_PORT = 8796;
const desktop = NotesNode.openWithBridge(`${tmp}/desktop.db`, "desktop", false, PORT, HTTP_PORT);
const bi = desktop.bridgeInfo();
assert.ok(bi, "bridge info available");
assert.ok(bi.httpAddr, "plain-http listener advertised");
assert.equal(bi.httpAddr.split(":").pop(), String(HTTP_PORT));
console.log(`desktop ${desktop.deviceId.slice(0, 8)}… bridge ${bi.addr} + http ${bi.httpAddr} fp=${bi.tlsFingerprint.slice(0, 12)}…`);
desktop.putText("notes/project.md", "# project\n- buy oat milk\n");
desktop.putText("notes/ideas.md", "shower thoughts\n");

// ---- phone: mobile engine over the plain-HTTP bridge ----
const bridge = new BridgeClient(`http://${bi.httpAddr}`, bi.token);
const journalFile = `${tmp}/phone-journal.json`;
const store = {
  load: () => (existsSync(journalFile) ? JSON.parse(readFileSync(journalFile, "utf8")) : { seq: 0, lamport: 0, have: {}, peers: {}, pending: [] }),
  save: (j) => writeFileSync(journalFile, JSON.stringify(j)),
};
const phoneFiles = new Map();
const vault = {
  readFile: async (p) => (phoneFiles.has(p) ? phoneFiles.get(p) : null),
  writeFile: async (p, t) => phoneFiles.set(p, t),
  deleteFile: async (p) => phoneFiles.delete(p),
};
const phone = new MobileEngine({}, store, bridge, vault);
console.log(`phone ${phone.deviceId.slice(0, 8)}…`);

// pair: phone payload -> /pair -> desktop registers; phone stores desktop
const desktopId = await phone.pair(phone.pairingPayload("my-phone"), "my-phone");
assert.equal(desktopId, desktop.deviceId);
console.log("PASS paired via /pair (mutual identity exchange)");

// phone pulls everything: CRDT ops apply through yjs
let r = await phone.sync();
assert.ok(r.pulled >= 2, `expected desktop ops, got ${JSON.stringify(r)}`);
assert.equal(vault.readFile ? phoneFiles.get("notes/project.md") : null, "# project\n- buy oat milk\n");
assert.equal(phoneFiles.get("notes/ideas.md"), "shower thoughts\n");
console.log("PASS phone pulled desktop notes and rendered them via yjs");

// phone edits offline (bridge "unreachable"): ops queue in the journal
await phone.onLocalEdit("notes/ideas.md", "shower thoughts\n- senku on android\n");
await phone.onLocalEdit("notes/project.md", "# project\n- call dentist first\n- buy oat milk\n");
assert.equal(store.load().pending.length, 2);
console.log("PASS phone offline edits queued locally");

// meanwhile the desktop note changes too (divergence)
desktop.putText("notes/ideas.md", "shower thoughts\n- desktop idea\n");

// reconnect: pull + push merge everything character-by-character
r = await phone.sync();
await sleep(200);
const phoneIdeas = phone.textOf("notes/ideas.md");
const desktopIdeas = desktop.getText("notes/ideas.md");
console.log("phone sees:  " + JSON.stringify(phoneIdeas));
console.log("desktop sees:" + JSON.stringify(desktopIdeas));
assert.ok(desktopIdeas.includes("- senku on android"), "desktop lost the phone's offline edit");
assert.ok(phoneIdeas.includes("- desktop idea"), "phone lost the desktop's edit");
assert.equal(phoneIdeas, desktopIdeas, "phone and desktop diverged");
assert.ok(phoneIdeas.includes("shower thoughts"), "base text lost");

const phoneProject = phone.textOf("notes/project.md");
assert.ok(phoneProject.includes("- call dentist first"), "phone edit to project.md lost");
assert.ok(phoneProject.includes("- buy oat milk"), "original line lost");
console.log("PASS bidirectional character-level merge over the bridge");

// desktop deletes a note -> phone removes the file on next sync
desktop.delete("notes/project.md");
r = await phone.sync();
assert.ok(!phoneFiles.has("notes/project.md"), "delete did not reach the phone");
console.log("PASS desktop delete propagated to phone");

// phone creates a brand-new note -> desktop sees it
await phone.onLocalEdit("notes/from-phone.md", "typed on the bus\n");
r = await phone.sync();
await sleep(200);
assert.equal(desktop.getText("notes/from-phone.md"), "typed on the bus\n");
console.log("PASS phone-created note reached the desktop");

// ---- pre-existing phone file is not clobbered by remote state ----
// The phone's vault has a note from before senku was installed; the
// desktop now creates a conflicting version of the same path. The disk
// version must survive as a local op and win, not be overwritten.
phoneFiles.set("notes/legacy.md", "my old local note\n");
desktop.putText("notes/legacy.md", "desktop version\n");
r = await phone.sync();
assert.equal(phoneFiles.get("notes/legacy.md"), "my old local note\n", "pre-existing phone file was clobbered");
assert.equal(desktop.getText("notes/legacy.md"), "my old local note\n", "pre-existing version did not propagate");
console.log("PASS pre-existing phone file survived the remote update and propagated");

// ---- reboot: journal survives, in-memory docs do not ----
// A fresh MobileEngine over the same journal has current `have` counts
// (so /pull returns nothing new) and empty Y.Docs. It must rebuild from
// the bridge snapshot, and an edit after the rebuild must not duplicate
// content.
const phone2 = new MobileEngine({ identity: phone.exportIdentity() }, store, bridge, vault);
const snap = await bridge.snapshot();
const applied = await phone2.applySnapshot(snap.snapshot);
assert.ok(applied >= 2, `snapshot docs applied, got ${applied}`);
assert.equal(phone2.textOf("notes/ideas.md"), phone.textOf("notes/ideas.md"), "snapshot rebuild diverged");
// from-phone.md exists only in the engine (the test drove onLocalEdit
// directly, bypassing the fake vault) — applyDocsToVault must recreate it
const createdCount = await phone2.applyDocsToVault();
assert.equal(createdCount, 1, "applyDocsToVault should create exactly the missing from-phone.md");
assert.equal(phoneFiles.get("notes/from-phone.md"), "typed on the bus\n", "recreated file content wrong");
await phone2.onLocalEdit("notes/ideas.md", phone2.textOf("notes/ideas.md") + "- after reboot\n");
await phone2.sync();
await sleep(200);
const dAfter = desktop.getText("notes/ideas.md");
console.log("after reboot edit, desktop sees: " + JSON.stringify(dAfter));
assert.ok(dAfter.includes("- after reboot"), "reboot edit lost");
assert.equal((dAfter.match(/shower thoughts/g) ?? []).length, 1, "content duplicated after reboot edit");
console.log("PASS reboot bootstrap via signed snapshot, no duplication");

// bad signature must be rejected by the desktop (tamper test)
const tampered = {
  op_id: `${phone.deviceId}:999`,
  device_id: phone.deviceId,
  lamport: 99,
  ts: Math.floor(Date.now() / 1000),
  collection: "files",
  doc_id: "notes/evil.md",
  kind: "crdt_update",
  payload: "00",
  sig: "00",
};
const pushResp = await bridge.push([tampered]);
assert.ok(pushResp.rejected >= 1, "desktop accepted a forged op");
assert.equal(desktop.getText("notes/evil.md"), null);
console.log("PASS forged op rejected");

console.log("\nALL MOBILE (ANDROID) BRIDGE CHECKS PASSED");
process.exit(0);
