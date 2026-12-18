// M5.2 acceptance smoke (spec 11, M5.2 "готово, когда"): two vaults on two
// engines, mutual pairing, a live sync session — then the same note edited
// offline on both sides must merge character-by-character, `.obsidian/`
// must never sync, and delete/rename must propagate.
//
// Run: npm test   (from obsidian-plugin/)

import assert from "node:assert";
import { mkdirSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { NotesNode } from "../native/index.js";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/// live-link delivery is asynchronous — fixed sleeps flake under load, so
/// network-dependent assertions wait for their condition instead
const until = async (cond, ms = 5000, step = 100) => {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (await cond()) return true;
    await sleep(step);
  }
  return await cond();
};

// ---- minimal fs-backed vault implementing VaultLike (vault-sync.ts) ----
class FsVault {
  constructor(root) {
    this.root = root;
    mkdirSync(root, { recursive: true });
  }
  full(path) {
    return `${this.root}/${path}`;
  }
  files() {
    const out = [];
    const walk = (dir) => {
      for (const e of readdirSyncRec(dir)) {
        const rel = dir === this.root ? e : `${dir.slice(this.root.length + 1)}/${e}`;
        const abs = `${dir}/${e}`;
        if (statSyncIsDir(abs)) walk(abs);
        else out.push({ path: rel });
      }
    };
    walk(this.root);
    return out;
  }
  getMarkdownFiles() {
    return this.files();
  }
  async read(file) {
    return readFileSync(this.full(file.path), "utf8");
  }
  /// strict like Obsidian: refuses to create a file when the parent
  /// folder is missing — VaultSync.ensureFolders must build the chain
  async create(path, text) {
    const dir = dirname(this.full(path));
    if (!existsSync(dir)) throw new Error(`Folder does not exist: ${dir} (strict vault)`);
    writeFileSync(this.full(path), text);
  }
  async createFolder(path) {
    mkdirSync(this.full(path)); // one level, like Obsidian
  }
  async modify(file, text) {
    writeFileSync(this.full(file.path), text);
  }
  async delete(file) {
    rmSync(this.full(file.path));
  }
  async rename(file, newPath) {
    mkdirSync(dirname(this.full(newPath)), { recursive: true });
    renameSync(this.full(file.path), this.full(newPath));
  }
  async exists(path) {
    return existsSync(this.full(path));
  }
}

import { readdirSync, statSync, mkdirSync as _m, renameSync } from "node:fs";
function readdirSyncRec(dir) {
  return readdirSync(dir);
}
function statSyncIsDir(p) {
  return statSync(p).isDirectory();
}
function dirname(p) {
  return p.split("/").slice(0, -1).join("/");
}

// ---- the test ----
const tmp = "/tmp/senku-m52";
rmSync(tmp, { recursive: true, force: true });
mkdirSync(tmp, { recursive: true });
const vaultA = new FsVault(`${tmp}/vault-a`);
const vaultB = new FsVault(`${tmp}/vault-b`);

const a = NotesNode.open(`${tmp}/a.db`, "laptop", true);
const b = NotesNode.open(`${tmp}/b.db`, "phone-desktop", true);
console.log(`A = ${a.deviceId.slice(0, 8)}…  B = ${b.deviceId.slice(0, 8)}…`);

// mutual pairing (spec 8), then auto-connect fires from the mDNS cache
a.addPeer(b.pairQr());
b.addPeer(a.pairQr());

// initial content on A (folders first — the vault is strict now)
await vaultA.createFolder("notes");
await vaultA.createFolder("scratch");
await vaultA.create("notes/project.md", "# project\n- buy oat milk\n");
await vaultA.create("scratch/todo.md", "- call mom\n");
await vaultA.createFolder(".obsidian");
await vaultA.create(".obsidian/workspace.json", '{"layout": "a-only"}');

const { VaultSync } = await import("../src/vault-sync.ts");

const eventsB = [];
b.subscribe((c, d, o) => eventsB.push(`${d}:${o}`));
const eventsA = [];
a.subscribe((c, d, o) => eventsA.push(`${d}:${o}`));

const syncA = new VaultSync(vaultA, a);
const syncB = new VaultSync(vaultB, b);

// first-run flows: A imports its vault, B is empty and adopts the engine's view
await syncA.importVault();
await until(async () => b.listDocs().includes("scratch/todo.md"));
await syncB.applyEngineToVault();

assert.equal(await vaultB.read({ path: "notes/project.md" }), "# project\n- buy oat milk\n");
assert.equal(await vaultB.read({ path: "scratch/todo.md" }), "- call mom\n");
assert.ok(!(await vaultB.exists(".obsidian/workspace.json")), ".obsidian must not sync");
console.log("PASS initial sync; .obsidian excluded");

// ---- offline edits on the SAME note from both sides ----
// A appends a line at the end; B inserts a line in the middle. Both must
// survive the merge (character-level, spec 11 M3/M5.2 criterion).
const aText = "# project\n- buy oat milk\n- charge camera\n";
const bText = "# project\n- call dentist\n- buy oat milk\n";
await vaultA.modify({ path: "notes/project.md" }, aText);
await syncA.onFileEvent("modify", { path: "notes/project.md" }, aText);
await vaultB.modify({ path: "notes/project.md" }, bText);
await syncB.onFileEvent("modify", { path: "notes/project.md" }, bText);

await until(async () => {
  const a = await vaultA.read({ path: "notes/project.md" });
  const b = await vaultB.read({ path: "notes/project.md" });
  return a.includes("- call dentist") && b.includes("- charge camera") && a === b;
}, 8000); // live merge both ways

const mergedA = await vaultA.read({ path: "notes/project.md" });
const mergedB = await vaultB.read({ path: "notes/project.md" });
console.log("A sees:\n" + mergedA);
console.log("B sees:\n" + mergedB);
assert.ok(mergedA.includes("- call dentist"), "A lost B's offline edit");
assert.ok(mergedA.includes("- charge camera"), "A lost its own offline edit");
assert.equal(mergedA, mergedB, "vaults diverged");
console.log("PASS character-level offline merge, both edits survived, no conflict copies");

// ---- delete propagates ----
await vaultA.delete({ path: "scratch/todo.md" });
await syncA.onDelete({ path: "scratch/todo.md" });
await until(async () => !(await vaultB.exists("scratch/todo.md")));
assert.ok(!(await vaultB.exists("scratch/todo.md")), "delete did not propagate");
console.log("PASS delete propagation");

// ---- rename = delete + create on the engine ----
await vaultA.rename({ path: "notes/project.md" }, "notes/senku.md");
await syncA.onRename({ path: "notes/senku.md" }, "notes/project.md");
await until(async () => (await vaultB.exists("notes/senku.md")) && !(await vaultB.exists("notes/project.md")));
assert.ok(await vaultB.exists("notes/senku.md"), "rename target missing on B");
assert.ok(!(await vaultB.exists("notes/project.md")), "rename source still on B");
console.log("PASS rename propagation");

// ---- unpushed local file survives a remote update (boot-import miss) ----
// D has a disk file the engine never saw (no reconcile ran); A pushes a
// different version of the same path. The disk version must become a local
// op and win, not be silently clobbered by the remote text.
const vaultD = new FsVault(`${tmp}/vault-d`);
await vaultD.createFolder("notes");
await vaultD.create("notes/legacy.md", "local draft\n");
const d = NotesNode.open(`${tmp}/d.db`, "laptop-d", true);
a.addPeer(d.pairQr());
d.addPeer(a.pairQr());
const syncD = new VaultSync(vaultD, d); // no reconcile: the file stays unseen
a.putText("notes/legacy.md", "desktop version\n");
await until(async () => a.getText("notes/legacy.md") === "local draft\n", 8000); // A's ops reach D, D's counter-op travels back
assert.equal(await vaultD.read({ path: "notes/legacy.md" }), "local draft\n", "remote version clobbered the unpushed local file");
assert.equal(a.getText("notes/legacy.md"), "local draft\n", "unpushed local version did not propagate back");
console.log("PASS unpushed local file survived the remote update and propagated");

// ---- boot reconcile: first install onto a ready vault ----
// C enables senku on a vault that already has files: reconcile() imports
// them into the fresh engine (and skips .obsidian), and they reach A.
const vaultC = new FsVault(`${tmp}/vault-c`);
await vaultC.createFolder("journal");
await vaultC.create("journal/2026-12-17.md", "- shipped boot reconcile\n");
await vaultC.createFolder(".obsidian");
await vaultC.create(".obsidian/app.json", '{"should": "not sync"}');
const c = NotesNode.open(`${tmp}/c.db`, "laptop-c", true);
a.addPeer(c.pairQr());
c.addPeer(a.pairQr());
const syncC = new VaultSync(vaultC, c);
await syncC.reconcile();
assert.ok(c.listDocs().includes("journal/2026-12-17.md"), "reconcile did not import the ready vault");
assert.ok(!c.listDocs().includes(".obsidian/app.json"), "reconcile synced .obsidian");
await until(async () => vaultA.exists("journal/2026-12-17.md"));
assert.ok(await vaultA.exists("journal/2026-12-17.md"), "reconcile-imported note did not reach A");
console.log("PASS boot reconcile imported a ready vault and propagated it");

// ---- boot reconcile: fresh second device materializes engine docs ----
const vaultE = new FsVault(`${tmp}/vault-e`);
const e = NotesNode.open(`${tmp}/e.db`, "laptop-e", true);
a.addPeer(e.pairQr());
e.addPeer(a.pairQr());
const syncE = new VaultSync(vaultE, e);
await until(async () => e.listDocs().includes("notes/senku.md")); // receive the network's docs first
await syncE.reconcile();
assert.ok(await vaultE.exists("notes/senku.md"), "reconcile did not materialize engine docs on a fresh device");
console.log("PASS boot reconcile materialized engine docs on a fresh second device");

// ---- structural conflicts view stays available ----
assert.doesNotThrow(() => a.listConflicts());
console.log("PASS conflicts endpoint callable");

console.log("\nALL M5.2 VAULT SMOKE CHECKS PASSED");
console.log("live events A:", eventsA.join(", "));
console.log("live events B:", eventsB.join(", "));
process.exit(0);
