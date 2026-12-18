// Load simulation: run the bundled main.js exactly like Obsidian does and
// prove the engine actually starts. This gate caught two live bugs
// (node:crypto in the mobile sandbox; a broken native-module require) —
// keep it passing before shipping a build. Run from obsidian-plugin/:
//   node test/load-sim.mjs
import { readFileSync, mkdirSync, mkdtempSync, rmSync, existsSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";

const PLUGIN_DIR = path.resolve(import.meta.dirname, "..");
const tmpDirs = [];

// Obsidian API stub. Platform.isMobile is flipped per scenario below — the
// plugin must treat it as the source of truth (desktop builds set
// app.isMobile = false, not undefined).
const platform = { isMobile: false };
/// loadData answer for the next scenario — engines are never closed, so
/// each desktop scenario needs its own bridge port
let nextLoadData = {};
/// deep-link handlers registered by the plugin (obsidian://senku-pair?…)
const protocolHandlers = {};
const obsidianStub = {
  Platform: platform,
  Plugin: class { constructor(app, manifest) { this.app = app; this.manifest = manifest; } addStatusBarItem() { return { setText() {} }; } addCommand() {} addSettingTab() {} registerEvent() {} registerObsidianProtocolHandler(action, handler) { protocolHandlers[action] = handler; } async loadData() { return nextLoadData; } async saveData() {} },
  Modal: class { constructor() {} },
  Notice: class { constructor() {} },
  Setting: class { setName() { return this; } setDesc() { return this; } addText() { return this; } },
  PluginSettingTab: class { constructor() {} display() {} },
  TFile: class {},
  TFolder: class {},
  requestUrl: async () => ({ status: 200, json: {} }),
};

const realRequire = createRequire(`${PLUGIN_DIR}/main.js`);
const sandboxRequire = (name) => {
  if (name === "obsidian") return obsidianStub;
  // desktop mode: node builtins and absolute paths work. Relative paths
  // FAIL on purpose — Obsidian's plugin require does not anchor them to
  // the plugin folder (a live bug shipped because an earlier sim allowed
  // them; the plugin must resolve absolute paths via the vault adapter)
  if (name === "path" || name === "fs") return realRequire(name);
  if (path.isAbsolute(name)) return realRequire(name);
  throw new Error(`Cannot find module '${name}' (obsidian-like require)`);
};

const code = readFileSync(`${PLUGIN_DIR}/main.js`, "utf8");
const module = { exports: {} };
const sandbox = {
  require: sandboxRequire,
  module,
  exports: module.exports,
  console,
  setTimeout, clearTimeout, setInterval, clearInterval,
  window: { setInterval, clearInterval },
  TextEncoder, TextDecoder, URL, URLSearchParams,
  process: { env: {} },
  Buffer,
  __dirname: PLUGIN_DIR,
};
// a WebView always has window.crypto and self
const { webcrypto } = await import("node:crypto");
sandbox.crypto = webcrypto;
sandbox.self = sandbox;
vm.createContext(sandbox);
try {
  vm.runInContext(code, sandbox, { filename: "main.js" });
  console.log("MODULE OK, exports:", typeof module.exports, Object.keys(module.exports));
} catch (e) {
  console.log("MODULE LOAD FAILED:", e.constructor.name, e.message);
  process.exit(1);
}

const PluginClass = module.exports.default ?? module.exports;
if (typeof PluginClass !== "function") { console.log("BAD EXPORT SHAPE"); process.exit(1); }

function freshVaultRoot() {
  const root = mkdtempSync(path.join(tmpdir(), "senku-load-sim-"));
  const pluginDir = path.join(root, ".obsidian/plugins/obsidian-senku");
  mkdirSync(pluginDir, { recursive: true });
  // the plugin folder inside the simulated vault must actually contain the
  // native module, like a real installation does
  symlinkSync(path.join(PLUGIN_DIR, "native"), path.join(pluginDir, "native"), "dir");
  tmpDirs.push(root);
  return root;
}

const vaultStub = (basePath) => ({
  adapter: { read: async () => { throw new Error("no file"); }, write: async () => {}, ...(basePath ? { getBasePath: () => basePath } : {}) },
  read: async () => "", on: () => ({}), getAbstractFileByPath: () => null, create: async () => {}, modify: async () => {}, delete: async () => {}, getMarkdownFiles: () => [],
});

/// Android-like vault: create() REFUSES to make missing parent folders —
/// the quirk that silently ate every note inside a subfolder on real
/// phones (desktop's create() auto-makes them). The plugin's adapter must
/// createFolder() level by level first.
function androidVault() {
  const files = new Map();
  const folders = new Set();
  const handlers = {};
  const vault = {
    adapter: { read: async () => { throw new Error("no file"); }, write: async () => {} },
    read: async (f) => files.get(f.path) ?? "",
    on: (type, cb) => { (handlers[type] ??= []).push(cb); return {}; },
    _emit: async (type, file) => { for (const cb of handlers[type] ?? []) await cb(file); await new Promise((r) => setTimeout(r, 30)); },
    getAbstractFileByPath: (p) => (files.has(p) || folders.has(p) ? { path: p } : null),
    createFolder: async (p) => {
      if (folders.has(p)) throw new Error("already exists");
      folders.add(p);
    },
    create: async (p, t) => {
      const parent = p.split("/").slice(0, -1).join("/");
      if (parent && !folders.has(parent)) {
        throw new Error(`Folder does not exist: ${parent} (android-like vault)`);
      }
      files.set(p, t);
    },
    modify: async (f, t) => files.set(f.path ?? f, t),
    delete: async () => {},
    getMarkdownFiles: () => [...files.keys()].map((k) => ({ path: k })),
    _files: files,
  };
  return vault;
}


async function scenario(name, { appIsMobile, platformIsMobile, loadData = {} }) {
  platform.isMobile = platformIsMobile;
  nextLoadData = loadData;
  const root = freshVaultRoot();
  const vault = platformIsMobile ? androidVault() : vaultStub(root);
  const app = { vault, ...(appIsMobile === undefined ? {} : { isMobile: appIsMobile }) };
  const p = new PluginClass(app, { id: "obsidian-senku", dir: ".obsidian/plugins/obsidian-senku", name: "x", version: "0.1.0" });
  try {
    await p.onload();
  } catch (e) {
    console.log(`${name} FAILED: onload threw: ${e.constructor.name} ${e.message}`);
    process.exit(1);
  }
  if (!platformIsMobile) {
    // the whole point: the desktop engine must actually be running
    if (!p.engine) {
      console.log(`${name} FAILED: engine is null — ${p.engineError ?? "desktop branch did not run"}`);
      process.exit(1);
    }
    if (typeof p.engine.deviceId !== "string" || p.engine.deviceId.length !== 64) {
      console.log(`${name} FAILED: engine shape wrong`);
      process.exit(1);
    }
    // and its database must land inside the plugin folder of THIS vault
    const db = path.join(root, ".obsidian/plugins/obsidian-senku/senku.db");
    if (!existsSync(db)) {
      console.log(`${name} FAILED: senku.db not created at ${db}`);
      process.exit(1);
    }
  }
  console.log(`${name} OK${p.engine ? ` (engine ${p.engine.deviceId.slice(0, 8)}…)` : ""}`);
  return p;
}

function assert(cond, msg) { if (!cond) { console.log(`FAILED: ${msg}`); process.exit(1); } }

// desktop as current Obsidian sees it (app.isMobile = false) — the bug this
// gate exists for — plus the legacy undefined form, plus real mobile
await scenario("ONLOAD (desktop, app.isMobile=false)", { appIsMobile: false, platformIsMobile: false, loadData: { bridgePort: 8793, bridgeHttpPort: 8795 } });
await scenario("ONLOAD (desktop, app.isMobile undefined)", { appIsMobile: undefined, platformIsMobile: false, loadData: { bridgePort: 8794, bridgeHttpPort: 8796 } });
const phone = await scenario("ONLOAD (mobile)", { appIsMobile: true, platformIsMobile: true });

// deep link from the desktop QR: settings fill and the mobile engine starts
if (!protocolHandlers["senku-pair"]) { console.log("DEEP LINK FAILED: handler not registered"); process.exit(1); }
await protocolHandlers["senku-pair"]({ bridge: "https%3A%2F%2F192.0.2.10%3A8791", token: "0123456789abcdef0123456789abcdef", name: "desk" });
if (phone.settings.bridgeUrl !== "https://192.0.2.10:8791" || phone.settings.bridgeToken !== "0123456789abcdef0123456789abcdef") {
  console.log("DEEP LINK FAILED: settings not saved:", JSON.stringify(phone.settings));
  process.exit(1);
}
if (!phone.mobile) { console.log("DEEP LINK FAILED: mobile engine not started"); process.exit(1); }
console.log("DEEP LINK (senku-pair) OK");

// the plugin's vault adapter must survive an android-like create(): a
// nested path with no folders yet still lands on disk
const adapter = phone.mobile["vault"];
await adapter.writeFile("folder/sub/deep note.md", "hello");
assert(phone.app.vault._files.get("folder/sub/deep note.md") === "hello", "nested writeFile did not create the file (android-like vault)");
await adapter.writeFile("folder/sub/deep note.md", "hello v2");
assert(phone.app.vault._files.get("folder/sub/deep note.md") === "hello v2", "nested modify did not update the file");
console.log("ADAPTER (android-like nested create) OK");

// startup hazard: indexer events arriving before the first sync+bootstrap
// (empty doc state) must NOT become ops — that is what resurrected
// remotely deleted notes and duplicated text on real phones
const av = phone.app.vault;
const pending = () => phone.mobile["j"].pending.length;
av._files.set("inbox/note.md", "content v1");
await av._emit("modify", { path: "inbox/note.md" });
assert(pending() === 0, "pre-bootstrap modify event queued an op (resurrection hazard)");
phone.mobileBootstrapped = true; // simulate a completed bootstrap
av._files.set("inbox/note.md", "content v2 — real edit");
await av._emit("modify", { path: "inbox/note.md" });
assert(pending() === 1, "post-bootstrap edit did not queue an op");
await phone.mobile["vault"].writeFile("inbox/note.md", "content v3 — remote");
await av._emit("modify", { path: "inbox/note.md" }); // our own write-back echoing back
assert(pending() === 1, "echo of our own write queued an op (revert hazard)");
console.log("EVENT GUARDS (pre-bootstrap + late echo) OK");

for (const d of tmpDirs) rmSync(d, { recursive: true, force: true });
console.log("SIMULATION PASSED");
process.exit(0);
