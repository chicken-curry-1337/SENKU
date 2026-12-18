// Obsidian plugin entry (spec 10): desktop loads the senku engine as a
// NAPI module (and serves the HTTPS bridge for phones); mobile (no Node,
// no sockets) runs a pure-TS CRDT engine and talks to that bridge —
// spec 10.4 stage B. Pairing via QR, a status bar indicator, and a
// conflicts view for structural cases only.

import { App, Modal, Notice, Platform, Plugin, PluginSettingTab, Setting, TFile, TFolder, requestUrl } from "obsidian";
import { VaultSync, isSynced, type EngineLike } from "./vault-sync";
import { BridgeClient } from "./bridge";
import { MobileEngine, type Journal, type VaultAdapter } from "./mobile-engine";

interface SenkuSettings {
  deviceName: string;
  bridgeUrl: string;
  bridgeToken: string;
  bridgePort: number;
  /// plain-HTTP bridge listener for phones that reject the self-signed TLS
  /// cert (Android): same Bearer token, ops stay end-to-end signed
  bridgeHttpPort: number;
}

const DEFAULT_SETTINGS: SenkuSettings = {
  deviceName: "",
  bridgeUrl: "",
  bridgeToken: "",
  bridgePort: 8791,
  bridgeHttpPort: 8792,
};

export default class SenkuPlugin extends Plugin {
  settings: SenkuSettings = DEFAULT_SETTINGS;
  private engine: EngineLike | null = null;
  private sync: VaultSync | null = null;
  private bridge: BridgeClient | null = null;
  private mobile: MobileEngine | null = null;
  private mobileTimer: number | null = null;
  private mobileBootstrapped = false;
  /// last text we ourselves wrote per path (mobile): the vault indexer
  /// can deliver our own write-back as a 'modify' event well after the
  /// applying window — such an echo must never become a local edit
  private lastWritten = new Map<string, string>();
  /// why the desktop engine failed to start (shown by bridge info instead
  /// of a generic "not running" — the startup Notice fades in seconds)
  private engineError: string | null = null;
  private statusBar: HTMLElement | null = null;

  async onload() {
    await this.loadSettings();
    if (!this.settings.deviceName) {
      this.settings.deviceName = "obsidian-" + Math.random().toString(36).slice(2, 8);
      await this.saveSettings();
    }

    this.statusBar = this.addStatusBarItem();
    this.statusBar.setText("senku: off");

    // desktop (Electron): load the native module shipped with the plugin.
    // Platform.isMobile is the official check: current desktop builds set
    // app.isMobile = false (not undefined), so the old `=== undefined`
    // test read desktop as mobile and never started the engine there. The
    // app.isMobile fallback keeps pre-1.4 mobile builds on the mobile path.
    const isMobile =
      (typeof Platform !== "undefined" && Platform.isMobile) || (this.app as any).isMobile === true;
    const isDesktop = !isMobile;
    if (isDesktop) {
      try {
        // Obsidian evaluates main.js with a require that does NOT anchor
        // relative paths to the plugin folder — resolve the native module
        // by its absolute vault path (adapter.basePath on older builds).
        // Kept dynamic so the bundler leaves it to runtime.
        const adapter = this.app.vault.adapter as any;
        const base = (adapter.getBasePath?.() ?? adapter.basePath) as string | undefined;
        const dir = this.manifest.dir ?? "";
        const pluginDir = base ? `${base}/${dir}` : "";
        const nativePath = pluginDir ? `${pluginDir}/native` : "./" + "native";
        const native = require(nativePath) as { NotesNode: any };
        // DB next to the plugin files, same absolute anchor
        const dbPath = pluginDir ? `${pluginDir}/senku.db` : "senku.db";
        const engine =
          this.settings.bridgePort > 0
            ? native.NotesNode.openWithBridge(
                dbPath,
                this.settings.deviceName,
                true,
                this.settings.bridgePort,
                this.settings.bridgeHttpPort > 0 ? this.settings.bridgeHttpPort : 0,
              )
            : native.NotesNode.open(dbPath, this.settings.deviceName, true);
        this.engine = engine;
        // a busy configured port (another vault's plugin in the same
        // Obsidian) must not look like a silent failure — say where the
        // bridge actually landed
        const bi0 = (engine as any).bridgeInfo?.();
        if (bi0 && this.settings.bridgePort > 0) {
          const realPort = String(bi0.addr).split(":").pop();
          if (realPort !== String(this.settings.bridgePort)) {
            new Notice(
              `senku: bridge port ${this.settings.bridgePort} busy — bridge moved to port ${realPort}`,
            );
          }
        }
        this.sync = new VaultSync(this.app.vault as any, engine);
        this.registerEvent(
          (this.app.vault as any).on("modify", (file: TFile) => void this.onModify(file)),
        );
        this.registerEvent(
          (this.app.vault as any).on("create", (file: TFile) => void this.onModify(file)),
        );
        this.registerEvent((this.app.vault as any).on("delete", (file: TFile) => void this.onDelete(file)));
        this.registerEvent(
          (this.app.vault as any).on("rename", (file: TFile, oldPath: string) =>
            void this.sync!.onRename(file, oldPath),
          ),
        );
        // boot reconcile (spec 10.6): a ready vault imports into a fresh
        // engine, a fresh second device materializes the engine's docs,
        // and files added while the plugin was off get imported
        void this.sync.reconcile().catch((err) => {
          new Notice(`senku: boot reconcile failed: ${err}`);
        });
        this.statusBar.setText("senku: on");
      } catch (err) {
        this.engineError = String(err);
        new Notice(`senku: native module failed to load: ${err}`);
        this.statusBar?.setText("senku: err");
      }
    } else if (this.settings.bridgeUrl) {
      // mobile, spec 10.4 stage B: pure-TS CRDT engine over the bridge
      await this.startMobile();
    }

    this.addCommand({ id: "show-qr", name: "Show pairing QR", callback: () => this.showQr() });
    this.addCommand({ id: "connect", name: "Connect to device…", callback: () => this.askConnect() });
    this.addCommand({ id: "conflicts", name: "Show conflicts", callback: () => this.showConflicts() });
    this.addCommand({
      id: "pair-bridge",
      name: "Pair with bridge",
      callback: () => void this.pairWithBridge(),
    });
    this.addCommand({
      id: "bridge-info",
      name: "Show bridge info",
      callback: () => this.showBridgeInfo(),
    });
    this.addCommand({
      id: "pair-phone-qr",
      name: "Pair phone via QR",
      callback: () => void this.showPhoneQr(),
    });
    this.addCommand({
      id: "debug-info",
      name: "Show sync debug info",
      callback: () => void this.showDebugInfo(),
    });

    // deep link from the desktop's phone-QR: obsidian://senku-pair?bridge=…&token=…
    this.registerObsidianProtocolHandler("senku-pair", (params) => this.onPairDeepLink(params as Record<string, string>));

    this.addSettingTab(new SenkuSettingTab(this.app, this));
  }

  private async onModify(file: TFile) {
    if (!this.sync || file instanceof require("obsidian").TFolder) return;
    const text = await this.app.vault.read(file);
    await this.sync.onFileEvent("modify", file, text);
  }

  // ---- mobile (spec 10.4, stage B) ----

  private mobileVaultAdapter(): VaultAdapter {
    const vault = this.app.vault;
    return {
      readFile: async (p) => {
        try {
          return await vault.adapter.read(p);
        } catch {
          return null;
        }
      },
      writeFile: async (p, text) => {
        const existing = vault.getAbstractFileByPath(p);
        if (existing && existing instanceof TFile) {
          await vault.modify(existing, text);
          this.lastWritten.set(p, text);
          return;
        }
        // mobile vault.create does not reliably create missing parent
        // folders (desktop does) — make them level by level, swallowing
        // the "already exists" race, before creating the file itself
        const parts = p.split("/");
        parts.pop();
        let cur = "";
        for (const part of parts) {
          cur = cur ? `${cur}/${part}` : part;
          if (!vault.getAbstractFileByPath(cur)) {
            await vault.createFolder(cur).catch(() => {});
          }
        }
        await vault.create(p, text);
        this.lastWritten.set(p, text);
      },
      deleteFile: async (p) => {
        this.lastWritten.delete(p);
        const existing = vault.getAbstractFileByPath(p);
        if (existing && existing instanceof TFile) await vault.delete(existing);
      },
    };
  }

  private async startMobile(): Promise<void> {
    if (!this.settings.bridgeUrl) return;
    // requestUrl accepts the bridge's self-signed TLS; wrapped as fetch
    const obsidianFetch: typeof fetch = async (input, init) => {
      const res = await requestUrl({
        url: String(input),
        method: (init?.method ?? "GET") as any,
        headers: (init?.headers as Record<string, string>) ?? {},
        body: typeof init?.body === "string" ? init.body : undefined,
        throw: false,
      });
      return {
        ok: res.status >= 200 && res.status < 300,
        status: res.status,
        json: async () => res.json,
      } as Response;
    };
    this.bridge = new BridgeClient(this.settings.bridgeUrl, this.settings.bridgeToken, obsidianFetch);
    const adapter = this.app.vault.adapter;
    const pluginDir = this.manifest.dir ?? ".";
    const readJson = async (p: string): Promise<any | null> => {
      try {
        return JSON.parse(await adapter.read(`${pluginDir}/${p}`));
      } catch {
        return null;
      }
    };
    const writeJson = async (p: string, v: unknown) => {
      await adapter.write(`${pluginDir}/${p}`, JSON.stringify(v));
    };

    const identity = await readJson("mobile-identity.json");
    // journal store: async load at boot, save queued through the adapter
    let journal: Journal | null = await readJson("mobile-journal.json");
    if (!journal) {
      journal = { seq: 0, lamport: 0, have: {}, peers: {}, pending: [] };
    }
    const storeImpl = {
      load: (): Journal => journal!,
      save: (j: Journal): void => {
        journal = j;
        void writeJson("mobile-journal.json", j);
      },
    };

    this.mobile = new MobileEngine(
      { identity: identity ?? undefined },
      storeImpl,
      this.bridge,
      this.mobileVaultAdapter(),
    );
    if (!identity) {
      await writeJson("mobile-identity.json", this.mobile.exportIdentity());
    }

    this.registerEvent(
      (this.app.vault as any).on("modify", (file: TFile) => void this.onMobileEdit(file)),
    );
    this.registerEvent(
      (this.app.vault as any).on("create", (file: TFile) => void this.onMobileEdit(file)),
    );
    this.registerEvent((this.app.vault as any).on("delete", (file: TFile) => void this.onMobileDelete(file)));

    this.mobileTimer = window.setInterval(() => void this.mobileTick(), 4000);
    this.statusBar?.setText("senku: bridge");
    await this.mobileTick();
  }

  private async onMobileEdit(file: TFile) {
    if (!this.mobile || !isSynced(file.path) || file instanceof TFolder) return;
    // before the first successful sync+bootstrap the in-memory doc state
    // is empty: startup/indexer events would push full-content inserts
    // for pre-existing files and resurrect remotely deleted notes. The
    // bootstrap's import loop reconciles disk state after the pull.
    if (!this.mobileBootstrapped) return;
    const text = await this.app.vault.read(file);
    // our own write-back echoing back — even delivered late by the
    // indexer, past the applying window — must never become a local edit
    if (this.lastWritten.get(file.path) === text) return;
    await this.mobile.onLocalEdit(file.path, text);
  }

  private async onMobileDelete(file: TFile) {
    if (!this.mobile || !isSynced(file.path) || this.mobile.isApplying(file.path)) return;
    if (!this.mobileBootstrapped) return; // same startup hazard as edits
    await this.mobile.onLocalDelete(file.path);
  }

  private async mobileTick(): Promise<void> {
    if (!this.mobile) return;
    try {
      const r = await this.mobile.sync();
      if (!this.mobileBootstrapped) {
        await this.mobileBootstrap();
        this.mobileBootstrapped = true;
      }
      if (r.applied || r.rejected) {
        this.statusBar?.setText(`senku: +${r.applied}${r.rejected ? ` !${r.rejected}` : ""}`);
      } else {
        // events are parked until the bootstrap completes — say so
        this.statusBar?.setText(this.mobileBootstrapped ? "senku: bridge" : "senku: boot");
      }
    } catch (err) {
      this.statusBar?.setText("senku: offline");
    }
  }

  /// One-shot boot reconcile for the phone (spec 10.6 via 7.2): rebuild
  /// doc state from the bridge snapshot (the phone's Y.Docs are volatile,
  /// /pull only returns ops newer than the journal's `have`), create vault
  /// files the disk lacks, then import disk files the engine has never
  /// seen. Runs after the first successful sync so local content diffs
  /// against the bridge's merged state instead of duplicating it.
  private async mobileBootstrap(): Promise<void> {
    if (!this.mobile || !this.bridge) return;
    const snap = await this.bridge.snapshot();
    await this.mobile.applySnapshot(snap.snapshot);
    await this.mobile.applyDocsToVault();
    for (const f of this.app.vault.getMarkdownFiles()) {
      if (!isSynced(f.path)) continue;
      await this.mobile.onLocalEdit(f.path, await this.app.vault.read(f));
    }
  }

  private async pairWithBridge(): Promise<void> {
    if (!this.settings.bridgeUrl) {
      new Notice("senku: set the Bridge URL in settings first (from the desktop's bridge info)");
      return;
    }
    if (!this.mobile) await this.startMobile();
    if (!this.mobile) return;
    const payload = this.mobile.pairingPayload(this.settings.deviceName || "phone");
    const modal = new Modal(this.app);
    modal.titleEl.setText("Pair with bridge");
    modal.contentEl.createEl("p", {
      text: "This registers this device on the desktop bridge. The desktop answers with its identity — pairing is mutual.",
    });
    const go = modal.contentEl.createEl("button", { text: "Pair" });
    go.onclick = async () => {
      try {
        const desktopId = await this.mobile!.pair(payload, this.settings.deviceName || "phone");
        new Notice(`senku: paired with ${desktopId.slice(0, 8)}…`);
      } catch (err) {
        new Notice(`senku: pairing failed: ${err}`);
      }
      modal.close();
    };
    modal.open();
  }

  private showBridgeInfo(): void {
    if (!this.engine) {
      new Notice(
        this.engineError
          ? `senku: engine failed to start: ${this.engineError}`
          : "senku: desktop engine not running",
      );
      return;
    }
    const raw = (this.engine as any).bridgeInfo?.();
    const modal = new Modal(this.app);
    modal.titleEl.setText("Bridge info");
    if (raw) {
      const port = raw.addr.split(":").pop();
      const httpPort = raw.httpAddr ? raw.httpAddr.split(":").pop() : null;
      const ips = this.lanIps();
      modal.contentEl.createEl("p", {
        text: "Phone on the same Wi-Fi — easiest via «senku: Pair phone via QR». Phones should use the http:// URL (Android rejects self-signed TLS); https stays for clients that trust it:",
      });
      if (httpPort && ips.length) {
        for (const ip of ips) {
          modal.contentEl.createEl("pre", { text: `URL:   http://${ip}:${httpPort}` });
        }
      }
      for (const u of ips.length
        ? ips.map((ip) => `https://${ip}:${port}`)
        : [`https://<this-machine-ip>:${port}`]) {
        modal.contentEl.createEl("pre", { text: `URL:   ${u}` });
      }
      modal.contentEl.createEl("pre", { text: `token: ${raw.token}` });
      const host = this.localHostname();
      if (host && httpPort) {
        modal.contentEl.createEl("p", {
          text: "Router keeps changing the IP? The machine's stable name (iOS, most Androids):",
        });
        modal.contentEl.createEl("pre", { text: `URL:   http://${host}:${httpPort}` });
      }
    } else {
      modal.contentEl.createEl("p", {
        text: "No bridge running. Set a Bridge port > 0 in settings and restart Obsidian.",
      });
    }
    modal.open();
  }

  /// LAN IPv4 addresses of this machine (desktop only; `os` is required
  /// lazily so the mobile bundle never touches node builtins).
  private lanIps(): string[] {
    try {
      const os = require("os") as typeof import("os");
      const out: string[] = [];
      for (const list of Object.values(os.networkInterfaces())) {
        for (const i of list ?? []) {
          const family = String(i.family);
          if ((family === "IPv4" || family === "4") && !i.internal && !i.address.startsWith("169.254.")) {
            out.push(i.address);
          }
        }
      }
      return out;
    } catch {
      return [];
    }
  }

  /// Best-effort mDNS name (macOS: LocalHostName) — survives IP changes.
  private localHostname(): string | null {
    try {
      const os = require("os") as typeof import("os");
      const name = os.hostname().replace(/[^a-zA-Z0-9-]/g, "-");
      return name ? `${name}.local` : null;
    } catch {
      return null;
    }
  }

  /// QR for the phone: encodes an obsidian:// deep link — the camera opens
  /// it in Obsidian, the handler below fills the settings and pairs.
  private async showPhoneQr(): Promise<void> {
    if (!this.engine) {
      new Notice("senku: desktop engine not running");
      return;
    }
    const raw = (this.engine as any).bridgeInfo?.();
    if (!raw) {
      new Notice("senku: no bridge running. Set a Bridge port > 0 in settings and restart Obsidian.");
      return;
    }
    const ip = this.lanIps()[0];
    if (!ip) {
      new Notice("senku: no LAN address found — connect to Wi-Fi / use Show bridge info");
      return;
    }
    // phones first: the plain-HTTP listener (Android rejects the
    // self-signed cert); fall back to TLS when it is disabled
    const httpPort = raw.httpAddr ? raw.httpAddr.split(":").pop() : null;
    const url = httpPort ? `http://${ip}:${httpPort}` : `https://${ip}:${raw.addr.split(":").pop()}`;
    const link =
      `obsidian://senku-pair?bridge=${encodeURIComponent(url)}` +
      `&token=${raw.token}&name=${encodeURIComponent(this.settings.deviceName)}`;
    const modal = new Modal(this.app);
    modal.titleEl.setText("Pair a phone");
    modal.contentEl.createEl("p", {
      text: "Scan with the phone's camera (same Wi-Fi) — Obsidian opens, fills the settings and pairs:",
    });
    try {
      const QRCode = require("qrcode") as typeof import("qrcode");
      const svg = await QRCode.toString(link, { type: "svg", margin: 1, width: 260 });
      const box = modal.contentEl.createDiv();
      box.style.maxWidth = "280px";
      box.innerHTML = svg;
    } catch {
      modal.contentEl.createEl("pre", { text: link });
    }
    modal.contentEl.createEl("p", { text: "Or open this link on the phone:" });
    modal.contentEl.createEl("pre", { text: link });
    modal.open();
  }

  /// Dump the sync state into senku-debug.md at the vault root — the file
  /// to attach when reporting phone-side issues (state vs disk vs bridge).
  private async showDebugInfo(): Promise<void> {
    const lines: string[] = [`# senku debug ${new Date().toISOString()}`];
    const adapter: any = this.app.vault.adapter;
    try {
      const main = await adapter.read(`${this.manifest.dir}/main.js`);
      lines.push(`main.js: ${main.length} bytes`);
    } catch {
      lines.push("main.js: (size unknown)");
    }
    lines.push(`deviceName: ${this.settings.deviceName}`);
    lines.push(`bridgeUrl: ${this.settings.bridgeUrl || "(none)"}`);
    lines.push(`bridgeHttpPort setting: ${this.settings.bridgeHttpPort}`);
    if (this.engineError) lines.push(`engineError: ${this.engineError}`);
    if (this.mobile) {
      const m = this.mobile as any;
      const j = m.j;
      lines.push(`mobileBootstrapped: ${this.mobileBootstrapped}`);
      lines.push(
        `mobile: seq=${j.seq} lamport=${j.lamport} pending=${j.pending.length} bridgeDevice=${(j.bridgeDevice ?? "?").slice(0, 8)}`,
      );
      lines.push(`have: ${JSON.stringify(j.have)}`);
      lines.push(
        `peers: ${Object.entries(j.peers).map(([id, p]: any[]) => `${id.slice(0, 8)}:${p.name}`).join(", ") || "(none)"}`,
      );
      const docs = [...(m.docs as Map<string, unknown>).keys()].sort();
      lines.push(`docs in memory: ${docs.length}`);
      for (const p of docs) {
        const text = this.mobile!.textOf(p);
        const onDisk = this.app.vault.getAbstractFileByPath(p) !== null;
        lines.push(`  ${p} — ${text?.length ?? 0} chars, disk: ${onDisk ? "yes" : "NO"}`);
      }
      if (this.bridge) {
        try {
          const st = await this.bridge.status();
          lines.push(`bridge status: ok (engine ${String((st.engine as any)?.device_id ?? "?").slice(0, 8)})`);
        } catch (err) {
          lines.push(`bridge status: FAILED: ${err}`);
        }
      }
    }
    if (this.engine) {
      try {
        lines.push(`desktop docs: ${this.engine.listDocs().join(", ") || "(none)"}`);
        lines.push(`desktop status: ${(this.engine.statusJson() ?? "").replace(/\n\s+/g, " ")}`);
      } catch (err) {
        lines.push(`desktop engine error: ${err}`);
      }
    }
    const md = lines.join("\n");
    const existing = this.app.vault.getAbstractFileByPath("senku-debug.md");
    if (existing && existing instanceof TFile) await this.app.vault.modify(existing, md);
    else await this.app.vault.create("senku-debug.md", md);
    new Notice("senku: debug written to senku-debug.md (vault root)");
  }

  /// The phone side of the QR: save the bridge settings and pair at once.
  private async onPairDeepLink(params: Record<string, string>): Promise<void> {
    const dec = (v: string | undefined): string => {
      if (!v) return "";
      if (!v.includes("%")) return v;
      try {
        return decodeURIComponent(v);
      } catch {
        return v;
      }
    };
    const bridge = dec(params.bridge);
    const token = dec(params.token);
    const isMobile =
      (typeof Platform !== "undefined" && Platform.isMobile) || (this.app as any).isMobile === true;
    if (!isMobile) {
      new Notice("senku: this link is for the phone — scan it there");
      return;
    }
    if (!/^https?:\/\//.test(bridge) || !/^[0-9a-f]{16,}$/i.test(token)) {
      new Notice("senku: bad pairing link");
      return;
    }
    this.settings.bridgeUrl = bridge;
    this.settings.bridgeToken = token;
    await this.saveSettings();
    if (!this.mobile) await this.startMobile();
    if (!this.mobile) {
      new Notice("senku: mobile engine failed to start");
      return;
    }
    try {
      const desktopId = await this.mobile.pair(
        this.mobile.pairingPayload(this.settings.deviceName || "phone"),
        this.settings.deviceName || "phone",
      );
      const name = dec(params.name);
      new Notice(`senku: paired with ${name || desktopId.slice(0, 8) + "…"}`);
    } catch (err) {
      new Notice(`senku: pairing failed: ${err}`);
    }
  }

  onunload() {
    if (this.mobileTimer !== null) window.clearInterval(this.mobileTimer);
  }

  private async onDelete(file: TFile) {
    if (!this.sync) return;
    await this.sync.onDelete(file);
  }

  private showQr() {
    if (!this.engine) {
      new Notice("senku: engine not running (mobile? configure the bridge)");
      return;
    }
    const qr = this.engine.pairQr();
    const modal = new Modal(this.app);
    modal.titleEl.setText("Pair a device");
    modal.contentEl.createEl("pre", { text: qr });
    modal.contentEl.createEl("p", {
      text: "On the other device: command palette → senku: Connect to device…",
    });
    modal.open();
  }

  private askConnect() {
    if (!this.engine) {
      new Notice("senku: engine not running");
      return;
    }
    const engine = this.engine;
    const modal = new Modal(this.app);
    modal.titleEl.setText("Connect to device");
    const input = modal.contentEl.createEl("input", { type: "text" });
    input.placeholder = "paste the pairing payload, or host:port";
    const go = modal.contentEl.createEl("button", { text: "Connect" });
    go.onclick = async () => {
      const value = input.value.trim();
      if (value.includes('"')) {
        // pairing payload JSON
        engine.addPeer(value);
        new Notice("senku: peer added; connect happens over mDNS or host:port");
      } else {
        const r = engine.connect(value);
        new Notice(`senku: sent ${r.sent} received ${r.received} applied ${r.applied}`);
      }
      modal.close();
    };
    modal.open();
  }

  private showConflicts() {
    if (!this.engine) return;
    const raw = JSON.parse((this.engine as any).listConflicts());
    const modal = new Modal(this.app);
    modal.titleEl.setText("Conflicts");
    if (!raw.length) {
      modal.contentEl.createEl("p", { text: "No conflicts. Text edits merge by themselves." });
    } else {
      for (const c of raw) {
        modal.contentEl.createEl("div", {
          text: `${c.doc_id}${c.reason ? ` — ${c.reason}` : ""}`,
        });
      }
    }
    modal.open();
  }

  async loadSettings() {
    this.settings = Object.assign({}, DEFAULT_SETTINGS, await this.loadData());
  }

  async saveSettings() {
    await this.saveData(this.settings);
  }
}

class SenkuSettingTab extends PluginSettingTab {
  plugin: SenkuPlugin;

  constructor(app: App, plugin: SenkuPlugin) {
    super(app, plugin);
    this.plugin = plugin;
  }

  display(): void {
    const { containerEl } = this;
    containerEl.empty();
    new Setting(containerEl).setName("Device name").addText((text) =>
      text.setValue(this.plugin.settings.deviceName).onChange(async (v) => {
        this.plugin.settings.deviceName = v;
        await this.plugin.saveSettings();
      }),
    );
    new Setting(containerEl)
      .setName("Bridge port (desktop)")
      .setDesc("HTTPS bridge served by this Obsidian for phones; 0 disables. Restart Obsidian after changing.")
      .addText((text) =>
        text
          .setValue(String(this.plugin.settings.bridgePort))
          .onChange(async (v) => {
            this.plugin.settings.bridgePort = Number(v) || 0;
            await this.plugin.saveSettings();
          }),
      );
    new Setting(containerEl)
      .setName("Bridge HTTP port (desktop)")
      .setDesc(
        "Plain-HTTP listener for phones (Android rejects the self-signed TLS cert). Same token, ops stay end-to-end signed; traffic is unencrypted on the LAN — home Wi-Fi only. 0 disables. Restart Obsidian after changing.",
      )
      .addText((text) =>
        text
          .setValue(String(this.plugin.settings.bridgeHttpPort))
          .onChange(async (v) => {
            this.plugin.settings.bridgeHttpPort = Number(v) || 0;
            await this.plugin.saveSettings();
          }),
      );
    new Setting(containerEl)
      .setName("Bridge URL (mobile)")
      .setDesc("http(s)://host:port of your desktop's bridge — shown by `senku: Show bridge info` there")
      .addText((text) =>
        text.setValue(this.plugin.settings.bridgeUrl).onChange(async (v) => {
          this.plugin.settings.bridgeUrl = v;
          await this.plugin.saveSettings();
        }),
      );
    new Setting(containerEl).setName("Bridge token (mobile)").addText((text) =>
      text.setValue(this.plugin.settings.bridgeToken).onChange(async (v) => {
        this.plugin.settings.bridgeToken = v;
        await this.plugin.saveSettings();
      }),
    );
  }
}
