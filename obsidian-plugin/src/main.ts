// Obsidian plugin entry (spec 10): desktop loads the senku engine as a
// NAPI module (and serves the HTTPS bridge for phones); mobile (no Node,
// no sockets) runs a pure-TS CRDT engine and talks to that bridge —
// spec 10.4 stage B. Pairing via QR, a status bar indicator, and a
// conflicts view for structural cases only.

import { App, Modal, Notice, Plugin, PluginSettingTab, Setting, TFile, requestUrl } from "obsidian";
import { VaultSync, isSynced, type EngineLike } from "./vault-sync";
import { BridgeClient } from "./bridge";
import { MobileEngine, type Journal, type VaultAdapter } from "./mobile-engine";

interface SenkuSettings {
  deviceName: string;
  bridgeUrl: string;
  bridgeToken: string;
  bridgePort: number;
}

const DEFAULT_SETTINGS: SenkuSettings = {
  deviceName: "",
  bridgeUrl: "",
  bridgeToken: "",
  bridgePort: 8791,
};

export default class SenkuPlugin extends Plugin {
  settings: SenkuSettings = DEFAULT_SETTINGS;
  private engine: EngineLike | null = null;
  private sync: VaultSync | null = null;
  private bridge: BridgeClient | null = null;
  private mobile: MobileEngine | null = null;
  private mobileTimer: number | null = null;
  private mobileBootstrapped = false;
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
    // Relative require lands next to main.js regardless of how Obsidian
    // anchors manifest.dir; kept dynamic so the bundler leaves it runtime.
    const isDesktop = (this.app as any).isMobile === undefined;
    if (isDesktop) {
      try {
        const native = require("./" + "native") as { NotesNode: any };
        // DB next to the plugin files: vault-absolute when the adapter
        // exposes its base path, else best-effort relative
        const base = (this.app.vault.adapter as any).getBasePath?.() as string | undefined;
        const dir = this.manifest.dir ?? "";
        const dbPath = base ? `${base}/${dir}/senku.db` : "senku.db";
        const engine =
          this.settings.bridgePort > 0
            ? native.NotesNode.openWithBridge(dbPath, this.settings.deviceName, true, this.settings.bridgePort)
            : native.NotesNode.open(dbPath, this.settings.deviceName, true);
        this.engine = engine;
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
        new Notice(`senku: native module failed to load: ${err}`);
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
        if (existing && existing instanceof TFile) await vault.modify(existing, text);
        else await vault.create(p, text);
      },
      deleteFile: async (p) => {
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
    if (!this.mobile || !isSynced(file.path) || this.mobile.isApplying(file.path)) return;
    const text = await this.app.vault.read(file);
    await this.mobile.onLocalEdit(file.path, text);
  }

  private async onMobileDelete(file: TFile) {
    if (!this.mobile || !isSynced(file.path) || this.mobile.isApplying(file.path)) return;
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
        this.statusBar?.setText("senku: bridge");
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
      new Notice("senku: desktop engine not running");
      return;
    }
    const raw = (this.engine as any).bridgeInfo?.();
    const modal = new Modal(this.app);
    modal.titleEl.setText("Bridge info");
    if (raw) {
      modal.contentEl.createEl("p", { text: "Enter this on the phone (settings) — LAN IP works at home:" });
      const url = `https://<this-machine-ip>:${raw.addr.split(":").pop()}`;
      modal.contentEl.createEl("pre", { text: `URL:   ${url}\ntoken: ${raw.token}` });
    } else {
      modal.contentEl.createEl("p", {
        text: "No bridge running. Set a Bridge port > 0 in settings and restart Obsidian.",
      });
    }
    modal.open();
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
      .setName("Bridge URL (mobile)")
      .setDesc("https://host:8791 of your desktop's bridge — shown by `senku: Show bridge info` there")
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
