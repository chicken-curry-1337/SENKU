// vault <-> engine wiring (spec 10.2, 10.5, 10.6): .md files map onto the
// "files" collection with the vault-relative path as doc id, `.obsidian/`
// and the engine's own database never sync, and writes coming back from
// the network are guarded so they do not re-enter the oplog.

/// A minimal vault surface: Obsidian's TFile interface reduced to what this
/// module needs, so tests can drive it with a plain fs-backed fake.
export interface VaultLike {
  getMarkdownFiles(): VaultFile[];
  read(file: VaultFile): Promise<string>;
  create(path: string, text: string): Promise<void>;
  modify(file: VaultFile, text: string): Promise<void>;
  delete(file: VaultFile): Promise<void>;
  rename(file: VaultFile, newPath: string): Promise<void>;
  exists(path: string): Promise<boolean>;
}

export interface VaultFile {
  path: string;
}

export interface EngineLike {
  deviceId: string;
  addr: string;
  pairQr(): string;
  addPeer(qr: string): void;
  putText(doc: string, text: string): void;
  getText(doc: string): string | null;
  delete(doc: string): void;
  listDocs(): string[];
  connect(addr: string): { sent: number; received: number; applied: number; rejected: number };
  statusJson(): string;
  listConflicts(): string;
  subscribe(cb: (collection: string, docId: string, origin: string) => void): void;
}

const SYNCED_EXTENSIONS = new Set(["md", "canvas", "png", "jpg", "jpeg", "gif", "webp", "pdf"]);

export function isSynced(path: string): boolean {
  if (path === ".senku-db" || path.startsWith(".senku-db")) return false;
  if (path === ".obsidian" || path.startsWith(".obsidian/")) return false;
  if (path.startsWith(".trash/")) return false;
  const dot = path.lastIndexOf(".");
  if (dot === -1) return true; // extensionless notes are valid in Obsidian
  return SYNCED_EXTENSIONS.has(path.slice(dot + 1).toLowerCase());
}

export class VaultSync {
  private vault: VaultLike;
  private engine: EngineLike;
  /// paths we are writing right now, so our own vault events are ignored
  private ownWrites = new Set<string>();
  /// the exact text we last wrote per path — an event echoing it back is
  /// ours, while different content inside the guard window is a genuine
  /// edit that must not be dropped
  private ownText = new Map<string, string>();
  /// paths whose disk content the engine has already accounted for
  /// (imported, pushed as an edit or materialized from engine state) —
  /// used to spot content the engine never saw before overwriting it
  private seen = new Set<string>();

  constructor(vault: VaultLike, engine: EngineLike) {
    this.vault = vault;
    this.engine = engine;
    engine.subscribe((collection, docId, origin) => {
      if (collection !== "files") return;
      if (origin === "local") return;
      void this.pullDoc(docId);
    });
  }

  /// Push one file event into the engine (spec 10.6, forward flow).
  async onFileEvent(kind: "modify" | "create", file: VaultFile, text: string): Promise<void> {
    if (!isSynced(file.path)) return;
    if (this.ownWrites.has(file.path) && this.ownText.get(file.path) === text) return;
    this.engine.putText(file.path, text);
    this.seen.add(file.path);
  }

  async onDelete(file: VaultFile): Promise<void> {
    if (!isSynced(file.path)) return;
    if (this.ownWrites.has(file.path)) {
      this.ownWrites.delete(file.path);
      return;
    }
    this.engine.delete(file.path);
    this.seen.add(file.path);
  }

  async onRename(file: VaultFile, oldPath: string): Promise<void> {
    if (!isSynced(oldPath) && !isSynced(file.path)) return;
    if (isSynced(oldPath)) {
      this.engine.delete(oldPath);
      this.seen.add(oldPath);
    }
    if (isSynced(file.path)) {
      const text = await this.vault.read(file);
      this.engine.putText(file.path, text);
      this.seen.add(file.path);
    }
  }

  /// Apply one network change to the vault (spec 10.6, reverse flow).
  private async pullDoc(docId: string): Promise<void> {
    let text = this.engine.getText(docId);
    if (text === null) {
      await this.withOwnWrite(docId, null, async () => {
        // deletion: remove if present
        for (const f of this.vault.getMarkdownFiles()) {
          if (f.path === docId) await this.vault.delete(f);
        }
      });
      this.seen.add(docId);
      return;
    }
    await this.withOwnWrite(
      docId,
      text,
      async () => {
        if (await this.vault.exists(docId)) {
          for (const f of this.vault.getMarkdownFiles()) {
            if (f.path === docId) {
              const current = await this.vault.read(f);
              if (current === text) return;
              let next = text;
              if (!this.seen.has(docId)) {
                // the disk copy holds content the engine never saw (edited
                // while we were off, or racing the event that would have
                // pushed it) — make it a local op so it merges instead of
                // being clobbered by the remote version
                this.engine.putText(docId, current);
                next = this.engine.getText(docId) ?? text;
              }
              if (current !== next) await this.vault.modify(f, next);
              return;
            }
          }
        } else {
          await this.ensureFolders(docId);
          await this.vault.create(docId, text);
        }
      },
      // pullDoc may rewrite `next` above; the echo guard needs the final text
      () => this.engine.getText(docId),
    );
    this.seen.add(docId);
  }

  /// Obsidian's vault.create does not reliably create missing parent
  /// folders (mobile never does, desktop versions vary) — build the chain
  /// level by level before creating the file itself.
  private async ensureFolders(path: string): Promise<void> {
    const createFolder = (this.vault as any).createFolder as
      | ((p: string) => Promise<unknown>)
      | undefined;
    if (!createFolder) return; // test fakes that mkdir inside create()
    const parts = path.split("/");
    parts.pop();
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      if (!(await this.vault.exists(cur))) {
        await createFolder.call(this.vault, cur).catch(() => {});
      }
    }
  }

  private async withOwnWrite(
    path: string,
    text: string | null,
    body: () => Promise<void>,
    written?: () => string | null,
  ): Promise<void> {
    this.ownWrites.add(path);
    if (text === null) this.ownText.delete(path);
    else this.ownText.set(path, text);
    try {
      await body();
      const final = written?.();
      if (final !== undefined && final !== null) this.ownText.set(path, final);
    } finally {
      // give Obsidian a beat to deliver our own vault event before
      // unmarking, then clear
      setTimeout(() => {
        this.ownWrites.delete(path);
        this.ownText.delete(path);
      }, 250);
    }
  }

  /// Initial import of a fresh vault into an empty engine.
  async importVault(): Promise<void> {
    for (const f of this.vault.getMarkdownFiles()) {
      if (!isSynced(f.path)) continue;
      const text = await this.vault.read(f);
      this.engine.putText(f.path, text);
      this.seen.add(f.path);
    }
  }

  /// Apply everything the engine knows onto an empty vault (first run on a
  /// second device).
  async applyEngineToVault(): Promise<void> {
    for (const doc of this.engine.listDocs()) {
      if (!(await this.vault.exists(doc))) {
        const text = this.engine.getText(doc);
        if (text !== null) {
          await this.withOwnWrite(doc, text, async () => {
            await this.ensureFolders(doc);
            await this.vault.create(doc, text);
          });
        }
      }
      this.seen.add(doc);
    }
  }

  /// Boot-time reconcile of vault and engine (spec 10.6): a fresh engine
  /// imports the whole vault (first install onto a ready vault); an engine
  /// that already knows documents creates vault files the disk lacks (a
  /// fresh second device) and imports disk files it has never seen (added
  /// while the plugin was off). Files both sides know are left to the
  /// normal event and sync paths.
  async reconcile(): Promise<void> {
    const known = new Set(this.engine.listDocs());
    for (const doc of known) {
      if (await this.vault.exists(doc)) {
        this.seen.add(doc);
        continue;
      }
      const text = this.engine.getText(doc);
      if (text === null) continue;
      await this.withOwnWrite(doc, text, async () => {
        await this.ensureFolders(doc);
        await this.vault.create(doc, text);
      });
      this.seen.add(doc);
    }
    for (const f of this.vault.getMarkdownFiles()) {
      if (!isSynced(f.path) || known.has(f.path)) continue;
      const text = await this.vault.read(f);
      this.engine.putText(f.path, text);
      this.seen.add(f.path);
    }
  }
}
