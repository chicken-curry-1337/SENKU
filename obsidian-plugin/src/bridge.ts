// HTTP bridge client (spec 9.2, 10.4 stage A): mobile Obsidian has no
// sockets, so it talks to a desktop/depot bridge with requestUrl. Pull new
// ops, push local ops — the bridge side applies them to its engine.

export interface Op {
  op_id: string;
  device_id: string;
  seq: number;
  lamport: number;
  ts: number;
  collection: string;
  doc_id: string;
  kind: string;
  payload: unknown;
  sig: string;
}

export class BridgeClient {
  private url: string;
  private token: string;
  /// injectable transport: Obsidian mobile's webview rejects self-signed
  /// TLS on `fetch`, so the plugin passes `requestUrl` here (it skips cert
  /// validation); tests use the default global fetch.
  private doFetch: typeof fetch;

  constructor(url: string, token: string, doFetch: typeof fetch = globalThis.fetch.bind(globalThis)) {
    this.url = url;
    this.token = token;
    this.doFetch = doFetch;
  }

  private headers(): Record<string, string> {
    return { Authorization: `Bearer ${this.token}` };
  }

  /// Bridge base info: its device id and op counts.
  async status(): Promise<Record<string, unknown>> {
    return this.fetchJson("/status", "GET");
  }

  /// Fetch ops the bridge has that we don't (cursor = opaque pagination
  /// state from the previous call).
  async pull(have: Record<string, number>, cursor?: unknown): Promise<{ ops: Op[]; cursor?: unknown }> {
    const body = cursor === undefined ? { have } : { have, cursor };
    return this.fetchJson("/pull", "POST", body);
  }

  /// Send our ops to the bridge's engine.
  async push(ops: Op[]): Promise<{ applied: number; rejected: number }> {
    return this.fetchJson("/push", "POST", { ops });
  }

  /// Full engine state for bootstrap (spec 7.2, the HTTP flavor): hex of a
  /// JSON body signed by the bridge device's key — the mobile engine
  /// verifies it against the identity stored at pairing and rebuilds its
  /// CRDT docs from the doc states inside.
  async snapshot(): Promise<{ snapshot: string }> {
    return this.fetchJson("/snapshot", "GET");
  }

  /// Register a device on the bridge's engine (mutual pairing, spec 8.2):
  /// the payload is produced by the phone; the bridge answers with the
  /// desktop's identity, which the caller stores to verify its ops.
  async pair(qrPayload: string): Promise<{ device_id: string; pubkey: string; name: string }> {
    return this.fetchJson("/pair", "POST", { qr_payload: qrPayload });
  }

  private async fetchJson(path: string, method: string, body?: unknown): Promise<any> {
    // Node 18+/Electron fetch by default; on Obsidian mobile the caller
    // injects requestUrl, which accepts the bridge's self-signed TLS
    // (trust rides on the bearer token, cert is pinned by fingerprint)
    const res = await this.doFetch(this.url + path, {
      method,
      headers: { ...this.headers(), "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`bridge ${path}: HTTP ${res.status}`);
    return res.json();
  }
}
