import esbuild from "esbuild";
import { readdirSync } from "fs";

// @noble/hashes statically imports node:crypto, which does not exist in
// Obsidian mobile's sandbox and kills the whole plugin at load ("не
// удалось загрузить плагин"). Redirect it to the platform WebCrypto —
// present in both Electron and mobile WebViews.
const nodeCryptoStub = {
  name: "node-crypto-stub",
  setup(build) {
    build.onResolve({ filter: /^node:crypto$/ }, () => ({
      path: "node-crypto-stub",
      namespace: "stub",
    }));
    build.onLoad({ filter: /.*/, namespace: "stub" }, () => ({
      contents: `export const webcrypto = globalThis.crypto;
export function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}
export default { webcrypto, randomBytes };`,
      loader: "js",
    }));
  },
};

// Bundle the Obsidian plugin: main.ts in, main.js out, obsidian module
// marked external (provided by the app at runtime).
const opts = {
  entryPoints: ["src/main.ts"],
  bundle: true,
  outfile: "main.js",
  external: ["obsidian", "electron"],
  plugins: [nodeCryptoStub],
  platform: "node",
  format: "cjs",
  // es2018: older Android WebViews must parse this too (mobile branch)
  target: "es2018",
  logLevel: "info",
  sourcemap: false,
};

if (process.argv.includes("--watch")) {
  const ctx = await esbuild.context(opts);
  await ctx.watch();
} else {
  await esbuild.build(opts);
  console.log("plugin bundled: main.js");
  console.log("files:", readdirSync(".").filter((f) => !f.startsWith(".")).join(", "));
}
