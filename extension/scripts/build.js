// Builds the extension into dist/, ready to load in Chrome.
import { cp, rm } from "node:fs/promises";

import { build } from "esbuild";

await rm("dist", { recursive: true, force: true });
await cp("public", "dist", { recursive: true });
await build({
  entryPoints: ["src/background.ts", "src/popup.ts"],
  outdir: "dist",
  bundle: true,
  format: "esm",
  target: "chrome120",
  legalComments: "none",
});
console.log("Built extension/dist");
