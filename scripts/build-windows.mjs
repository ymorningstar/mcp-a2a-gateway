// Build a self-contained Windows executable. The TypeScript sources are
// bundled to CommonJS with esbuild, then compiled with @yao-pkg/pkg, which
// embeds a pinned Node.js runtime and the bundle into one .exe. The result
// runs without a Node.js install and is a CLI binary, not an installer.

import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { copyFileSync, mkdirSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import path from "node:path";
import { build } from "esbuild";

const require = createRequire(import.meta.url);
const root = process.cwd();
const outDir = path.join(root, "dist-windows");
const pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
if (process.platform !== "win32") {
  throw new Error("the Windows executable can only be produced on Windows");
}

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

const bundlePath = path.join(outDir, "gateway.cjs");
await build({
  entryPoints: [path.join(root, "src", "main.ts")],
  outfile: bundlePath,
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node20",
  sourcemap: false,
  legalComments: "none",
  banner: { js: "// mcp-a2a-gateway, bundled for the Windows single executable." },
});

const exePath = path.join(outDir, "mcp-a2a-gateway.exe");
const pkgCli = require.resolve("@yao-pkg/pkg/lib-es5/bin.js");
execFileSync(
  process.execPath,
  [
    pkgCli,
    bundlePath,
    "--targets",
    "node22-win-x64",
    "--output",
    exePath,
  ],
  { stdio: "inherit" },
);

// Signing is out of scope for this project; the binary is unsigned and the
// README says so. Verify the executable actually runs before shipping it.
execFileSync(exePath, ["--version"], { stdio: "inherit" });
execFileSync(exePath, ["validate", "--policy", path.join(root, "examples", "policy.json")], {
  stdio: "inherit",
});
execFileSync(exePath, ["redact", "Bearer abcdefghijklmnop1234", "--json"], { stdio: "inherit" });

const digest = createHash("sha256").update(readFileSync(exePath)).digest("hex");
writeFileSync(path.join(outDir, `mcp-a2a-gateway-${pkg.version}.exe.sha256`), `${digest}  mcp-a2a-gateway.exe\n`);
console.log(`built ${exePath} (${digest})`);
