import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bundled, engineEnv, engineHome, harnessSource, prepareHarness } from "./home.mjs";
import { BIN_NAME, PACKAGE_NAME, VERSION } from "./names.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(path.join(here, "package.json"), "utf8"));

test("the package name, command name and version come from package.json alone", () => {
  assert.equal(PACKAGE_NAME, pkg.name);
  assert.deepEqual(Object.keys(pkg.bin), [BIN_NAME]);
  assert.equal(pkg.bin[BIN_NAME], "prism.mjs");
  assert.equal(VERSION, pkg.version);
});

test("the engine home is per user and per version, with PRISM_HOME and XDG_CACHE_HOME first", () => {
  const v = { version: "9.9.9" };
  assert.equal(engineHome({}, { ...v, platform: "darwin", homedir: "/Users/u" }), `/Users/u/Library/Caches/${PACKAGE_NAME}/9.9.9`);
  assert.equal(engineHome({}, { ...v, platform: "linux", homedir: "/home/u" }), `/home/u/.cache/${PACKAGE_NAME}/9.9.9`);
  assert.equal(engineHome({ XDG_CACHE_HOME: "/c" }, { ...v, platform: "darwin", homedir: "/Users/u" }), `/c/${PACKAGE_NAME}/9.9.9`);
  assert.equal(engineHome({ PRISM_HOME: "/p", XDG_CACHE_HOME: "/c" }, { ...v, platform: "linux", homedir: "/h" }), `/p/${PACKAGE_NAME}/9.9.9`);
  assert.equal(engineHome({ LOCALAPPDATA: "C:\\L" }, { ...v, platform: "win32", homedir: "C:\\U" }), `C:\\L\\${PACKAGE_NAME}\\9.9.9`);
});

test("a repository copy is not a bundle, keeps runner/e2e and gets its environment unchanged", () => {
  assert.equal(bundled(here), false);
  assert.equal(harnessSource(here), path.resolve(here, "..", "..", "runner", "e2e"));
  const env = { PRISM_A_PASSWORD: "pw-aaaaaa" };
  assert.equal(engineEnv(env, here, "/h"), env);
});

test("an installed package uses its bundled engine and a per-user Python environment", () => {
  const pkgDir = mkdtempSync(path.join(tmpdir(), "prism-pkg-"));
  mkdirSync(path.join(pkgDir, "engine", "scanner"), { recursive: true });
  writeFileSync(path.join(pkgDir, "engine", "scanner", "pyproject.toml"), "");
  assert.equal(bundled(pkgDir), true);
  assert.equal(harnessSource(pkgDir), path.join(pkgDir, "engine", "e2e"));
  const env = engineEnv({ PRISM_HOME: "/p", PRISM_A_PASSWORD: "pw-aaaaaa" }, pkgDir, "/p/h");
  assert.equal(env.PRISM_E2E_DIR, "/p/h");
  assert.equal(env.UV_PROJECT_ENVIRONMENT, path.join(engineHome({ PRISM_HOME: "/p" }), "venv"));
  assert.equal(env.UV_NO_EDITABLE, "1");
  assert.equal(env.UV_NO_DEV, "1");
  assert.equal(env.PRISM_A_PASSWORD, "pw-aaaaaa");
  // The engine runs from site-packages there, so it is told where the package's engine folder is (the AI attacker's copy is in it).
  assert.equal(env.PRISM_ENGINE_DIR, path.join(pkgDir, "engine"));
  assert.equal(engineEnv({ PRISM_ENGINE_DIR: "/elsewhere" }, pkgDir, "/p/h").PRISM_ENGINE_DIR, path.join(pkgDir, "engine"));
});

test("the browser engine's package files are copied into an empty per-user folder, and only when they differ", () => {
  const src = mkdtempSync(path.join(tmpdir(), "prism-src-"));
  writeFileSync(path.join(src, "package.json"), "{\"a\":1}");
  writeFileSync(path.join(src, "package-lock.json"), "{\"l\":1}");
  const h = path.join(mkdtempSync(path.join(tmpdir(), "prism-home-")), "e2e");
  prepareHarness(src, h);
  assert.equal(readFileSync(path.join(h, "package-lock.json"), "utf8"), "{\"l\":1}");
  writeFileSync(path.join(src, "package-lock.json"), "{\"l\":2}");
  prepareHarness(src, h);
  assert.equal(readFileSync(path.join(h, "package-lock.json"), "utf8"), "{\"l\":2}");
  prepareHarness(src, src); // a repository copy installs in place: nothing to copy
});

import { binDir, onPath, toolsDir, withTools } from "./home.mjs";

test("fetched tools live in one per-user folder shared by every Prism version, and go on PATH after the person's own", () => {
  const env = { PRISM_HOME: "/h", PATH: "/usr/bin:/bin" };
  assert.equal(toolsDir(engineHome(env)), path.join("/h", PACKAGE_NAME, "tools"));
  assert.equal(binDir(engineHome(env)), path.join("/h", PACKAGE_NAME, "tools", "bin"));
  const next = withTools(env);
  assert.equal(next.PATH, `/usr/bin:/bin${path.delimiter}${binDir(engineHome(env))}`);
  assert.equal(next.PRISM_HOME, "/h");
  assert.equal(env.PATH, "/usr/bin:/bin"); // the input is never changed
  assert.equal(withTools({ PRISM_HOME: "/h" }).PATH, binDir(engineHome({ PRISM_HOME: "/h" })));
});

test("onPath finds an executable file on a PATH string and nothing else", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "prism-path-"));
  writeFileSync(path.join(dir, "tool"), "#!/bin/sh\n", { mode: 0o755 });
  writeFileSync(path.join(dir, "plain"), "x", { mode: 0o644 });
  assert.equal(onPath("tool", dir), true);
  assert.equal(onPath("plain", dir), false);
  assert.equal(onPath("tool", ""), false);
});
