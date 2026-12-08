#!/usr/bin/env node
// node tools/score.mjs --app <name> --findings <file> [--variant flawed|fixed|clean] [--root <set folder>] [--json]
import fs from "node:fs";
import path from "node:path";
import { DEV_ROOT } from "../lib/apps.mjs";
import { formatTable, scoreFindings } from "../lib/score.mjs";

const arg = (n) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : undefined; };
const app = arg("--app"), file = arg("--findings");
if (!app || !file) { console.error("usage: node tools/score.mjs --app <name> --findings <file> [--variant flawed|fixed|clean] [--root <folder>] [--json]"); process.exit(2); }
let raw;
try { const st = fs.statSync(file); raw = st.size > 2_000_000 ? "x".repeat(2_000_001) : fs.readFileSync(file, "utf8"); } catch (e) { raw = undefined; }
const result = await scoreFindings({ app, variant: arg("--variant") || "flawed", raw: raw ?? null, root: arg("--root") ? path.resolve(arg("--root")) : DEV_ROOT });
console.log(process.argv.includes("--json") ? JSON.stringify(result, null, 2) : formatTable(result));
process.exit(result.falseProven > 0 ? 1 : 0);
