import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MAX_FILES = 500;

export function modelFromTranscript(text) {
  const lines = text.trim().split("\n").reverse();
  for (const line of lines) {
    try {
      const m = JSON.parse(line)?.message?.model;
      if (typeof m === "string" && m) return m;
    } catch {
      // not a JSON line
    }
  }
  return null;
}

export function update(record, input, nowIso, model) {
  const r = record ?? { version: "0.1", agent: "claude-code", model: null, session_id: input.session_id, files: [], started_at: nowIso, updated_at: nowIso };
  const target = input.tool_input?.file_path ?? input.tool_input?.notebook_path;
  const files = new Set(r.files);
  if (target) {
    const rel = path.relative(input.cwd, path.resolve(input.cwd, target)).split(path.sep).join("/");
    if (rel && !rel.startsWith("..") && !path.isAbsolute(rel) && !rel.startsWith(".agent-trace/") && files.size < MAX_FILES) files.add(rel);
  }
  return { ...r, model: model ?? r.model, files: [...files], updated_at: nowIso };
}

function main() {
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    return;
  }
  if (!input?.session_id || !input?.cwd || !/^[\w-]+$/.test(input.session_id)) return;
  const dir = path.join(input.cwd, ".agent-trace");
  const file = path.join(dir, `${input.session_id}.json`);
  let record = null;
  try {
    record = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : null;
  } catch {
    record = null;
  }
  let model = null;
  try {
    if (input.transcript_path) model = modelFromTranscript(readFileSync(input.transcript_path, "utf8").slice(-200_000));
  } catch {
    model = null;
  }
  mkdirSync(dir, { recursive: true });
  writeFileSync(file, JSON.stringify(update(record, input, new Date().toISOString(), model), null, 2) + "\n");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
