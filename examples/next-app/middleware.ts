// middleware.ts at the project root (or src/). Needs Next.js 15.5 or later (Node.js middleware).
// If middleware.ts lives in src/, the import paths below become ../prism-traps/...
import { NextResponse, type NextRequest } from "next/server";
import { createTraps } from "./prism-traps/prism-traps.mjs";
import plan from "./prism-traps/prism-traps.plan.json";
let traps: ReturnType<typeof createTraps> | null = null;
try { traps = createTraps({ plan }); } catch (e) { console.log(`prism_traps: off (${e instanceof Error ? e.message : String(e)})`); }
export async function middleware(request: NextRequest) {
  const answer = traps ? await traps.next(request) : null;
  return answer ?? NextResponse.next();
}
export const config = { runtime: "nodejs" };
