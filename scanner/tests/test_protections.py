from pathlib import Path

from snare_scanner import protections, reach_map


def _repo(tmp_path: Path, files: dict[str, str]):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    changed = list(files)
    return tmp_path, changed, reach_map.build(tmp_path, changed)


SIGNUP_BARE = """
import { createClient } from "@/lib/supabase";
export async function POST(req: Request) {
  const { email, password } = await req.json();
  const sb = createClient();
  await sb.auth.signUp({ email, password });
  await sb.from("credits").insert({ email, amount: 100 }); // free credits
  return Response.json({ ok: true });
}
"""

SIGNUP_GOOD = """
import normalizeEmail from "validator/lib/normalizeEmail";
import disposable from "disposable-email-domains";
import { ratelimit } from "@/lib/ratelimit";
export async function POST(req: Request) {
  const { email, password } = await req.json();
  await ratelimit.limit(req.headers.get("x-forwarded-for") ?? "anon");
  const clean = normalizeEmail(email);
  if (disposable.includes(clean.split("@")[1])) return Response.json({ error: "no" }, { status: 400 });
  await sb.auth.signUp({ email: clean, password }); // free trial starts after verification
  return Response.json({ ok: true });
}
"""

AI_BARE = """
import OpenAI from "openai";
export async function POST(req: Request) {
  const { prompt } = await req.json();
  const r = await new OpenAI().chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: prompt }] });
  return Response.json(r);
}
"""

AI_GOOD = """
import OpenAI from "openai";
import { ratelimit } from "@/lib/ratelimit";
export async function POST(req: Request) {
  const { data: { user } } = await sb.auth.getUser();
  await ratelimit.limit(user.id);
  const r = await new OpenAI().chat.completions.create({ model: "gpt-4o", max_tokens: 500, messages: [] });
  return Response.json(r);
}
"""

HOOK_BARE = """
import Stripe from "stripe";
export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === "checkout.session.completed") await grantCredits(event.data.object.customer);
  return new Response("ok");
}
"""

HOOK_GOOD = """
import Stripe from "stripe";
export async function POST(req: Request) {
  const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get("stripe-signature")!, secret);
  const { error } = await sb.from("stripe_events").insert({ event_id: event.id });
  if (error) return new Response("seen");
  await grantCredits(event.data.object.customer);
  return new Response("ok");
}
"""


def test_all_three_protections_load_with_a_speed_budget():
    ids = {p.id for p in protections.load()}
    assert {"signup-multi-account", "ai-route-quota", "webhook-verify-once"} <= ids
    for p in protections.load():
        assert p.agent_instructions.strip() and p.requires and p.speed_budget and p.live_proof


def test_signup_that_gives_something_away_without_protection_is_reported(tmp_path):
    repo, changed, reach = _repo(tmp_path, {"src/app/api/sign-up/route.ts": SIGNUP_BARE})
    res = protections.evaluate(repo, changed, reach)
    assert [r.id for r in res] == ["signup-multi-account"]
    assert res[0].file == "src/app/api/sign-up/route.ts"
    assert len(res[0].missing) == 3
    assert "normalizeEmail" in res[0].fix


def test_protected_signup_passes(tmp_path):
    repo, changed, reach = _repo(tmp_path, {"src/app/api/sign-up/route.ts": SIGNUP_GOOD})
    assert protections.evaluate(repo, changed, reach) == []


def test_protection_added_in_another_changed_file_counts(tmp_path):
    helper = 'import normalizeEmail from "validator/lib/normalizeEmail";\nimport d from "disposable-email-domains";\nexport const ratelimit = 1;\n'
    repo, changed, reach = _repo(tmp_path, {"src/app/api/sign-up/route.ts": SIGNUP_BARE, "src/lib/signup-guard.ts": helper})
    assert protections.evaluate(repo, changed, reach) == []


def test_ai_route_without_a_cap_or_a_user_is_reported(tmp_path):
    repo, changed, reach = _repo(tmp_path, {"src/app/api/chat/route.ts": AI_BARE})
    res = protections.evaluate(repo, changed, reach)
    assert [r.id for r in res] == ["ai-route-quota"]
    assert {m.id for m in res[0].missing} == {"rate-limit", "token-cap", "per-user"}


def test_covered_requirements_are_not_repeated(tmp_path):
    repo, changed, reach = _repo(tmp_path, {"src/app/api/chat/route.ts": AI_BARE})
    res = protections.evaluate(repo, changed, reach, covered={"rate-limit"})
    assert {m.id for m in res[0].missing} == {"token-cap", "per-user"}


def test_protected_ai_route_passes(tmp_path):
    repo, changed, reach = _repo(tmp_path, {"src/app/api/chat/route.ts": AI_GOOD})
    assert protections.evaluate(repo, changed, reach) == []


def test_payment_webhook_without_verification_is_reported(tmp_path):
    repo, changed, reach = _repo(tmp_path, {"src/app/api/webhooks/stripe/route.ts": HOOK_BARE})
    res = protections.evaluate(repo, changed, reach)
    assert [r.id for r in res] == ["webhook-verify-once"]
    assert {m.id for m in res[0].missing} == {"verify-signature", "process-once"}


def test_verified_webhook_passes(tmp_path):
    repo, changed, reach = _repo(tmp_path, {"src/app/api/webhooks/stripe/route.ts": HOOK_GOOD})
    assert protections.evaluate(repo, changed, reach) == []


def test_unrelated_code_and_docs_are_left_alone(tmp_path):
    repo, changed, reach = _repo(tmp_path, {"src/app/pricing/page.tsx": "export default function P() { return <p>Free trial</p>; }",
                                            "docs/sign-up.md": "sign up for free credits"})
    assert protections.evaluate(repo, changed, reach) == []
