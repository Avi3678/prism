import OpenAI from "openai";
import { supabase } from "@/lib/db";
export async function POST() { await supabase.from("messages").insert({}); return Response.json(await new OpenAI().responses.create({ model: "x", input: "y" })); }
