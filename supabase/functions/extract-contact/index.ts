// Extracts contact details from a bid document using Claude.
// The Anthropic key lives only in the ANTHROPIC_API_KEY Supabase secret, never in the browser.
import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "jsr:@supabase/supabase-js@2";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...CORS, "Content-Type": "application/json" } });

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  // The anon key is also a valid JWT, so confirm a real signed-in user is calling.
  const supabase = createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_ANON_KEY")!,
    { global: { headers: { Authorization: req.headers.get("Authorization") ?? "" } } },
  );
  const { data: userData, error: userErr } = await supabase.auth.getUser();
  if (userErr || !userData?.user) return json({ error: "Sign in required" }, 401);

  const apiKey = Deno.env.get("ANTHROPIC_API_KEY");
  if (!apiKey) return json({ error: "Extraction is not configured yet" }, 503);

  let docUrl = "";
  try {
    ({ docUrl } = await req.json());
  } catch {
    return json({ error: "Invalid request body" }, 400);
  }
  if (typeof docUrl !== "string" || docUrl.length > 2000) return json({ error: "Invalid document URL" }, 400);
  let parsed: URL;
  try {
    parsed = new URL(docUrl);
  } catch {
    return json({ error: "Invalid document URL" }, 400);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return json({ error: "Invalid document URL" }, 400);

  const res = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-api-key": apiKey,
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({
      model: "claude-haiku-4-5-20251001",
      max_tokens: 512,
      messages: [{
        role: "user",
        content: [
          { type: "document", source: { type: "url", url: docUrl } },
          {
            type: "text",
            text: 'Extract contact information from this document. Return JSON only with these exact keys: {"name":"","title":"","email":"","phone":"","organization":"","address":""}',
          },
        ],
      }],
    }),
  });

  const body = await res.text();
  if (!res.ok) return json({ error: `Anthropic API error ${res.status}: ${body.slice(0, 300)}` }, 502);
  return new Response(body, { status: 200, headers: { ...CORS, "Content-Type": "application/json" } });
});
