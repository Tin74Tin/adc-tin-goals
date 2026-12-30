// Turns a one-time link into a sign-in: the person chooses their own email and password.
import { createClient } from "npm:@supabase/supabase-js@2.121.0";

const admin = createClient(
  Deno.env.get("SUPABASE_URL")!,
  JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")!)["default"],
  { auth: { persistSession: false, autoRefreshToken: false } },
);
const headers = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};
const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers });
const BAD_LINK = "This link has expired or was already used. Ask your director for a new one.";

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers });
  if (req.method !== "POST") return reply(405, { error: "Not allowed" });
  let b: { token?: unknown; email?: unknown; password?: unknown };
  try { b = await req.json(); } catch { return reply(400, { error: "Bad request" }); }
  const token = String(b?.token ?? "");
  if (!/^[0-9a-f]{64}$/.test(token)) return reply(400, { error: BAD_LINK });
  const found = await admin.rpc("invite_member", { t: token });
  if (found.error) { console.error("invite_member", found.error.message); return reply(500, { error: "Something went wrong. Please try again." }); }
  const member = found.data?.[0];
  if (!member) return reply(400, { error: BAD_LINK });
  // Opening the link only asks whose it is.
  if (b.email === undefined) return reply(200, { name: member.name, returning: !!member.user_id });

  const email = String(b.email).trim().toLowerCase(), password = String(b.password ?? "");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return reply(400, { error: "Please check the email address." });
  if (password.length < 8 || password.length > 72) return reply(400, { error: "Use a password of 8 to 72 characters." });

  const made = member.user_id
    ? await admin.auth.admin.updateUserById(member.user_id, { email, password, email_confirm: true })
    : await admin.auth.admin.createUser({ email, password, email_confirm: true });
  if (made.error) {
    const taken = made.error.code === "email_exists";
    if (!taken) console.error("auth", made.error.code, made.error.message);
    return reply(400, { error: taken ? "That email already has a sign-in here. Use a different email." : made.error.code === "weak_password" ? "Please choose a stronger password." : "Something went wrong. Please try again." });
  }
  const used = await admin.rpc("use_invite", { t: token, u: made.data.user!.id });
  if (used.error || !used.data) {
    if (!member.user_id) await admin.auth.admin.deleteUser(made.data.user!.id);
    return reply(400, { error: BAD_LINK });
  }
  return reply(200, { ok: true });
});
