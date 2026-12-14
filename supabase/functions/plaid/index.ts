// Money Thing: Plaid bridge (Supabase Edge Function, Deno).
// Holds the Plaid secret and bank access tokens server-side; the browser only
// ever sees a short-lived link_token and the resulting transactions.
//
// Secrets (Project Settings → Edge Functions → Secrets):
//   PLAID_CLIENT_ID, PLAID_SECRET, PLAID_ENV ("sandbox" | "production"),
//   PLAID_REDIRECT_URI (optional, e.g. https://money.chappy.fish/ for OAuth banks)
import { createClient, type SupabaseClient } from "jsr:@supabase/supabase-js@2";

const ORIGIN = "https://money.chappy.fish";
// Other chappy.fish apps that share this login (they only use the username actions).
const ORIGINS = [ORIGIN, "https://people.chappy.fish", "https://plan.chappy.fish", "https://study.chappy.fish"];
const cors = {
  "Access-Control-Allow-Origin": ORIGIN,
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};
const json = (o: unknown, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { ...cors, "Content-Type": "application/json" } });

class PlaidError extends Error {
  constructor(public code: string, msg: string) { super(msg); }
}

// Secrets pasted into the dashboard often pick up spaces, newlines or quotes.
const env = (k: string) => (Deno.env.get(k) ?? "").replace(/^[\s"']+|[\s"']+$/g, "");
const PLAID_ENV = env("PLAID_ENV").toLowerCase() === "production" ? "production" : "sandbox";
const CLIENT_ID = env("PLAID_CLIENT_ID"), SECRET = env("PLAID_SECRET");
// Shape only, never the value: a client_id is 24 hex characters, a secret 30.
const shape = (s: string) => `${s.length} chars, ${/^[0-9a-f]+$/i.test(s) ? "hex" : "not hex"}`;
console.log(`plaid keys: client_id ${shape(CLIENT_ID)}; secret ${shape(SECRET)}; env ${PLAID_ENV}`);
async function plaid(path: string, body: Record<string, unknown>) {
  const r = await fetch(`https://${PLAID_ENV}.plaid.com${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ client_id: CLIENT_ID, secret: SECRET, ...body }),
  });
  const j = await r.json();
  if (!r.ok) throw new PlaidError(j.error_code ?? "PLAID_ERROR", j.error_message ?? "Plaid request failed");
  return j;
}

// Plaid personal_finance_category → Money Thing category; null = skip (transfers, card payments).
function category(t: any): string | null {
  const p = t.personal_finance_category?.primary ?? "";
  const d = t.personal_finance_category?.detailed ?? "";
  if (p === "TRANSFER_IN" || p === "TRANSFER_OUT" || d === "LOAN_PAYMENTS_CREDIT_CARD_PAYMENT") return null;
  if (p === "INCOME") return "Income";
  if (d === "FOOD_AND_DRINK_GROCERIES") return "Groceries";
  if (p === "FOOD_AND_DRINK") return "Dining";
  if (d === "RENT_AND_UTILITIES_RENT" || p === "HOME_IMPROVEMENT") return "Housing";
  if (p === "RENT_AND_UTILITIES") return "Utilities";
  if (p === "TRANSPORTATION" || p === "TRAVEL") return "Transport";
  if (p === "GENERAL_MERCHANDISE") return "Shopping";
  if (p === "ENTERTAINMENT") return "Fun";
  if (p === "MEDICAL" || p === "PERSONAL_CARE") return "Health";
  return "Other";
}

// Small in-memory rate limit (per function instance).
const hits = new Map<string, number[]>();
function tooMany(key: string, max: number, perMs: number) {
  const now = Date.now(), list = (hits.get(key) ?? []).filter((t) => now - t < perMs);
  list.push(now); hits.set(key, list);
  if (hits.size > 2000) for (const [k, v] of hits) if (!v.length || now - v[v.length - 1] > 3_600_000) hits.delete(k);
  return list.length > max;
}
// Usernames live in public.mail_usernames, shared with Mail Thing (same Supabase project).
const UNAME = /^[a-z0-9_.-]{3,30}$/;

// 2-step backup codes: 10 random one-time codes, stored only as SHA-256 hashes.
const CODE_ABC = "abcdefghjkmnpqrstuvwxyz23456789"; // no 0/o, 1/l/i
const normCode = (c: unknown) => String(c ?? "").toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 20);
async function hashCode(uid: string, code: string) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(uid + ":" + code));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function newCode() {
  const r = crypto.getRandomValues(new Uint8Array(10));
  const c = [...r].map((b) => CODE_ABC[b % CODE_ABC.length]).join(""); // 31 letters: tiny bias, ~49 bits
  return c.slice(0, 5) + "-" + c.slice(5);
}

function claimsOf(jwt: string): Record<string, unknown> {
  try {
    let b = jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    while (b.length % 4) b += "=";
    return JSON.parse(atob(b));
  } catch { return {}; }
}

async function listItems(admin: SupabaseClient, uid: string) {
  const { data, error } = await admin.from("plaid_items")
    .select("item_id, institution, last_sync").eq("user_id", uid).order("created_at");
  if (error) throw error;
  return data ?? [];
}

async function syncUser(uid: string, userDb: SupabaseClient, admin: SupabaseClient) {
  const { data: items, error } = await admin.from("plaid_items").select("item_id, access_token, cursor").eq("user_id", uid);
  if (error) throw error;
  const added: any[] = [], removed: string[] = [], cursors: Record<string, string> = {};
  let pending = false;
  for (const it of items ?? []) {
    let cursor: string | undefined = it.cursor ?? undefined, more = true, guard = 0;
    while (more && guard++ < 40) {
      const r = await plaid("/transactions/sync", { access_token: it.access_token, cursor, count: 500 });
      added.push(...r.added, ...r.modified);
      removed.push(...r.removed.map((x: any) => x.transaction_id));
      cursor = r.next_cursor; more = r.has_more;
      if (r.transactions_update_status === "NOT_READY") pending = true;
    }
    if (cursor) cursors[it.item_id] = cursor;
  }

  let imported = 0, dropped = 0;
  if (added.length || removed.length) {
    for (let attempt = 0; attempt < 5; attempt++) {
      // Read and write the ledger AS THE USER, so row security (incl. 2-step) applies.
      const { data: row, error: re } = await userDb.from("ledgers").select("data, rev").eq("user_id", uid).maybeSingle();
      if (re) throw re;
      const data = row?.data && typeof row.data === "object" ? row.data : { cur: "USD", budgets: {}, tx: [] };
      const tx: any[] = Array.isArray(data.tx) ? data.tx : [];
      const byId = new Map(tx.map((t) => [t.id, t]));
      imported = 0; dropped = 0;
      for (const id of removed) if (byId.delete("p:" + id)) dropped++;
      for (const t of added) {
        const id = "p:" + t.transaction_id;
        if (t.pending) { byId.delete(id); continue; }
        const cat = category(t);
        const amt = Math.round(-Number(t.amount) * 100) / 100;
        if (cat === null || !isFinite(amt) || amt === 0) { byId.delete(id); continue; }
        const prev = byId.get(id);
        if (!prev) imported++;
        byId.set(id, {
          id, d: String(t.date).slice(0, 10),
          desc: String(t.merchant_name || t.name || "Card purchase").slice(0, 80),
          cat: prev?.cat ?? cat, // keep the user's own re-categorisation
          amt,
        });
      }
      const next = { ...data, tx: [...byId.values()] };
      const res = row
        ? await userDb.from("ledgers").update({ data: next, rev: row.rev + 1 }).eq("user_id", uid).eq("rev", row.rev).select("rev")
        : await userDb.from("ledgers").insert({ user_id: uid, data: next, rev: 1 }).select("rev");
      if (!res.error && res.data?.length) break;
      if (res.error && res.error.code !== "23505") throw res.error;
      if (attempt === 4) throw new Error("ledger busy, try again");
    }
  }
  // Only advance cursors after the ledger is saved, so nothing is ever lost.
  const now = new Date().toISOString();
  for (const it of items ?? []) {
    await admin.from("plaid_items").update({ cursor: cursors[it.item_id] ?? it.cursor, last_sync: now }).eq("item_id", it.item_id).eq("user_id", uid);
  }
  return { imported, removed: dropped, pending, items: await listItems(admin, uid) };
}

Deno.serve(async (req) => {
  const res = await handle(req);
  const o = req.headers.get("Origin") ?? "";
  if (ORIGINS.includes(o)) res.headers.set("Access-Control-Allow-Origin", o);
  return res;
});

async function handle(req: Request): Promise<Response> {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);

  const auth = req.headers.get("Authorization") ?? "";
  const jwt = auth.replace(/^Bearer\s+/i, "");
  const url = Deno.env.get("SUPABASE_URL")!;
  const userDb = createClient(url, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers: { Authorization: auth } }, auth: { persistSession: false },
  });
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });

  let body: any;
  try { body = await req.json(); } catch { return json({ error: "bad_request" }, 400); }

  // Before sign-in: username lookups happen here, so the email never reaches the browser,
  // and a wrong username gets the same answer as a wrong password.
  if (body?.action === "login" || body?.action === "username_free") {
    const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "?";
    const uname = String(body.username ?? "").trim().toLowerCase().slice(0, 60);
    if (body.action === "username_free") {
      if (tooMany("f:" + ip, 30, 15 * 60_000)) return json({ error: "rate_limited" }, 429);
      if (!UNAME.test(uname)) return json({ free: false, bad: true });
      const { data } = await admin.from("mail_usernames").select("user_id").eq("username", uname).maybeSingle();
      return json({ free: !data });
    }
    if (tooMany("l:" + ip, 15, 15 * 60_000) || tooMany("u:" + uname, 8, 15 * 60_000)) return json({ error: "rate_limited" }, 429);
    const pw = String(body.password ?? "").slice(0, 200);
    let email = "";
    if (UNAME.test(uname)) {
      const { data: row } = await admin.from("mail_usernames").select("user_id").eq("username", uname).maybeSingle();
      if (row) { const { data: u } = await admin.auth.admin.getUserById(row.user_id); email = u?.user?.email ?? ""; }
    }
    const anon = createClient(url, Deno.env.get("SUPABASE_ANON_KEY")!, { auth: { persistSession: false } });
    const { data: s, error: se } = await anon.auth.signInWithPassword({ email: email || "nobody@invalid.example", password: pw });
    if (se?.code === "email_not_confirmed" && email) return json({ error: "email_not_confirmed" }, 401);
    if (se || !s?.session || !email) return json({ error: "invalid_credentials" }, 401);
    return json({ access_token: s.session.access_token, refresh_token: s.session.refresh_token });
  }

  const { data: { user }, error: ue } = await userDb.auth.getUser(jwt);
  if (ue || !user) return json({ error: "unauthorized" }, 401);

  // Same rule as the database: once 2-step is on, only 2-step sessions get in.
  const { data: f } = await admin.auth.admin.mfa.listFactors({ userId: user.id });
  const enrolled = (f?.factors ?? []).some((x: any) => x.status === "verified");

  // Lost the authenticator: a backup code (with the password already given) turns 2-step off,
  // so the user can get in and set it up again. Works from a password-only session.
  if (body?.action === "backup_code_use") {
    if (tooMany("b:" + user.id, 5, 15 * 60_000)) return json({ error: "rate_limited" }, 429);
    const code = normCode(body.code);
    if (!enrolled || code.length !== 10) return json({ error: "bad_code" }, 400);
    const h = await hashCode(user.id, code);
    const { data: hit } = await admin.from("mfa_backup_codes").update({ used_at: new Date().toISOString() })
      .eq("user_id", user.id).eq("code_hash", h).is("used_at", null).select("code_hash");
    if (!hit?.length) return json({ error: "bad_code" }, 400);
    for (const x of f?.factors ?? []) {
      const { error } = await admin.auth.admin.mfa.deleteFactor({ id: x.id, userId: user.id });
      if (error) { console.error("deleteFactor", error); return json({ error: "server_error" }, 500); }
    }
    await admin.from("mfa_backup_codes").delete().eq("user_id", user.id);
    return json({ ok: true });
  }

  if (enrolled && claimsOf(jwt).aal !== "aal2") return json({ error: "mfa_required" }, 403);

  if (body?.action === "backup_codes") {
    // 2-step is off: old codes must not come back to life if it is turned on again.
    if (!enrolled) { await admin.from("mfa_backup_codes").delete().eq("user_id", user.id); return json({ left: 0, enrolled }); }
    const { count } = await admin.from("mfa_backup_codes").select("code_hash", { count: "exact", head: true })
      .eq("user_id", user.id).is("used_at", null);
    return json({ left: enrolled ? count ?? 0 : 0, enrolled });
  }
  if (body?.action === "backup_codes_new") {
    if (!enrolled) return json({ error: "mfa_off" }, 400);
    if (tooMany("n:" + user.id, 10, 3_600_000)) return json({ error: "rate_limited" }, 429);
    const codes = Array.from({ length: 10 }, newCode);
    const rows = await Promise.all(codes.map(async (c) => ({ user_id: user.id, code_hash: await hashCode(user.id, normCode(c)) })));
    const { error: de } = await admin.from("mfa_backup_codes").delete().eq("user_id", user.id);
    const { error: ie } = de ? { error: de } : await admin.from("mfa_backup_codes").insert(rows);
    if (ie) { console.error(ie); return json({ error: "server_error" }, 500); }
    return json({ codes });
  }

  if (body?.action === "username") {
    const { data } = await admin.from("mail_usernames").select("username").eq("user_id", user.id).maybeSingle();
    return json({ username: data?.username ?? "" });
  }
  if (body?.action === "username_set") {
    if (tooMany("s:" + user.id, 10, 3_600_000)) return json({ error: "rate_limited" }, 429);
    const u = String(body.username ?? "").trim().toLowerCase();
    if (!UNAME.test(u)) return json({ error: "bad_username" }, 400);
    const { error } = await admin.from("mail_usernames").upsert({ user_id: user.id, username: u });
    if (error) return json({ error: /duplicate|unique/i.test(error.message) ? "username_taken" : "server_error" }, 400);
    return json({ username: u });
  }

  if (!CLIENT_ID || !SECRET) return json({ error: "not_configured" }, 503);

  try {
    switch (body?.action) {
      case "link_token": {
        const redirect = Deno.env.get("PLAID_REDIRECT_URI");
        const r = await plaid("/link/token/create", {
          user: { client_user_id: user.id }, client_name: "Money Thing", language: "en",
          products: ["transactions"], transactions: { days_requested: 90 }, country_codes: ["US"],
          ...(redirect ? { redirect_uri: redirect } : {}),
        });
        return json({ link_token: r.link_token, env: PLAID_ENV });
      }
      case "exchange": {
        if (typeof body.public_token !== "string" || body.public_token.length > 300) return json({ error: "bad_request" }, 400);
        const r = await plaid("/item/public_token/exchange", { public_token: body.public_token });
        const institution = typeof body.institution === "string" ? body.institution.slice(0, 80) : null;
        const { error } = await admin.from("plaid_items").upsert({ item_id: r.item_id, user_id: user.id, access_token: r.access_token, institution });
        if (error) throw error;
        return json(await syncUser(user.id, userDb, admin));
      }
      case "list":
        return json({ items: await listItems(admin, user.id), env: PLAID_ENV });
      case "sync":
        return json(await syncUser(user.id, userDb, admin));
      case "unlink": {
        if (typeof body.item_id !== "string") return json({ error: "bad_request" }, 400);
        const { data: it } = await admin.from("plaid_items").select("access_token").eq("item_id", body.item_id).eq("user_id", user.id).maybeSingle();
        if (!it) return json({ error: "not_found" }, 404);
        try { await plaid("/item/remove", { access_token: it.access_token }); } catch (e) { console.error("item/remove", e); }
        await admin.from("plaid_items").delete().eq("item_id", body.item_id).eq("user_id", user.id);
        return json({ items: await listItems(admin, user.id) });
      }
      default:
        return json({ error: "bad_request" }, 400);
    }
  } catch (e) {
    console.error(e);
    if (e instanceof PlaidError) return json({ error: e.code }, 502);
    return json({ error: "server_error" }, 500);
  }
}
