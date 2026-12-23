// link.afno.top - private link shortener, password protected admin.
import ADMIN_HTML from "../admin/index.html";

const COOKIE = "lk_admin";
const SESSION_TTL = 60 * 60 * 8; // 8 hours
const MAX_FAILS = 5;
const LOCK_WINDOW = 15 * 60;
const enc = new TextEncoder();

/* ---------- crypto helpers ---------- */
function b64url(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(str) {
  const pad = str.length % 4 ? "=".repeat(4 - (str.length % 4)) : "";
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
async function hmac(secret, data) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
}
async function sha256(str) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(str)));
}
function timingSafeEqual(a, b) {
  const x = typeof a === "string" ? enc.encode(a) : a;
  const y = typeof b === "string" ? enc.encode(b) : b;
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
async function checkPassword(env, password) {
  if (!env.LINK_PASSWORD) return false;
  // trim() guards against stray CR/LF picked up when secrets are piped in
  const stored = env.LINK_PASSWORD.trim();
  const [a, b] = await Promise.all([sha256(password || ""), sha256(stored)]);
  return timingSafeEqual(a, b);
}

/* ---------- session ---------- */
async function createSessionCookie(env, secure) {
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const payload = b64url(enc.encode(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + SESSION_TTL, nonce })));
  const sig = b64url(await hmac(env.SESSION_SECRET, payload));
  const s = secure ? "; Secure" : "";
  return `${COOKIE}=${payload}.${sig}; HttpOnly${s}; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL}`;
}
function clearSessionCookie() {
  return `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
}
function getCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
async function getSession(request, env) {
  const raw = getCookie(request, COOKIE);
  if (!raw || !env.SESSION_SECRET) return null;
  const [payload, sig] = raw.split(".");
  if (!payload || !sig) return null;
  const expected = b64url(await hmac(env.SESSION_SECRET, payload));
  if (!timingSafeEqual(sig, expected)) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(b64urlDecode(payload)));
    if (!data.exp || data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch { return null; }
}
async function csrfFor(env, session) {
  return b64url(await hmac(env.SESSION_SECRET, "csrf:" + session.nonce));
}
function checkOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  try { return new URL(origin).host === new URL(request.url).host; } catch { return false; }
}

/* ---------- main ---------- */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.protocol === "http:") {
      url.protocol = "https:";
      return Response.redirect(url.toString(), 301);
    }
    const res = await handle(request, env, url);
    const out = new Response(res.body, res);
    out.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
    out.headers.set("X-Content-Type-Options", "nosniff");
    out.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    out.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    out.headers.set("Content-Security-Policy",
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    return out;
  }
};

async function handle(request, env, url) {
  const path = url.pathname;
  const method = request.method;

  if (path.startsWith("/api/")) return api(request, env, url);
  if (path === "/robots.txt") {
    return new Response("User-agent: *\nDisallow: /\n", { headers: { "Content-Type": "text/plain" } });
  }
  if (path === "/" && method === "GET") return html(ADMIN_HTML);

  if (method === "GET") {
    const slug = path.slice(1).toLowerCase();
    if (/^[a-z0-9_-]{1,40}$/.test(slug)) {
      const row = await env.DB.prepare("SELECT url FROM links WHERE slug = ?").bind(slug).first();
      if (row) {
        await env.DB.prepare("UPDATE links SET hits = hits + 1 WHERE slug = ?").bind(slug).run();
        return Response.redirect(row.url, 302);
      }
    }
    return html(notFoundPage());
  }
  return new Response("Method not allowed", { status: 405 });
}

function notFoundPage() {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Link not found - link.afno.top</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#060f11;color:#e6e9f0;font-family:system-ui,sans-serif;text-align:center}h1{font-size:3rem;margin:0}p{color:#8d97ab}a{color:#2dd4bf}</style></head><body><div><h1>🔗 404</h1><p>This short link does not exist (yet).</p><p><a href="https://link.afno.top">Make one →</a></p></div></body></html>`;
}

async function api(request, env, url) {
  const path = url.pathname;
  const method = request.method;
  const ip = request.headers.get("CF-Connecting-IP") || "local";

  if (path === "/api/login" && method === "POST") {
    if (!checkOrigin(request)) return json({ error: "Bad origin" }, 403);
    const row = await env.DB.prepare("SELECT count, last_ts FROM login_fails WHERE ip = ?").bind(ip).first();
    const now = Math.floor(Date.now() / 1000);
    if (row && row.count >= MAX_FAILS && now - row.last_ts < LOCK_WINDOW) {
      return json({ error: "Too many attempts - try again in 15 minutes" }, 429);
    }
    let password = "";
    try { password = (await request.json()).password || ""; } catch {}
    if (!(await checkPassword(env, password))) {
      await env.DB.prepare(
        `INSERT INTO login_fails (ip, count, last_ts) VALUES (?, 1, ?)
         ON CONFLICT(ip) DO UPDATE SET
           count = CASE WHEN ? - last_ts > ? THEN 1 ELSE count + 1 END,
           last_ts = ?`
      ).bind(ip, now, now, LOCK_WINDOW, now).run();
      return json({ error: "Wrong password" }, 401);
    }
    await env.DB.prepare("DELETE FROM login_fails WHERE ip = ?").bind(ip).run();
    return json({ ok: true }, 200, { "Set-Cookie": await createSessionCookie(env, url.protocol === "https:") });
  }

  if (path === "/api/session" && method === "GET") {
    const session = await getSession(request, env);
    if (!session) return json({ authed: false });
    return json({ authed: true, csrf: await csrfFor(env, session) });
  }

  if (path === "/api/logout" && method === "POST") {
    return json({ ok: true }, 200, { "Set-Cookie": clearSessionCookie() });
  }

  const session = await getSession(request, env);
  if (!session) return json({ error: "Unauthorized" }, 401);

  if (method !== "GET") {
    if (!checkOrigin(request)) return json({ error: "Bad origin" }, 403);
    const csrf = request.headers.get("X-CSRF-Token") || "";
    if (!timingSafeEqual(csrf, await csrfFor(env, session))) return json({ error: "Bad CSRF token" }, 403);
  }

  if (path === "/api/links" && method === "GET") {
    const rows = await env.DB.prepare("SELECT slug, url, hits, created_at FROM links ORDER BY created_at DESC").all();
    return json(rows.results);
  }

  if (path === "/api/links" && method === "POST") {
    let data;
    try { data = await request.json(); } catch { return json({ error: "Invalid JSON" }, 400); }
    let target;
    try {
      target = new URL(String(data.url || "").trim());
      if (!/^https?:$/.test(target.protocol)) throw new Error();
    } catch {
      return json({ error: "Enter a valid http(s) URL" }, 400);
    }
    const slug = String(data.slug || "").trim().toLowerCase() || b64url(crypto.getRandomValues(new Uint8Array(4))).slice(0, 6);
    if (!/^[a-z0-9_-]{1,40}$/.test(slug)) return json({ error: "Slug: letters, numbers, - and _ only (max 40)" }, 400);
    if (["api", "admin", "robots.txt", "favicon.svg"].includes(slug)) return json({ error: "That slug is reserved" }, 400);
    const exists = await env.DB.prepare("SELECT 1 AS x FROM links WHERE slug = ?").bind(slug).first();
    if (exists) return json({ error: "That slug is already taken" }, 409);
    await env.DB.prepare("INSERT INTO links (slug, url, hits, created_at) VALUES (?, ?, 0, ?)")
      .bind(slug, target.toString(), Date.now()).run();
    return json({ ok: true, slug });
  }

  if (path.startsWith("/api/links/") && method === "DELETE") {
    const slug = decodeURIComponent(path.split("/")[3] || "").toLowerCase();
    await env.DB.prepare("DELETE FROM links WHERE slug = ?").bind(slug).run();
    return json({ ok: true });
  }

  return json({ error: "Not found" }, 404);
}

function json(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
  });
}
function html(body) {
  return new Response(body, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}
