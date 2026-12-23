import { put, get, list, del } from "@vercel/blob";

const KINDS = ["g", "m", "k"];
const ID = /^[a-z0-9]{1,48}$/i;
const P = { access: "private" };
const json = (d, status = 200) =>
  new Response(JSON.stringify(d), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

async function readJSON(pathname) {
  const r = await get(pathname, P).catch(() => null);
  if (!r || r.statusCode !== 200) return null;
  return new Response(r.stream).json().catch(() => null);
}
async function listAll(prefix) {
  const out = [];
  let cursor;
  do {
    const r = await list({ prefix, cursor, limit: 1000 });
    out.push(...r.blobs);
    cursor = r.hasMore ? r.cursor : undefined;
  } while (cursor);
  return out;
}
async function hash(pass, salt) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${salt}:${pass}`));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function checkPass(pass) {
  const cfg = await readJSON("config/pass.json");
  if (!cfg) return "unset";
  if (!pass) return false;
  return (await hash(pass, cfg.salt)) === cfg.hash;
}

// Each saved version of an item gets its own file (item/<kind>/<id>/<time>.json),
// so a read never sees a stale cached copy. Older versions are deleted after a save.
async function readItems() {
  const blobs = await listAll("item/");
  const latest = new Map();
  for (const b of blobs) {
    const [, kind, id, file] = b.pathname.split("/");
    if (!KINDS.includes(kind) || !file) continue;
    const t = parseInt(file, 10) || 0;
    const key = `${kind}/${id}`;
    if (!latest.has(key) || latest.get(key).t < t) latest.set(key, { kind, t, pathname: b.pathname });
  }
  const out = { g: [], m: [], k: [] };
  const entries = [...latest.values()];
  for (let i = 0; i < entries.length; i += 25) {
    const chunk = entries.slice(i, i + 25);
    const vals = await Promise.all(chunk.map((e) => readJSON(e.pathname)));
    chunk.forEach((e, j) => vals[j] && out[e.kind].push(vals[j]));
  }
  return out;
}

async function handle(request) {
  const url = new URL(request.url);
  const path = (url.searchParams.get("p") || url.pathname.replace(/^\/api\/?/, "")).replace(/\/$/, "");
  const pass = request.headers.get("x-passcode") || "";
  const method = request.method;

  if (path === "data" && method === "GET") {
    const items = await readItems();
    const cfg = await readJSON("config/pass.json");
    return json({ ...items, hasPass: !!cfg });
  }
  if (path.startsWith("photo/") && method === "GET") {
    const id = path.slice(6);
    if (!ID.test(id)) return json({ error: "Not found" }, 404);
    const r = await get(`photo/${id}`, P).catch(() => null);
    if (!r || r.statusCode !== 200) return json({ error: "Not found" }, 404);
    return new Response(r.stream, { headers: { "content-type": r.blob.contentType || "image/jpeg", "cache-control": "public, max-age=31536000, immutable" } });
  }
  if (path === "auth" && method === "POST") {
    const body = await request.json().catch(() => ({}));
    const p = typeof body.pass === "string" ? body.pass : "";
    const state = await checkPass(p);
    if (state === "unset") {
      if (!body.setup) return json({ error: "No passcode has been set yet." }, 400);
      if (p.length < 6) return json({ error: "Use at least 6 characters." }, 400);
      const salt = crypto.randomUUID();
      try {
        await put("config/pass.json", JSON.stringify({ salt, hash: await hash(p, salt) }), { ...P, addRandomSuffix: false, allowOverwrite: false, contentType: "application/json" });
      } catch (e) {
        return json({ error: "A passcode was just set. Enter it to unlock." }, 409);
      }
      return json({ ok: true, created: true });
    }
    return state ? json({ ok: true }) : json({ error: "That passcode is wrong." }, 401);
  }

  const ok = await checkPass(pass);
  if (ok !== true) return json({ error: ok === "unset" ? "Set a passcode first." : "That passcode is wrong." }, 401);

  if (path === "data" && method === "POST") {
    const b = await request.json().catch(() => null);
    if (!b || !KINDS.includes(b.kind)) return json({ error: "Bad request" }, 400);
    const id = b.op === "put" ? b.rec?.id : b.id;
    if (typeof id !== "string" || !ID.test(id)) return json({ error: "Bad id" }, 400);
    const prefix = `item/${b.kind}/${id}/`;
    const old = await listAll(prefix);
    if (b.op === "put") {
      const s = JSON.stringify(b.rec);
      if (s.length > 20000) return json({ error: "Too big" }, 413);
      const name = `${prefix}${Date.now()}.json`;
      await put(name, s, { ...P, addRandomSuffix: false, allowOverwrite: true, contentType: "application/json" });
      const stale = old.map((x) => x.pathname).filter((p) => p !== name);
      if (stale.length) await del(stale).catch(() => {});
      return json({ ok: true });
    }
    if (b.op === "del") {
      if (old.length) await del(old.map((x) => x.pathname));
      return json({ ok: true });
    }
    return json({ error: "Bad request" }, 400);
  }
  if (path === "photo" && method === "POST") {
    const ct = request.headers.get("content-type") || "";
    if (!/^image\/(jpeg|png|webp)$/.test(ct)) return json({ error: "Use a JPG, PNG or WebP photo." }, 415);
    const buf = await request.arrayBuffer();
    if (buf.byteLength > 4_000_000) return json({ error: "That photo is too big." }, 413);
    const id = crypto.randomUUID().replace(/-/g, "");
    await put(`photo/${id}`, buf, { ...P, addRandomSuffix: false, contentType: ct });
    return json({ id });
  }
  return json({ error: "Not found" }, 404);
}

export async function GET(request) { return handle(request); }
export async function POST(request) { return handle(request); }
