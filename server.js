#!/usr/bin/env node
/* BriefReady sync server: zero dependencies (Node 18+).
 * Serves index.html and a small JSON API so accounts, drafts and history
 * follow the user across browsers and devices.
 *   node server.js            -> http://localhost:3000
 *   PORT=8080 DATA_DIR=./data node server.js
 * Passwords: the browser sends a PBKDF2 hash; the server stores it again
 * hashed with scrypt + a per-user salt. Plain passwords never leave the browser. */
"use strict";
const http = require("http"), fs = require("fs"), path = require("path"), crypto = require("crypto");

const PORT = +process.env.PORT || 3000;
const HOST = process.env.HOST || "0.0.0.0";
const DATA = path.resolve(process.env.DATA_DIR || path.join(__dirname, "data"));
const PAGE = path.join(__dirname, "index.html");
const MAX_BODY = 30 * 1024 * 1024;
const TOKEN_DAYS = 30;
fs.mkdirSync(path.join(DATA, "store"), { recursive: true });

const NAME_RE = /^[A-Za-z0-9._-]{3,32}$/, HEX_RE = /^[0-9a-f]{16,128}$/;
const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const fileOf = (dir, key) => path.join(DATA, dir, sha(key) + ".json");

function readJSON(f, dflt) { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch (e) { return dflt; } }
function writeJSON(f, v) { const t = f + "." + process.pid + ".tmp"; fs.writeFileSync(t, JSON.stringify(v)); fs.renameSync(t, f); }

const USERS_F = path.join(DATA, "users.json"), SESS_F = path.join(DATA, "sessions.json");
let users = readJSON(USERS_F, {}), sessions = readJSON(SESS_F, {});
const saveUsers = () => writeJSON(USERS_F, users), saveSessions = () => writeJSON(SESS_F, sessions);
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

function pwHash(clientHash, salt) { return crypto.scryptSync(clientHash, salt, 32).toString("hex"); }
function pwOk(rec, clientHash) {
  const a = Buffer.from(pwHash(clientHash, rec.pws), "hex"), b = Buffer.from(rec.pwh, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function newToken(key) {
  const t = crypto.randomBytes(32).toString("hex");
  const now = Date.now();
  for (const h of Object.keys(sessions)) if (sessions[h].exp < now) delete sessions[h];
  sessions[sha(t)] = { key, exp: now + TOKEN_DAYS * 864e5 };
  saveSessions();
  return t;
}
function authed(req) {
  const m = /^Bearer ([0-9a-f]{64})$/.exec(req.headers.authorization || "");
  if (!m) return null;
  const s = sessions[sha(m[1])];
  if (!s || s.exp < Date.now() || !own(users, s.key)) return null;
  return { key: s.key, hash: sha(m[1]) };
}

/* throttle failed logins: 8 per 15 minutes per ip+user */
const fails = new Map();
function throttled(id) { const f = fails.get(id); return !!f && f.n >= 8 && Date.now() - f.t < 9e5; }
function fail(id) { const f = fails.get(id); if (!f || Date.now() - f.t >= 9e5) fails.set(id, { n: 1, t: Date.now() }); else f.n++; }

function send(res, code, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
  res.end(b);
}
function body(req) {
  return new Promise((ok, no) => {
    let n = 0; const c = [];
    req.on("data", d => { n += d.length; if (n > MAX_BODY) { no(new Error("big")); req.destroy(); } else c.push(d); });
    req.on("end", () => { try { ok(JSON.parse(Buffer.concat(c).toString("utf8") || "{}")); } catch (e) { no(new Error("json")); } });
    req.on("error", no);
  });
}

async function api(req, res, url) {
  const p = url.pathname.slice(4), ip = req.socket.remoteAddress || "";
  if (p === "/ping" && req.method === "GET") return send(res, 200, { app: "briefready", ok: true });

  const mu = /^\/user\/([^/]+)$/.exec(p);
  if (mu && req.method === "GET") {
    const key = decodeURIComponent(mu[1]).toLowerCase();
    if (!NAME_RE.test(key) || !own(users, key)) return send(res, 404, { error: "not_found" });
    const u = users[key];
    return send(res, 200, { name: u.name, salt: u.salt, created: u.created });
  }

  if (p === "/signup" && req.method === "POST") {
    const b = await body(req), name = String(b.name || "").trim(), key = name.toLowerCase();
    if (!NAME_RE.test(name) || !HEX_RE.test(b.salt || "") || !HEX_RE.test(b.hash || "")) return send(res, 400, { error: "invalid" });
    if (own(users, key)) return send(res, 409, { error: "exists" });
    const pws = crypto.randomBytes(16).toString("hex");
    const created = Number.isFinite(+b.created) && +b.created > 0 && +b.created <= Date.now() ? +b.created : Date.now();
    users[key] = { name, salt: b.salt, created, pws, pwh: pwHash(b.hash, pws) };
    saveUsers();
    return send(res, 200, { token: newToken(key), name, created });
  }

  if (p === "/login" && req.method === "POST") {
    const b = await body(req), key = String(b.key || "").toLowerCase(), id = ip + "|" + key;
    if (throttled(id)) return send(res, 429, { error: "throttled" });
    if (!own(users, key) || !HEX_RE.test(b.hash || "") || !pwOk(users[key], b.hash)) { fail(id); return send(res, 401, { error: "bad_credentials" }); }
    fails.delete(id);
    return send(res, 200, { token: newToken(key), name: users[key].name });
  }

  const a = authed(req);
  if (!a) return send(res, 401, { error: "unauthorized" });

  if (p === "/logout" && req.method === "POST") { delete sessions[a.hash]; saveSessions(); return send(res, 200, { ok: true }); }

  if (p === "/password" && req.method === "POST") {
    const b = await body(req), u = users[a.key];
    if (!HEX_RE.test(b.oldHash || "") || !HEX_RE.test(b.hash || "") || !HEX_RE.test(b.salt || "")) return send(res, 400, { error: "invalid" });
    if (!pwOk(u, b.oldHash)) return send(res, 401, { error: "bad_credentials" });
    u.salt = b.salt; u.pws = crypto.randomBytes(16).toString("hex"); u.pwh = pwHash(b.hash, u.pws);
    saveUsers();
    for (const h of Object.keys(sessions)) if (sessions[h].key === a.key && h !== a.hash) delete sessions[h];
    saveSessions();
    return send(res, 200, { ok: true });
  }

  if (p === "/data" && req.method === "GET") return send(res, 200, readJSON(fileOf("store", a.key), {}));

  const md = /^\/data\/(draft|history)$/.exec(p);
  if (md && req.method === "PUT") {
    const b = await body(req), f = fileOf("store", a.key), d = readJSON(f, {});
    const updated = Number.isFinite(+b.updated) ? +b.updated : Date.now();
    if (d[md[1]] && d[md[1]].updated > updated) return send(res, 200, { ok: true, stale: true });
    d[md[1]] = { value: b.value === undefined ? null : b.value, updated };
    writeJSON(f, d);
    return send(res, 200, { ok: true });
  }
  return send(res, 404, { error: "not_found" });
}

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://x");
    if (url.pathname.startsWith("/api/")) return await api(req, res, url);
    if (req.method !== "GET" && req.method !== "HEAD") { res.writeHead(405); return res.end(); }
    if (url.pathname === "/" || url.pathname === "/index.html") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff" });
      return fs.createReadStream(PAGE).pipe(res);
    }
    res.writeHead(404); res.end("Not found");
  } catch (e) {
    if (!res.headersSent) send(res, e.message === "big" ? 413 : 400, { error: e.message === "big" ? "too_large" : "bad_request" });
    else res.end();
  }
}).listen(PORT, HOST, () => console.log("BriefReady running on http://localhost:" + PORT + "  (data: " + DATA + ")"));
