// Qvmpxt edge backend: Cloudflare Pages (_worker.js) with Cloudflare D1 + two KV namespaces.
//
// Bindings (Pages -> Settings -> Bindings):
//   DB        D1 database (required)
//   QV_KV     KV namespace "qvmpxt-kv"    (email/reset tokens, WebAuthn challenges, login lockout, translation cache)
//   QV_VAULT  KV namespace "qvmpxt-vault" (E2EE vault: ciphertext only, the server never sees keys)
//   ASSETS    added automatically by Pages (serves qvmpxt.html or index.html)
// Secrets / vars:
//   JWT_SECRET (required, 16+ chars), OWNER_EMAIL, PUBLIC_URL, WEBAUTHN_RP_ID, MAIL_WEBHOOK_URL, MAIL_WEBHOOK_SECRET,
//   ANTHROPIC_API_KEY (+ optional MODEL), STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, STRIPE_PRICE_<PLAN>[_YEARLY],
//   GOOGLE_CLIENT_ID, GITHUB_CLIENT_ID + GITHUB_CLIENT_SECRET, BKASH_NUMBER, NAGAD_NUMBER, ROCKET_NUMBER,
//   BTC_LIGHTNING_ADDRESS, TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID, SENTRY_DSN, ALLOWED_ORIGIN, BRAND, GLOSSARY_EXTRA, I18N_DAILY_MAX,
//   TURNSTILE_SITE_KEY + TURNSTILE_SECRET_KEY (bot protection for AI runs), DAILY_AI_BUDGET_USD (platform-wide daily AI spend cap, default 50),
//   LEMON_API_KEY + LEMON_STORE_ID + LEMON_WEBHOOK_SECRET + LEMON_VARIANT_<PLAN>[_YEARLY] (Lemon Squeezy checkout, optional)
//
// Team workspace: an accepted team member works inside the owner's workspace. Agents, quotes, runs, OCR logs and history are
// stored under the owner's id (table ws_docs for synced client data), so every member sees the same data pool.
// Roles are enforced here on every request: Admin = everything; Editor = create/edit/run/publish; Viewer = read only.
// Audit: table audit_log is append-only (SQLite triggers block UPDATE/DELETE) and hash-chained per workspace.
// Tables are created and migrated automatically on first request.

const DEFAULT_BRAND = 'QVMPXT';
const DEFAULT_MAIL_URL = 'https://script.google.com/macros/s/AKfycbzxOGdviKa2lx37zMt05wcdpbdQDOF8nABuwhotl9hjO1ehUyitlPZpdBw_uVeYrkOS/exec';
const PLANS = {
  starter: { price: 9, yearly: 89, runs: 300, keys: 3, seats: 5, bdt: [990, 9900], btc: [0.00009, 0.0009] },
  growth: { price: 29, yearly: 289, runs: 2000, keys: 10, seats: 15, bdt: [2990, 28900], btc: [0.0003, 0.0028] },
  enterprise: { price: 99, yearly: 989, runs: 20000, keys: 9999, seats: 9999, bdt: [9900, 98900], btc: [0.001, 0.01] },
};
const FREE = { runs: 50, keys: 1, seats: 2 };
const RATE_LIMITS = { free: 30, starter: 60, growth: 300, enterprise: 1200 };
// managed AI runs per UTC day and per workspace (runs and estimated USD cost), on top of the monthly quota and the per-minute rate limit
const DAILY = { free: { runs: 15, usd: 0.1 }, starter: { runs: 80, usd: 1 }, growth: { runs: 400, usd: 6 }, enterprise: { runs: 2500, usd: 40 } };
const REF_BONUS = 25, REF_NEW = 10, BONUS_CAP = 500; // bonus managed runs: referrer, new user, lifetime cap
const REF_PCT = 20, PAYOUT_MIN = { USD: 10, BDT: 1000 }, PAYOUT_METHODS = ['bkash', 'nagad', 'rocket', 'btc', 'bank']; // referral cash commission on the referred user's first paid plan; minimum payout per currency
const COMMISSION_PCT = 15, MOBILE = ['bkash', 'nagad', 'rocket'], CURRENCIES = ['USD', 'BDT'], ROLES = ['Admin', 'Editor', 'Viewer'];
const TOKEN_TTL = 864e5, PBKDF2_ITER = 100000, RATE_PER_1K = 0.002, HISTORY_PER_USER = 300;
const HISTORY_TYPES = ['run', 'quote', 'invoice', 'audit', 'ocr', 'voice', 'note'], CLIENT_TYPES = ['voice', 'note'];
const DOC_KINDS = ['agent', 'share', 'hist'];
const TOOL_NAMES = ['create_quotation', 'generate_invoice', 'audit_dataset', 'save_memory', 'recall_memory', 'send_webhook'];
const RTL_LANGS = new Set(['ar', 'he', 'fa', 'ur', 'ps', 'sd', 'ug', 'yi', 'dv', 'ckb', 'syr', 'arc', 'ks', 'azb', 'nqo', 'rhg']);
const GLOSSARY = ['Google Authenticator', 'Zero-Knowledge', 'AES-256-GCM', 'AI Agent', 'API Key', 'Passkey', 'WebAuthn', 'Webhook', 'Bitcoin', 'Lightning', 'OpenAI', 'DeepSeek', 'Anthropic', 'Claude', 'Stripe', 'bKash', 'Nagad', 'Rocket', 'Telegram', 'GitHub', 'Google', 'QVMPXT', 'Qvmpxt', 'SOC 2', 'PBKDF2', 'E2EE', 'TOTP', 'JWT', 'OCR', 'PDF', 'USD', 'BDT', 'BTC', 'sats'];
const enc = new TextEncoder(), dec = new TextDecoder();

// ---------- helpers ----------
const b64u = (buf) => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const rid = (n = 6) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-robots-tag': 'noindex' } });
const fail = (status, error, extra) => json({ error, ...extra }, status);
const httpErr = (status, message, extra) => Object.assign(new Error(message), { status, extra });
const safeEq = (a, b) => { a = String(a); b = String(b); if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
const emailOk = (e) => /^\S+@\S+\.\S+$/.test(e || '') && e.length <= 120;
const phoneOk = (s) => /^[+\d][\d\s()-]{6,19}$/.test(s || '');
const lnAddrOk = (s) => /^[\w.+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(s || '');
const langOk = (s) => /^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8}){0,2}$/.test(s || '');
const clamp = (n, a, b) => Math.max(a, Math.min(b, n));
const brandOf = (env) => String(env.BRAND || DEFAULT_BRAND).toUpperCase();
const baseOf = (env, url) => (env.PUBLIC_URL || url.origin).replace(/\/+$/, '');
// SEO base: PUBLIC_URL only when its host matches the host being requested (ignoring www), so the sitemap, canonicals and robots.txt
// never point at a different host than the one Google fetched (Search Console rejects sitemap URLs on another host)
const seoBase = (env, url) => { const b = baseOf(env, url); try { const h = (x) => new URL(x).host.replace(/^www\./i, '').toLowerCase(); return h(b) === h(url.origin) ? b.replace(/^http:/i, 'https:') : url.origin; } catch { return url.origin; } };
const intParam = (v, def, min, max) => { const n = parseInt(v, 10); return Number.isFinite(n) ? clamp(n, min, max) : def; };
const parse = (s, d) => { try { return JSON.parse(s) ?? d; } catch { return d; } };
const ub = (s, max = 20000) => { s = String(s || ''); if (!s || s.length > max || !/^[A-Za-z0-9_-]+={0,2}$/.test(s)) throw httpErr(400, 'Invalid encoding'); try { return unb64u(s); } catch { throw httpErr(400, 'Invalid encoding'); } };
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
const PRIVATE_HOST = /^(localhost|.*\.localhost|.*\.local|.*\.internal|127\.|10\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|\[|\d+$|0x)/i;
const validHookUrl = (s) => { try { const u = new URL(s); return /^https?:$/.test(u.protocol) && !u.username && !u.password && !PRIVATE_HOST.test(u.hostname); } catch { return false; } };
const money = (n, cur) => (cur === 'BDT' ? '৳' : '$') + Number(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });

// ---------- D1 access ----------
const one = (env, sql, ...a) => env.DB.prepare(sql).bind(...a).first();
const all = async (env, sql, ...a) => (await env.DB.prepare(sql).bind(...a).all()).results || [];
const run = (env, sql, ...a) => env.DB.prepare(sql).bind(...a).run();

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY,name TEXT,phone TEXT DEFAULT '',cur TEXT DEFAULT 'USD',salt TEXT DEFAULT '',hash TEXT DEFAULT '',social TEXT DEFAULT '',plan TEXT DEFAULT 'free',plan_until INTEGER DEFAULT 0,used INTEGER DEFAULT 0,tokens INTEGER DEFAULT 0,cost REAL DEFAULT 0,period TEXT DEFAULT '',company TEXT DEFAULT '',addr TEXT DEFAULT '',pay_json TEXT DEFAULT '{}',totp_secret TEXT DEFAULT '',totp_on INTEGER DEFAULT 0,stripe_customer TEXT DEFAULT '',created INTEGER)`,
  `CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY,owner TEXT,name TEXT,prompt TEXT,tools TEXT DEFAULT '[]',rent_until INTEGER DEFAULT 0,created INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_agents_owner ON agents(owner)`,
  `CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,owner TEXT,agent TEXT,input TEXT,output TEXT,steps TEXT,tokens INTEGER,cost REAL,gateway TEXT,ms INTEGER,at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_runs_owner ON runs(owner,at)`,
  `CREATE TABLE IF NOT EXISTS history(id TEXT PRIMARY KEY,owner TEXT,type TEXT,title TEXT,summary TEXT,detail TEXT,at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_history_owner ON history(owner,at)`,
  `CREATE TABLE IF NOT EXISTS quotes(id TEXT PRIMARY KEY,owner TEXT,kind TEXT DEFAULT 'quote',title TEXT,client TEXT,client_email TEXT DEFAULT '',currency TEXT DEFAULT 'USD',items TEXT,tax REAL DEFAULT 0,total REAL,sats INTEGER DEFAULT 0,notes TEXT DEFAULT '',status TEXT DEFAULT 'sent',views INTEGER DEFAULT 0,signups INTEGER DEFAULT 0,accepted_by TEXT DEFAULT '',accepted_at INTEGER DEFAULT 0,paid_at INTEGER DEFAULT 0,created INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_quotes_owner ON quotes(owner,created)`,
  `CREATE TABLE IF NOT EXISTS keys(hash TEXT PRIMARY KEY,id TEXT,owner TEXT,hint TEXT,created INTEGER)`,
  `CREATE TABLE IF NOT EXISTS hooks(owner TEXT PRIMARY KEY,url TEXT,secret TEXT)`,
  `CREATE TABLE IF NOT EXISTS teams(email TEXT PRIMARY KEY,owner TEXT,role TEXT,accepted INTEGER DEFAULT 0,invited INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_teams_owner ON teams(owner)`,
  `CREATE TABLE IF NOT EXISTS payments(id TEXT PRIMARY KEY,ukey TEXT UNIQUE,kind TEXT,txid TEXT,provider TEXT,plan TEXT DEFAULT '',cycle TEXT DEFAULT '',quote_id TEXT DEFAULT '',amount REAL,currency TEXT,email TEXT,payer TEXT DEFAULT '',status TEXT DEFAULT 'pending',reviewed_by TEXT DEFAULT '',at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS feedback(id TEXT PRIMARY KEY,type TEXT,name TEXT,email TEXT,message TEXT,at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS market(id TEXT PRIMARY KEY,by TEXT,email TEXT,name TEXT,task TEXT,tools TEXT DEFAULT '[]',buy REAL,rent REAL,sales INTEGER DEFAULT 0,created INTEGER)`,
  `CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY,item TEXT,mode TEXT,buyer TEXT,seller TEXT,gross REAL,fee REAL,net REAL,settled INTEGER DEFAULT 0,at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS agent_memory(id TEXT PRIMARY KEY,owner TEXT,agent_id TEXT,note TEXT,at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_mem ON agent_memory(owner,agent_id,at)`,
  `CREATE TABLE IF NOT EXISTS passkeys(id TEXT PRIMARY KEY,owner TEXT,jwk TEXT,counter INTEGER DEFAULT 0,name TEXT DEFAULT '',created INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_passkeys_owner ON passkeys(owner)`,
  // shared team data pool (soft deletes so every member learns about removals)
  `CREATE TABLE IF NOT EXISTS ws_docs(owner TEXT,kind TEXT,id TEXT,data TEXT,by TEXT,at INTEGER,del INTEGER DEFAULT 0,PRIMARY KEY(owner,kind,id))`,
  `CREATE INDEX IF NOT EXISTS ix_ws_docs_at ON ws_docs(owner,at)`,
  // immutable audit trail: append-only, hash-chained per workspace
  `CREATE TABLE IF NOT EXISTS audit_log(seq INTEGER PRIMARY KEY AUTOINCREMENT,owner TEXT,at INTEGER,actor TEXT,action TEXT,target TEXT,prev TEXT,hash TEXT)`,
  `CREATE TABLE IF NOT EXISTS payouts(id TEXT PRIMARY KEY,email TEXT,amount REAL,currency TEXT DEFAULT 'USD',method TEXT,account TEXT,status TEXT DEFAULT 'pending',at INTEGER,paid_at INTEGER DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS ref_earn(id TEXT PRIMARY KEY,referrer TEXT,referred TEXT UNIQUE,pay_id TEXT,amount REAL,currency TEXT,at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_audit_owner ON audit_log(owner,seq)`,
  `CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END`,
  `CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END`,
];
const MIGRATIONS = [
  ['email_verified', `ALTER TABLE users ADD COLUMN email_verified INTEGER DEFAULT 0`],
  ['tv', `ALTER TABLE users ADD COLUMN tv INTEGER DEFAULT 0`],
  ['recovery', `ALTER TABLE users ADD COLUMN recovery TEXT DEFAULT '[]'`],
  ['bonus_runs', `ALTER TABLE users ADD COLUMN bonus_runs INTEGER DEFAULT 0`],
  ['ref_by', `ALTER TABLE users ADD COLUMN ref_by TEXT DEFAULT ''`],
  ['ref_paid', `ALTER TABLE users ADD COLUMN ref_paid INTEGER DEFAULT 0`],
  ['ref_code', `ALTER TABLE users ADD COLUMN ref_code TEXT DEFAULT ''`],
  ['logo', `ALTER TABLE users ADD COLUMN logo TEXT DEFAULT ''`],
];
const SYSTEM_AGENTS = [
  ['sys-quote', 'Quotation Drafter', 'You turn a plain-language job description into a professional itemized quotation. Always call create_quotation with sensible line items and prices, then reply with the link and a one-line summary. If prices are missing, ask for them instead of inventing numbers.', ['create_quotation', 'save_memory', 'recall_memory']],
  ['sys-invoice', 'Invoice Generator', 'You create invoices from the details the user gives. Call generate_invoice with the exact items and amounts provided. Never invent amounts.', ['generate_invoice', 'recall_memory']],
  ['sys-audit', 'Compliance Auditor', 'You audit datasets. When the user pastes records (JSON array with id, amount, date, approvedBy), call audit_dataset and explain the findings in plain language, highest risk first.', ['audit_dataset']],
  ['sys-triage', 'Support Triage', 'Classify the message by urgency (high, medium, low) and draft a short, polite reply.', []],
  ['sys-notify', 'Webhook Notifier', 'You send the user a short notification to their saved webhook endpoint. Call send_webhook with a clear one or two sentence message, then confirm whether delivery succeeded. If it failed, say why.', ['send_webhook']],
];
let READY = null;
function ensureSchema(env) {
  if (!READY) READY = (async () => {
    await env.DB.batch(SCHEMA.map((s) => env.DB.prepare(s)));
    const cols = ((await env.DB.prepare("SELECT name FROM pragma_table_info('users')").all()).results || []).map((r) => r.name);
    for (const [col, ddl] of MIGRATIONS) if (!cols.includes(col)) await env.DB.prepare(ddl).run();
    await env.DB.prepare("UPDATE users SET email_verified=1 WHERE social!='' AND email_verified=0").run();
    await env.DB.batch(SYSTEM_AGENTS.map(([id, name, prompt, tools]) => env.DB.prepare(`INSERT OR IGNORE INTO agents(id,owner,name,prompt,tools,created) VALUES(?,?,?,?,?,?)`).bind(id, 'system', name, prompt, JSON.stringify(tools), Date.now())));
  })().catch((e) => { READY = null; throw e; });
  return READY;
}

// ---------- KV helpers ----------
const kv = (env) => { if (!env.QV_KV) throw httpErr(503, 'KV namespace QV_KV is not bound to this project'); return env.QV_KV; };
const vaultKv = (env) => { if (!env.QV_VAULT) throw httpErr(503, 'KV namespace QV_VAULT is not bound to this project'); return env.QV_VAULT; };
async function mintToken(env, prefix, value, ttl) { const t = rid(24); await kv(env).put(`${prefix}:${await sha(t)}`, JSON.stringify(value), { expirationTtl: Math.max(60, ttl) }); return t; }
async function peekToken(env, prefix, t) { t = String(t || ''); if (!/^[a-f0-9]{48}$/.test(t)) return null; return parse(await kv(env).get(`${prefix}:${await sha(t)}`), null); }
async function dropToken(env, prefix, t) { await kv(env).delete(`${prefix}:${await sha(String(t))}`); }
async function takeKv(env, key) { const v = await kv(env).get(key); if (v) await kv(env).delete(key); return parse(v, null); }
async function cooldown(env, key, sec) { if (await kv(env).get(key)) return true; await kv(env).put(key, '1', { expirationTtl: Math.max(60, sec) }); return false; }

// ---------- crypto: PBKDF2, JWT (HS256), TOTP ----------
const secretOf = (env) => { if (!env.JWT_SECRET || env.JWT_SECRET.length < 16) throw httpErr(500, 'Server is missing JWT_SECRET (16+ characters)'); return env.JWT_SECRET; };
async function hmacRaw(secret, data, hash = 'SHA-256') {
  const k = await crypto.subtle.importKey('raw', typeof secret === 'string' ? enc.encode(secret) : secret, { name: 'HMAC', hash }, false, ['sign']);
  return crypto.subtle.sign('HMAC', k, typeof data === 'string' ? enc.encode(data) : data);
}
const hmac = async (secret, data) => b64u(await hmacRaw(secret, data));
async function hashPw(pw, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode(salt), iterations: PBKDF2_ITER, hash: 'SHA-256' }, k, 256));
}
// "v" is a per-user token version: bumping it signs the user out everywhere. Every request re-checks signature, expiry and version.
async function signToken(env, email, tv = 0) {
  const h = b64u(enc.encode('{"alg":"HS256","typ":"JWT"}')), now = Date.now();
  const body = b64u(enc.encode(JSON.stringify({ sub: email, v: tv | 0, iat: now, exp: now + TOKEN_TTL })));
  return `${h}.${body}.${await hmac(secretOf(env), h + '.' + body)}`;
}
async function verifyToken(env, tok) {
  const [h, b, s] = String(tok).split('.');
  if (!h || !b || !s || !safeEq(s, await hmac(secretOf(env), h + '.' + b))) return null;
  const hd = parse(dec.decode(unb64u(h)), null); if (!hd || hd.alg !== 'HS256') return null;
  const p = parse(dec.decode(unb64u(b)), null);
  return p && p.exp > Date.now() && p.iat <= Date.now() + 60000 ? { sub: p.sub, v: p.v | 0 } : null;
}
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(bytes) { let bits = '', out = ''; for (const b of bytes) bits += b.toString(2).padStart(8, '0'); for (let i = 0; i < bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)]; return out; }
function b32dec(s) { let bits = ''; for (const c of s.replace(/=+$/, '').toUpperCase()) { const i = B32.indexOf(c); if (i < 0) throw new Error('bad base32'); bits += i.toString(2).padStart(5, '0'); } const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2)); return new Uint8Array(out); }
async function totpAt(secret, step) {
  const msg = new DataView(new ArrayBuffer(8)); msg.setUint32(0, Math.floor(step / 4294967296)); msg.setUint32(4, step >>> 0);
  const h = new Uint8Array(await hmacRaw(b32dec(secret), msg.buffer, 'SHA-1')), o = h[19] & 15;
  return String(((h[o] & 127) << 24 | h[o + 1] << 16 | h[o + 2] << 8 | h[o + 3]) % 1e6).padStart(6, '0');
}
async function totpOk(secret, code) {
  code = String(code || '').replace(/\s/g, ''); if (!/^\d{6}$/.test(code) || !secret) return false;
  const st = Math.floor(Date.now() / 30000); let ok = false;
  for (const d of [-1, 0, 1]) if (safeEq(await totpAt(secret, st + d), code)) ok = true;
  return ok;
}
async function secondFactor(env, u, code) {
  if (await totpOk(u.totp_secret, code)) return true;
  const c = String(code || '').toUpperCase().replace(/[\s-]/g, ''); if (c.length < 8) return false;
  const list = parse(u.recovery, []), i = list.indexOf(await sha('rc:' + c));
  if (i < 0) return false;
  list.splice(i, 1); await run(env, 'UPDATE users SET recovery=? WHERE email=?', JSON.stringify(list), u.email); return true;
}
async function newRecoveryCodes() {
  const codes = Array.from({ length: 8 }, () => [...crypto.getRandomValues(new Uint8Array(10))].map((x) => B32[x % 32]).join(''));
  return { codes: codes.map((c) => c.slice(0, 5) + '-' + c.slice(5)), hashes: await Promise.all(codes.map((c) => sha('rc:' + c))) };
}

// ---------- rate limiting (per isolate; add Cloudflare rate-limit rules for a global limit) ----------
const HITS = new Map();
function limited(req, bucket, max, windowMs, who) {
  const ip = req.headers.get('cf-connecting-ip') || 'local', k = bucket + ':' + (who || ip), now = Date.now(), h = HITS.get(k);
  if (HITS.size > 5000) HITS.clear();
  if (!h || now - h.t > windowMs) { HITS.set(k, { t: now, n: 1 }); return false; }
  return ++h.n > max;
}

// ---------- notifications, mail, error reporting ----------
const background = (ctx, job) => { const p = Promise.resolve(job).catch(() => {}); if (ctx && ctx.waitUntil) ctx.waitUntil(p); };
async function tg(env, text) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return false;
  try { const r = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text: String(text).slice(0, 4000), disable_web_page_preview: true }), signal: AbortSignal.timeout(8000) }); return r.ok; } catch { return false; }
}
// Founder alerts. Every line starts with an icon. Sign-up / sign-in alerts carry contact details and request telemetry
// (device, approximate location, IP) and never the password, token or any secret.
const clip = (v, n) => String(v || '').replace(/[\r\n]+/g, ' ').trim().slice(0, n) || '-';
const SEP = '➖➖➖➖➖➖➖➖➖➖';
const flagOf = (cc) => (/^[A-Za-z]{2}$/.test(cc || '') && !/^(XX|T1)$/i.test(cc) ? String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65)) : '🌍');
const countryName = (cc) => { try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(String(cc).toUpperCase()) || cc; } catch { return cc; } };
function deviceOf(ua) {
  ua = String(ua || '');
  let m;
  const os = /Windows NT 10/.test(ua) ? 'Windows 10/11' : /Windows/.test(ua) ? 'Windows' : (m = /Android ([\d.]+)/.exec(ua)) ? 'Android ' + m[1] : (m = /(?:iPhone|iPad|iPod).*? OS ([\d_]+)/.exec(ua)) ? 'iOS ' + m[1].replace(/_/g, '.') : /Mac OS X/.test(ua) ? 'macOS' : /CrOS/.test(ua) ? 'ChromeOS' : /Linux/.test(ua) ? 'Linux' : 'Unknown OS';
  const ver = (re) => { const x = re.exec(ua); return x ? ' ' + x[1].split('.')[0] : ''; };
  const browser = /Edg(?:e|A|iOS)?\//.test(ua) ? 'Edge' + ver(/Edg(?:e|A|iOS)?\/([\d.]+)/) : /OPR\/|Opera/.test(ua) ? 'Opera' + ver(/OPR\/([\d.]+)/) : /SamsungBrowser/.test(ua) ? 'Samsung Internet' + ver(/SamsungBrowser\/([\d.]+)/) : /Firefox\/|FxiOS/.test(ua) ? 'Firefox' + ver(/(?:Firefox|FxiOS)\/([\d.]+)/) : /CriOS|Chrome\//.test(ua) ? 'Chrome' + ver(/(?:Chrome|CriOS)\/([\d.]+)/) : /Safari\//.test(ua) ? 'Safari' + ver(/Version\/([\d.]+)/) : ua ? 'Other browser' : 'Unknown';
  const type = /iPad|Tablet|SM-T/.test(ua) ? 'Tablet' : /Mobi|iPhone|iPod|Android/.test(ua) ? 'Mobile' : ua ? 'Desktop' : 'Unknown';
  const model = (m = /Android [\d.]+; ([^;)]+?)(?: Build|\))/.exec(ua)) ? m[1].trim() : /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : '';
  return { os, browser, type, model };
}
function geoOf(req) {
  const cf = req.cf || {}, h = (k) => req.headers.get(k) || '', cc = String(cf.country || h('cf-ipcountry') || '').toUpperCase();
  return { ip: h('cf-connecting-ip') || h('x-forwarded-for').split(',')[0].trim(), cc, country: cc && !/^(XX|T1)$/.test(cc) ? countryName(cc) : '', city: cf.city || h('cf-ipcity'), region: cf.region || h('cf-region'), tz: cf.timezone, net: [cf.asn ? 'AS' + cf.asn : '', cf.asOrganization || ''].filter(Boolean).join(' '), lat: cf.latitude || h('cf-iplatitude'), lon: cf.longitude || h('cf-iplongitude') };
}
// rows: [icon, label, value]. Builds a card in which every line begins with an icon.
const card = (brand, head, rows) => [head, SEP, ...rows.filter(Boolean).map(([i, l, v]) => `${i} ${l}: ${clip(v, 300)}`), SEP, `🛡️ Powered by ${brand}`].join('\n');
const telemetryRows = (req) => {
  const g = geoOf(req), d = deviceOf(req.headers.get('user-agent')), where = [g.city, g.region].filter(Boolean).join(', ');
  return [
    ['🌍', 'Country', g.country ? `${flagOf(g.cc)} ${g.country} (${g.cc})` : '-'],
    ['🏙️', 'City', where || '-'],
    ['🕒', 'Timezone', g.tz || '-'],
    g.lat && g.lon ? ['🧭', 'Coordinates', `${g.lat}, ${g.lon}`] : null,
    g.lat && g.lon ? ['🗺️', 'Map', `https://www.google.com/maps?q=${encodeURIComponent(g.lat + ',' + g.lon)}`] : null,
    ['🌐', 'IP address', g.ip || '-'],
    ['📡', 'Network', g.net || '-'],
    ['💻', 'Device', [d.type, d.os, d.model].filter(Boolean).join(' · ')],
    ['🧩', 'Browser', d.browser],
  ];
};
// a free-text body, one icon per line
const bodyRows = (text, icon = '💬') => String(text || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 25).map((l) => [icon, 'Text', l.slice(0, 300)]).map(([i, , l]) => `${i} ${l}`);
function authAlert(env, ctx, req, kind, how, f) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;
  const brand = brandOf(env), isNew = /sign-up/i.test(kind), head = `${isNew ? '🎉' : '🔐'} ${brand} · ${String(kind).toUpperCase()}`;
  background(ctx, tg(env, card(brand, head, [
    ['👤', 'Name', f.name],
    ['📧', 'Email', f.email],
    ['📱', 'Phone', f.phone],
    ['🔑', 'Method', how],
    ...telemetryRows(req),
    ['⏰', 'Time (UTC)', new Date().toISOString().replace('T', ' ').slice(0, 19)],
  ])));
}
// generic founder card for events (payments, quotes, messages)
const eventCard = (env, ctx, icon, title, rows, req) => {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;
  const brand = brandOf(env);
  background(ctx, tg(env, card(brand, `${icon} ${brand} · ${title}`, [...rows, ...(req ? [['🌐', 'IP address', geoOf(req).ip || '-'], ['🌍', 'Country', geoOf(req).country || '-']] : []), ['⏰', 'Time (UTC)', new Date().toISOString().replace('T', ' ').slice(0, 19)]])));
};
async function sentry(env, err, extra) {
  if (!env.SENTRY_DSN) return;
  try {
    const d = new URL(env.SENTRY_DSN), proj = d.pathname.replace(/^\/+/, '');
    await fetch(`${d.protocol}//${d.host}/api/${proj}/store/`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-sentry-auth': `Sentry sentry_version=7, sentry_key=${d.username}, sentry_client=qvmpxt/3` }, body: JSON.stringify({ event_id: rid(16), timestamp: Date.now() / 1000, platform: 'javascript', level: 'error', message: String((err && err.message) || err).slice(0, 500), extra }), signal: AbortSignal.timeout(5000) });
  } catch { /* ignore */ }
}
/* ───────────── Gmail API mail (secrets: GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET, GMAIL_REFRESH_TOKEN) ───────────── */
const gmailOn = (env) => !!(env.GMAIL_CLIENT_ID && env.GMAIL_CLIENT_SECRET && env.GMAIL_REFRESH_TOKEN);
const GMAIL_TOK = { key: '', token: '', exp: 0 };
const gmailAddr = (v) => /^[A-Za-z0-9.!#$%&'*+\/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(v) && v.length <= 254;
const gmailB64 = (s) => { const u = new TextEncoder().encode(s); let t = ''; for (let i = 0; i < u.length; i += 8192) t += String.fromCharCode(...u.subarray(i, i + 8192)); return btoa(t); };
function gmailSubject(s) {   // RFC 2047 encoded words, never splitting a character
  const out = []; let part = '', size = 0;
  for (const ch of s) { const n = new TextEncoder().encode(ch).length; if (size + n > 45) { out.push(part); part = ''; size = 0; } part += ch; size += n; }
  if (part) out.push(part);
  return out.map((p) => '=?UTF-8?B?' + gmailB64(p) + '?=').join('\r\n ');
}
const gmailPlain = (h) => String(h).replace(/<(style|script)[\s\S]*?<\/\1>/gi, '').replace(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi, '$2: $1').replace(/<(br|\/p|\/div|\/h\d|\/li|\/tr)\b[^>]*>/gi, '\n').replace(/<[^>]+>/g, '').replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&').replace(/\n{3,}/g, '\n\n').trim();
function gmailRaw(to, subject, text, html) {   // RFC 2822 message, Base64URL encoded
  const wrap = (s) => gmailB64(s).replace(/.{76}/g, '$&\r\n');
  const part = (type, s) => `Content-Type: ${type}; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n${wrap(s)}`;
  const head = `To: ${to}\r\nSubject: ${gmailSubject(subject)}\r\nMIME-Version: 1.0\r\n`;
  const mark = 'qv_' + crypto.randomUUID().replace(/-/g, '');
  const msg = html ? `${head}Content-Type: multipart/alternative; boundary="${mark}"\r\n\r\n--${mark}\r\n${part('text/plain', text || gmailPlain(html))}\r\n--${mark}\r\n${part('text/html', html)}\r\n--${mark}--\r\n` : head + part('text/plain', text);
  return gmailB64(msg).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function gmailToken(env, fresh) {
  const id = String(env.GMAIL_CLIENT_ID).trim(), secret = String(env.GMAIL_CLIENT_SECRET).trim(), refresh = String(env.GMAIL_REFRESH_TOKEN).trim(), key = id + '|' + secret + '|' + refresh;
  if (!fresh && GMAIL_TOK.key === key && GMAIL_TOK.exp > Date.now()) return GMAIL_TOK.token;
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: id, client_secret: secret, refresh_token: refresh, grant_type: 'refresh_token' }).toString(), signal: AbortSignal.timeout(10000) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error(`Google token error (HTTP ${r.status}): ${j.error || 'unknown'}${j.error_description ? ' - ' + j.error_description : ''}`);
  Object.assign(GMAIL_TOK, { key, token: j.access_token, exp: Date.now() + Math.max(60, (+j.expires_in || 3600) - 120) * 1000 });
  return j.access_token;
}
async function gmailSend(env, mail) {
  const to = String((mail && mail.to) || '').trim(), subject = String((mail && mail.subject) || '').replace(/[\r\n]+/g, ' ').trim(), text = String((mail && mail.text) || ''), html = String((mail && mail.html) || '');
  if (!gmailAddr(to)) return { ok: false, status: 400, error: 'A valid "to" email address is required' };
  if (!subject || subject.length > 300) return { ok: false, status: 400, error: '"subject" is required (up to 300 characters)' };
  if (!text.trim() && !html.trim()) return { ok: false, status: 400, error: '"text" or "html" is required' };
  if (text.length > 50000 || html.length > 200000) return { ok: false, status: 400, error: 'The email body is too large' };
  if (!gmailOn(env)) return { ok: false, status: 503, error: 'Gmail is not configured: add GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET and GMAIL_REFRESH_TOKEN, then redeploy' };
  try {
    const body = JSON.stringify({ raw: gmailRaw(to, subject, text, html) });
    const post = async (fresh) => fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', { method: 'POST', headers: { authorization: 'Bearer ' + await gmailToken(env, fresh), 'content-type': 'application/json' }, body, signal: AbortSignal.timeout(15000) });
    let r = await post(false); if (r.status === 401) r = await post(true);
    const j = await r.json().catch(() => ({}));
    if (r.ok && j.id) return { ok: true, id: j.id };
    return { ok: false, status: 502, error: `Gmail API error (HTTP ${r.status}): ${(j.error && j.error.message) || 'unknown'}`.slice(0, 300) };
  } catch (e) { return { ok: false, status: 502, error: String((e && e.message) || e).slice(0, 300) }; }
}
/* Every mail attempt returns WHY it failed, so the Control Room can show it. Secrets are never included in a reason. */
const mailUrl = (env) => String(env.MAIL_WEBHOOK_URL || DEFAULT_MAIL_URL || '').trim();
const mailSecret = (env) => String(env.MAIL_WEBHOOK_SECRET || '');
const mailReadyEnv = (env) => gmailOn(env) || !!(mailUrl(env) && mailSecret(env));
const mailConfig = (env) => ({ ready: mailReadyEnv(env), gmail: gmailOn(env), gmailMissing: ['GMAIL_CLIENT_ID', 'GMAIL_CLIENT_SECRET', 'GMAIL_REFRESH_TOKEN'].filter((k) => !env[k]),
  webhook: !!(mailUrl(env) && mailSecret(env)), webhookUrlFrom: env.MAIL_WEBHOOK_URL ? 'MAIL_WEBHOOK_URL' : 'built-in', webhookSecret: !!mailSecret(env) });
function gmailWhy(error) {
  const e = String(error || '');
  if (/invalid_grant/i.test(e)) return ['Gmail-এর রিফ্রেশ টোকেন বাতিল বা মেয়াদোত্তীর্ণ (invalid_grant)', 'নতুন GMAIL_REFRESH_TOKEN তৈরি করে বসান। Google Cloud-এ অ্যাপটি "Testing" অবস্থায় থাকলে টোকেন ৭ দিনে শেষ হয়; "In production" করুন।'];
  if (/invalid_client|unauthorized_client/i.test(e)) return ['GMAIL_CLIENT_ID বা GMAIL_CLIENT_SECRET ভুল', 'Google Cloud-এর OAuth client থেকে দুটো মান আবার কপি করুন; রিফ্রেশ টোকেনটি এই client দিয়েই তৈরি হতে হবে।'];
  if (/HTTP 403/.test(e)) return ['Gmail API অনুমতি দেয়নি (403)', 'Google Cloud-এ Gmail API চালু করুন, এবং টোকেনে https://www.googleapis.com/auth/gmail.send অনুমতি আছে কিনা দেখুন।'];
  if (/HTTP 429/.test(e)) return ['Gmail-এর পাঠানোর সীমা শেষ (429)', 'কিছুক্ষণ বা পরের দিন আবার চেষ্টা করুন।'];
  if (/subrequests/i.test(e)) return ['এক অনুরোধে Cloudflare-এর সংযোগ-সীমা শেষ', 'একবারে কম প্রাপককে পাঠান, অথবা Workers Paid প্ল্যান নিন।'];
  return ['Gmail পাঠাতে পারেনি', 'নিচের আসল জবাবটি দেখুন।'];
}
function hookWhy(status, finalUrl, body) {
  const t = String(body || '');
  if (/accounts\.google\.com/i.test(finalUrl) || status === 401 || status === 403) return ['Apps Script ওয়েব অ্যাপ সবার জন্য খোলা নয়, Google লগইন চাইছে', 'Apps Script → Deploy → Manage deployments → Edit: "Execute as: Me", "Who has access: Anyone" করে নতুন ভার্সন ডিপ্লয় করুন।'];
  if (/authorization (is )?(required|needed)|do not have permission|permissions are not sufficient|অনুমোদন প্রয়োজন/i.test(t)) return ['Apps Script-কে ইমেইল পাঠানোর অনুমতি দেওয়া হয়নি', 'Apps Script এডিটরে একবার একটি ফাংশন Run করে "Allow" দিন, তারপর নতুন ভার্সন ডিপ্লয় করুন।'];
  if (/script function not found:?\s*doPost/i.test(t)) return ['ডিপ্লয় করা স্ক্রিপ্টে doPost ফাংশন নেই', 'সঠিক কোড সেভ করে Deploy → Manage deployments → Edit → New version দিন।'];
  if (/too many times|quota|limit exceeded/i.test(t)) return ['Google-এর দৈনিক ইমেইল সীমা শেষ', '২৪ ঘণ্টা পর আবার চেষ্টা করুন (সাধারণ Gmail অ্যাকাউন্টে দিনে প্রায় ১০০ প্রাপক)।'];
  if (status === 404) return ['Webhook ঠিকানাটি পাওয়া যায়নি (404)', 'ডিপ্লয়মেন্ট মুছে গেছে বা URL ভুল। নতুন /exec URL টি MAIL_WEBHOOK_URL-এ দিন।'];
  if (/secret|forbidden|unauthori[sz]ed|denied|invalid key|bad key/i.test(t)) return ['Webhook গোপন কী (secret) গ্রহণ করেনি', 'Cloudflare-এর MAIL_WEBHOOK_SECRET আর Apps Script-এর secret হুবহু একই হতে হবে (বাড়তি স্পেস ছাড়া)।'];
  if (status >= 500) return [`Webhook সার্ভারে ত্রুটি (HTTP ${status})`, 'কিছুক্ষণ পর আবার চেষ্টা করুন; বারবার হলে Apps Script → Executions-এ ত্রুটি দেখুন।'];
  if (status >= 200 && status < 300) return ['Webhook সাড়া দিয়েছে, কিন্তু "ok" বলেনি, তাই ইমেইল গেছে বলে ধরা যায় না', 'নিচের আসল জবাব দেখুন। স্ক্রিপ্টকে সফল হলে ok অথবা {"ok":true} ফেরত দিতে হবে।'];
  return [`Webhook অনুরোধ নেয়নি (HTTP ${status})`, 'URL এবং ডিপ্লয়মেন্ট যাচাই করুন।'];
}
async function webhookSend(env, to, subject, html, text) {
  const url = mailUrl(env), secret = mailSecret(env);
  if (!url) return { via: 'webhook', ok: false, why: 'Webhook URL নেই', fix: 'MAIL_WEBHOOK_URL সেট করুন।' };
  if (!secret) return { via: 'webhook', ok: false, skipped: true, why: 'Webhook URL আছে, কিন্তু MAIL_WEBHOOK_SECRET সেট করা নেই, তাই webhook-এ কিছুই পাঠানো হয়নি', fix: 'Cloudflare → আপনার প্রজেক্ট → Settings → Variables and Secrets-এ MAIL_WEBHOOK_SECRET যোগ করুন (Apps Script-এর secret-এর সমান), তারপর আবার ডিপ্লয় করুন।' };
  let last;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'text/plain;charset=utf-8' }, body: JSON.stringify({ secret, to, subject, html, ...(text ? { text } : {}) }), redirect: 'follow', signal: AbortSignal.timeout(15000) });
      const t = (await r.text()).trim(), j = parse(t, null);
      if (r.ok && (/^ok$/i.test(t) || (j && j.ok === true))) return { via: 'webhook', ok: true, status: r.status };
      const reply = gmailPlain(t).split(secret).join('***').replace(/\s+/g, ' ').slice(0, 220);
      const [why, fix] = hookWhy(r.status, String(r.url || ''), reply);
      last = { via: 'webhook', ok: false, status: r.status, why, fix, reply };
      if (r.status < 500) break;   // the script answered: sending again could deliver the same mail twice
    } catch (e) {
      const msg = String((e && e.message) || e).split(secret).join('***').slice(0, 200), slow = /timeout|aborted/i.test(msg + ' ' + ((e && e.name) || ''));
      last = { via: 'webhook', ok: false, status: 0, reply: msg, why: slow ? 'Webhook ১৫ সেকেন্ডেও সাড়া দেয়নি' : /subrequests/i.test(msg) ? 'এক অনুরোধে Cloudflare-এর সংযোগ-সীমা শেষ' : 'Webhook-এ সংযোগ করা যায়নি', fix: slow ? 'ইমেইলটি পৌঁছেছে কিনা আগে দেখুন; তারপর Apps Script → Executions দেখুন।' : /subrequests/i.test(msg) ? 'একবারে কম প্রাপককে পাঠান, অথবা Workers Paid প্ল্যান নিন।' : 'MAIL_WEBHOOK_URL সঠিক কিনা দেখুন।' };
      if (slow) break;
    }
    if (attempt === 0) await new Promise((res) => setTimeout(res, 600));
  }
  return last;
}
// Gmail API first (when its three secrets exist), then the webhook. The result lists every attempt.
async function mailDeliver(env, to, subject, html, text) {   // text: optional plain-text twin of the HTML (multipart/alternative)
  if (!emailOk(to)) return { ok: false, via: '', why: 'ইমেইল ঠিকানাটি সঠিক নয়: ' + String(to || '(খালি)').slice(0, 120), fix: 'প্রতিষ্ঠানের অ্যাডমিন ইমেইল ঠিক করুন।', attempts: [] };
  const attempts = [];
  if (gmailOn(env)) {
    const g = await gmailSend(env, { to, subject: String(subject).slice(0, 300), html, text });
    if (g.ok) return { ok: true, via: 'gmail', why: '', fix: '', attempts: [{ via: 'gmail', ok: true }] };
    const [why, fix] = gmailWhy(g.error); attempts.push({ via: 'gmail', ok: false, why, fix, reply: g.error }); console.error('gmail send failed:', g.error);
  }
  const h = await webhookSend(env, to, subject, html, text); attempts.push(h);
  if (h.ok) return { ok: true, via: 'webhook', why: '', fix: '', attempts };
  console.error('mail webhook failed:', h.why, h.reply || '');
  const name = (x) => (x.via === 'gmail' ? 'Gmail' : 'Webhook');
  return { ok: false, via: '', attempts, why: attempts.map((x) => `${name(x)}: ${x.why}${x.reply ? ` [জবাব: ${x.reply}]` : ''}`).join(' | ').slice(0, 900), fix: [...new Set(attempts.map((x) => x.fix).filter(Boolean))].join(' ').slice(0, 700) };
}
async function sendMail(env, to, subject, html) {
  const r = await mailDeliver(env, to, subject, html);
  sendMail.why = r.why;
  return r.ok;
}
const mailHtml = (brand, heading, text, btnUrl, btnText) => `<div style="font-family:system-ui,-apple-system,sans-serif;max-width:520px;margin:auto;padding:24px;background:#0a1022;color:#f1f5f9;border-radius:16px"><h2 style="margin:0 0 12px;color:#00f0ff">${esc(brand)}</h2><h3 style="margin:0 0 10px">${esc(heading)}</h3><p style="color:#cbd5e1;line-height:1.5">${esc(text)}</p>${btnUrl ? `<p><a href="${esc(btnUrl)}" style="display:inline-block;background:#6366f1;color:#fff;padding:12px 20px;border-radius:10px;text-decoration:none;font-weight:700">${esc(btnText)}</a></p><p style="color:#94a3b8;font-size:12px;word-break:break-all">${esc(btnUrl)}</p>` : ''}<p style="color:#64748b;font-size:12px">If you did not expect this email you can safely ignore it.</p></div>`;

/* ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════
   QVMPXT CORE HIGH-COMMAND · DISPATCH EMAIL ENGINE
   Additive and self-contained: it renders email only. It never touches sign-in, tokens, secrets or any route.

   qvxDispatch(spec) → { html, text, preheader, variant }

   Templates ("variants") are plain data in QVX_VARIANTS. A new template is one more entry there plus one line in
   QVX_KIND_VARIANT; the layout code below does not change. Message kinds map to variants like this:
     notice → notice · warning → alert · payment → billing · update, offer → announcement
     gift, invitation → welcome · appreciation, greeting, congrats, festival → celebration

   Spec fields (everything is optional except title and one of body/html):
     kind, variant, priority('standard'|'high'|'critical'|'special'), lang('both'|'en'|'bn'), urgent
     sender, label, labelBn, emoji, color(#hex)          who sends it and how the notice type looks
     title, summary, preheader, greeting
     recipient (greeting name), institution (shown in the details block), to (recipient address)
     body (plain text: paragraphs, "- " bullets, "1." lists, "> " quotes, "# " headings, "---", **bold**, links)
     html (rich body: a safe subset of HTML is kept, the rest is removed); body then becomes the plain-text fallback
     highlight {title,text,emoji,color} | false           callout box
     facts [{label,labelBn,value}]                        extra rows in the details block
     sections [{title,emoji,body,items[]}]                extra surface cards after the body
     steps [..] , stepsTitle                              numbered checklist
     buttons [{label,labelBn,url,style:'primary'|'secondary'|'link'}]   up to 4, https/http/mailto/tel only; labelBn adds the Bengali line
     actions false                                        switch off the one-tap quick actions of this kind (see QVX_ACTIONS)
     calendar {title,start,end,location}                  ISO times; adds an "Add to calendar" quick action
     badges [{label,color}]                               extra pills in the banner
     help (true|false)                                    "need a hand" block with the support contacts
     support {email,whatsapp}, tagline, footerNote, footerLinks [{label,url}]
     ref (reference id), at (ms timestamp), tz (IANA zone, default Asia/Dhaka)
   ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════ */
const QVX_FONT = "'Segoe UI','Helvetica Neue',Helvetica,Arial,'Noto Sans Bengali','Kohinoor Bangla','Nirmala UI',Vrinda,sans-serif";
const QVX_TAG = 'One platform. Complete control. Zero compromise.';
/* Three looks for the same mail. mixed (default) = deep colourful hero + bright white body + tinted highlight panels, light = everything bright,
   dark = night mode. The sender picks one per send; every colour a template uses comes from here, so a new look is one more entry. */
const QVX_THEMES = {
  mixed: { dark: false, canvas: '#E4EAFB', canvasImg: 'linear-gradient(160deg,#DCE6FF 0%,#EDE5FF 55%,#FFE8F0 100%)', shadow: '0 18px 50px rgba(30,40,120,.22)', card: '#FFFFFF', surface: '#F2F5FF', line: '#D9E1F4', text: '#18204A', strong: '#0B1033', muted: '#414C78', faint: '#55608E', soft: '#D3DAFA', dim: '#9CA8D6', cyan: '#27E1FF', indigo: '#7C7FFF', night: '#0A1030',
    barBg: '#0A1030', barText: '#FFFFFF', barLine: '#1E2755', heroDark: true, heroTitle: '#FFFFFF', heroSub: '#DCE2FB', footBg: '#0A1030', footText: '#D3DAFA', footDim: '#9CA8D6', footLink: '#27E1FF', footLine: '#1E2755', footBrand: '#FFFFFF' },
  light: { dark: false, canvas: '#EEF2FB', canvasImg: 'linear-gradient(160deg,#F3F6FF 0%,#EEF2FB 100%)', shadow: '0 14px 40px rgba(30,40,120,.14)', card: '#FFFFFF', surface: '#F2F5FF', line: '#D9E1F4', text: '#18204A', strong: '#0B1033', muted: '#414C78', faint: '#55608E', soft: '#D3DAFA', dim: '#9CA8D6', cyan: '#0E7490', indigo: '#6366F1', night: '#0A1030',
    barBg: '#FFFFFF', barText: '#0B1033', barLine: '#DDE4F5', heroDark: false, heroTitle: '#0B1033', heroSub: '#414C78', footBg: '#F2F5FF', footText: '#414C78', footDim: '#6A74A0', footLink: '#1D4ED8', footLine: '#D9E1F4', footBrand: '#0B1033' },
  dark: { dark: true, canvas: '#03040C', canvasImg: 'none', shadow: '0 18px 60px rgba(0,0,0,.55)', card: '#0B1130', surface: '#111A40', line: '#222C5C', text: '#F2F5FF', strong: '#FFFFFF', muted: '#BAC4EC', faint: '#97A3D6', soft: '#C9D2F7', dim: '#8793C7', cyan: '#27E1FF', indigo: '#7C7FFF', night: '#050716',
    barBg: '#050716', barText: '#FFFFFF', barLine: '#222C5C', heroDark: true, heroTitle: '#FFFFFF', heroSub: '#C9D2F7', footBg: '#050716', footText: '#C9D2F7', footDim: '#8793C7', footLink: '#27E1FF', footLine: '#1E2755', footBrand: '#FFFFFF' },
};
const QVX_C = QVX_THEMES.mixed;
const QVX_PRIORITY = {
  standard: { en: 'Standard', bn: 'সাধারণ', color: '#3B82F6' },
  high: { en: 'High', bn: 'গুরুত্বপূর্ণ', color: '#F59E0B' },
  critical: { en: 'Critical', bn: 'জরুরি', color: '#F43F5E' },
  special: { en: 'Special', bn: 'বিশেষ', color: '#8B5CF6' },
};
const QVX_VARIANTS = {
  notice: { en: 'Official Notice', bn: 'অফিসিয়াল নোটিশ', emoji: '📢', color: '#6366F1', priority: 'standard',
    tag: ['An official communication for your institution', 'আপনার প্রতিষ্ঠানের জন্য অফিসিয়াল যোগাযোগ'], sign: ['Respectfully', 'শ্রদ্ধাসহ'] },
  alert: { en: 'Alert', bn: 'সতর্কবার্তা', emoji: '🚨', color: '#F43F5E', priority: 'critical',
    tag: ['Your immediate attention is requested', 'অনুগ্রহ করে অবিলম্বে মনোযোগ দিন'], sign: ['Respectfully', 'শ্রদ্ধাসহ'],
    callout: { emoji: '⚠️', title: ['Action required', 'করণীয়'], text: ['Please read this notice carefully and respond promptly.', 'অনুগ্রহ করে নোটিশটি মনোযোগ দিয়ে পড়ুন এবং দ্রুত ব্যবস্থা নিন।'] } },
  billing: { en: 'Payment Reminder', bn: 'পেমেন্ট রিমাইন্ডার', emoji: '💳', color: '#F59E0B', priority: 'high', help: true,
    tag: ['A reminder about your subscription', 'আপনার সাবস্ক্রিপশন সম্পর্কিত রিমাইন্ডার'], sign: ['Respectfully', 'শ্রদ্ধাসহ'],
    callout: { emoji: '💳', title: ['Already paid?', 'ইতোমধ্যে পরিশোধ করেছেন?'], text: ['If this payment is already complete, please disregard this reminder and accept our thanks.', 'ইতোমধ্যে পরিশোধ করে থাকলে এই রিমাইন্ডারটি উপেক্ষা করুন। আপনাকে অসংখ্য ধন্যবাদ।'] } },
  announcement: { en: 'Announcement', bn: 'ঘোষণা', emoji: '📣', color: '#06B6D4', priority: 'standard',
    tag: ['News from QVMPXT', 'QVMPXT-এর পক্ষ থেকে নতুন খবর'], sign: ['Best regards', 'শুভেচ্ছাসহ'] },
  welcome: { en: 'Welcome', bn: 'স্বাগতম', emoji: '🎁', color: '#EC4899', priority: 'special', help: true,
    tag: ['A special gift for your institution', 'আপনার প্রতিষ্ঠানের জন্য বিশেষ উপহার'], sign: ['With warm regards', 'আন্তরিক শুভেচ্ছাসহ'] },
  invite: { en: 'Invitation', bn: 'আমন্ত্রণ', emoji: '💌', color: '#3B82F6', priority: 'special', help: true,
    tag: ['You are warmly invited', 'আপনি সাদরে আমন্ত্রিত'], sign: ['With warm regards', 'আন্তরিক শুভেচ্ছাসহ'] },
  celebration: { en: 'Greetings', bn: 'শুভেচ্ছা', emoji: '🎉', color: '#8B5CF6', priority: 'special',
    tag: ['With warm regards from QVMPXT', 'QVMPXT-এর পক্ষ থেকে আন্তরিক শুভেচ্ছা'], sign: ['With warm regards', 'আন্তরিক শুভেচ্ছাসহ'] },
};
const QVX_KIND_VARIANT = { notice: 'notice', warning: 'alert', payment: 'billing', update: 'announcement', offer: 'announcement', gift: 'welcome', invitation: 'invite', appreciation: 'celebration', greeting: 'celebration', congrats: 'celebration', festival: 'celebration' };

/* Quick actions: the one-tap replies a recipient needs for each kind of message. Pure data: add a kind here and every mail of that
   kind gets its buttons, nothing else changes. via = channels in order of preference (the support WhatsApp/e-mail known to the engine);
   msg = [English, বাংলা] with {ref} and {title}; link:'place' = the first web link on a 📍 line of the message. A button whose
   channel is not configured is simply left out, so no mail ever carries a dead button. */
const QVX_ACTIONS = {
  invitation: [
    { en: 'Confirm attendance', bn: 'অংশগ্রহণ নিশ্চিত করুন', icon: '✅', via: ['wa', 'mail'], msg: ['We will attend: {title} (Ref. {ref})', 'আমরা অংশগ্রহণ করব: {title} (রেফ. {ref})'] },
    { en: 'Open event link', bn: 'স্থান বা লিংক খুলুন', icon: '📍', link: 'place' },
  ],
  payment: [{ en: 'Send payment details', bn: 'পেমেন্টের তথ্য পাঠান', icon: '💳', via: ['wa', 'mail'], msg: ['We have made the payment. Details: (Ref. {ref})', 'আমরা পেমেন্ট করেছি। বিস্তারিত: (রেফ. {ref})'] }],
  warning: [{ en: 'Contact us now', bn: 'এখনই যোগাযোগ করুন', icon: '🚨', via: ['wa', 'mail'], msg: ['Regarding your urgent notice (Ref. {ref}): please contact us.', 'আপনাদের জরুরি বার্তা প্রসঙ্গে (রেফ. {ref}): অনুগ্রহ করে যোগাযোগ করুন।'] }],
  notice: [{ en: 'Confirm receipt', bn: 'পেয়েছি, ধন্যবাদ', icon: '✅', via: ['mail', 'wa'], msg: ['We have received your notice: {title} (Ref. {ref})', 'আপনাদের নোটিশটি পেয়েছি: {title} (রেফ. {ref})'] }],
  gift: [{ en: 'Claim this gift', bn: 'উপহারটি গ্রহণ করুন', icon: '🎁', via: ['wa', 'mail'], msg: ['We would like to claim the gift: {title} (Ref. {ref})', 'আমরা উপহারটি গ্রহণ করতে চাই: {title} (রেফ. {ref})'] }],
  offer: [{ en: 'Get this offer', bn: 'অফারটি নিন', icon: '🏷️', via: ['wa', 'mail'], msg: ['We are interested in the offer: {title} (Ref. {ref})', 'আমরা অফারটি নিতে আগ্রহী: {title} (রেফ. {ref})'] }],
  update: [{ en: 'Ask about this update', bn: 'আপডেট সম্পর্কে জানুন', icon: '💬', via: ['wa', 'mail'], msg: ['I have a question about: {title} (Ref. {ref})', 'এই আপডেট সম্পর্কে একটি প্রশ্ন আছে: {title} (রেফ. {ref})'] }],
};
/* the main button of a mail: opens the project app; the label follows the kind of message */
const qvxAppLabel = (kind, app) => ({
  payment: { label: `Open ${app} to pay`, labelBn: `পেমেন্টের জন্য ${app} খুলুন` },
  update: { label: 'See what’s new', labelBn: 'নতুন কী এসেছে দেখুন' },
}[kind] || { label: `Open ${app}`, labelBn: `${app} অ্যাপ খুলুন` });

/* ── small helpers ── */
const qvxE = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const qvxClip = (s, n) => { const a = [...String(s ?? '')]; return a.length > n ? a.slice(0, n - 1).join('').trimEnd() + '…' : a.join(''); };
const qvxT = (lang, en, bn) => (lang === 'en' ? en : lang === 'bn' ? bn : en + ' · ' + bn);
const qvxUrl = (u) => { u = String(u ?? '').trim(); return u.length <= 2000 && /^(?:https?:\/\/[^\s"'<>]+|mailto:[^\s"'<>]+|tel:\+?\d{5,16})$/i.test(u) ? u : ''; };
const qvxRgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
const qvxHexOf = (r) => '#' + r.map((v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join('').toUpperCase();
const qvxHex = (h, d = '#6366F1') => { h = String(h ?? '').trim(); if (/^#[0-9a-f]{3}$/i.test(h)) h = '#' + [...h.slice(1)].map((c) => c + c).join(''); return /^#[0-9a-f]{6}$/i.test(h) ? h.toUpperCase() : d; };
const qvxMix = (a, b, t) => { const x = qvxRgb(a), y = qvxRgb(b); return qvxHexOf(x.map((v, i) => v + (y[i] - v) * t)); };
const qvxLum = (h) => { const [r, g, b] = qvxRgb(h).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
const qvxCr = (a, b) => { const p = qvxLum(a), q = qvxLum(b); return (Math.max(p, q) + 0.05) / (Math.min(p, q) + 0.05); };
const qvxReadable = (c, bg, min) => { let o = c; for (let t = 0.05; t <= 0.85 && qvxCr(o, bg) < min; t += 0.05) o = qvxMix(c, '#000000', t); return o; };
/* one accent colour becomes a full, contrast-checked tone: text-safe link and ink colours, soft tint, border, and the best text colour for a button */
const qvxLighten = (c, bg, min) => { let o = c; for (let t = 0.05; t <= 0.9 && qvxCr(o, bg) < min; t += 0.05) o = qvxMix(c, '#FFFFFF', t); return o; };
const qvxTone = (hex, P = QVX_C) => {
  const a = qvxHex(hex), bright = qvxLum(a) > 0.34, tint = P.dark ? qvxMix(a, P.card, 0.84) : qvxMix(a, '#FFFFFF', 0.9);   // bright accents get dark button text, deep ones white
  const bg = bright ? a : qvxReadable(a, '#FFFFFF', 4.6), N = '#0A1030';
  return { P, a, tint, line: P.dark ? qvxMix(a, P.card, 0.5) : qvxMix(a, '#FFFFFF', 0.68), link: P.dark ? qvxLighten(a, P.card, 7.5) : qvxReadable(a, tint, 5.4),
    ink: P.dark ? '#F4F6FF' : qvxReadable(qvxMix(a, '#0B1033', 0.72), tint, 9), on: bright ? N : '#FFFFFF', bg, bg2: qvxMix(bg, bright ? '#FFFFFF' : '#7C5CFF', bright ? 0.28 : 0.38), deep: qvxMix(a, N, 0.62) };
};
function qvxWhen(at, tz) {
  const d = new Date(+at || Date.now()), zone = tz || 'Asia/Dhaka';
  try {
    const s = new Intl.DateTimeFormat('en-GB', { timeZone: zone, day: '2-digit', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit', hour12: true }).format(d).replace(/\bam\b/i, 'AM').replace(/\bpm\b/i, 'PM');
    return s + (zone === 'Asia/Dhaka' ? ' (GMT+6)' : ' (' + zone + ')');
  } catch { return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC'; }
}

/* ── text → email blocks: paragraphs, line breaks, bullets, numbered lists, quotes, headings, rules, **bold**, links ── */
function qvxInline(raw, tn) {
  const U = '(?:(?!&quot;|&#39;|&lt;|&gt;)[^\\s<>"\'])';
  const re = new RegExp('\\[([^\\]\\n]{1,160})\\]\\((https?:\\/\\/' + U + '+?)\\)|https?:\\/\\/' + U + '+', 'g');
  const a = (u, label) => `<a href="${u}" class="qv-link" target="_blank" style="color:${tn.link};text-decoration:underline;word-break:break-word">${label}</a>`;
  return qvxE(raw)
    .replace(re, (m, label, u) => {
      if (label !== undefined) return a(u, label);
      const tail = (m.match(/[.,:!?)\]।…]+$/) || [''])[0], url = tail ? m.slice(0, -tail.length) : m;
      return a(url, url) + tail;
    })
    .replace(/\*\*([^*\n]+?)\*\*/g, `<strong style="font-weight:700;color:${(tn.P || QVX_C).strong}">$1</strong>`)
    .replace(/`([^`\n]+)`/g, `<code style="font-family:Consolas,Menlo,monospace;font-size:14px;background:${(tn.P || QVX_C).surface};border:1px solid ${(tn.P || QVX_C).line};border-radius:5px;padding:1px 5px">$1</code>`)
    .replace(/\n/g, '<br>');
}
const qvxPlainInline = (s) => String(s ?? '').replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g, '$1 ($2)').replace(/\*\*([^*\n]+?)\*\*/g, '$1').replace(/`([^`\n]+)`/g, '$1');
const QVX_BN_FIX = [[/উল্লেখিত/g, 'উল্লিখিত'], [/সহযোগীতা/g, 'সহযোগিতা'], [/সম্মানীত/g, 'সম্মানিত'], [/পরিস্কার/g, 'পরিষ্কার'], [/প্রতিযোগীতা/g, 'প্রতিযোগিতা'], [/আজকে/g, 'আজ'], [/অনুষ্টান/g, 'অনুষ্ঠান'], [/উপস্থিতী/g, 'উপস্থিতি'], [/ধন্যবাদান্তে/g, 'ধন্যবাদসহ']];
const qvxFixBn = (v) => (typeof v === 'string' ? QVX_BN_FIX.reduce((t, [a, b]) => t.replace(a, b), v) : v);
const qvxGap = (n) => `<div style="height:${n}px;line-height:${n}px;font-size:0">&nbsp;</div>`;

function qvxBlocks(src, tn) {
  const C = tn.P || QVX_C, out = [], txt = [], P = `margin:0 0 18px;font-size:17px;line-height:1.8;color:${C.text};`;
  const lines = String(src ?? '').replace(/\r\n?/g, '\n').replace(/\u00a0/g, ' ').trim().split('\n').map((l) => l.replace(/\s+$/, ''));
  let para = [], list = null, quote = [];
  const flush = () => {
    if (para.length) { out.push(`<p class="qv-t" style="${P}">${qvxInline(para.join('\n'), tn)}</p>`); txt.push(para.map(qvxPlainInline).join('\n')); para = []; }
    if (quote.length) {
      out.push(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td width="4" bgcolor="${tn.a}" style="background:${tn.a};font-size:0;line-height:0">&nbsp;</td><td class="qv-surface qv-m" bgcolor="${C.surface}" style="background:${C.surface};padding:12px 16px;font-size:15px;line-height:1.7;color:${C.muted}">${qvxInline(quote.join('\n'), tn)}</td></tr></table>${qvxGap(18)}`);
      txt.push(quote.map((q) => '> ' + qvxPlainInline(q)).join('\n')); quote = [];
    }
    if (list) {
      const rows = list.items.map((it) => `<tr><td width="${list.ord ? 34 : 24}" valign="top" style="padding:0 0 8px;font-size:${list.ord ? 16 : 22}px;line-height:28px;font-weight:700;color:${list.ord ? tn.link : tn.a}">${list.ord ? qvxE(it.n) + '.' : '•'}</td><td valign="top" class="qv-t" style="padding:0 0 8px;font-size:17px;line-height:1.8;color:${C.text}">${qvxInline(it.s, tn)}</td></tr>`).join('');
      out.push(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">${rows}</table>${qvxGap(10)}`);
      txt.push(list.items.map((it) => (list.ord ? it.n + '. ' : '• ') + qvxPlainInline(it.s)).join('\n')); list = null;
    }
  };
  for (const ln of lines) {
    if (!ln.trim()) { flush(); continue; }
    let m;
    if (/^\s*([-*_])(?:\s*\1){2,}\s*$/.test(ln)) { flush(); out.push(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td class="qv-line" height="1" style="border-top:1px solid ${C.line};font-size:0;line-height:0">&nbsp;</td></tr></table>${qvxGap(22)}`); txt.push('————————————'); continue; }
    if ((m = ln.match(/^\s{0,3}#{1,4}\s+(.+?)\s*#*\s*$/))) { flush(); out.push(`<p class="qv-t" style="margin:8px 0 10px;font-size:18px;line-height:1.5;font-weight:800;color:${C.text}">${qvxInline(m[1], tn)}</p>`); txt.push(qvxPlainInline(m[1]).toUpperCase()); continue; }
    if ((m = ln.match(/^\s*>\s?(.*)$/))) { if (!quote.length) flush(); quote.push(m[1]); continue; }
    if ((m = ln.match(/^\s*(?:([-*•·▪◦●○–—])|(\d{1,3}|[০-৯]{1,3})[.)])\s+(\S.*)$/))) {
      const ord = !!m[2];
      if (list && list.ord !== ord) flush();
      if (!list) { flush(); list = { ord, items: [] }; }
      list.items.push({ n: m[2], s: m[3] }); continue;
    }
    if (list && /^\s{2,}\S/.test(ln)) { list.items[list.items.length - 1].s += '\n' + ln.trim(); continue; }
    if (list || quote.length) flush();
    para.push(ln.trim());
  }
  flush();
  return { h: out.join(''), t: txt.join('\n\n'), first: (txt[0] || '').replace(/\s+/g, ' ') };
}

/* ── rich HTML body: a small allow-list is kept and restyled, everything else is dropped ── */
function qvxSanitize(src, tn) {
  const C = tn.P || QVX_C, P = `margin:0 0 18px;font-size:17px;line-height:1.8;color:${C.text};`, H = (px, mt) => `<p class="qv-t" style="margin:${mt}px 0 12px;font-size:${px}px;line-height:1.45;font-weight:800;color:${C.text}">`;
  const L = `margin:0 0 18px;padding:0 0 0 24px;font-size:17px;line-height:1.8;color:${C.text}`;
  const T = {
    p: [`<p class="qv-t" style="${P}">`, '</p>'], div: [`<div class="qv-t" style="${P}">`, '</div>'],
    h1: [H(22, 4), '</p>'], h2: [H(20, 4), '</p>'], h3: [H(18, 4), '</p>'], h4: [H(17, 4), '</p>'],
    ul: [`<ul class="qv-t" style="${L}">`, '</ul>'], ol: [`<ol class="qv-t" style="${L}">`, '</ol>'], li: ['<li style="margin:0 0 8px;padding-left:4px">', '</li>'],
    blockquote: [`<blockquote class="qv-surface qv-m" style="margin:0 0 18px;padding:12px 16px;border-left:4px solid ${tn.a};background:${C.surface};color:${C.muted};font-size:15px;line-height:1.7">`, '</blockquote>'],
    strong: [`<strong style="font-weight:700;color:${C.strong}">`, '</strong>'], b: [`<strong style="font-weight:700;color:${C.strong}">`, '</strong>'], em: ['<em>', '</em>'], i: ['<em>', '</em>'], u: ['<u>', '</u>'], s: ['<s>', '</s>'],
    small: ['<small style="font-size:13.5px">', '</small>'], sub: ['<sub>', '</sub>'], sup: ['<sup>', '</sup>'], span: ['<span>', '</span>'],
    code: [`<code style="font-family:Consolas,Menlo,monospace;font-size:14px;background:${C.surface};border:1px solid ${C.line};border-radius:5px;padding:1px 5px">`, '</code>'], a: ['', '</a>'],
  };
  const s = String(src ?? '')
    .replace(/<(script|style|iframe|object|embed|svg|math|form|textarea|select|template|noscript|head|title)\b[\s\S]*?<\/\1\s*>/gi, '')
    .replace(/<\/?(?:script|style|iframe|object|embed|link|meta|base|input|button|html|body|img|video|audio|source|picture)\b[^>]*>/gi, '');
  const stack = [], out = [];
  for (const m of s.matchAll(/<!--[\s\S]*?-->|<(\/?)([a-zA-Z][a-zA-Z0-9]*)\b([^>]*)>|[^<]+|</g)) {
    const [all, slash, name, attrs] = m;
    if (all.startsWith('<!--')) continue;
    if (!name) { out.push(all === '<' ? '&lt;' : all.replace(/&(?!#?[a-zA-Z0-9]+;)/g, '&amp;').replace(/>/g, '&gt;')); continue; }
    const tag = name.toLowerCase();
    if (tag === 'br') { out.push('<br>'); continue; }
    if (tag === 'hr') { out.push(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td class="qv-line" height="1" style="border-top:1px solid ${C.line};font-size:0;line-height:0">&nbsp;</td></tr></table>${qvxGap(22)}`); continue; }
    if (slash) { const i = stack.lastIndexOf(tag); if (i >= 0) while (stack.length > i) out.push(T[stack.pop()][1]); continue; }
    if (tag === 'a') {
      const h = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs || ''), u = qvxUrl(((h && (h[1] ?? h[2] ?? h[3])) || '').replace(/&amp;/g, '&'));
      if (!u) continue;
      out.push(`<a href="${qvxE(u)}" class="qv-link" target="_blank" style="color:${tn.link};text-decoration:underline;word-break:break-word">`); stack.push('a'); continue;
    }
    if (T[tag]) { out.push(T[tag][0]); stack.push(tag); }
  }
  while (stack.length) out.push(T[stack.pop()][1]);
  return out.join('');
}
function qvxHtmlText(h) {
  return String(h ?? '').replace(/<(script|style)\b[\s\S]*?<\/\1\s*>/gi, '')
    .replace(/<a\b[^>]*?href\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*>([\s\S]*?)<\/a>/gi, (m, d, s, label) => { const u = (d || s || '').replace(/&amp;/g, '&'), l = label.replace(/<[^>]+>/g, '').trim(); return !l || l === u ? u : `${l} (${u})`; })
    .replace(/<li\b[^>]*>/gi, '• ').replace(/<\/li\s*>/gi, '\n').replace(/<br\s*\/?>/gi, '\n').replace(/<\/(?:tr)\s*>/gi, '\n').replace(/<hr\b[^>]*>/gi, '\n————————————\n')
    .replace(/<\/(?:p|div|h[1-6]|blockquote|ul|ol|table)\s*>/gi, '\n\n').replace(/<[^>]+>/g, '')
    .replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&#(\d{2,6});/g, (m, n) => { try { return String.fromCodePoint(+n); } catch { return ''; } }).replace(/&amp;/g, '&')
    .replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
}

/* ── whitelist for the optional extra fields a caller may send; anything else is ignored ── */
function qvxExtras(x, html) {
  x = x && typeof x === 'object' && !Array.isArray(x) ? x : {};
  const s = (v, n) => qvxClip(String(v ?? '').replace(/\s+/g, ' ').trim(), n), arr = (v, n) => (Array.isArray(v) ? v.slice(0, n) : []), o = {};
  if (QVX_VARIANTS[x.variant]) o.variant = x.variant;
  if (QVX_PRIORITY[x.priority]) o.priority = x.priority;
  if (['en', 'bn', 'both'].includes(x.lang)) o.lang = x.lang;
  if (x.summary) o.summary = s(x.summary, 220);
  if (x.preheader) o.preheader = s(x.preheader, 140);
  if (x.greeting) o.greeting = s(x.greeting, 120);
  if (x.footerNote) o.footerNote = s(x.footerNote, 300);
  if (x.stepsTitle) o.stepsTitle = s(x.stepsTitle, 80);
  if (typeof x.help === 'boolean') o.help = x.help;
  if (x.highlight === false) o.highlight = false;
  else if (x.highlight && typeof x.highlight === 'object' && (x.highlight.title || x.highlight.text)) o.highlight = { title: s(x.highlight.title, 80), text: String(x.highlight.text ?? '').slice(0, 600), emoji: s(x.highlight.emoji, 8), color: qvxHex(x.highlight.color, '') };
  o.badges = arr(x.badges, 3).map((b) => ({ label: s(b && b.label, 30), color: qvxHex(b && b.color, '') })).filter((b) => b.label);
  o.facts = arr(x.facts, 8).map((f) => ({ label: s(f && f.label, 30), labelBn: s(f && f.labelBn, 30), value: s(f && f.value, 160) })).filter((f) => f.label && f.value);
  o.sections = arr(x.sections, 6).map((c) => ({ title: s(c && c.title, 80), emoji: s(c && c.emoji, 8), body: String((c && c.body) ?? '').slice(0, 1500), items: arr(c && c.items, 12).map((i) => s(i, 240)).filter(Boolean) })).filter((c) => c.title && (c.body.trim() || c.items.length));
  o.steps = arr(x.steps, 8).map((i) => s(i, 240)).filter(Boolean);
  o.buttons = arr(x.buttons, 4).map((b) => ({ label: s(b && b.label, 40), labelBn: s(b && b.labelBn, 40), url: qvxUrl(b && b.url), style: ['primary', 'secondary', 'link'].includes(b && b.style) ? b.style : 'secondary' })).filter((b) => b.label && b.url);
  o.footerLinks = arr(x.footerLinks, 4).map((b) => ({ label: s(b && b.label, 40), url: qvxUrl(b && b.url) })).filter((b) => b.label && /^https?:/i.test(b.url));
  if (x.actions === false) o.actions = false;
  if (QVX_THEMES[x.theme]) o.theme = x.theme;
  if (qvxHex(x.accent, '')) o.accent = qvxHex(x.accent, '');
  if (x.calendar && typeof x.calendar === 'object' && !isNaN(Date.parse(x.calendar.start))) o.calendar = { title: s(x.calendar.title, 100), start: String(x.calendar.start).slice(0, 40), end: String(x.calendar.end || '').slice(0, 40), location: s(x.calendar.location, 160) };
  const h = String(x.html ?? html ?? '').slice(0, 20000); if (h.trim()) o.html = h;
  return o;
}

/* ── the renderer ── */
const S_theme = (sp) => (sp && QVX_THEMES[sp.theme] ? sp.theme : 'mixed');
function qvxDispatch(spec) {
  const S = spec && typeof spec === 'object' ? { ...spec } : {}, C = QVX_THEMES[S_theme(spec)], F = QVX_FONT, E = qvxE;
  for (const k of ['title', 'summary', 'greeting', 'body', 'html', 'footerNote']) S[k] = qvxFixBn(S[k]);
  const lang = S.lang === 'en' || S.lang === 'bn' ? S.lang : 'both';
  const vk = QVX_VARIANTS[S.variant] ? S.variant : QVX_KIND_VARIANT[S.kind] || 'notice', V = QVX_VARIANTS[vk];
  const pk = QVX_PRIORITY[S.priority] ? S.priority : S.urgent && V.priority === 'standard' ? 'high' : V.priority, PR = QVX_PRIORITY[pk];
  const tone = (h) => qvxTone(h, C), tn = tone(S.accent || S.color || V.color), pt = tone(PR.color);
  const one = (v, n) => qvxClip(String(v ?? '').replace(/\s+/g, ' ').trim(), n);
  const dual = (en, bn) => (lang === 'en' ? E(en) : lang === 'bn' ? E(bn) : E(en) + '<br>' + E(bn)), dualTxt = (en, bn) => (lang === 'en' ? en : lang === 'bn' ? bn : en + '\n' + bn);
  const lab = (en, bn) => `<span style="display:block;font-size:11px;line-height:1.5;letter-spacing:.09em;text-transform:uppercase;font-weight:700">${lang === 'bn' ? E(bn) : E(en)}</span>${lang === 'both' ? `<span style="display:block;font-size:12px;line-height:1.5">${E(bn)}</span>` : ''}`;
  const brand = one(S.sender, 40) || 'QVMPXT', byQv = brand.toUpperCase() !== 'QVMPXT', cmd = byQv ? 'QVMPXT Core High-Command' : 'Core High-Command';
  const title = one(S.title, 160) || qvxT(lang, 'Official dispatch', 'অফিসিয়াল বার্তা');
  const typeEn = one(S.label, 60) || V.en, typeBn = one(S.labelBn, 60) || V.bn, emoji = one(S.emoji, 8) || V.emoji;
  const who = one(S.recipient, 120), inst = one(S.institution || S.recipient, 120), to = /^\S+@\S+\.\S+$/.test(String(S.to || '')) ? String(S.to).slice(0, 120) : '';
  const ref = S.ref ? 'QV-' + String(S.ref).replace(/[^A-Za-z0-9]/g, '').slice(0, 8).toUpperCase() : '', when = qvxWhen(S.at, S.tz), year = new Date(+S.at || Date.now()).getUTCFullYear();
  const prTxt = lang === 'en' ? PR.en : lang === 'bn' ? PR.bn : `${PR.en} (${PR.bn})`, L1 = (en, bn) => (lang === 'bn' ? bn : en), prLabel = lang === 'en' ? PR.en : lang === 'bn' ? PR.bn : PR.en + ' · ' + PR.bn, typeLabel = lang === 'en' ? typeEn : lang === 'bn' ? typeBn : typeEn + ' · ' + typeBn;
  const sup = S.support && typeof S.support === 'object' ? S.support : {}, supMail = /^\S+@\S+\.\S+$/.test(String(sup.email || '')) ? String(sup.email) : '', supWa = String(sup.whatsapp || '').replace(/\D/g, '').slice(0, 15);
  const supSubject = ref ? `Re: ${ref}` : 'Re: ' + title;
  const supBtns = [supMail && { label: 'Email support', labelBn: 'ইমেইলে যোগাযোগ', icon: '✉️', url: 'mailto:' + supMail + '?subject=' + encodeURIComponent(supSubject) }, supWa && { label: 'WhatsApp', labelBn: 'হোয়াটসঅ্যাপে বার্তা', icon: '💬', url: 'https://wa.me/' + supWa + '?text=' + encodeURIComponent(ref ? ref : qvxClip(title, 80)) }].filter(Boolean);

  /* body */
  const bodyB = S.html ? { h: qvxSanitize(S.html, tn) } : qvxBlocks(S.body, tn);
  const bodyT = S.html ? (String(S.body || '').trim() ? qvxBlocks(S.body, tn).t : qvxHtmlText(bodyB.h)) : bodyB.t;
  const firstLine = (S.html ? qvxHtmlText(bodyB.h) : bodyB.first || '').replace(/\s+/g, ' ');
  const pre = one(S.preheader, 140) || qvxClip(firstLine, 120) || one(title, 120);

  /* buttons */
  const btns = (Array.isArray(S.buttons) ? S.buttons : []).map((b) => ({ label: one(b && b.label, 40), labelBn: one(b && b.labelBn, 40), url: qvxUrl(b && b.url), style: ['primary', 'secondary', 'link'].includes(b && b.style) ? b.style : 'secondary' })).filter((b) => b.label && b.url).slice(0, 4);
  if (btns.length && !btns.some((b) => b.style === 'primary')) btns[0].style = 'primary';
  const button = (b) => {
    const pri = b.style === 'primary', bg = pri ? tn.bg : C.dark ? C.surface : '#FFFFFF', fg = pri ? tn.on : C.dark ? '#FFFFFF' : tn.link, bd = pri ? tn.bg2 : tn.link, grad = pri ? `background-image:linear-gradient(135deg,${tn.bg} 0%,${tn.bg2} 100%);` : '';
    const main = lang === 'bn' && b.labelBn ? b.labelBn : b.label, sub = lang === 'both' && b.labelBn ? `<br><span style="font-size:13px;font-weight:600;color:${pri ? qvxMix(tn.on, tn.bg, 0.28) : C.dark ? C.soft : C.muted}">${E(b.labelBn)}</span>` : '';
    const txt = (b.icon ? E(b.icon) + '&nbsp; ' : '') + E(main) + sub;
    return `<table role="presentation" class="qv-btnwrap" align="left" cellpadding="0" cellspacing="0" border="0" style="margin:0 12px 12px 0"><tr><td class="${pri ? 'qv-btn1' : 'qv-btn2'}" align="center" bgcolor="${bg}" style="background:${bg};${grad}border:1px solid ${bd};border-radius:14px;mso-padding-alt:15px 30px;box-shadow:${pri ? '0 8px 22px rgba(20,30,90,.28)' : 'none'}"><a class="qv-btn" href="${E(b.url)}" target="_blank" style="display:inline-block;padding:15px 30px;font-family:${F};font-size:16.5px;font-weight:800;line-height:1.35;color:${fg};text-decoration:none;border-radius:14px">${txt}</a></td></tr></table>`;
  };
  const clear = '<div style="clear:both;font-size:0;line-height:0;height:0">&nbsp;</div>';
  const bl = (b) => (lang === 'bn' && b.labelBn ? b.labelBn : b.label + (lang === 'both' && b.labelBn ? ' · ' + b.labelBn : ''));

  /* quick actions (data in QVX_ACTIONS) and an optional calendar link */
  const acts = [];
  if (S.actions !== false) {
    const fill = (t) => String(t).replace(/\{ref\}/g, ref).replace(/\{title\}/g, one(title, 80));
    for (const a of QVX_ACTIONS[S.kind] || []) {
      let url = '';
      if (a.link === 'place') {
        const ln = String(S.body || qvxHtmlText(bodyB.h || '')).split('\n').find((l) => /📍|Place or link|স্থান/i.test(l) && /https?:\/\//i.test(l));
        url = ln ? qvxUrl((ln.match(/https?:\/\/[^\s<>"')\]]+/) || [''])[0]) : '';
      } else {
        const m = fill(lang === 'en' ? a.msg[0] : a.msg[1]);
        for (const v of a.via) {
          if (v === 'wa' && supWa) { url = 'https://wa.me/' + supWa + '?text=' + encodeURIComponent(m); break; }
          if (v === 'mail' && supMail) { url = 'mailto:' + supMail + '?subject=' + encodeURIComponent(supSubject) + '&body=' + encodeURIComponent(m); break; }
        }
      }
      if (url) acts.push({ label: a.en, labelBn: a.bn, icon: a.icon, url, style: 'secondary' });
    }
    const cal = S.calendar && typeof S.calendar === 'object' ? S.calendar : null, t0 = cal ? Date.parse(cal.start) : NaN;
    if (!isNaN(t0)) {
      const t1 = Date.parse(cal.end) > t0 ? Date.parse(cal.end) : t0 + 3600000, f = (t) => new Date(t).toISOString().replace(/[-:]/g, '').replace(/\.\d+/, '');
      const url = qvxUrl('https://calendar.google.com/calendar/render?action=TEMPLATE&text=' + encodeURIComponent(one(cal.title || title, 100)) + '&dates=' + f(t0) + '/' + f(t1) + (cal.location ? '&location=' + encodeURIComponent(one(cal.location, 160)) : '') + (ref ? '&details=' + encodeURIComponent('Ref. ' + ref) : ''));
      if (url) acts.push({ label: 'Add to calendar', labelBn: 'ক্যালেন্ডারে যোগ করুন', icon: '🗓️', url, style: 'secondary' });
    }
  }
  const actions = acts.filter((a, i) => !btns.some((b) => b.url === a.url) && acts.findIndex((x) => x.url === a.url) === i).slice(0, 3);

  /* highlight / callout */
  let co = null;
  if (S.highlight && typeof S.highlight === 'object' && (S.highlight.title || S.highlight.text)) {
    const h = S.highlight; co = { emoji: one(h.emoji, 8) || '💡', title: one(h.title, 80), html: qvxInline(String(h.text ?? '').slice(0, 600), tone(qvxHex(h.color, '') || S.accent || S.color || V.color)), text: qvxPlainInline(String(h.text ?? '').slice(0, 600)), tone: tone(qvxHex(h.color, '') || S.accent || S.color || V.color) };
  } else if (S.highlight !== false && V.callout) {
    co = { emoji: V.callout.emoji, title: qvxT(lang, V.callout.title[0], V.callout.title[1]), html: dual(V.callout.text[0], V.callout.text[1]), text: dualTxt(V.callout.text[0], V.callout.text[1]), tone: tn };
  }

  /* sections, steps, facts, badges */
  const sections = (Array.isArray(S.sections) ? S.sections : []).slice(0, 6).filter((c) => c && c.title && (String(c.body || '').trim() || (c.items && c.items.length)));
  const steps = (Array.isArray(S.steps) ? S.steps : []).map((s) => one(s, 240)).filter(Boolean).slice(0, 8);
  const facts = (Array.isArray(S.facts) ? S.facts : []).slice(0, 8).filter((f) => f && f.label && f.value);
  const badges = (Array.isArray(S.badges) ? S.badges : []).slice(0, 3).filter((b) => b && b.label);
  const showHelp = S.help === true || (S.help !== false && V.help), help = showHelp && supBtns.length;
  const footerLinks = (Array.isArray(S.footerLinks) && S.footerLinks.length ? S.footerLinks : btns.filter((b) => /^https?:/i.test(b.url))).map((l) => ({ label: one(lang === 'bn' && l.labelBn ? l.labelBn : l.label, 40), url: qvxUrl(l.url) })).filter((l) => l.label && /^https?:/i.test(l.url)).slice(0, 4);
  const greetName = one(S.greeting, 120) || (who ? (lang === 'bn' ? `প্রিয় ${who},` : `Dear ${who},`) : '');
  const sign = V.sign, signLine = lang === 'en' ? sign[0] : lang === 'bn' ? sign[1] : sign[0] + ' · ' + sign[1];
  const summaryHtml = S.summary ? E(one(S.summary, 220)) : dual(V.tag[0], V.tag[1]), summaryTxt = S.summary ? one(S.summary, 220) : dualTxt(V.tag[0], V.tag[1]);
  const px = 'padding-left:40px;padding-right:40px;', pill = (bg, fg, bd, inner) => `<span style="display:inline-block;margin:0 8px 8px 0;padding:7px 14px;border-radius:999px;background:${bg};border:1px solid ${bd};color:${fg};font-size:12.5px;line-height:1.4;font-weight:700;letter-spacing:.04em">${inner}</span>`;

  /* rows of the details block */
  const metaRows = [];
  if (inst) metaRows.push([lab('Recipient', 'প্রাপক'), `<span style="font-weight:800;font-size:17px;color:${C.strong}">${E(inst)}</span>`]);
  metaRows.push([lab('Type', 'ধরন'), `${E(emoji)} <span style="font-weight:700">${E(typeLabel)}</span> &nbsp;<span class="qv-tint qv-ink" style="display:inline-block;padding:2px 10px;border-radius:999px;background:${pt.tint};border:1px solid ${pt.line};color:${pt.ink};font-size:12px;line-height:1.6;font-weight:700;white-space:nowrap"><span style="color:${pt.a}">●</span> ${E(prLabel)}</span>`]);
  metaRows.push([lab('Sent', 'প্রেরণের সময়'), `<span style="font-weight:700">${E(when)}</span>${ref ? `<br><span class="qv-m" style="font-family:Consolas,Menlo,monospace;font-size:13px;font-weight:600;color:${C.muted}">Ref. ${E(ref)}</span>` : ''}`]);
  for (const f of facts) metaRows.push([lab(one(f.label, 30), one(f.labelBn || f.label, 30)), `<span style="font-weight:700">${E(one(f.value, 160))}</span>`]);
  const ml = C.dark ? C.line : tn.line;
  const metaHtml = metaRows.map((r, i) => `<tr><td class="qv-k qv-m qv-line" width="132" valign="top" style="padding:14px 12px 14px 0;${i < metaRows.length - 1 ? `border-bottom:1px solid ${ml};` : ''}color:${C.faint}">${r[0]}</td><td class="qv-v qv-t qv-line" valign="top" style="padding:14px 0;${i < metaRows.length - 1 ? `border-bottom:1px solid ${ml};` : ''}font-size:15px;line-height:1.65;color:${C.text}">${r[1]}</td></tr>`).join('');

  /* ───── assemble the HTML ───── */
  const css = `body,table,td,a{-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%}table,td{mso-table-lspace:0;mso-table-rspace:0}a{text-decoration:none}.qv-link{word-break:break-word}
@media only screen and (max-width:620px){.qv-wrap{width:100%!important;border-radius:0!important}.qv-px{padding-left:22px!important;padding-right:22px!important}.qv-h1{font-size:26px!important;line-height:1.4!important}.qv-btnwrap{float:none!important;width:100%!important;margin:0 0 12px 0!important}.qv-btn{display:block!important;text-align:center!important}.qv-k,.qv-v{display:block!important;width:100%!important}.qv-k{padding-bottom:0!important;border-bottom:0!important}.qv-stack{display:block!important;width:100%!important;text-align:left!important}.qv-stack2{padding-top:6px!important}}`;
  const blocks = [];

  blocks.push(`<tr><td style="font-size:0;line-height:0"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td width="50%" height="6" bgcolor="${tn.a}" style="background:${tn.a};height:6px;font-size:0;line-height:0">&nbsp;</td><td width="28%" height="6" bgcolor="${C.indigo}" style="background:${C.indigo};height:6px;font-size:0;line-height:0">&nbsp;</td><td width="22%" height="6" bgcolor="${C.cyan}" style="background:${C.cyan};height:6px;font-size:0;line-height:0">&nbsp;</td></tr></table></td></tr>`);
  blocks.push(`<tr><td class="qv-px" bgcolor="${C.barBg}" style="background:${C.barBg};padding:18px 40px;border-bottom:1px solid ${C.barLine}"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td class="qv-stack" align="left" style="font-family:${F};font-size:20px;line-height:1.4;font-weight:800;color:${C.barText}"><span style="color:${C.cyan}">◆</span>&nbsp;${E(brand)}</td><td class="qv-stack qv-stack2" align="right" style="font-family:${F};font-size:10.5px;line-height:1.5;letter-spacing:.16em;text-transform:uppercase;font-weight:700;color:${C.cyan}">${E(cmd)}</td></tr></table></td></tr>`);
  const NV = '#0B1235', hd = C.dark || C.heroDark;
  const heroBg = hd ? `linear-gradient(135deg,${NV} 0%,${qvxMix(tn.a, NV, C.dark ? 0.62 : 0.46)} 100%)` : `linear-gradient(135deg,${tn.tint} 0%,#FFFFFF 100%)`, heroFb = hd ? NV : tn.tint;
  const hBadge = hd ? { bg: qvxMix(tn.a, NV, 0.7), line: qvxMix(tn.a, NV, 0.38) } : { bg: '#FFFFFF', line: tn.line };
  const hPrio = hd ? { bg: qvxMix(pt.a, NV, 0.78), line: qvxMix(pt.a, NV, 0.42), fg: '#F4F6FF' } : { bg: pt.tint, line: pt.line, fg: pt.ink };
  blocks.push(`<tr><td class="qv-px" bgcolor="${heroFb}" style="background:${heroFb};background-image:${heroBg};${px}padding-top:38px;padding-bottom:42px;font-family:${F}"><table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 22px"><tr><td width="64" height="64" align="center" valign="middle" bgcolor="${hBadge.bg}" style="background:${hBadge.bg};border:1px solid ${hBadge.line};border-radius:18px;width:64px;height:64px;font-size:30px;line-height:64px">${E(emoji)}</td></tr></table>${pill(tn.bg, tn.on, tn.bg2, `${E(typeLabel)}`)}${pill(hPrio.bg, hPrio.fg, hPrio.line, `<span style="color:${hd ? qvxLighten(pt.a, hPrio.bg, 4.5) : pt.a}">●</span>&nbsp; ${E(prLabel)}`)}${badges.map((b) => { const bt = tone(qvxHex(b.color, '') || tn.a); return pill(bt.bg, bt.on, bt.bg2, E(one(b.label, 30))); }).join('')}<h1 class="qv-h1" style="margin:14px 0 0;font-family:${F};font-size:32px;line-height:1.3;font-weight:800;color:${C.heroTitle}">${E(title)}</h1><table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:20px 0 0"><tr><td width="56" height="4" bgcolor="${hd ? qvxLighten(tn.a, heroFb, 3) : tn.a}" style="background:${hd ? qvxLighten(tn.a, heroFb, 3) : tn.a};width:56px;height:4px;border-radius:4px;font-size:0;line-height:0">&nbsp;</td><td width="10" style="font-size:0;line-height:0">&nbsp;</td><td width="14" height="4" bgcolor="${C.cyan}" style="background:${C.cyan};width:14px;height:4px;border-radius:4px;font-size:0;line-height:0">&nbsp;</td></tr></table><p style="margin:18px 0 0;font-size:16.5px;line-height:1.75;color:${C.heroSub}">${summaryHtml}</p></td></tr>`);
  blocks.push(`<tr><td class="qv-px" bgcolor="${C.card}" style="background:${C.card};padding:28px 40px 6px;font-family:${F}"><table role="presentation" class="qv-surface" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="${C.dark ? C.surface : tn.tint}" style="background:${C.dark ? C.surface : tn.tint};border:1px solid ${ml};border-radius:16px"><tr><td style="padding:4px 22px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">${metaHtml}</table></td></tr></table></td></tr>`);

  /* body card */
  const inner = [];
  if (greetName) inner.push(`<p class="qv-t" style="margin:0 0 20px;font-size:20px;line-height:1.5;font-weight:800;color:${C.strong}">${E(greetName)}</p>`);
  inner.push(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td class="qv-panel" bgcolor="${tn.tint}" style="background:${tn.tint};border:1px solid ${tn.line};border-left:6px solid ${tn.a};border-radius:14px;padding:24px 26px 8px;font-family:${F};font-size:17.5px;line-height:1.85;color:${C.text}">${bodyB.h || ''}</td></tr></table>${qvxGap(26)}`);
  if (co) inner.push(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td class="qv-tint" bgcolor="${co.tone.tint}" style="background:${co.tone.tint};border:1px solid ${co.tone.line};border-left:5px solid ${co.tone.a};border-radius:12px;padding:20px 22px"><p style="margin:0;font-size:12.5px;line-height:1.5;letter-spacing:.08em;text-transform:uppercase;font-weight:800;color:${co.tone.link}">${E(co.emoji)}&nbsp; ${E(co.title)}</p><p class="qv-ink" style="margin:8px 0 0;font-size:16.5px;line-height:1.75;color:${co.tone.ink}">${co.html}</p></td></tr></table>${qvxGap(24)}`);
  for (const c of sections) {
    const sb = qvxBlocks([String(c.body || '').trim(), ...(c.items && c.items.length ? [c.items.map((i) => '- ' + one(i, 240)).join('\n')] : [])].filter(Boolean).join('\n\n'), tn);
    c._t = sb.t;
    inner.push(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td class="qv-surface qv-line" bgcolor="${C.surface}" style="background:${C.surface};border:1px solid ${C.line};border-radius:12px;padding:18px 20px 2px"><p class="qv-t" style="margin:0 0 10px;font-size:16px;line-height:1.5;font-weight:800;color:${C.text}">${c.emoji ? E(one(c.emoji, 8)) + '&nbsp; ' : ''}${E(one(c.title, 80))}</p>${sb.h}</td></tr></table>${qvxGap(20)}`);
  }
  if (steps.length) {
    inner.push(`<p class="qv-t" style="margin:6px 0 12px;font-size:16px;line-height:1.5;font-weight:800;color:${C.text}">${E(one(S.stepsTitle, 80) || qvxT(lang, 'Getting started', 'শুরু করুন'))}</p><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">${steps.map((s, i) => `<tr><td width="44" valign="top" style="padding:0 0 12px"><table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td width="30" height="30" align="center" valign="middle" bgcolor="${tn.bg}" style="background:${tn.bg};border-radius:15px;font-size:14px;line-height:30px;font-weight:800;color:${tn.on}">${i + 1}</td></tr></table></td><td valign="top" class="qv-t" style="padding:2px 0 12px;font-size:16px;line-height:1.7;color:${C.text}">${qvxInline(s, tn)}</td></tr>`).join('')}</table>${qvxGap(10)}`);
  }
  if (btns.length) {
    const main = btns.filter((b) => b.style !== 'link'), links = btns.filter((b) => b.style === 'link'), p0 = main[0];
    inner.push(`<div style="padding-top:6px">${main.map(button).join('')}${clear}</div>`);
    if (p0 && /^https?:/i.test(p0.url)) inner.push(`<p class="qv-m" style="margin:4px 0 0;font-size:13px;line-height:1.8;color:${C.faint};word-break:break-all">${dual('Button not working? Copy and open this link in your browser.', 'বাটন কাজ না করলে লিংকটি কপি করে ব্রাউজারে খুলুন।')}<br><a class="qv-link" href="${E(p0.url)}" target="_blank" style="color:${tn.link};text-decoration:underline">${E(qvxClip(p0.url.replace(/^https?:\/\//i, ''), 64))}</a></p>`);
    for (const l of links) inner.push(`<p style="margin:10px 0 0;font-size:15px;line-height:1.6"><a class="qv-link" href="${E(l.url)}" target="_blank" style="color:${tn.link};font-weight:700;text-decoration:underline">${E(l.label)} →</a></p>`);
    inner.push(qvxGap(14));
  }
  if (actions.length) inner.push(`${qvxGap(6)}<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td class="qv-surface qv-line" bgcolor="${C.surface}" style="background:${C.surface};border:1px solid ${C.line};border-radius:16px;padding:22px 22px 10px"><p style="margin:0 0 14px;font-size:12.5px;line-height:1.5;letter-spacing:.08em;text-transform:uppercase;font-weight:800;color:${tn.link}">⚡&nbsp; ${E(qvxT(lang, 'Quick actions', 'দ্রুত করণীয়'))}</p>${actions.map(button).join('')}${clear}</td></tr></table>${qvxGap(14)}`);
  if (help) inner.push(`${qvxGap(8)}<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td class="qv-surface qv-line" bgcolor="${C.surface}" style="background:${C.surface};border:1px solid ${C.line};border-radius:16px;padding:22px 22px 10px"><p class="qv-t" style="margin:0 0 6px;font-size:17px;line-height:1.5;font-weight:800;color:${C.strong}">🛟&nbsp; ${E(qvxT(lang, 'Need a hand?', 'সহায়তা লাগবে?'))}</p><p class="qv-m" style="margin:0 0 16px;font-size:14.5px;line-height:1.75;color:${C.muted}">${dual('Our team is just one message away.', 'আমরা আছি আপনার পাশে—একটি বার্তা পাঠালেই হবে।')}</p>${supBtns.map((b) => button({ ...b, style: 'secondary' })).join('')}${clear}</td></tr></table>${qvxGap(14)}`);
  inner.push(`${qvxGap(12)}<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td class="qv-line" height="1" style="border-top:1px solid ${C.line};font-size:0;line-height:0">&nbsp;</td></tr></table><p class="qv-m" style="margin:22px 0 0;font-size:15.5px;line-height:1.8;color:${C.muted}">${E(signLine)},<br><strong class="qv-t" style="font-size:17px;color:${C.strong}">QVMPXT Core High-Command</strong><br><span style="font-size:14px;color:${C.faint}">${E(brand)}${byQv ? ' · QVMPXT' : ''}</span></p>`);
  blocks.push(`<tr><td class="qv-card qv-px qv-t" bgcolor="${C.card}" style="background:${C.card};${px}padding-top:34px;padding-bottom:42px;font-family:${F};font-size:17px;line-height:1.8;color:${C.text}">${inner.join('')}</td></tr>`);

  /* footer */
  const foot = [];
  foot.push(`<p style="margin:0;font-size:17px;line-height:1.4;font-weight:800;color:${C.footBrand}"><span style="color:${C.cyan}">◆</span>&nbsp;${E(brand)}${byQv ? ` <span style="font-weight:500;font-size:13px;color:${C.footText}">by QVMPXT</span>` : ''}</p>`);
  if (S.tagline) foot.push(`<p style="margin:4px 0 0;font-size:13px;line-height:1.6;color:${C.footText}">${E(one(S.tagline, 120))}</p>`);
  foot.push(`<p style="margin:8px 0 0;font-size:10.5px;line-height:1.5;letter-spacing:.14em;text-transform:uppercase;font-weight:700;color:${C.cyan}">${E(cmd)}</p>`);
  if (footerLinks.length) foot.push(`<p style="margin:18px 0 0;font-size:14px;line-height:2">${footerLinks.map((l) => `<a href="${E(l.url)}" target="_blank" style="color:${C.footLink};text-decoration:underline">${E(l.label)}</a>`).join('&nbsp;&nbsp;·&nbsp;&nbsp;')}</p>`);
  if (supBtns.length) foot.push(`<p style="margin:${footerLinks.length ? 2 : 18}px 0 0;font-size:13.5px;line-height:1.9;color:${C.footText}">${E(L1('Support', 'সহায়তা'))}: ${supBtns.map((b, i) => `<a href="${E(b.url)}" target="_blank" style="color:${C.footLink};text-decoration:underline">${E(i === 0 && supMail ? supMail : b.label + (supWa ? ' +' + supWa : ''))}</a>`).join('&nbsp;&nbsp;·&nbsp;&nbsp;')}</p>`);
  foot.push(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td height="1" style="border-top:1px solid ${C.footLine};font-size:0;line-height:0;padding-top:0">&nbsp;</td></tr></table>`);
  foot.push(`<p style="margin:14px 0 0;font-size:13px;line-height:1.75;color:${C.footText}">${S.footerNote ? E(one(S.footerNote, 300)) + '<br>' : ''}${dual('If you did not expect this email you can safely ignore it.', 'এই ইমেইলটি আপনার কাছে অপ্রত্যাশিত হলে নির্দ্বিধায় উপেক্ষা করুন।')}</p>`);
  foot.push(`<p style="margin:12px 0 0;font-size:12px;line-height:1.8;color:${C.footDim}">${ref ? `Ref. ${E(ref)} · ` : ''}${E(when)}<br>${to ? `${E(L1('Sent to', 'প্রাপক'))}: ${E(to)}<br>` : ''}${E(L1('Sent by', 'প্রেরক'))} ${E(brand)} · QVMPXT Core High-Command · © ${year} QVMPXT</p>`);
  blocks.push(`<tr><td class="qv-px" bgcolor="${C.footBg}" style="background:${C.footBg};border-top:1px solid ${C.footLine};${px}padding-top:32px;padding-bottom:34px;font-family:${F};color:${C.footText}">${foot.join('')}</td></tr>`);

  const html = `<!DOCTYPE html>
<html lang="${lang === 'en' ? 'en' : 'bn'}" xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="x-apple-disable-message-reformatting">
<meta name="format-detection" content="telephone=no,address=no,email=no,date=no,url=no">
<meta name="color-scheme" content="${C.dark ? 'dark' : 'light'}">
<meta name="supported-color-schemes" content="${C.dark ? 'dark' : 'light'}">
<title>${E(title)}</title>
<!--[if mso]><xml><o:OfficeDocumentSettings><o:AllowPNG/><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml><![endif]-->
<style>${css}</style>
</head>
<body class="qv-canvas" style="margin:0;padding:0;width:100%;background:${C.canvas};background-image:${C.canvasImg};font-family:${F}">
<div style="display:none;font-size:1px;line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;mso-hide:all">${E(pre)}${'&zwnj;&nbsp;'.repeat(40)}</div>
<table role="presentation" class="qv-canvas" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="${C.canvas}" style="background:${C.canvas};background-image:${C.canvasImg}"><tr><td align="center" style="padding:28px 12px">
<!--[if mso]><table role="presentation" width="600" align="center" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->
<table role="presentation" class="qv-wrap" width="600" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:600px;border-collapse:separate;border-radius:18px;overflow:hidden;border:1px solid ${C.dark ? C.line : C.barLine};box-shadow:${C.shadow}">
${blocks.join('\n')}
</table>
<!--[if mso]></td></tr></table><![endif]-->
</td></tr></table>
</body>
</html>`;

  /* ───── plain-text twin ───── */
  const rule = '='.repeat(40), thin = '-'.repeat(40), T = [];
  T.push((byQv ? brand.toUpperCase() + ' · ' : '') + 'QVMPXT CORE HIGH-COMMAND', rule);
  T.push(`${emoji} ${typeLabel.toUpperCase()}  |  ${L1('Priority', 'অগ্রাধিকার')}: ${prTxt}`, '', title.toUpperCase(), summaryTxt, '');
  if (inst) T.push(`${L1('Recipient', 'প্রাপক')}: ${inst}`);
  T.push(`${L1('Type', 'ধরন')}: ${typeLabel}`, `${L1('Sent', 'প্রেরণের সময়')}: ${when}`);
  if (ref) T.push(`${L1('Reference', 'রেফারেন্স')}: ${ref}`);
  for (const f of facts) T.push(`${one(f.label, 30)}: ${one(f.value, 160)}`);
  T.push(thin, '');
  if (greetName) T.push(greetName, '');
  T.push(bodyT, '');
  if (co) T.push(`${co.emoji} ${co.title.toUpperCase()}`, co.text, '');
  for (const c of sections) T.push(`${c.emoji ? one(c.emoji, 8) + ' ' : ''}${one(c.title, 80)}`, c._t || '', '');
  if (steps.length) T.push(one(S.stepsTitle, 80) || qvxT(lang, 'Getting started', 'শুরু করুন'), ...steps.map((s, i) => `${i + 1}. ${qvxPlainInline(s)}`), '');
  if (btns.length) T.push(...btns.map((b) => `${bl(b)}:\n${b.url}`), '');
  if (actions.length) T.push(qvxT(lang, 'Quick actions', 'দ্রুত করণীয়'), ...actions.map((b) => `${bl(b)}:\n${b.url}`), '');
  if (help) T.push(`${L1('Need a hand?', 'সহায়তা লাগবে?')} ${L1('Our team is just one message away.', 'আমরা আছি আপনার পাশে—একটি বার্তা পাঠালেই হবে।')}`, ...[supMail && `Email: ${supMail}`, supWa && `WhatsApp: +${supWa}`].filter(Boolean), '');
  T.push(`${signLine},`, 'QVMPXT Core High-Command', brand + (byQv ? ' · QVMPXT' : ''), '', thin);
  if (S.tagline) T.push(one(S.tagline, 120));
  if (supBtns.length) T.push(`${L1('Support', 'সহায়তা')}: ${[supMail, supWa && 'WhatsApp +' + supWa].filter(Boolean).join(' · ')}`);
  if (S.footerNote) T.push(one(S.footerNote, 300));
  T.push(dualTxt('If you did not expect this email you can safely ignore it.', 'এই ইমেইলটি আপনার কাছে অপ্রত্যাশিত হলে নির্দ্বিধায় উপেক্ষা করুন।'));
  T.push([ref && 'Ref. ' + ref, when].filter(Boolean).join(' · '), `${L1('Sent by', 'প্রেরক')} ${brand} · QVMPXT Core High-Command · © ${year} QVMPXT`);
  const text = T.join('\n').replace(/\n{3,}/g, '\n\n').trim();
  return { html, text, preheader: pre, variant: vk };
}
async function sendVerify(env, u, base) {
  const t = await mintToken(env, 'ev', { email: u.email }, 86400), b = brandOf(env);
  return sendMail(env, u.email, `Verify your ${b} email`, mailHtml(b, 'Confirm your email address', `Hi ${u.name || ''}, tap the button to confirm this email for your ${b} account. The link works for 24 hours.`, `${base}/api/auth/verify?token=${t}`, 'Verify email'));
}
const securityMail = (env, u, what) => sendMail(env, u.email, `${brandOf(env)} security notice`, mailHtml(brandOf(env), 'Security notice', `${what} If this was not you, reset your password right away and contact the founder from the app menu.`, '', ''));
async function fireHook(h, event, payload) {
  const body = JSON.stringify({ event, id: rid(), at: Date.now(), ...payload });
  try {
    const sig = await hmac(h.secret, body);
    const r = await fetch(h.url, { method: 'POST', headers: { 'content-type': 'application/json', 'x-qvmpxt-signature': 'sha256=' + sig }, body, redirect: 'manual', signal: AbortSignal.timeout(5000) });
    return { status: r.status };
  } catch { return { status: 0, error: 'Delivery failed' }; }
}
async function notifyOwnerHook(env, ctx, email, event, payload) {
  const h = await one(env, 'SELECT url,secret FROM hooks WHERE owner=?', email);
  if (h) background(ctx, fireHook(h, event, payload));
}

// ---------- workspace, RBAC, audit ----------
// Resolve which workspace a user works in and with which role. Done on every authenticated request (least privilege, no cached roles).
async function wsInfo(env, u) {
  const t = await one(env, 'SELECT owner,role,accepted FROM teams WHERE email=?', u.email);
  if (t && t.accepted && ROLES.includes(t.role)) {
    const o = await one(env, 'SELECT * FROM users WHERE email=?', t.owner);
    if (o) { u.ws = t.owner; u.role = t.role; u.eff = o; return u; }
  }
  u.ws = u.email; u.role = 'Admin'; u.eff = u; return u;
}
const chainHash = (prev, r) => sha([prev, r.at, r.actor, r.action, r.target, r.owner].join('|'));
// every sensitive action is appended here; rows are never updated or deleted (triggers enforce it) and each row hashes the previous one
async function audit(env, owner, actor, action, target = '') {
  try {
    const last = await one(env, 'SELECT hash FROM audit_log WHERE owner=? ORDER BY seq DESC LIMIT 1', owner), prev = last ? last.hash : '';
    const r = { owner, at: Date.now(), actor: String(actor).slice(0, 120), action: String(action).slice(0, 60), target: String(target || '').slice(0, 200) };
    await run(env, 'INSERT INTO audit_log(owner,at,actor,action,target,prev,hash) VALUES(?,?,?,?,?,?,?)', owner, r.at, r.actor, r.action, r.target, prev, await chainHash(prev, r));
  } catch (e) { await sentry(env, e, { where: 'audit' }); }
}
async function chainCheck(rows) { let prev = ''; for (const r of rows) { if (r.prev !== prev || r.hash !== await chainHash(prev, r)) return r.seq; prev = r.hash; } return 0; }

// ---------- domain logic ----------
const planOf = (u) => { const x = u.eff || u; return x.plan !== 'free' && x.plan_until && x.plan_until < Date.now() ? 'free' : x.plan; };
const capOf = (u) => PLANS[planOf(u)] || FREE;
async function roll(env, u) { const p = new Date().toISOString().slice(0, 7); if (u.period !== p) { u.period = p; u.used = 0; await run(env, 'UPDATE users SET period=?,used=0 WHERE email=?', p, u.email); } return u; }
const payInfo = (u) => parse(u.pay_json, {});
const profileOf = (u) => ({ logo: u.logo || '', email: u.email, name: u.name, phone: u.phone || '', company: u.company || '', addr: u.addr || '', cur: u.cur || 'USD', pay: payInfo(u), mfa: !!u.totp_on, social: u.social || '', verified: !!u.email_verified });
const cleanItems = (a) => (Array.isArray(a) ? a : []).slice(0, 50).map((i) => ({ name: String((i && i.name) || 'Item').slice(0, 100), qty: clamp(+(i && i.qty) || 1, 0.01, 1e6), price: clamp(+(i && i.price) || 0, 0, 1e9) })).filter((i) => i.name.trim());
const subOf = (items) => +items.reduce((a, i) => a + i.qty * i.price, 0).toFixed(2);
const splitCommission = (gross) => { const c = Math.round(gross * 100), f = Math.round(c * COMMISSION_PCT / 100); return { gross: c / 100, fee: f / 100, net: (c - f) / 100 }; };
const quoteView = (q) => ({ dueAt: q.due_at || 0, reminders: q.remind_n || 0, id: q.id, kind: q.kind, title: q.title, client: q.client, clientEmail: q.client_email, currency: q.currency, items: parse(q.items, []), tax: q.tax, total: q.total, sats: q.sats, notes: q.notes, status: q.status, views: q.views, signups: q.signups, acceptedBy: q.accepted_by, acceptedAt: q.accepted_at, paidAt: q.paid_at, created: q.created, url: `/s/${q.id}`, pdf: `/s/${q.id}/pdf` });

async function logHistory(env, e) {
  const id = e.id || rid(), at = e.at || Date.now();
  await run(env, 'INSERT INTO history(id,owner,type,title,summary,detail,at) VALUES(?,?,?,?,?,?,?)', id, e.owner, e.type, String(e.title).slice(0, 80), String(e.summary || '').slice(0, 300), JSON.stringify(e.detail || {}).slice(0, 8000), at);
  await run(env, 'DELETE FROM history WHERE owner=? AND id NOT IN (SELECT id FROM history WHERE owner=? ORDER BY at DESC LIMIT ?)', e.owner, e.owner, HISTORY_PER_USER);
  return { id, at };
}
// documents belong to the workspace (u.ws), so every member sees the same quotes
async function createQuote(env, u, b, kind = 'quote') {
  const items = cleanItems(b.items); if (!items.length) throw httpErr(400, 'Add at least one line item');
  const cur = CURRENCIES.includes(b.currency) ? b.currency : 'USD', tax = clamp(+b.tax || 0, 0, 40), sub = subOf(items), total = +(sub * (1 + tax / 100)).toFixed(2);
  if (!(total > 0)) throw httpErr(400, 'Total must be above zero');
  const sats = clamp(Math.round(+b.sats || 0), 0, 1e9), id = rid(6), now = Date.now(), title = String(b.title || (kind === 'invoice' ? 'Invoice' : 'Quotation')).slice(0, 80);
  const client = String(b.client || '').slice(0, 80), ce = emailOk(String(b.clientEmail || '').trim()) ? String(b.clientEmail).trim() : '';
  await run(env, 'INSERT INTO quotes(id,owner,kind,title,client,client_email,currency,items,tax,total,sats,notes,status,created,due_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', id, u.ws, kind, title, client, ce, cur, JSON.stringify(items), tax, total, sats, String(b.notes || '').slice(0, 1000), 'sent', now, now + clamp(Math.round(+b.dueDays || 14), 1, 365) * 864e5);
  await logHistory(env, { owner: u.ws, type: kind, title, summary: `${items.length} item(s), total ${money(total, cur)}${client ? ' for ' + client : ''} by ${u.email}`, detail: { quoteId: id, url: `/s/${id}`, pdf: `/s/${id}/pdf`, client, total, currency: cur, by: u.email }, at: now });
  await audit(env, u.ws, u.email, kind + '.create', id);
  return { id, url: `/s/${id}`, pdf: `/s/${id}/pdf`, total, currency: cur, kind };
}
function auditRows(rows) {
  const am = rows.map((x) => +x.amount || 0), mean = am.reduce((a, b) => a + b, 0) / am.length;
  const sd = Math.sqrt(am.reduce((a, b) => a + (b - mean) ** 2, 0) / am.length) || 1, seen = new Set(), out = [];
  rows.forEach((x, i) => {
    const f = (rule, severity, detail) => out.push({ row: i + 1, id: x.id, rule, severity, detail }), a = +x.amount || 0;
    if (seen.has(x.id)) f('duplicate-id', 'high', 'Same id appears twice'); seen.add(x.id);
    if (a > 10000 && !x.approvedBy) f('approval-required', 'high', 'Over 10,000 without approver');
    else if (a > 1000 && !x.approvedBy) f('missing-approver', 'medium', 'No approver on file');
    const d = new Date(x.date); if (!isNaN(d) && [0, 6].includes(d.getUTCDay())) f('weekend-entry', 'low', 'Posted on a weekend');
    const z = (a - mean) / sd; if (Math.abs(z) > 1.9) f('statistical-outlier', 'high', `Amount is ${z.toFixed(1)} standard deviations from the average`);
  });
  const w = { high: 25, medium: 12, low: 4 };
  return { checked: rows.length, flagged: out.length, mean: +mean.toFixed(2), sd: +sd.toFixed(2), score: Math.min(100, out.reduce((s, f) => s + w[f.severity], 0)), findings: out };
}

// ---------- AI: Claude with tool use, vision, BYOK ----------
const ITEMS_SCHEMA = { type: 'array', description: 'Line items', items: { type: 'object', properties: { name: { type: 'string' }, qty: { type: 'number' }, price: { type: 'number', description: 'Unit price' } }, required: ['name', 'qty', 'price'] } };
const DOC_PROPS = { title: { type: 'string' }, client: { type: 'string' }, clientEmail: { type: 'string' }, currency: { type: 'string', enum: CURRENCIES }, items: ITEMS_SCHEMA, tax: { type: 'number', description: 'Tax percent 0-40' }, notes: { type: 'string' } };
const TOOLDEFS = {
  create_quotation: { name: 'create_quotation', description: 'Create a shareable quotation link and a downloadable PDF for a client. Returns the link, the PDF path and the total.', input_schema: { type: 'object', properties: DOC_PROPS, required: ['title', 'items'] } },
  generate_invoice: { name: 'generate_invoice', description: 'Create a shareable invoice link and a downloadable PDF. Use only amounts the user stated.', input_schema: { type: 'object', properties: DOC_PROPS, required: ['title', 'items'] } },
  audit_dataset: { name: 'audit_dataset', description: 'Audit records for duplicate ids, missing approvals, weekend postings and statistical outliers.', input_schema: { type: 'object', properties: { rows: { type: 'array', items: { type: 'object' } } }, required: ['rows'] } },
  save_memory: { name: 'save_memory', description: 'Remember a short fact for future runs of this agent (client preferences, rates, terms).', input_schema: { type: 'object', properties: { note: { type: 'string' } }, required: ['note'] } },
  recall_memory: { name: 'recall_memory', description: 'List saved memory notes for this agent.', input_schema: { type: 'object', properties: {} } },
  send_webhook: { name: 'send_webhook', description: "Send a signed event to the workspace's saved webhook endpoint. Use for notifications the user asked for.", input_schema: { type: 'object', properties: { message: { type: 'string' }, data: { type: 'object' } }, required: ['message'] } },
};
async function execTool(env, u, agent, name, a) {
  a = a && typeof a === 'object' ? a : {};
  if (name === 'create_quotation' || name === 'generate_invoice') {
    if (u.role === 'Viewer') return { error: 'Viewer role cannot create documents' };
    try { const r = await createQuote(env, u, a, name === 'generate_invoice' ? 'invoice' : 'quote'); return { ...r, note: 'Share this link with the client. The PDF path can be opened or downloaded.' }; } catch (e) { return { error: e.message }; }
  }
  if (name === 'audit_dataset') { const rows = (Array.isArray(a.rows) ? a.rows : []).slice(0, 2000).map((x) => (x && typeof x === 'object' ? x : {})); if (!rows.length) return { error: 'No rows' }; const r = auditRows(rows); r.findings = r.findings.slice(0, 30); return r; }
  if (name === 'save_memory') { if (u.role === 'Viewer') return { error: 'Viewer role cannot save memory' }; const note = String(a.note || '').trim().slice(0, 400); if (!note) return { error: 'Empty note' }; await run(env, 'INSERT INTO agent_memory(id,owner,agent_id,note,at) VALUES(?,?,?,?,?)', rid(), u.ws, agent.id, note, Date.now()); await run(env, 'DELETE FROM agent_memory WHERE owner=? AND agent_id=? AND id NOT IN (SELECT id FROM agent_memory WHERE owner=? AND agent_id=? ORDER BY at DESC LIMIT 50)', u.ws, agent.id, u.ws, agent.id); return { saved: true }; }
  if (name === 'recall_memory') return { notes: (await all(env, 'SELECT note,at FROM agent_memory WHERE owner=? AND agent_id=? ORDER BY at DESC LIMIT 20', u.ws, agent.id)).map((r) => r.note) };
  if (name === 'send_webhook') {
    if (u.role === 'Viewer') return { error: 'Viewer role cannot send webhooks' };
    const h = await one(env, 'SELECT url,secret FROM hooks WHERE owner=?', u.ws); if (!h) return { error: 'No webhook endpoint is saved. Add one under Developer > Webhook first.' };
    const message = String(a.message || '').trim().slice(0, 2000); if (!message) return { error: 'Empty message' };
    const data = a.data && typeof a.data === 'object' && JSON.stringify(a.data).length <= 6000 ? a.data : undefined;
    const r = await fireHook(h, 'agent.message', { agent: agent.name, message, data });
    return r.status >= 200 && r.status < 300 ? { delivered: true, status: r.status } : { delivered: false, status: r.status, error: r.error || 'The endpoint did not accept the event' };
  }
  return { error: 'Unknown tool' };
}
async function anthropic(env, key, body) {
  let res, j;
  try { res = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' }, body: JSON.stringify({ model: env.MODEL || 'claude-sonnet-5-5', ...body }), signal: AbortSignal.timeout(45000) }); j = await res.json(); } catch { throw httpErr(502, 'The model did not respond in time'); }
  if (!res.ok) throw httpErr(502, String((j.error && j.error.message) || 'Model request failed').split(key).join('***').slice(0, 200));
  return j;
}
const BYOK = { openai: ['https://api.openai.com/v1/chat/completions', 'gpt-4o-mini'], deepseek: ['https://api.deepseek.com/chat/completions', 'deepseek-chat'], claude: ['https://api.anthropic.com/v1/messages', null] };
function byokOf(b) {
  if (!b) return null;
  const provider = String(b.provider || '').toLowerCase(), key = String(b.key || '').trim();
  if (!BYOK[provider]) throw httpErr(400, 'Provider must be openai, claude or deepseek');
  if (!/^[\w.-]{8,200}$/.test(key)) throw httpErr(400, 'That API key does not look valid');
  return { provider, key };
}
async function openaiCompat(byok, system, input) {
  const [endpoint, model] = BYOK[byok.provider]; let res, j;
  try { res = await fetch(endpoint, { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + byok.key }, body: JSON.stringify({ model, max_tokens: 900, messages: [{ role: 'system', content: system }, { role: 'user', content: input }] }), signal: AbortSignal.timeout(30000) }); j = await res.json(); } catch { throw httpErr(502, 'Your provider did not respond in time'); }
  if (!res.ok) throw httpErr(502, String((j.error && (j.error.message || j.error)) || 'Provider rejected the request').split(byok.key).join('***').slice(0, 200));
  return { text: String((((j.choices || [])[0] || {}).message || {}).content || ''), tokens: (j.usage && j.usage.total_tokens) || 0 };
}
async function runAgent(env, u, agent, input, byok) {
  const t0 = Date.now(), steps = [{ step: 'plan', at: 0, note: 'Read task, memory and recent runs' }];
  const mem = await all(env, 'SELECT note FROM agent_memory WHERE owner=? AND agent_id=? ORDER BY at DESC LIMIT 10', u.ws, agent.id);
  const past = await all(env, 'SELECT input,output FROM runs WHERE owner=? AND agent=? ORDER BY at DESC LIMIT 3', u.ws, agent.name);
  let system = agent.prompt + `\n\nToday is ${new Date().toISOString().slice(0, 10)}. The user's default currency is ${u.cur === 'BDT' ? 'BDT' : 'USD'}. Never invent facts or prices.`;
  if (mem.length) system += '\n\nSaved memory:\n- ' + mem.map((m) => m.note).join('\n- ');
  if (past.length) system += '\n\nRecent runs (newest first):\n' + past.map((r) => `Input: ${String(r.input).slice(0, 200)}\nOutput: ${String(r.output).slice(0, 300)}`).join('\n---\n');
  let text = '', tokens = 0;
  if (byok && byok.provider !== 'claude') {
    const r = await openaiCompat(byok, system, input); text = r.text; tokens = r.tokens;
    steps.push({ step: 'model', at: Date.now() - t0, note: `Dedicated Gateway (${byok.provider}); tools are available with Claude keys` });
  } else {
    const key = byok ? byok.key : env.ANTHROPIC_API_KEY;
    if (!key) throw httpErr(503, 'AI model is not configured. Add ANTHROPIC_API_KEY on the server, or connect your own API key.');
    const tools = agent.tools.filter((t) => TOOLDEFS[t]).map((t) => TOOLDEFS[t]), messages = [{ role: 'user', content: input }];
    for (let i = 0; i < 5; i++) {
      const j = await anthropic(env, key, { max_tokens: 1200, system, messages, ...(tools.length ? { tools } : {}) });
      tokens += ((j.usage && j.usage.input_tokens) || 0) + ((j.usage && j.usage.output_tokens) || 0);
      steps.push({ step: 'model', at: Date.now() - t0, note: byok ? 'Dedicated Gateway (claude)' : 'Model call' });
      const uses = (j.content || []).filter((c) => c.type === 'tool_use');
      if (j.stop_reason !== 'tool_use' || !uses.length) { text = (j.content || []).map((c) => c.text || '').join(''); break; }
      messages.push({ role: 'assistant', content: j.content });
      const results = [];
      for (const t of uses) { const out = await execTool(env, u, agent, t.name, t.input); steps.push({ step: 'tool', at: Date.now() - t0, note: `${t.name}${out.error ? ' failed: ' + out.error : ' ok'}` }); results.push({ type: 'tool_result', tool_use_id: t.id, content: JSON.stringify(out).slice(0, 6000) }); }
      messages.push({ role: 'user', content: results });
      if (i === 4) text = 'Stopped after 5 tool rounds. Check My history for what was created.';
    }
  }
  steps.push({ step: 'done', at: Date.now() - t0, note: 'Result ready' });
  return { text, steps, tokens: tokens || Math.ceil((system.length + input.length + text.length) / 4), ms: Date.now() - t0 };
}
async function lnInvoice(addr, sats) {
  const [name, host] = addr.split('@'), ms = sats * 1000, sig = () => AbortSignal.timeout(6000);
  try {
    const a = await (await fetch(`https://${host}/.well-known/lnurlp/${encodeURIComponent(name)}`, { signal: sig(), redirect: 'error' })).json();
    if (!a || a.tag !== 'payRequest' || !a.callback || ms < a.minSendable || ms > a.maxSendable) return null;
    const cb = new URL(a.callback); if (cb.protocol !== 'https:') return null;
    cb.searchParams.set('amount', String(ms));
    const b = await (await fetch(cb, { signal: sig(), redirect: 'error' })).json();
    return b && typeof b.pr === 'string' && /^ln(bc|tb)/i.test(b.pr) ? b.pr : null;
  } catch { return null; }
}


// ---------- Turnstile (bot protection for AI runs) ----------
async function turnstileOk(env, req, token) {
  if (!env.TURNSTILE_SECRET_KEY) return true; // not configured: /api/health and the readiness check report it
  token = String(token || ''); if (token.length < 10 || token.length > 2100) return false;
  try {
    const f = new URLSearchParams({ secret: env.TURNSTILE_SECRET_KEY, response: token }), ip = req.headers.get('cf-connecting-ip'); if (ip) f.set('remoteip', ip);
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: f, signal: AbortSignal.timeout(8000) });
    return !!(await r.json()).success;
  } catch { return false; }
}

// ---------- referrals: bonus managed runs for the referrer and the new user once the new email is verified ----------
async function applyRef(env, email, ref) {
  ref = String(ref || ''); if (!/^[\w-]{6,20}$/.test(ref)) return;
  const q = await one(env, 'SELECT owner FROM quotes WHERE id=?', ref);
  if (q) await run(env, 'UPDATE quotes SET signups=signups+1 WHERE id=?', ref);
  const owner = q ? q.owner : ((await one(env, "SELECT email FROM users WHERE ref_code=? AND ref_code!=''", ref)) || {}).email;
  if (owner && owner !== email) await run(env, "UPDATE users SET ref_by=? WHERE email=? AND ref_by=''", owner, email);
}
async function grantReferral(env, ctx, email) {
  try {
    const u = await one(env, 'SELECT email,name,ref_by,ref_paid,email_verified FROM users WHERE email=?', email);
    if (!u || !u.ref_by || u.ref_paid || !u.email_verified) return;
    const r = await run(env, 'UPDATE users SET ref_paid=1,bonus_runs=MIN(bonus_runs+?,?) WHERE email=? AND ref_paid=0', REF_NEW, BONUS_CAP, email);
    if (!r.meta || !r.meta.changes) return;
    await run(env, 'UPDATE users SET bonus_runs=MIN(bonus_runs+?,?) WHERE email=?', REF_BONUS, BONUS_CAP, u.ref_by);
    await audit(env, u.ref_by, 'system', 'referral.reward', `${email} verified: +${REF_BONUS} runs`);
    eventCard(env, ctx, '🎁', 'REFERRAL REWARD', [['👤', 'New user', u.name], ['📧', 'Email', email], ['🤝', 'Referrer', u.ref_by], ['⚡', 'Bonus runs', `+${REF_BONUS} referrer, +${REF_NEW} new user`]]);
    const rf = await one(env, 'SELECT name FROM users WHERE email=?', u.ref_by);
    await sendMail(env, u.ref_by, `You earned ${REF_BONUS} bonus runs on ${brandOf(env)}`, mailHtml(brandOf(env), 'Referral bonus', `Hi ${(rf && rf.name) || ''}, someone you referred just verified their account. We added ${REF_BONUS} bonus managed runs to your workspace.`, '', ''));
  } catch (e) { await sentry(env, e, { where: 'referral' }); }
}
// cash commission for the referrer, once, on the referred user's first approved plan payment
async function creditRef(env, ctx, rec) {
  try {
    const u = await one(env, 'SELECT email,name,ref_by FROM users WHERE email=?', rec.payer);
    if (!u || !u.ref_by || !(rec.amount > 0) || !CURRENCIES.includes(rec.currency)) return;
    const amt = Math.round(rec.amount * REF_PCT) / 100;
    const r = await run(env, 'INSERT OR IGNORE INTO ref_earn(id,referrer,referred,pay_id,amount,currency,at) VALUES(?,?,?,?,?,?,?)', rid(6), u.ref_by, u.email, rec.id, amt, rec.currency, Date.now());
    if (!r.meta || !r.meta.changes) return;
    await audit(env, u.ref_by, 'system', 'referral.commission', `${u.email} paid: ${amt} ${rec.currency}`);
    eventCard(env, ctx, '💸', 'REFERRAL COMMISSION', [['🤝', 'Referrer', u.ref_by], ['👤', 'Paid user', u.email], ['💰', 'Commission', `${amt} ${rec.currency} (${REF_PCT}%)`]]);
  } catch (e) { await sentry(env, e, { where: 'ref-commission' }); }
}
async function ensureRefCode(env, u) {
  if (u.ref_code) return u.ref_code;
  const code = 'r' + rid(5); await run(env, "UPDATE users SET ref_code=? WHERE email=? AND (ref_code='' OR ref_code IS NULL)", code, u.email);
  const row = await one(env, 'SELECT ref_code FROM users WHERE email=?', u.email); u.ref_code = (row && row.ref_code) || code; return u.ref_code;
}

// ---------- overdue reminders (called hourly from traffic, and from a cron trigger when one is configured) ----------
const BOT_UA = /bot|crawl|spider|preview|facebookexternalhit|whatsapp|slack|telegram|twitter|linkedin|skype|discord|embedly|curl|wget|python-requests|headless/i;
async function sweepOverdue(env, base, brand) {
  if (!base || !mailReadyEnv(env)) return 0;
  const now = Date.now(), DAY = 864e5; let sent = 0;
  const rows = await all(env, "SELECT * FROM quotes WHERE paid_at=0 AND status IN ('sent','accepted') AND client_email!='' AND remind_n<3 AND (CASE WHEN due_at>0 THEN due_at ELSE created+? END)<? AND (remind_at=0 OR remind_at<?) ORDER BY created LIMIT 15", 14 * DAY, now, now - 3 * DAY);
  for (const q of rows) {
    const claim = await run(env, 'UPDATE quotes SET remind_n=remind_n+1,remind_at=? WHERE id=? AND remind_n=?', now, q.id, q.remind_n);
    if (!claim.meta || !claim.meta.changes) continue;
    const owner = await one(env, 'SELECT name,company,email FROM users WHERE email=?', q.owner); if (!owner) continue;
    const seller = owner.company || owner.name, pay = q.status === 'accepted' || q.kind === 'invoice', link = `${base}/s/${q.id}`;
    const ok = await sendMail(env, q.client_email, `Reminder: ${q.title} from ${seller}`, mailHtml(brand, pay ? 'Payment reminder' : 'Following up on your quotation', `Hi ${q.client || ''}, a friendly reminder that "${q.title}" (${money(q.total, q.currency)}) from ${seller} ${pay ? 'is awaiting payment' : 'is still waiting for your reply'}. You can review it, accept and pay from the link below.`, link, pay ? 'View and pay' : 'View quotation'));
    if (!ok) { await run(env, 'UPDATE quotes SET remind_n=?,remind_at=? WHERE id=?', q.remind_n, q.remind_at, q.id); continue; }
    sent++;
    await sendMail(env, owner.email, `Reminder sent: ${q.title}`, mailHtml(brand, 'Overdue reminder sent', `We emailed ${q.client_email} a reminder about "${q.title}" (reminder ${q.remind_n + 1} of 3).`, link, 'Open link'));
    const h = await one(env, 'SELECT url,secret FROM hooks WHERE owner=?', q.owner); if (h) await fireHook(h, 'quote.reminder', { quote: q.id, to: q.client_email, n: q.remind_n + 1 });
  }
  return sent;
}
let LAST_SWEEP = 0;
async function maybeSweep(env, base, brand) {
  if (Date.now() - LAST_SWEEP < 6e5) return; LAST_SWEEP = Date.now();
  try { if (!env.QV_KV || await cooldown(env, 'cd:sweep', 3600)) return; await sweepOverdue(env, base, brand); } catch { /* never block a request */ }
}
// first open of a share link: count it, tell the owner (at most every 30 minutes per link)
async function trackView(env, ctx, qt, owner, base, brand) {
  await run(env, 'UPDATE quotes SET views=views+1,viewed_at=CASE WHEN viewed_at=0 THEN ? ELSE viewed_at END WHERE id=?', Date.now(), qt.id);
  try {
    if (!env.QV_KV || await cooldown(env, 'cd:qv:' + qt.id, 1800)) return;
    const who = qt.client || 'Your client';
    await sendMail(env, qt.owner, `👀 ${who} opened "${qt.title}"`, mailHtml(brand, 'Your link was just opened', `${who} is looking at "${qt.title}" (${money(qt.total, qt.currency)}) right now. Views so far: ${qt.views + 1}.`, base ? base + '/' : '', 'Open dashboard'));
    const h = await one(env, 'SELECT url,secret FROM hooks WHERE owner=?', qt.owner); if (h) await fireHook(h, 'quote.viewed', { quote: qt.id, views: qt.views + 1 });
  } catch { /* notifications are best effort */ }
}

// ---------- WebAuthn (passkeys): attestation "none", ES256 + RS256 ----------
function cborDecode(buf, off = 0) {
  if (buf.length > 16000) throw new Error('cbor too large');
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const rd = (o, depth) => {
    if (depth > 8) throw new Error('cbor too deep');
    const ib = buf[o++], mt = ib >> 5, ai = ib & 31; let n;
    if (ai < 24) n = ai;
    else if (ai === 24) { n = buf[o]; o += 1; }
    else if (ai === 25) { n = dv.getUint16(o); o += 2; }
    else if (ai === 26) { n = dv.getUint32(o); o += 4; }
    else if (ai === 27) { n = Number(dv.getBigUint64(o)); o += 8; }
    else throw new Error('cbor unsupported');
    switch (mt) {
      case 0: return [n, o];
      case 1: return [-1 - n, o];
      case 2: if (o + n > buf.length) throw new Error('cbor range'); return [buf.slice(o, o + n), o + n];
      case 3: if (o + n > buf.length) throw new Error('cbor range'); return [dec.decode(buf.slice(o, o + n)), o + n];
      case 4: { const a = []; for (let i = 0; i < n; i++) { const [v, no] = rd(o, depth + 1); a.push(v); o = no; } return [a, o]; }
      case 5: { const m = new Map(); for (let i = 0; i < n; i++) { const [k, o2] = rd(o, depth + 1), [v, o3] = rd(o2, depth + 1); m.set(k, v); o = o3; } return [m, o]; }
      case 7: return [n === 21 ? true : n === 20 ? false : null, o];
      default: throw new Error('cbor unsupported type');
    }
  };
  return rd(off, 0);
}
function coseToJwk(m) {
  const kty = m.get(1), alg = m.get(3);
  if (kty === 2 && alg === -7 && m.get(-1) === 1 && m.get(-2) && m.get(-3)) return { kty: 'EC', crv: 'P-256', x: b64u(m.get(-2)), y: b64u(m.get(-3)) };
  if (kty === 3 && alg === -257 && m.get(-1) && m.get(-2)) return { kty: 'RSA', n: b64u(m.get(-1)), e: b64u(m.get(-2)) };
  throw httpErr(400, 'This passkey uses an unsupported algorithm');
}
function derToRaw(sig) {
  let o = 2; if (sig[1] & 0x80) o = 2 + (sig[1] & 0x7f);
  const rd = () => { if (sig[o] !== 2) throw new Error('bad signature'); const l = sig[o + 1], s = o + 2; o = s + l; let v = sig.slice(s, s + l); while (v.length > 32 && v[0] === 0) v = v.slice(1); const out = new Uint8Array(32); out.set(v, 32 - v.length); return out; };
  const r = rd(), s = rd(); return concat(r, s);
}
const rpOf = (env, url) => { const base = baseOf(env, url), u = new URL(base); return { origin: u.origin, id: env.WEBAUTHN_RP_ID || u.hostname }; };
const rpHash = async (id) => new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(id)));
function waClient(cdB64, type, challenge, rp) {
  const raw = ub(cdB64), cd = parse(dec.decode(raw), null);
  if (!cd || cd.type !== type || !safeEq(cd.challenge || '', challenge) || cd.origin !== rp.origin) throw httpErr(400, 'Passkey check failed (challenge or origin did not match)');
  return raw;
}
async function parseAttestation(att, rpId) {
  let obj; try { obj = cborDecode(att)[0]; } catch { throw httpErr(400, 'Invalid passkey data'); }
  const ad = obj instanceof Map ? obj.get('authData') : null;
  if (!(ad instanceof Uint8Array) || ad.length < 55) throw httpErr(400, 'Invalid passkey data');
  if (!safeEq(hex(ad.slice(0, 32)), hex(await rpHash(rpId)))) throw httpErr(400, 'Passkey was made for a different site');
  const flags = ad[32];
  if (!(flags & 1) || !(flags & 4) || !(flags & 64)) throw httpErr(400, 'Passkey needs user presence and verification');
  const counter = new DataView(ad.buffer, ad.byteOffset + 33, 4).getUint32(0), o = 37 + 16, len = new DataView(ad.buffer, ad.byteOffset + o, 2).getUint16(0);
  if (!len || len > 1023 || o + 2 + len >= ad.length) throw httpErr(400, 'Invalid passkey data');
  const credId = ad.slice(o + 2, o + 2 + len); let cose; try { cose = cborDecode(ad, o + 2 + len)[0]; } catch { throw httpErr(400, 'Invalid passkey key'); }
  if (!(cose instanceof Map)) throw httpErr(400, 'Invalid passkey key');
  return { id: b64u(credId), jwk: coseToJwk(cose), counter };
}
async function verifyAssertion(jwk, rpId, authData, clientRaw, sig) {
  if (authData.length < 37 || !safeEq(hex(authData.slice(0, 32)), hex(await rpHash(rpId)))) return null;
  const flags = authData[32]; if (!(flags & 1) || !(flags & 4)) return null;
  const data = concat(authData, new Uint8Array(await crypto.subtle.digest('SHA-256', clientRaw)));
  let ok;
  if (jwk.kty === 'EC') ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']), derToRaw(sig), data);
  else ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']), sig, data);
  return ok ? { counter: new DataView(authData.buffer, authData.byteOffset + 33, 4).getUint32(0) } : null;
}

// ---------- real PDF (text only, Helvetica; non-Latin characters print as ?) ----------
const pdfText = (s) => String(s ?? '').replace(/৳/g, 'BDT ').replace(/[^\x20-\x7e]/g, '?').replace(/[\\()]/g, '\\$&');
function buildPdf(pages) {
  const objs = [], n = pages.length;
  objs[1] = '<< /Type /Catalog /Pages 2 0 R >>';
  objs[2] = `<< /Type /Pages /Kids [${pages.map((_, i) => `${5 + 2 * i} 0 R`).join(' ')}] /Count ${n} >>`;
  objs[3] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>';
  objs[4] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>';
  pages.forEach((c, i) => { objs[5 + 2 * i] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${6 + 2 * i} 0 R >>`; objs[6 + 2 * i] = `<< /Length ${c.length} >>\nstream\n${c}\nendstream`; });
  let out = '%PDF-1.4\n'; const off = [];
  for (let i = 1; i < objs.length; i++) { off[i] = out.length; out += `${i} 0 obj\n${objs[i]}\nendobj\n`; }
  const x = out.length;
  out += `xref\n0 ${objs.length}\n0000000000 65535 f \n` + off.slice(1).map((o) => String(o).padStart(10, '0') + ' 00000 n \n').join('') + `trailer\n<< /Size ${objs.length} /Root 1 0 R >>\nstartxref\n${x}\n%%EOF`;
  return enc.encode(out);
}
function quotePdf(brand, qt, owner, base) {
  const items = parse(qt.items, []), sub = subOf(items), taxAmt = +(qt.total - sub).toFixed(2), doc = qt.kind === 'invoice' ? 'INVOICE' : 'QUOTATION';
  const pages = []; let cur = '', y = 790;
  const txt = (s, x, size = 11, bold = false) => { cur += `BT /${bold ? 'F2' : 'F1'} ${size} Tf ${x} ${y} Td (${pdfText(s)}) Tj ET\n`; };
  const right = (s, xr, size = 11, bold = false) => txt(s, Math.max(40, Math.round(xr - pdfText(s).length * size * 0.54)), size, bold);
  const line = () => { cur += `0.8 g 50 ${y - 4} 495 0.6 re f 0 g\n`; };
  const page = () => { pages.push(cur); cur = ''; y = 790; };
  const cm = (n) => (qt.currency === 'BDT' ? 'BDT ' : 'USD ') + Number(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  txt(doc, 50, 22, true); y -= 26;
  txt(String(qt.title).slice(0, 70), 50, 14, true); y -= 20;
  txt('From: ' + String(owner.company || owner.name).slice(0, 60), 50); y -= 15;
  if (qt.client) { txt('For: ' + String(qt.client).slice(0, 60), 50); y -= 15; }
  txt('Date: ' + new Date(qt.created).toISOString().slice(0, 10) + '    Ref: ' + qt.id + (qt.due_at ? '    Due: ' + new Date(qt.due_at).toISOString().slice(0, 10) : ''), 50); y -= 15;
  txt('Status: ' + qt.status.toUpperCase(), 50); y -= 28;
  txt('Item', 50, 10, true); right('Qty', 360, 10, true); right('Price', 450, 10, true); right('Amount', 545, 10, true); y -= 4; line(); y -= 16;
  for (const i of items) {
    if (y < 110) page();
    txt(String(i.name).slice(0, 52), 50); right(String(+i.qty), 360); right(cm(i.price), 450); right(cm(i.qty * i.price), 545); y -= 17;
  }
  if (y < 150) page();
  line(); y -= 18;
  if (qt.tax) { right('Subtotal  ' + cm(sub), 545); y -= 15; right(`Tax ${+qt.tax}%  ` + cm(taxAmt), 545); y -= 18; }
  right('TOTAL  ' + cm(qt.total), 545, 14, true); y -= 30;
  if (qt.notes) for (const l of String(qt.notes).split('\n').slice(0, 12)) { if (y < 80) page(); txt(l.slice(0, 95), 50, 10); y -= 13; }
  y = 40; txt('Powered by ' + brand + (base ? '   |   Send quotations in 60 seconds: ' + String(base).replace(/^https?:\/\//, '') : ''), 50, 9);
  pages.push(cur);
  return buildPdf(pages);
}

// ---------- translations: Claude translates, protected terms are never touched ----------
function protectTerms(text, terms) {
  const map = [], re = new RegExp('(?<![\\w])(' + terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')(?![\\w])', 'g');
  return { out: text.replace(re, (t) => { map.push(t); return `⟦${map.length - 1}⟧`; }), map };
}
function restoreTerms(text, map) {
  let bad = false, seen = 0;
  const out = text.replace(/⟦\s*(\d+)\s*⟧/g, (_, i) => { if (map[i] === undefined) { bad = true; return ''; } seen++; return map[i]; });
  return bad || /[⟦⟧]/.test(out) || seen !== map.length ? null : out;
}
const langName = (l) => { try { return new Intl.DisplayNames(['en'], { type: 'language' }).of(l) || l; } catch { return l; } };
async function translateStrings(env, lang, items) {
  const terms = GLOSSARY.concat(String(env.GLOSSARY_EXTRA || '').split(',').map((s) => s.trim()).filter(Boolean)).sort((a, b) => b.length - a.length);
  const prot = {}; for (const { key, text } of items) prot[key] = protectTerms(text, terms);
  const payload = Object.fromEntries(Object.entries(prot).map(([k, v]) => [k, v.out]));
  const j = await anthropic(env, env.ANTHROPIC_API_KEY, { max_tokens: 6000, system: `You translate app user-interface strings into ${langName(lang)} (language code ${lang}). Reply with ONLY one JSON object that has exactly the same keys as the input. Keep tokens such as ⟦0⟧, {0}, %s, numbers and emoji exactly as they are and never translate text inside ⟦ ⟧. Keep each translation short, natural and suitable for a button or label.`, messages: [{ role: 'user', content: JSON.stringify(payload) }] });
  const txt = (j.content || []).map((c) => c.text || '').join(''), mt = txt.match(/\{[\s\S]*\}/), obj = parse(mt ? mt[0] : '', {}), out = {};
  for (const [k, v] of Object.entries(obj)) { if (!prot[k] || typeof v !== 'string') continue; const r = restoreTerms(v, prot[k].map); if (r !== null && r.length <= 200) out[k] = r; }
  return out;
}

// ---------- PWA assets ----------
const SW_SOURCE = (brand) => `// ${brand} service worker
const CACHE='qvmpxt-v9';
self.addEventListener('install',e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(['/','/manifest.webmanifest','/icon.svg'])).then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==CACHE).map(x=>caches.delete(x)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{
 const r=e.request,u=new URL(r.url);
 if(r.method!=='GET'||u.origin!==location.origin||u.pathname.startsWith('/api/')||u.pathname.startsWith('/s/')||u.pathname==='/sw.js')return;
 if(r.mode==='navigate'&&u.pathname!=='/')return;
 const key=r.mode==='navigate'?'/':r;
 const net=fetch(r).then(x=>{if(x.ok){const c=x.clone();caches.open(CACHE).then(h=>h.put(key,c))}return x});
 e.respondWith(caches.match(key).then(hit=>{if(hit){e.waitUntil(net.catch(()=>{}));return hit}return net}));
});`;
// real PNG app icons (brand logo on #03050C). Chrome needs fetchable 192/512 PNGs in the manifest to install a real app instead of a home-screen shortcut
const ICONS = { '/icon-192.png': 'iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAIAAADdvvtQAABleUlEQVR42u29d5heV3Uuvtba+5zzfdNn1KtVLPfeu40NxjY2Ns1AQhISAiHJDYGUX246AW5ubnITAiQQahJCKKEkVNMNxr03yepdI81o+lfP2Xut9/fHGQnDxZIIsizBrEfPY1vWM6M533tWfde72CVdNGMz9t81mXkEMzYDoBmbAdCMzQBoxmYANGMzNgOgGZsB0IzNAGjGZgA0YzM2A6AZmwHQjM0AaMZmADRjMzYDoBmbAdCMzQBoxmYANGMzNgOgGZsB0IzNAGjGZgA0YzMA+lk0Zhb3Q4/jh54IO0fMM0B5JvM/u+ARgRmgRDTrpJMXXnZVz6pVvruP2VGj2dy0dtdd393z5GOquv8Pz8DlRzzGn8G9MGYhAgAWWXLl81a+4udmX3xl3jEQlGJBasTQisXO9kRz7SObvvDpdV/5vKkxMxEBmAHNzzCAmJm59CVzTz/z3N/63Y7Lr2wknXEqoBlCtGDQ3ChXT0xRs45qV2phzT2rP/L3Ox69n4hYHGA0A6OfQQCxOJgSUdfCJWe/8TcX3/rzhctqYw2wN0g0szxSKxo4KkNZ4KyIRR6qXdn8rDV15xce/Of3TO7Z9fQvNWNOXPqzkO4QQIDPqme99lcv/N9/13H1C6dyazZyEm8gwBgMhXAi4kiJokGNDSI+5nGsYV0nnn3KlddUBaNb1mkI3/+yMx7oZyLdIVp8yeWnv+ktvZdfNdYq2o3ckWMiLVRYLIIiYjSKwkoWDBEoLAZ1KqIcTRuai9eFvZntXLf50/+09e6vq6HE0M9yYvTTC6CnpTsLzr3gzDf8Zt/zr62lHbWJmmMxJjEjBRkhgoygRIoYyAoVZc3V2urFW64UyCJBkgDT2K6m1f7uAlvvevKj7xp86vF9Ec2IMAOgn7Z0p3v+gjN++fXzX/va2DurNtlsm0AkU01UlaAGiiRgBlsEosYCVkCUrG0ogGAATIkLpkAGYZAzyzn6XllQnRz/1ice+8y/1SZGf2ZL/Z+2HGh/uiPOnfaa1170zndXr7+pblxvNHLnohBM2ZRZQCQiLCLEQmIKUyOl0i05chpBYBjDmIxYKFAMpIUV3irS4Il67D7jgtNvvLkSW8Pr1xiMmflnrOv4U+SBnhazll12+Tlv+p3Oy543GGMtLxJjE45snjhlZxFRNSVCNFJ4dpZHMrZgVADKWijlZIEtjzBh4zKnDmYAi7FFE5WMpB1z7qATFno3+NDDn3zv2vvuJCIRMeBnJL/+qQAQs4iYKhH1LVtx6Zt/b9EtLxmqVEcmayw+MkWmhCUhgkEBMhITByUDGZGClSkYArSAhogcVJAVZIXCyMGzgrTMc8QKU1IDaU4VJBXTPE5U51ZPXtw5cf8Xv/7h/zMxPEhEIs5+Bkr9Yz6E7a+Dqj29V/zmWy77679JL7lsR7M5UagmKYSdIRP2wsHMSETYMQFGBCEig5oRiUAoGkjIwJEoEoGJ2QyI0KhMbMQGwBHATskJq4XCYpJ05RO2bfvkvBPPveaWWxzCns1PxZ+NUv8Y9kD7k1aX+HNf/oqT3/AGO/3sva16s51zWlHyAAuRmBmRmrEIjInMkcQYHXFCTIoSItaGK4xysqiaI7bUAkU1R44DWTQh1rJeI2ZjGBiMoBSMwY6ootxsTFZ6/HGLe7pq65687YP3fOPzZUTDT2+pf0wCqMxVzYyITr766kv/6A+z887blYe9jTYnIs5ZJGYRCFTNlIhJhIhVwQAzM4jBHqBoqgYF5SYFWQEtDAHaBkXRXDWqgxCYDKSkEWQgcwyKMbBSQp4MpCaRPXwMKKZq/d10zmndYeSBL33oHVvWrfkpjmjHHoDEuTLdmX/CCVe/5c1Lbn7pnmrH7olxiBNJApkxCwQGA5QAApNjZhDFYMLsRBCVQGLgaMJMCrSjtmIRYYG4ANqQ6FxgixYVGo1BGsHGAtZgBBaQFlEgDiwkEo3aMYlpxdLQqLfi2MKlfacvt/X3fvJLn/jHRr02nV//dJX6x1IOtD8WZJ1d1/7ar93w3vfYxRfvrLUbrZCmqROBEIMZRAQlQARMBjh2RGRqKP0XwCJmYBCpaYwUIgdNiRNjMYMqFWq5Qo3AzCIiBGISBiOadwkbWYievSMRJVPLlDMlWKEhimVV6pna0x7c3Tzx9CuvvfHF0MbWjasBiMgMgJ6DdEf2xayLbrrpdR/+0JLXvGqr6d6pOlWqlnklGDPgjIiE4CgSgUjIszHMjIxYmIVADFiZkxgoRiGqZtXMZ9SMOlqLrTx1lSztIlDUSAQyVjMzYxJSCEggjljAFpTUhESIEBgqTMKBOJKoZt65WNmyYWxyonLZVTdfdMkFw7vXj+wd2vcyzISwI5Pu7CvRT7zgvBve8turbnjxLrNtzUlIIpy0mQqAxalZUah4H8miqpEQi0YiBTkhgEERMJiwsIKiJsQdLnHNYvyxx7Z/47aRJx+NtUkSVxmYO/+MixddeK31L2g2c21H04TNUTQxErAFEiMxUDQrVAty7JwKF+ajJeqcMvIgZhIrbJK3WkVzYtWqvpNPsSce/Y8vf+F942OjPx2J0VENIOdcSQhcuHTJz/3P/+/Ml79spNq1Y7LWZGdZkkcjEJiUWYULtahqLCRSRDXhqFAjIlYBonkjU2PnSMmK4FPfG2TsngfW/een9t7xFa6N/tB3z+YtW3zFzQsuu0nmL29PFNpm9glFkyiIBgNrpAiJzCoWQIW5oFXJUBgV5tVJMAqAGgX2mjSmpnzSWLWq58ST2w8+/Mn/+PR7Q4jMzMQGmwHQYU53yoCVVbJbf+2N1/3WbxSLF+6aqNeUNKlEltzMGGowoWAWQJFBLGYUzXJYAAwMEiMEC45ZjNgEQRNwh8/qW7ev/8S/7/ncx21i9/5I+f2/wb5PtHvJScfd+LrZF72wiQqmQtKWSAlAKKIjIjUU6uEE7C0pploSkJpjYyrgA0lghMAaKDhnKRXcbuWd3eHSq2ZVe9Z85vPv/u73vnFMl/pHHYCeXqJfe/OLX/k7v7304gs21MJwKDRNcnYhGozAKGBmBJbCNDJBXGExKilRMFMGnFelEAIBjjmCSLU3qfBoc8PXvrHzEx9pPHkfkZXf9Ue0+1imYcR+9iXXL7vpl7vmnhwmURSOIks0GEiRkKdCWS2l1EfWZqGtSJFSeGqphJSVEHMxligUxVFikZrNPctXuksu6xue+t6HPv5/N25ZXyakeqxFtKMLQPtj1mnnnftbf/I/z73uut2RtjZbTRGIK5jaVvLgUTqYqGRMKhKJ8hhNKBopSgyhMFMQERkJYsyc6zS3+457N3zsX8a+9zUuGs8InR8ckwBGREln35IX/sKiK19Ffl6caHNhUR2bpJxSO4qpU5HCfBnRWhG5SQFWInUoWNSJGUW1qA7eW6XdzK0YPfPc6gVXVu5+7BMf+Pjf19uNY67UP1oAtL+7MzB3zq/93ltu+uXXak/3jrFaQ1w7TQsiKApGZFZFIEShoAQSFc5VAxCYSoaGEQVDMCgIoBCisfRnHbZ9aM3H/nnTJz+Ksd1lmCTDoZF4mGV6TNu19NTlL3zt/NNfSLmvTbWdZaKpVzgF5SoFuABHFnUusLWCWJvUI69QIFY4EwtMgUmjmBO4Wm2wo2fvzS85fdbCkQ/+1//90nc+UxadBDomEqPnvowv+yLlx/PS1/zc333k/RfccN2eGAdbRax0qjgGMUiZQUxGDBH2gBAzCUeNYAaLEYwIBAOI2fmEwVBNk7Szpds+/5WH//Kte774cWrVD8Xx/LAB5XZYMbl3+JFvNkYHu+cv7p+9gIy1VVBUCiFhj0IFLCYIYKWKpJwnyCVh5ylybLsoYqmQIaoDCbTiM+Qdd9+5Pjb5137udZeeffaGHU8Nj+0Fwf3gztqMBzpQunPltS943W//5mUvuGY02K5Gs/A+Z1cwR7CaReJIrAwFGXFkyS1GYgUVFAuYMkeSoFSQChMr8hBFvE0Wg/c+svVT/7rnu7dR0frvQOcZIpqr9qy6/JWLzntV1nlcMdaShkr0WiBR75RdVA7GkZ1WqCBrFqyGCIlMgcgg5hw8RY0aQYiIo43BjoGpW28+7bRV6dfu/+QHvvbhHbt3HP2J0XPmgcQ5mAFYfsKqP/3rv/qd//W2uatW7plqTkXVtGLiSpYphEFl82+6jWyMQpUYwkJc0m6MiATsIAkbYAUoTTsa67c9+M53rv3Hv6mveZA0HqbBOEr6iIX2yKaHh5+6s5Lw/HkrsqQ3FC1PkVRTogTkouOYsJqPlpGXKBzFGSfErOSJncGDHQuZmWmaddfafM/Dj3V1ZDdceuWLLnlBtaf66MZHY4zMLCw4KimzzwGA9sesrFp54//8/Xf80z+suvD8XbXmWB6LNIksBgKxEhnIDES8L4KwminAIiwuWgRBmISEUQYw84hZlsV68dSn/uuhd7x17PYvUd5g5p/Q8fzIiMbMRXN899rvjO9e090/b86cpU5B0bwJB3jzDqkr4AJ8cBLEQZyxKCVEzuAVnsmX5EiYhcDcGXzlkfVPdHf7ebHj+Sdcc8t1N+8c2bZ511YQnHM/6wAqp0plzLr6lpve9sH3Xf3qW/dG7G22izRVn4CcEaNkuBMZ2AhEXKY7ZgYYi2NhGJiZUCZIvsx+qlmmytu+d+9df/H2TR98Txja+WPELGYW4X29byY+lPy63Pqoj+/YuvqrRWt88cKT+6rztCUuiqhxzJ2yFCRKCGbRHFHKkgKZSEIkZmJwQlRWl6om0jB9at26C846afKpod6hrp9/0a0nn3HC6u1rxibGyw/sqGoXHTkA7Y9Zx59+6u+/652v/dM/ktlztk3WW87FJA0kxCIQAhuZMSuRMhE7Yt6HATALMTERA0TE7JRIo6biO71sX/3U997z3gf/z/+uPfkQmR5izCoRQ08noWK6OivxcbCIRswCC6O7H9ux+c6OSrZgYEXVdaId2YyCJiRO94ctS5hS5YSo4lxCJEQw27fwWldrmbiJRm378Oabr7+ktm7PxKbWuQsuePmLXiJd/Mj6R6Pq/sbjzwqA9rdZu3p6f+FP/ujX3/V3s88+c8tYbTIYKh1GTkFMDGMDQFBCNCizMe9z8GBmJ0Jcfp4MgkARg3Ous5pisvbdD3zoW2/98+Fv3oZW/dBjFpefBJB1dq+6+oZl1968+IKr+pYcn09N5bVxIvAhDc9R4rDdGtu86VsjI4/19nTO7p3v4NA2DupVEmNvyJgqBG/sAUeUCAtL6UWhyhKj5UUsONFNOzdSR3HN1ec2t7d4MPgJvuXaF914w3W7Rwc37Nh89Ez1n90qbH+dJcyXvvQlN77pTQvOO2d3vd6KqGQdniSDJsyO2DHK3i8DAgKTMUciBRMTM5tBATBFwIijgRHSSjYy1Xjk9u888KEPDX/3DiI99Ji1n9DY2dN7wrUvmXPNzdmK09h1Ao5CxNjOkXtve+oL/zq5fQsd8i7z/hpNOFm19OozVrx8YfVC1KWYLCqoiHLClIAQHAMM1RgMZJKEYCFoHfkU6pNxrG6jTZuotbe97S0vv7z7uLhmNPPZVEc+78RZvFS+tPYb7/nk+x568pGnt15/CgG0vze44ozTX/Hnfzr/2mvHWqHdbidp1bEwqJK4BCogz8RA6p2AmFFmy2WT0IQBKAjlyoWpEswsSzJi99Bdd3/ng+/f8tWvcLv99M/vUBIXAEJ0/DXXn/Bzv8XHnd5oILZzITPAuSRzruqd1MY2fuHDqz/3/hjyH+vrT8OIKmcvf/lFK141x60IExzbxhEZOReIwCAj1qhaBA4mgakZmg1tTunUlI03eWKqOT5/XvPf/s+v84P1jroLVQSDdhQDp82zBfxPX/7g337kXWOT489t8/pZCWH7ie6zFi9+xR//8Yv/8h1y0ilbx6dyJk4zI1ECOzaDmZKwlWHOppuvQQggFikjGhmRKQisGoI6n3T3VAZ37vnPv3/PV9/2F+MP3c+xLNHp4GkvM8v0p7vknPOv+P0/X/TKN4x1zZts5hzNg6RcEwNT1NBuwVcWnXv5srPOixN7xwe3EUFEcKgRTUBh98TjW4buy1xl4awVnWlHEpSLAGYjBy2DmHOSqCHXwA5KobBYUBHQTlK3Z2Swf45ccd45zZFGkro0y7qyrsbYpDXCNRdfdeMLrhtrjq3esPY5jGiHG0DlJ1Qyv171yp97//tnv/DarcH2tPO0WoGwESkRmE0omJblVdnmATGjnG0xE4PIUHIIISCokki1t9pqFXd99guf+p9/tOGzn0Tjx0t3ykx5YPHSC3/rd05585/mi04ZayqZS+FThUeZa5V5Fpx3rLEZQrZg5alXXL9g8bKRretbU+UbfyilEIiYiJphfO3e7+yZXN+ddczpnF/hSlBjFiFlKmBRRJglWoxWRNICIVKRa4s4Zyc7h3dff8M50rLEBEKOpTutMkl9vDa7u//Wl778vHPOWb914+DQ7uckuT6cAJouloCFp57y8nf9/Rlv+p3tlY6d9VohzlcyGAhMIgZEVQPYezUzYhIphQpKPur0+gyRMiAMgxGSaqYmj9xx16f+5E/ufOfftXbtmC7vDw06TARAnLv4l99w8V/8LZ93xVgDMTdPqVOfaNl9gnjPxFDz4oVYvKQui3nRCjb7tAvOet5NVed2r39CYzi0Gm1/xLSR1pY1I98da+3u75ozJ5vHGj3gQJ4JVk7tTBFzDbkVkaNyUG2maXVofHTZyq6Tly7RiSLLEvIQb5IklUrVjBpTjbNOPes1t766v7/v3ocfyIv8CNf5hw1AzAzAp+nz3vjG69/9rnD6WesmapMw8y71jg0GEueJ2dScF5BoSYARJmZjBshEFBCAicpyjIFqmlolWbdh8xf/8q+++va3jj/5BMF+rBK99IgrLr70qnf8Ve+tvzBonc2pmPC+9QxmOAlEkVGS7QkQYidSItQxZ+KLehO+85RLnn/CuZe0x4f37txSRrRDq9GIWaLlu5pr1o7f5UgX9BxXSWZRTNWY2UAhBCVBRAysBYIihwSNqtCgIzc876Jib72zkhUuWgeQsaQ+yypZtVJvNpn4yisvv/55L1i9fu22XduPpB86PAAq0dPR0/Oy973/1N/6H1uC7W60iiQhJ8KMaCQJiBWAKZjUMB3IpiEkBhigAKQkMQOGapZmSTo2uPsrH/jwbW/7iy1fvw15Pl1X4+DpTtl5ImDuipVX/X9/dMYf/sn4guV7R1vOvIgr8xRiIlg0NaUyCSMiJiElBoSIWDyzN606hxBr7bw6d8k5l920aPGK4e1r65P7I9rBYcTERNTW2lNTd29tPCmOBnoGMu/NVBUiroh5oBiZAkJEHljNx5Rtz95dl15yypyu3tiOaWdKCXPFUwbOIBm71BNZc6Jx3ILjXnLjzY899cTGrZuOGIYOA4BKOYFqV9fL/+Efum968brxekHgJDUS58RiYPEmHkygsqcDY5LEGUhIRJhgZlou4ERAVX2SdHZlQ7uHv/Wxf//0n711zaf+PR8ZOfQSfX/nqXf27Gt/+03n/tnb6LxLdtaKdosqvsMxEZmwZwgrcYSLcNEciFiYpznzTCTEwuyMmdU4inOeHZrtVo55J5x93pXX9vV07tmyvt1uHnr+UcJovBh8cuJbO2qPpIyB6uKK69OYG3MOCw5ta0drBYqRi4R1bGJs6XF9l517emOylVWTpJq5iqfUOAU8GasYJ3D1iUZi/pYbX/zNu789OLz7yGDocABIBMDz3/yWeb/8uk2jE5pW4VzUWPZvmFhNhRGnExtiYfZiABsDTGIQUyqlMOCZers78lrrO5/+7Bfe/vYnPvqvrcFd5fzyEGNWWdMmSXLFq1513V/9VXrdjYNSnWxFL2niPIGIRErnAyNVRCMjMwGIDWRkQQErkwmBOZgjcWBn5IE0TT0QmnWWzuPPvvKsi66MzcnBbRvN7NBLIWYBYTTsXj15z97W9oHuubM6FhRqjWDBo0UN5TZbMLWQtAtr9nVVnnfF6Z4gVUaXSMrTTo2ETCwo55rGrLa32dfRd9JpJ3zqK58+Mv2hnxRAZYax8Pjjr/ubv11fFMFlcF7NDCZOiPfl1sTRTADvpVCNZkwOJSHMMzOZMZSraQbGY9+9/ctve/sj//iPzS2byeyH5wwHi1kATrjw/F/+wD+d8vo37Mq6RppK4rxzjoWJCRAiM5hGMkM0IRE4JmcgIMKMiYSZYMIkBIsKs8Ql5R4ZzBLvU06oQFHPOzpmXXTJdaeffO7w7q0jI7sPPaIRMZMYx6Gwae34vW0pZvXNzVxXHkJE0bIQpDBuB85V0Vmhm198qXdECbNzwgI1zYOYo8IkkrUKzik1PzkxecoZpz666bGnNq1z7llPqH9SAAkzgKte//qeF167vdWGzyJINXrnQFQWXCWjj4VAiAolMnYwEnFM0CKKcZpUOjqyse3bv/l//+aed/yvqccfmyZgHEq687RB27wli1/5Z3981V+8de/i454cGctdhV2FyYQANTJiIjNV1TJCWVQhB2OLVmr4lnmakJAZGYTYs4NCYyQjwXQTwsGlSKTg0AyNqWL+vJMuuvBFA/39O7ava7XqhxzRShhxG7XN9Xu3Tj3OEno7BtRJMxSFRaNYUliStLjppguyzO0T5DMEUG5om7UVhVEB12afs+bRZc71Jp/9+n8dAx4IAAvf8Af/c+/8eeNKnjNTEycsYkRRAWZxHqXMBZESB1BhJiwCZzmlSdLR1VHbO/rgv/37HX/8h3tuu43a7R+ru8NEMEuz9Po3/Oor3vOe9JIr1taLkcLSju7UJWwmTGYmwgBZUGZ2zjORRWUIIkyBkgYQjcECR0oCYXIlT9aL9+xIwUrCno0oDy5SRomjRAuqTba0nZ104sWXXfyCvDm1fdd6s1Jv6tBKfWIiqse9m+r3jOZbso5Kh+u1wGqODcKR3MS1zz9jbves2AgUYO3IbVCbKCfKobmKCnKSnMU4sHXO7fnEV/+jlbeebcGrw6BUPzBvfs+KFZtCZJdaMGKQiDGHqEZEJKQkRGCK0ZzzxkSGPAZFSLq6aHR022e/9cRH/3nigXumC7pD0/MuQVaW6KdeccX1f/gHsy+58KnJ5thEPUk7O5x3pqRBCcrCwjEYwC5NYlSLZkGJxABVCMAgaBSoRaLIzIkZl7/tiEwB5pQTB6PCQEwmRR6INGWfcEac5I18cGK8J5v/Cy9558Vn3PzFb/zDk+vvn25eGw5MByv/L5OAbEfjgaH2U6fMun5e50XIO4qcDC5v51PjDekm3+KYK3JoG5KDAiOQY6dmUOJIIOQjRU9H73GLjhubGi8L5KMaQL2zZ1NXtWFmLATjzKmpQBTlwIfV1HtvxsRJMIqmXmBE1WrHlq98ccP73te+/75yDnroMoPTgzbg+NNPv/4tv73g2muHsuqj4w2TtNqZYt9SqgkVERojgZ1LIlAUUaMRREiimlm5LG+GkCa+WvGkrmiFdqONyCI+4X3DcrNCNWX2zKRkJp44hmhWhAKZSsYpk29M5MXe+tKuy3/r1lPXbf/Op7/53h2Dm4hI2Bn0YPHMShgVWn90+NOzq48t7bu6s3N50UoLzRq1wmot1AsERm6ckxWGgixCDACUJBbqiIGi0uxe0D/vkX2+7agGUKW725IktiPEzJXcQIZRyd1RNeecATAhsmCRvGdYV5I++dGPbvlff47a5H7oHAp6ypzaVDu7u25+85svecMbhjs7NzRaQYFqpwtWOiV2ZMJ5oVGYU08RRREtThNSYzQFBETGakXqqTtN61s3bn3qsVYe5x536uwlJxaFNfOGIWF4eF+uJRaFsjqGeOIIEmUEc+YRqMhDSj6jKismhnLP1dNnveKsX7r8C/d84At3fbQIBXNJZLJDgBETYaS1fry1bUnvVf3VS2OrapEtj9aKhAraEW3lKJabRSNjIjYzI8cBCOC6pZIcgRzocACos4uSVFrmmIuyawKK5WMCiQgzhahsAgTxpGY91e4dn/rklnf8GepTZRfgkKDzNBL+RTe+6AW/+/vZ6WeuabdqjTYlGRG8KQTMTphjUFN4Scg0hGDGRmzMZqZqAMCssRCgr6fqxvds/MxHN9/26Xx0NxFt7pqz/JIXrXr+z/fMWZbnMbSMTBMvQhBiDQQ1Q8hEvDGbjwV5c6QoisjqM/NEwoWNbW/1JLN+4cw/v2Lltf9x9/vufOp2IpRd00PiqZEo5VsnvwZGd3oBR6LAISeGWgHkkGAITCqRiIMTRPNRA1vhKIcckV70YQBQUsmc92YgFgLMQERlClmyMIJaBGDBi5haNUnD+m0b3vv3qE/RjxmzACw58cQX/e7vLbvp+iGRHfVJS9NITkCMsiosV0bNDOJ8EYIRJczBTIliyXIkgaoFrXRXe6zY8+0vrv34BybXPjqdzhKhPrL56/+68+Hvnnjd65dedksc6IqjTd8y77yQBYnlckWAEdiUPJyFCAUpijwiaoVSZy4RaTWxa317Tsd5f3DJey9Z/p+ffOAD2/duPfSIVmZFQ/VHemefmLgktFRzsKkVoEgagMLMSBXTjVpTDg4MKI6MXuxhAJCUae+0hFc5yZKyPDUQgBjVgMRLNJD4apLt/OLnWutXkwgdWswqiUAd3V3Xv/HXL33DGyZmz1nTqAeCdHYGAJGT8vEJKQBA2EG4iBHEMGtBlUHk2IjVgkWXJn2JtFY//NDHP7zzW1/ct8Jc1n1cJg7FyNYnPvbHux748qprX7P45CuanIw126lyh0vERFVF4Yk1WGEqxpkkTCrEFKkogpiIklN2mtX3xPp2uWDWK8+//qr/WvuRTzz4YTM9lIgGMmZqx70TzbWOfWwCOZkqR8QCHMQKNSUrtWPVyIEDIIx4hIaphwFA5dpNuc5nBmaCGQgopQ5UFQRiUZQj91iv7bn9K4c4JNkfsy6+5eYX/t7vVc46Y8NUo15rUkenEIUYQFIyQZSpbcGRE3ZmFnVaOz5EjcQQHwC10CE0K+0Mgzs2fuIDGz73CWvUvp+8T1cr2FcUCcHG1t193/r7hy6+8eQbf63SvyKMx1qt6JSsIk7AWmgKzwpVFCFUKCGFkHOAFRYL4wAjEpeRZMM769U9Pb903B9f9eqrPnLfe+/ZeDcRHDuDHbBGYyLUis2IIbRVG+pdYgGkrBEW2QJUTUCmbEIpfLBWGo7QOPUwAKg8oxXU9s0aBGQoe12qIAZzVAUIiiSV2uC2fHAnHYz+VWrnAFh8wgkv/qM/Ou7GF+2BrRsfR1J1HSmpaYhEkMSXT9KEjZyqOSY1RLOS2AjhJEgeY4Giv6sj3b17++c/v/4z/17fsWkfdJ4hA4PtoxfGrXf/1+7Vd6264tUrznuJ61vYmmhKzoKsYq5cdhQIqYU8cHRaGAdO4BmKwudqBeeeJM0yjm54fX3Zgsv+6ooLvnvm5z905z9sH9q2fxp9gKcRbSoW7ZhDgguFMsQia4AGZmWNlkeDAg4EFGq+HY4MR/EwAEijqlJJSsC+yyZaFr7TqqblqpeQWcLc3r0jjI/SARHEzGZaqVZe8MbfOOsNb5icM/vhWh1J6tIeIYZq0JxExCcFRQjISIOBRKY5RrB9fXCYmcU0y5aY2/v1r93zvr+bWvPE/hHeQTMwwEpXmE/uffKL797+4NdOueZ1y05+EbeyMNFIKHXwRa4MysyJwYoITWIEBUuVyYFhVERR5zglYVTc3mFNJ+2axbdedN0ln9j0kY/d99EQwjNiCEREIbZiyMnEYjQFiWiERVIlihQiRMsdKCFDBEXFkZmFHQYARY151EjOA1AyAhHEuxAVxGYAG4ggjmBkQu1oefug5JBTLr7klW97uz/33I2t5lSzSZUKsWNiC9FYzbEI5ZaDhcFcDh+YQlBlUkKwKBCLYJdlfZk9/viD733Ptq9+njRO+5Uf4wWd5ksSMLV73b0f+4Mdp91xzuWvn9t3Ymssj7l2u4oEaIiiLCYxBB/FWcqRQywSQiJeIlswSRyEfcUn7Ke25cmugV9f+Qdnv/zsd3z5rcNTIwfyQzA2CtGQg4XZKAaYEpTNSFXY2MyFqE6DChfFPknIYwBAMbaVIpxYhHJkBiKIVWFgA2CkZgKwqqmDHmiuXs7SF5246k3//tGR3tnrpmqFl8wnBbEBbQtK5sQJuTwv2LlIMLWEvTKCBSKHyFFhJkqY1dsTB/dsed9H1//LP8XJ8e83nP4bwhfYtwIG2/Xkl4Y333XOhb988ik/n0pvrDVS8o6YIpcHoxikMXr1ogKQQcgxw2CaiBdj5Yg0NePdaycuOu3573xN369++Ffbef5MGErYebCZmULIkSK2jeFUEYOpsqmxSgQzUAR2+RE6q3gYmNiAlZpOwaBEEWbMIVpQm271SjnVJlODGu1/M575BzzvJbdMzZq1bXzUKqk6UWYjUpACCo6GdozMKTQxcsFxjUIbUUmKGCwGGLtqV181Hfr0v93xmlvWvOt/x8nx8v7yT3hQZ19Ek9Acv+/2v/vyZ391166vpD3cctZuRwmOCpboLJpabFk7otynJYtajsZCjKZmBoWRJJVK/54trTPSy64964UgCMuPyjHJlRN4M1KwcQimCotmShqgajHEqBSVVcmUQlQcMwAq51ygXDWPFhQKUaCsxGIsF6ockRzKsdEy9es74/RdQCPLWgRjiSSROBBytcgoCJHQJgQhUuMiOmVSry0xFVQrnb0d8uRDj77hdfe+5U219eump2aqh+mlBGCl2svePY985Ytv+vo3/2CysT6tdhWKqCZEAoE6ihmZs1KqiEVBzKxqUSGSRFNjMLkqevKddMHcC4meUROISUxNoxGcmZiSKcVIpmRGUAmRjFxUCZFDhMUjdL7MH5bnqYYQAeejcamcoEZQAVjgNAIgcUQkwAExy0xAVsmS+YtHlGtgNhImBRUEEKtIuetgRpAoiN4g7HPiel6IJH09vbpp4/aPfWTjv/1rXpuiZ++M1/cjWtyw/ovbt9599qm/cvrSm3tlXqNmmaYVZraCwSzelErHZTBxDiYGOJGAIvWeFK7t++PsMn4x8Y+o6kFmzOQNLgQzJTMOwdhElYNa2Q1SOFZoZKjQsdJILF/JEM0lZapXLumwRiUTMDEzTEtYwXAAt1cKGiSVinV0TkYLJqImSRLMlKAEI7ZybUPEKIIYJIE419jV2+EbzaEPvX/j+/+xVa6TOgfVZ/UI3P6Ilhej9z7yN5u3f/OiE3/1+FkvaNdJm+3eNEHuTIlJVM2cMBGLKLMBHqywyCpCrZaJZE5c1GfsAFrkWACRlDkqwTgouDwghLKNxSY+mpk5jXYM9YGYy/yGxIwcl3MMN72MYPDChZKV7xX2RfUDtbadehfEBbAnyskKU8+MckxRMlJJiFwRKUaGUH+ls7j99ife/c6993zv+yX6Edr5BaCl8xgefeSLd7/lxMUvvmDVzy/uOqk5zlV40wAR57zG6BPHTMrBiMicwXITpkTa4M6E8IxPxjlP5ENhFFGwqRIUasSlAg67Unk0mjkFgcyAY6UPxE5Qeh0DG5MTM2EStlK0h8zK0p7MmOMh0MSEgxMQk6OcTCNHcsQSDQEwgiOnquX+vDHmBNv+N2/b+JF/srxVFnJH/vQkvh/RirU7P7N96O4rTvr1k3tfwVNFl3eISiLknBqcE3FSGJgck1AAYFklVXUHeLEY4tSpEsCIpAEMByiRI4YqorLzJkpmFMGJstlBm7VHySiDWc1MzWAcJZqB2QEwg5owo+Q8GxhcdmwPBiAxLwoEIhMmc0ZcgAIsAEpkoSAq+Qvo7+wd+shH1r/vnd9Pd547idP9XcdmGPz6k3+Jk2df2HGN5SFzFTIq95kMNC3/6SCARHNCRdRCTQ40EHSkokYa1QKpmqmRCaYXkjgSE0VWR8KRnCqOmSqMiABmdqYMIyEmNYogJceejMnIQRCUzErJsYPGxEBoqwZwJC7FWQuztsaCLBBF4gJAFFWSqanhL3xuOuM5KtRxAZiwM7S2jH6FvakKMRtxVGjJTTAERYiqYBWXG4WDwd45MVAIqibBSEFBocbRqOxrKBCNCisV1inaEVosPBweCBSjmZLAaTSYchnMFUTGREYQETYiAylEHB1Y/0s4gnJD3Dccj4ZgVnaDDMTs1CDGllbqG9bU166mfTqvR4mBQMSNuFOqhIYEMw9PLBEGkCNnZKoEYjIjJlYUigP7eRCHSBRZjVWnhQDjdBJtSmwGIueIgqoeoT7i4SrjlSwQYrlbqsxkWi5bGTEBIMdSnusqz2wfLBEyohxoqxJTQhaMI6hspUQ1ZmOSCBiL1uuh1aCj0eC8kHPB4GAwnSZHM5mZlbNCghCVwkMRjAOVFwAkqiACxqYEkmgcTQGDGbik0IjBFFz+7hFIgg4PncOMy34rK5kZO0Y0ITI1YVGg9ElixAYmmXZAz+CGmMiYC0VJxiejoCj5RtNnmhQGg7EoklKM86g0JlaCAWpCRo7ZwGYQAiAap7lUIRqLC8+YGjIRSJjFaSQzhpXyo6SAlsc3ScASorKZKyfZxnaseCAYaVBTsghSMyjDC8pak8Aob+rAjNTKjj6xTKuJPZMH0rJhJIpIBjUQE09vBhqZsbGqJgYpjq7g9UNtUYMVioy9gMwQzDyLYdoJiZZvi5Q3fQ68uWEgMsRYSvKVch5kxFaWYYRgxtP3xlm/L3SPox5AzJGYI0nBRmCIlAsR5RRRmA0MkMEFcDQpDt4KimZGKA/FgUSJpOwjTdMcuRSwwnTuebQeuRFQggBXWBIplPu6KbOAolq5DSJEasTKuU7TyvAMT1mDWJx29mpG7MuMsIiRDGCO5ISESRVk5DDdVTrqtzJYHMRRVERAtXwJyEwwrfRMZgI2NSsiGYnz5fLXQYZiMFUjN504S5mawhisURnEBg3gkjx7lHogCayFSiBiKUVnpTw3XjqHCHNEFlVYtJwpPnOiYEqspeA9mZWbtqJmIaoTHxUR5PYtbYMExwqdg0tStNr0r1LT0GC0DyZlw92mr6EIOzqgCEEpPa/TNCKGAUYoGcRGGqNAoMblVQqwsBydMaw8hheYCoIQIsyUnPOFlbfyiIk8sxEJYDiQNjWYi2AcLAaA2ZRsmrFHwUhhIK+AGbkyJhipHSMhjIgNECaKSloeQWaUQk3lf4IsWrnjTRHMjvkg/adyRcyUhJmspOyTAUzMKgzsk5FG4lKSo9QDEUGZAlMBgll5UJU0GoxEALDBl4J6RsUB+6vCziCqFJUMVqp1BZv+WkwM5kLhiNVgRpGOzFbPYcqBzKDBmJkjASAlAQuRBSpPQRAzi0Mgi+UwVQ5c16nCDBZZWBBteoJmtk9aHFz+ImLjozaEEQOuJKLQtCgDEcAQKct4ETEwgR2xkhwghJX5ZGGkJgaowTHnEbHcwAcrKEKioRQ9KVSPGU40SNgEwcCwSOWgnIxgoAhMy4AxGBYBJSbhg/gMaKlhZkJW3nJiJnYQqJXHKEgVAUSECD5ac2hmBlMsd7BB0ShGyxybIqgysSdEVSFLhIuIA5PEQ0Q0LiJY2Kh0MxyJyMCEYKqAkAMRQAHHUCORSSMIQkZQwJQgnhnTJPtyHEZathnVDmFIztPXVsp0SokNBhVmVkIEGaZPTwigR/edUeGoUZkUpsQKikbGHJV84kAMNjIJRuGAQx6AVE0jopqwKyJYYih3lxzDUHI1HZUjbDtSWz2HhRNNKBSuBWJwhETHxCTl9UA4EQOYSeAsEmK55McHzj2BhCOxRnAKJR9NUZKA2AKRgaOwQQK8HsUhTIykMKSRVc2b46jqKRWhUgs2gryIAYqD0HfMVJULo1yjE85jFHFGojALJeOIYA5kZGwG0zLCHxshjKIqK1EkjkyRwDBjgliMxGCeVgC2CCqVeA74kYNII1kwLgU/1ChEIZKy81bAs2iMHM1ipKPYAxkCsQEcoxrEIkCs0VjgQKQQIjITMk+JO7COBlNQFMEUJb+RiSVGjWZkpExmBhUnJMKlozI9Vsp4AqJZYcrR1ByYiIlRjk7VovfeGKagQLEA9ODdLYskgbmcrIEkmkVigMEolJicMgU4L1pEHK2jDLOye2xM4pjV1LMTRSKsZV1BJESeJGNuysE60dFCtAhYiOUScBFNASZRopJ/pUHFE4MLVcUxshdmxghEEezYkytzWxKCGZugPG4BEBIxocgaD+5aWeGUUVAZ1CVw2QgQZg0UVb0IFXDG1FYcrcdpAQiVt1HBzAmxZ3JEKVhJBMSwxLFjqhD5fTrAz/xIUMTpjSQwW7SoBBKU299KVpZ1BiIu9NhJokUclKxgEiYYRVYz5wTGBLAxGU/r+waKbaXIxAc5vodg1lKJJCA15QhWgRGxIBAZKYEKhoF1egf5aEyBRBKmTDiJECYHcoAHMnZgZjImSoXFLCNkwgcAEBMpEMEKiVZKXkkw3jcWAzEDbOXQUZGrHRlS9GGhc5AFQ4CJEkxMpm96lS8BGJhuIlOEBSU7hGOAICvUx33/noOVmcigXDAbAeTVMXMsChy1ZTwhc5KSeXBKHEEJI2H2TOWugSPKhMksZRNmkB2gJVAUsVBTlFtBArLyUMS02pAYwUPNoI59QNkIORYorWYaoyKW4k5cUjhKiZ6ypUMCJoayRZKCKSof8DPn8h6hERsjGAEcpmcgArFCPTuLFjUKw1Snn9LRByODiRUVST1zwpR4l4AckRcxJmEIIRUm4Wrik32U6Gd6vdQQjdSg08IjUqg554MasUHhuGwxglzZfD1WqjCmCLggjlgdiTIzRzMzCIspMzPATKTGriAKduBGIoSNnBQcTVlVlC1SqRhDDFJiAkUomaqxHsXH1ZnEoUKakBfPrFJxUKGM2coTRQrPznnX6azrmTj15dthUJUcbCCz8roIBZCoqZWkc4kUCUrso+bVADpWyngCTM0KUzNLjI0VZgwymEVQeTjXCKJanlY+SBXGxFYoIgnYonlOYGCFlROyYIUplMD7VClLdhEfdU6ISZirIpWOrKJsiSClWG7oMIGEFKgICTQRl/qDDJjzGPOyODcQU9AQTb3zUQ2ITImZMUUnjqbH2cdMJ1oQKTRDVoHBNBqzs+lzsgQYxAk7i1BF2ZI+WBkPU7BJSc80GNQIzGA2np7UR4CIQWLMzlEMR+UoQ7IkVFLOFJKIC+JUnU8ciBgsokDVM4NTR86Bn/kdMEIeNI9mJc+BTA0hklG5FyYAl+l0WbxE0JEpTg9HDgQIiRWlzLszJScOZsYl+RLMZAQ2hvK+9IcPUr4QUzRTIxIzs6AJpxaVAFZiZTYysKoqhNnTUWnOcdUhUtHpUmJj4cQl7L2YCovBvBfHRkTewcuBkhagZH1yATYzRwAYLEHLbWDAtKSDKJljimRqx0gfiIiEOLZiqWYn7CJIlZxjVeNS8R0kYKgos8lB1ranVaoMZCjX4EkZZellXB5lghFUTYQ4ZXeUAihvN5A3epP50nbiJUkTocBJZCXHsGjE4oUJlDjy/iDSrRHW1hjZmEhNGaQKnt7sKOn5RMxQg6BUADkSrYrD8Z4553xoh6IVipYWbQstRZCiBQtikWNOGriU9Su3KukZ+EB4uvtnLpVRSiq0mk6vvxpiiKaRmMBkriPt6N13+uvoaSEaEw8Obv6X7/5R3r963rzYkbQTana4ojvVrkQrEitSdHjrTCyVwnPh5ICrgCyFhmAhWAxQVYsxaoiAlaZa/jMSGWCqpS7tsRHCYpYwRYQYTT17IRgzl4MZgIOqE2LhqMQgSf0zhbDpHEDYe4aUyvdEZd9x+iCcAgSClOLlMO6d07nwxPrebSSudF5HC4YIRPTozru3DD1x/fJbXrj01vm6MjaCEFy1YoWZMLE6RiZcSRwfZI2Cg5oSqSnUHISxX9/RiMmgsk8wV83MYHTMaCTmWbd6gzZzSrylZByZ2TkT8SCCGZxEMgNUKUAPMr0CHEV16gQenFv0wtDplWBhNmEQhMRUWy6ZfcVrWkPrpvZso2dPzOUnyKMnQ+2T6//trqHvvOr4X3zhwpt6tXuy3mLviBzY2ENzZN4zEws/44fOLqozo4jATEYqEIII7Yvs0HJA5lwkpIZ9ytlHfwgzaMc815G2qZlrCNZqcs4S1NoaWnlsF1qoFmaFxjxqsKKIOFgAAMiljhwRk3PMBHECJiIWJ6UMnrGKmWtA55y3/I0fWHXj67JqJ6Zv5PBzChpyIs6Jc1IyEYRlx+SOv3noHX9w72/eU3ytd46rpJZw7EqSzBElucs0JXeA9wqEEAOg5a2q0sWY6vSmnFl5opEwfVPiiM0HDwOAYozanS47NbO8iWDII7XVmjnaBRdq7UjBtF0gNxRkbSU76F4qwAzH5JkcnCu3GEy8c0IwOGYmRjAi1sTnoToRju+8/PfOfPN7551xQbnww+KeC+iwcwKQmqlO5yUAWEhYiPihvQ+95Zu/8ber/2y0Z+PAwsT5tqe86rkrTeTA9w9gUQuFlqeqy+wQpFoKdgioVNksNd5h5drTsRHCWP0k3IrLFj11++Mxn5WwkbRBxN6X+23sQURWLo15Q2HPuHtQ4idGsUISM47sHRvBiaoJMZhVFWBmcUFA1kqK1GVZ200MxqLnjOW/9K6VT379yf96z9T4CO3TxDxSRbuomioS7y857/jjj+sOhW3cPnXfo1tUI5VSkWCFfXLtf9y56863XPCmFy59EU8mxZQksEitA3zkBlUL4OmN8bJiMJRzRw81YWMyARxTtPLawzGSRCc+nQhFz7LuVZf3Pv6lXdzRhyhGImbi/TQ9jssLCI7YoTwWeACXlrcSzZOEgjcyY+emdfJsX24ejJQcCSKZUI5WTHzmOqVWjEz6/lWvvuAPLhj81ofWfvNztu9A+LP6Ou6DjqVJ+vMvv/y3XnPecV1DO9Y9ObknZC9YMoGz//Wrmz715YfNIMJCTMQ7a4O/+60/+PqKb7z+3NefvuCMDBjescvw/ez7h14rI1WKIAABZgR24pmpVCNgImbyKKVMjeEAK1H7bHfnD8PR3b6VK5NXvHh3aF11/LxN966tj4vzWTQFIMJmCjNHELCCiFzGk+2tn0dsPFM3SENYdNW1vOj4otn2nKgSVKdpjkalLDyiQYhIJCZkbBJBmkgGkclasxb7Fp35/FWnn94c2lwbGy5Tp2ejQCtvEZVs5hc+/8yPvvsX3/iKhZWhuzbc9d2hdTvb45PtyZ0DHZM3v2DVJRedtGFHfffwJIjEMRODaNP4lq9tuK3hppYsmf+Jxz+1cXyzsPwQgEpnk7jOJZ3Pi+3uiGlGkFC5TQBhKQ+KOhIhsLBzFUvH1zf/K4+1ZzsZPBwAWn5cxy23DKvN66pccML8p+56rKhH51MYCCIw0sBIqJRthatwrdj5RYv1Hwmg0mFUZs+e//wbJibqggSRydiJR0EwMSrv7ZBahBdniTNJjJgoGMxRJlnSkpHRHH3Lz7ry+oH+3rGda4tWc9/UDIcJOjyds4Iuv2jVO9/x0rf91tmz2o+uuf22TQ9taI5LVql29fu+2d0+sebU1hOW8CtuPn/2/AWPr9nTaBXlnIxZ2lo8uPuRr2z8+trR9dH0/yUl7gNQZXHXJVb0mkWGAsTEAvNEnsgTe3FG4lgdzHFnnu1cN/XZiOLZbo8dBgD1Ll/ed+PLxl0yEdorF/W84Lw5j925ujkeE5dYLBzp9Kde0lrZd0orH/yChfoB+tGNrZvmnXpK9YRTpianEnMwgUHMwUCI4OnuIikAJQKrSPBehaIRgRJOJM0n4+5xrS47+4zzrqhKPrJzg5nJT5xcl5ly6XUuuvDkv37HrX/zxxedtGBw9LE71963ZnDbJLSj2t3R2eO6epLuvqyrN+ud3S0Zp2m85qqTX3jdhTsG8w2bd5euqPyC9bwRnzFlYSLynC7suiAWHRZzESNiAnumhJESJyVKxCUSU4jzlb3ugU2Nrx4bd+MHlh3ffcvLBqHVCod6bdVxC1546fLN6zcNb68736UWFRERHIkQQZq6yTD0DSum6Jn8AbO22yN3f2/2vIGBE08M4tu1Fpc7TygEhRgA78RBlY00go0cO4AERFHZmNQLp16SqYmiHuYuOfV5p5x5RmNk88ToME1f5sZ/GzoAjj9+4bv++uf+6k8vO/PEfPLJu/Y8+sjODXsnRmPmO6rVSlZ1XX2V7v5K1pn6rkrW39Mx0Fvp72mqLlrS9epXXrNs6ZK7793QaLbLU/MH7DswEQkn8zrOiXnFkDMZMQvYkXmizKfEpvsO4Aml3BU3hs8NNZ88At35wwCg/uXLul/80l0RiZP+lC0PS+dXXnTDKa3W3u1rh63JqfMU1cWWs7ZpnvhAE/dre5ieefrMzKFZ3/Ot2+KODbNWLK0uWtguCgvRuwzsowpDSI0NTCwmFAGFGHsTBLAxQ6ASAjvpJOoamyyQzTvvkuuWLJwztO2pdvvHjmjlfhKABfP7//QPX/aud1x/4SlF2HrXnkceGF43NLItNOuxkvnuzmpXd9Ldl/qKpZ2uY6Aj6++Vnh7f081ZmnVWlVS1ef6lp954/ZU7doyt27CTDnIjnInIcTKv6wwrMljBICHnSQTsWTx5kCbCCbHTxPm00bH94fEP5TrFJM92Fn04cqBlx/XcePOIcqckcySZn1YjKSf+6itXnX5q9+jY7u3bRs2QsKbBWI0TlnxTqG06AICm+3FEtS0bh2//clXyhSecgK7+Rl0zzTLyueVq5oxJ2UM4sqggKAUS81AgKkMdESkYIRGJuRub8EtWXHDhJVfk9aGhwS1EOJSI5krRYKBarbz+NVd86O9fev3ze5Oxp/ase3LPtr1Du+qT4zHkmlZoYFZHb3+l2slZF2d9Wdpddd1Z0t9HHT2UdEAqxKlLOhPvQ7M+f2HXq259Xke1+447V0dV557JKZYeyM+pnmJFymRsLHAC8cSpJEKOYAl7MWFm35WsD5/bVPvWjxYsPzo90Kybb55U7hU/3/u5PulzaTDeXi+wvP+ka1f2Lk6GBwdrI+MK8i5VptSNFWOPHNJBdXGWt8cevm/qkbvmLF3YsWJ5DFEaTa8EZTZhJSrgonPKbIxAVhhF8eTK1Clhl8ZcYvTU4TQb2T2V55Uzzr321JNP3jO4oTY1dgAHIPugI+JeddOVH/yr173yBaumhtZueeSpPVtGp3ZPIvfVroGuubNmHTend3afeJEKVXqTtLfiezqygb6kt0/TLt/RJ77TccauSpw6SXwisahrnLj8qjMvPvf0Bx7auHdk8hn+JqUHSudXz6AiY4apOfKexQEJO2FORDxl3kGT2KwO3jf6nrZOHZnp8mEA0KzlK+bc/OKGcF/m+0X7naaOIuu4hA1trG7EnhPnnv684zv6ZWTXrtZEQzmpVDts8hGLzYPLHwHEzCLtsb27v/UFN7hu7vHHYe780CLO2SKTEhVkhVEgNtl3LitFJAcSJQkuQyUlj1BI1KqraoPHhmO1c9UVV948e3Zl+9bVoSh+aAAiLMxUnmG85rIz3/6mm6460T/0zf/8j3/5z29++dE7vrvlvvu3De8ORF2Vjv48xrGxkWZ0s5cu75nbm/ak3JlKT5fv7vbVfl/pZak4dj5JIMJJIkyAOSFCbNfHTzhp7q0vvbLZdA88vA4g534IQ0xEqVTnV85EkRmiAI7EsziCEBJHiUjKFXGQzvjQ1D/vaN5/ZNzP4QHQvOOPX3bLS0dNB9JknlDVQR01jScVU4Ixkg1Tra0oZp2y/LTLls9d1j0x2mhNVtOwJza30CFmIUBZ3te2bdx791dTa/Udtxwds9qN3OWRC/ZIUEALlWgMFnEEsQAxOIADe6UM8EYuwqnv8N2tuk6MhBVLLrz0wmvyfGTX4OYyuSZiES5vMlx47pl/8rqX/+o1p1VquzY//hDVWrM6OrvSTIAixMHhqUfW7nl4zdDQXpo9sEJce8Oa9VPjPLBked9xi6gjdUlGlS6makIZc0JCzjlmVlgpqQQEx6FojHRUWy+6/qwLzz/tiTW79wyNPx3NpSPpqy7qkVVFwZ7IlaKBbCKcMCWCxBhwSVd1q33jgZF/3Xc4nI4NAM09bvmJL3n5BMuAJPPZOScRrh4xAYwZakR54ieRbGvyWDWffcasky5bWZ3bOTXRzjfdQxQPtcWH6ZPv2m5NrL6/9uT3egc6+pasiKho26TdchGCzJDEEInYmXPRuQCJJhpc0DSwV0pJEoALzSAVpJO729TsOeu0K5avWLxj8Klms17Oclcet/K3bn3dL1125YrMF0NjrgiLBvoWzh6Y3dsx0O26q1JJkiTNgsnoRPupjUP3PrSVXc9FF57Ragw/eOd97aYsWHF6pX8BNGFKTBwSUgcWJxAwgAgLhChWCBUxn2xObj9lZd/NN1461cDDj24pG9zANP233y1OeRYZCVjKwoHJsUs58+SFJeuWXe7u7w69J1iTjiA//HCEsAULT3zpy2rO9TnXK+KEmoQpi1OGKeIaccM4ElHGDXNbGnE4tTmn9Jx62blAMvbw9wjG7pB7M2VEYy6mRkce/HocWtczb4Gfv7jQYK0gIRXyznkOoHb0CmcscF5JAqXGiYGDVogzsITIBTpdRz6R790xNady4qUXX+srbWG64dKbfvO63zir6/hsrOCGeXGZ+IpjtpAKKglVM9+RVSwGkBGjqzNjCo+t3v34+qGzzz7lrBMWb39s7ZpHtvbOW9G3YLFCY2LE0QECDxBQEBRaIBZMkSyStjNtNMZ3JLbzJTecumjx8vse3N5otp0TImS+ksWekAfvgvOIqp45pSSxjChNkm50hs325bv3vL+tdTqy2wWHAUA9s2ed8bJbG6nrFO7y0oZOmjaABssUSR1SgINBLDpjj6zIk5F6UfONxddetvDEsyafeiIfG5meNvwYPRkhQnPPlrFHbkvCRN+SE3zP/Lzd4nYhEciVTZlVEZSRqE8iczs6o4SI8+gVHswFrE0pqhXuakwGaXadc/zF15110+n9Z8uos1p0JI6d58SzaFE4wAmlXqqpeOSIOVGsZF6YRKSzUhkZrt/+3bW5dV982XlVmnzk9ts15UUnLCeLLrJXxwTlCM1Zg1ggyxFapm0KLWfthJuxNTwxuuX8MxfceMOVGzaPbd62l4i6fF8qlYCpPNYhnGWpWOZQFUqqHQl31h+pf+Kxsc9HRDriuymHAUBZtePcW19RdFaqqQhTg6jBrq5UJ64Z14MGY2GHkGoIQrlAmXwjyM7xphx/ygk3vqg/c1ObNoRy2uAOcWhVHuYWi0VtyyONdd/r6Uw6Fx2vVAntYOopOo6UqLicubDEJCWhoBTNG3NEbCsbCQhB2aiaJGQoxqk9QnE8JkgSKmUZydRM1TknkhB55oSsgLaShDs7fDXjxItjRC2cE5bs/id3fPb+XajMPWdx5/aH7hvfs3fJyuN9pbNQNcqFGmwFxZy0LQikbcS2xkJjsKAJM8dibHjnrGrzNa++tLdv4N77t9VaoSeZZd4iaxFyNlTSvsx1+WqYSJ54YOTfB1tP7MuWjjQh8zAAKG81z7/xpnTBPCKA/RQwSVwD1Yhr4JaRAjBTsegkJyEGwRKqeO4amxofFZ77vOefdM31aVFMrF9jqvsnYocY0UgkNMZG1n7bxrYMzJ9b7V0Qc9a2efNJ7qpFRQjIAxeasjgIRXAkViE1Mk3FeQJZECKhijMR40ThDBLBCoY458Q5I2YRgKKZT5Ms8dVMHJtnToQjax5DK8rWkG0bj3evHlq9m06cu5iGdu3asmnO0gVpbzWEmtcWLIcVFtushUBJg4a2hoICkJtXZNDG6NDErnVXX7r42qvOGhkcGdwybNqVZRDOTS3XyYbbtSPc/dTEd9pWOwINw2cLQCKiMS464cSTrrmi2Woq+0nwGDClNGmoA6EkO1mEqoAEIiasZGJRYtWnYn5wvDnSO6f/quefePGllWZ9ZNOGsuziHyMxEiI0RzaNPPVVau/uH1iSdc4u8pZp0AgXNDG4oBTUGTmFN3GUsEJACUsiLmFOiX0MztQTGMowU3ZIUmInIgyyABQs6pKUk8wJOyq8lJpy5rhzQjseGAq76xBhZh4cbX5341TPwNyTuovhDY9Vqm7W7AG0GkAbWpAFi7mGwkIQDT4WodmK7VyLQG31kVHXoY0bejuHX3Xr+WddsGLdmrVje0K10pPz5IhuGi7W1+MYTUvpPGdM8J8UQOVpt3Zt4qpbX9EiP6Y8ztKEtCJaJjmkjSikvqQYGsRUSm2JaeEFc3CJz9rtOF7P27OXLn7+i5edcHxz2+bGyN7piHZoICpHE6ZFbWj16Pbb06To6z+etTO222nwLjDH6AyixOpMnWMhI2eOTRjGGi1qws6B2QBQDJFNHBJPjkpNYTLnnSlHZee8iJEogbzvonTgwdH0S2vHd022maYlM0S4CPrQ5vHRorKiP9Hd651LehYuLPIRiTnFYIhoFRSihraFgjRqnsdm2woLuRIZO6qNTo5uX3vaSb03vOjS1Rs2r9k0WHdTueb7K/zn1n5SAAFg5vHB3UuOP6H3vHO2N1tTcJMUG4KCXE5mBDYSE2YBw0BCzGABC8p9MeJoKfmEfdEMQ5MNXXniqufftHDBgsn1a/JG/cdh85Q1mmhRm9h1T3PkiYGB+VnnEmoDsWASh4QiwyAMMi25PFKOYJWYZFpilojIHJMDHMAM8fApsyMwSBwLmxYUQ8WladfsTUX1g/ds++R9G2ut9tPTkDLAMtPG3Y37Nuv8nj4fJjp6Zldnz203JpzmziIsQC0GK9p5bAeOhIiQl0lRoGgZVZPgdm1YT9T4hV+4ZsfE+INrRphZhHEUrKAchhyobHltfeKJJZdf3Jw7b6QR6p6apfKIGgxMHpTAlEvGrpowO2I2E3IeJSvDmMiBhP1Uw0bUu5PPWnnNdT1pOrlhdQzhx0iMyosIRHlr1/CubzBN9PcdV0n6EZwFdaSAEtiBmCAMAcSI4ZmcoZBpVjx74dSJELwnZmKDY++cgJRC4czSrp5dhX3g7qf+6r/uWb19uLyahmcgD001w10bGsTpkrQ+MGuWnz2v1W6jXUOsW1GgGRFVCw2t4EoZrgKhbci5KDSoeJeO7d61d/uaG284tWvOgrseGDSzkpN0zAOoxFBzYmLv408svejyfP68qWaMKkGZxBFQhGgkTAaLjkRIWMkRk0GMxVC6IkQlhTNOYqomY418xFXnXHTVyguviKPDUzu3lJ/QoW9cMAusqI0/Nj52T5pwX/X4xLo0FKLm4L15MiDE1AmDuByZOBISIRImLzytm04kJlVXTUhMi1jkFS/txH98zWNv/8Jt312zOQ9RDni8ASBhiorHtjSGx4ulyWTvwNyueUva9RFrNZJQSLsZIlkRKFrRzC2SBYTA7WD10G6GvNVQDmlzoti2ftNV58+74LxTH1wzNlVr/zR4oP3J0OTOXWMPPzTrpJV++YoWSV21BQDwRARjMy4bqWA2iJGAGCJGFK3UPyQwRzBUjD2lBDcy1qj3zD/+BS857uRT6ru2NUeGpl3RoSZGTCyhGNs7esdU87He6uy+bBkVFcQgYAYcEQNC5srbwSV6iBwTAwJkLvXiExEnICqyTqn2J/cMrX3bNz712QfuqbWmCT0HjSbTwZV5w+72Q5vy+WFsYWfsXXZCnKzbxFhgCa2oeUA0Aud5LArVoAghBssbSgVrDiPKNB3ftHPxrOZ1Lzx7eJK37Zpgei6Fsg8bgMq6qTY4uOfLt/nxvZ1z5yRz57bNYhFSJ0zknBdMn8DwVGplQ1BqQyqBGFxKrgZSAUsER0kkK1o6PNHGspMXPe/Ggblz27u3tyfHf8zESIjQynfuGv9GsN2dlVmd1QGyXCx45z15IRaokYmIM3JESeIFVk18KolnAjUrPZTNkrWtdf9497/94x2f2TUxUrrDg0HnB3auQeSE904Wd66e0smJhZW8f/6KIqlMje7m3DQg5BoKhILauYUQYrsILaFCYhHIu0mt7Ky7XVPVbz9c+8q927oH5jRzHp9q/JBXPpKpNbuk63B+uX2LodXjlg38/Gsrr/6FWt+seqOuRAzxJBLZgnKEK8WiAntDudPAcC6SBjNDokSFQZnAAheLIuRthuvrqc7Nd9a++uGt3/hMu1ajH2cVdf+KTyZzV8x+6cn9L0+pP7QopUoi4gVJIkyaCaUCx5pIrAqqgs40zl6YTGDTV9Z/5qvrvlKPjXJcbwdbGNr/HR0nmXSr5QUaIBIpz1PSzed0/cpNc8+9fKUXjK9dTUVRtEPeNlUKOYKZKmmbLeaW4LGh7q8+zmv31BsFWsX0RWzvndn3d06ejuaS8L9/3/Co90A/OKsKExO1731H77+7r7eza+UqcxUqclIIEg+R6dNpJuYkMhuBAAYHSswxzBTMLgaDwdQE3iGRyM3JYjTv6Dz58iWXXu1jfWrLuulHc0iJEYiYWSLqI40HBqce6qhUZnctcyrQ4NkzOSZlgyN2BrbIjL6BLt/X/PqOT7z37r9+cPcDhQXHZecHB4ZOeR4jla4lHWfN8SdWbE5V+iquEqgVLZYbq2t3F+t3Fcuq9ZVLZrk5s2sje4rJPM+lmbe1WeQ5tTS6Fgf1t23K/uFbzU3DrWZhUb+/gvh09Py/BfL+daZnb1v3MHugH5hVlS+fT+bc/LLu1/9aPPGsiUYzD0XKkkSimCg8QtsVJhCDRjOvqQQ2DRaNlEVZg1lQLrmqUVF4jhLyeprq0oGU131n65feN7rh8X2uCIfWkJ2utYFkefd15y96Yx+fqnnbS5GIR+BM0swV1e52Z6/tajz6tQ0fWDN+b/kpEOig0Nm/ynhy/yXLu65qT/Fkc6ipY1GmlOuBp8Z0sKETtM8VnbAg+72Xzr3uqrlJd8fmR9ZO7BolnxXNKAFFkTvvv72964N3tvJQao5yT3elt6cyZ1Z12dKBpYvnz5nT0d/XkWVZlqZJ2ulcZ+I7Wq380UcfWrdh16Ytw1t3jE418hJGh90VPWsA2udGy5OC1QUL5/3S63te8eq9s/prY/VKmx1XAolYWwqigghmRjGwJ+8MFtQCKIIiIxrUOJIYW3CmCQIob2uI1d50cddY8fAXtnzhQ82xPT9eRCMpFfK63NIz5v3S8T1Xd7q5UOfUdzipdrdqvObBXZ++b9eXC2ocytMvX/HyzyztPe3Sea+cHU7dvbcxUYxEmmjbUAvDbR6LyJGgpoMjcTtATlgNPVX/2y+a/fPXz+oc6Nq8Yffwxq0OGdppKuG+venffzuvtwMR9Xd3vuFlp7/g8hNWnjh37qLOrA+UVMgJUUGuQjRANIdoIVE3kRBtpmJ0YmJq944dDz208U/ecdvOPbX90fNoDWHPMKuKtamJO7+b33dn/8Cs7lUnR5+FvEUWjJ2Z95ySgk2FKBRBlB2ElKBk0diY4SyCjQQSy7uhljD5VrMYqiW08IKlF1yXidW2PwWLdKhs+WmqTYHJHbXvbp24s6a7g2u0ZNtQuPf+3R/9zpYPrZ+8Tyn8v8t+Pyr3m6YRzute9tIzf/eahb+G4YWTI+w5TSV1bMSRSImZ4Tgic51pkrWsrqbC3A52x5rG0EhrfrW9cvFAVnGTw6PQuL3d+e7vhLFGQUT9XZW3/+KSU6sb925Y3d6zpTE2YkEqXX2ICK0pi21TH6zTuEstjRANbbVGltXmza2fcVJ+wclzv3Xnnola7g5r9+hZBtDTYUTUHtoz+dUvu41rZy2Z3bF4iUFCM5g5VRJjURUYK2kBjUomrMTlqbkIMuEoMShBhdkigsYEPmkn9bE4nFd6V108b+X5EuqNvZu/3wM+JFfERJTb+FDzkU3j39ww9vX1498Yaq/LUT+USZOIAwxAb9ecmy58w0tO+qN59fOHN+VF4dNqZ+LMs6aOHSkROfFCaQoBNxKXVaW7hVpEZGYirNlRrN0aZ1tr0WzX0dk51Pbv+17YOJQTUV939R2/PP/6U/d2cJjcM9IaGRkZ3Lp3eM/s2Sgam2NjN4UGgxPfnSSznOt1lJFNOJlkNChMNkdWL+nfe/KyOXc8ODlZLw5jB/KIAOhp76mpNjasn/zSFyvjI7NOXNnROxAbraix1M2kSFApd1YsGhQejsEGJQgFbwEa1QwCB3KkoCIm5Ci60ZHQdEv6T7hm3tIzw8S2vDZMP87izvRAmw0Uict8hw9aZJWpquPklit+5Y0v/NvZ+cW7ngpTe7ma9GYuY7WErIOTjNOEvGfnxXtyjiMLTEPFsm6pNFEPiEwkQoMT8b7Nqu2ip7f3I3fGe9bViGh2X9e73nzijefX4TXtr3b1Vnu7ZdGi7oVLZqXJaJxcn3DhEksyolTYO4KyFDEOFbaDUKdQSLEn6OBxc9rnHL/wWw9M1RrhcGHoiAJoH0PeaSgmH3+k/p1vdleSeSedELJqu9l2kcuTUGQgYyEWY4tqClNjGEXH8DCK0RCdUyGoChW5UVuSWIk5RsdikSybe9LVXZ3dzdFNFpr72WeHMo4l4n2/DpLu7EuJcNapV77p1nefOeuWbQ/ke7dHkZ4kqULNRVQpSdl5uJTTVLxn9sJCgSQ3qwq7hOqpcofvzrnIkZcN63qhD+/EAxvzR7bUiKirI3v7b6564dm1rJp2Ll7WsXjB/OWLObYNeU//AKFZNaTZLMm64L0yS5KSAJw7tFEMppis7dg6ufOJqjV99Mv6i/lz59zxSK2Vx8OCoSMLoB9MjIrJiZE7vh1XPzJ38fyeFSsjODZzp6WanTMVMXIsBjYlCwTY9GlaFVO1oKxsBTwSJolBoSSWtms2MZn5gXNnH3euxKn2+OangeOwjG2ms+njFp3066/+yxde8OY966sbnmixdXvXgQAXLYE48SQsQomwI0pYPLNwTIScORGwqCN2EM8uk7RAO0dR3qBWw3gzEpEw/eEvrbzlCkln9fWefGF18amue47PJBRtTrq7Fy/wPWmluzvkrZBPiouJkCMhYhOLLFIEyRut8SdlZE17296JodbURPOkxZXZsxZ+4/7hUkD3GATQ0zrXBDR27Rz52hfdzg3zli+uLF3RjtDcWEnMNBYxGmvC6gmsQaHQCEZ5A5HKK74awMoC1gg2FZBH2ppEHufMWnTlwLxzi8bO0NpzyK7oQOSnEjrVroFXvvx3X3PL2/KxpasfHm7Vk2rWK+YQzIE92IkTAmDTRw7EMs/ClggJmyRFJ6yLnJckJzXESkWavl4v/WW5Qy2ceP/7v3rNb/zCOQtXHd9z/Hmu/yRKllI6lysDrneh9CxNemZT5n1XZ5J1K1xg5qQilEiauooTJ971a9Eoams7yIvOjjEZa/rRSTr3zGVXXn3hg6uHxycbxyyASle0LzGa2rhu4jtf7UbRs3Jl7J4Ta00pVFgIRHlA0PKkpkYiExRAZJ6+I84IsEIRpy+UOiVWJk1D4ScmQdmK+StekFU6G+Proa3/Hoz2iwyBk8uv/fnf+B/vOW7O8x65Z3hib1ZJ5ntULAQxEjBDhJiN2JA474w9U+YpJfKMhCgTnzit+CyjTPLYkzjXFbfEzbuaw/vbBMxswEBfzxXnzd25Y8OOzbsmdo7kY5MZtXxsxSJykmXZLJtSahdFw7SdhkIM4ihtjte1VRRTE/n4hIWe9U/u2LxmcOP2dM1g17bhjsmJ3smpji3bhk86acHgmHt0zc6juw/0Y4QFgSkR9Sw7Yemr/4c/65o97Wp7osiiBLMQwNFBCSoUyIKEQimaZ68BKAw5KDAraWSv4DxQIItssbDQTDjt78l8eHJy67/U93xj33moQ2MQ835BPpx54U3X3fib8+aeveGJoYld9U4ZcLFquUlbk4KkBYkkgaWgFOyMxZBCPPJM8sSC4wjKvY8UmxM2FtJGR2fcpk9+dtcXt9f2/L+PBMCZqwbOnz/Wk9dPWZKccvKsFaf0VnuzwnFTKp0dS10efBwd3rsrTrSsaHbOqniSiT0TXZ39JBLTrkk7+aMf+3Z9rDXWsr2t2FdxLidx2jnQNezmfeORIfuJZW2fUw/0oxKjfHxk7523Yctjs/p7OlasbLJHAz44IkBRHtYkEyG2YKqESBRAKqxk0aAkSt5IAlEQpz61FKDJ2lRTu7K+izu7T5A4GvKhMigdxO84V7Yll5987mvf/I+nnf+LI7s7Nz0+Za1KJe0Scma5Y02YkZODOGZSZC4RI4YJkQcnQokg864jcx0VThPtEl6yoL97MX17/Bsf3/TZva3xH1nxMfOe0dbxq05bPuDj1PhAH3X0aYaGjo6GWmxNtBNuQXd3Zq2OinGSd/VyCI2i2ap4OKdJZ9f37hxau3pw4fw5LuD4RenSORJZO/qz7br46w/vOQarsEOCkRChsXvH+D23pWPbZi9e2DN7SasVQlEwmI2szLIVzJ7MWTCaPocMNpbIaAeOROaEUgSiYGY5m2oe2jXTOK/ae0baOc+KPRannglG+2NWpbv/xl/+/etufevQ8MDm9XVt+dRVXUmhUHIkArG2JtF59qRMSqzkDE6YjDzg2LLUZV6Icu/y/l7fudgebN3xzkfe+e1d3yssPFOrqcxw1+8cO/30ZXM761xM9WW+s5IVue3dVhvaXUt7UvhJCQ2XWNorSKJ484lUOzJOeXdc+qn/3DzZDrWiMacrOffEbsprIjziFn310YkY9bBMx44yAO0rp8vEqLZ57dQ9t7kw0rV8BVVnhXZuBWAOEaSq0WI0MXAEoomJA0uERLJoGgFVQoC1oUBBXASPlobxejs3XtbdcbZPOkMYJmt+v4BnnuY9AiT+4ptf+4rfeVf3/MtXP763Meq7XJ8YGxfOESsEHkE0t4yTjD1FZVDJ33UkFIkJ3mmaSMLiEKsdNGd+Oswb3vnk3/zz2o/tzQ9OiWdmVduwu3neOStm+clK0e7rq+Sk43vyol2t9nf1z0utWdPQynp82umSRFKfsaivZvevrt5x+zbnGcA15y+aW6kVzbBdl33qgUat2WKmn0YP9AP5NbNIzFtT6x4u1t/VVeGuBStb1J03TYwkIsYCkaTwPngXmYNaBKtRBJvjSBSMo0IVMSLmsIZaHdZ0aFsx1S6IslVZdbnj3MIEKDztW2Pl+Ve96vffc9wlr1m3IQxubKa+24tjUiZ4ckwuFkYhekginpVDO/f7hJ4dCZkk4h0bA56s08WF8zry/sFP73z/ux//27VTG0B0CBMSIiJhbrSK9YPxsvOXLZ1XH+hO601Zv6UxvEtbkeef0KdxsKtfklmd3N1NXkwjd5h0rfz8bSM7dk1apFWLus5dmczu4p2x+4MP0ODeSeFjsxP93+8YTYxOPXY79q7rmT0r7Zmj0edteM2SkJq6qEQgUbgCFEHGFFmMWQ0xashhDbImtE6okzbJWkBOaIZiTKPz6YqscpxzXWoE8r0rzrjq1//03Ff9fzvHuzY/MebaaZJmzEIGBnn2UApFcOQyl7AhBkWEY0fmyqMDJetSyICYWmd/d5YMDN9b+/Q7H33r9/bc0bJcWIjoEHdxSg7aRK1Vz9MXX7uE4kirlk80/Yatja0jUyefe8Li5ZT2tKLPpHNhK7aN2x0D88drS771nxtCCN3d/sqz5qVxMPbM+Yc7sofW7xXmw3hO9egG0A8mRu2hbc3Hb0tqG3tnz007FmlbtAhwGtEia3MkKTwCIRoiSE00IrYttBEmSetsTUGTrEXWJgRY4SwXq0drt5AWHcfNPvuKs3/pV65+/Zvz7hVPPDXYqFPmu0USIjJF4hKGWDSLliSJd04LhYLhBGyqpkUi5NhL9KTCpNWOJOkbWatf+ejGd3xh26en4lQ5Iflx17jKDaFNg7WxvPOCkzINE129PfVmbBaa9eHEi0+mLhd8knTNLSynNKsMnPTQfeN71gyjKK6+9LiTFrUsc++7u+uL9+45vOg5RgC0f87AYhpbuzfW136zgr3VxQu5o1sbdWmZ1xRBCiM24qCIwfIcoYXYRGhC6xSbbG2yNqwNBEIgFAkRhRgkn3X+omv+x7UX/PyVYe78TTvHJobrna4r40w5GoxNxEnMI1QTSZx4JjIzIRZijapqjiVzQkZWOIuoViXraQ7m935l1//+4pb3j7SH6CfbACwx9Pj68Z7+JZecW+3tbyyc1VMfq41M1k+44OzK/P4ATiqzoY0kqUox/9MfujeLdM5pA5ec3dHfw1/ZsOBd/7lLngVm4rECoH0wYiYWhHZz52PF1u/2VtDdu0Td7GYTXCCLkBhVI0IkbSPUERvQJqNB1iZtkbXJCmJlB1DQZovmVK97yw1Xv+nF7YV9T+2eGh1XoOKoSpo4E2fkxBM7i9GxpD6FwlTN1JcXKxUETlwiRIiuKDTLqLvXhor779j+7q9vffeO+gY6fPLCzHTf6omTTz7uonPDwKy0mHTbttQ65/UvOL475K1UZmlrOIntwTV615c3SxEuvzJbtrR13/Zlb37f9laeMx9++v2xBaAfgJE2J2ub78Lok529ad/8RQhoj9UsgImghYYmxRa0TWjB6qA2IxcO4sxIkTeSvnjtr5z9mv/zMn/h8nv21LfvNbZMODVjNnbkvBNxLoYII+dcqf9Kqo7Yu4SNKJpj8S4x1VgEJuoZyAq35Z6N7/vWxndtnXw4Iuznth6Wn1yY1fT+J6YuPP+kZadS0Sh2PDURDMtP6nQ05QuLjR0+8JN3Ndc+tPeU4wcuvrB7w1jnG/5+dPvQ1GEPXscugPbDSIhQ1HY3Nn/T1dcvWb6kumjRVGM0HxnWlnojx22yGlubJDApa9D2pOV7pU8vf+nZb/nrl5//qsueCO0HR+qtrNe7jAFlZTJncDA1zUMgllQ8DKbq2HnxQoJoCFGcY3GhKGLe7unu7BwoVm/7zFfvf9uGvbcX2mTiw761XhLy683wwOrWzTesmtcXd60Z37O7sfKkWd3ZBOKQtXMt5nznS7vaY+3nXzubOvv/4MPxjkeHRZ4V9BzTAPp+YkRAe3zb2Mav93bUTj7/pIWnzZLq3jwfbU9OWrNuxSRak4iT3NlaeGr35b940cv/6IYzbj13fSW5Y3Bsj1TR2WeAIUCMWViEjCwaRUpc6lhiVDF4Fil194sooCRJgmnUUKn4gVnJyORD37zrLx5e++F2nKBnU/AAIOd4eKS5fpO9+HmLuqqNRx8em7tw7vxFBNf0fs7unR23fXbDOaf1n3nZwj/7RPtjt+10h5vG+nTzdKwbpi9/x6Kx5a5/3b32O6ue/8rzb74l6+620bw5Mml5PaugZ35PdXF31+LZ9Sx5dLI1uHa86Ex9RyelqZo6z0nKMI7GqoaEk0Q449hWZXgvDGbAVIktqZBQUm+Fzg7qTzsb42u//b1/Wbvuy2Y1onJ7255VuQxViPCXb9/2J/8g//cti1Y9tnvHlqkzX7DSOHMdC4e/s6unl6566Qmfvd995AtbpqVCnzU7pj3QDydGzBybE8Or79p47/dGmoGXzOtc1ufndsa5s0c6u7eF5NFd9TV7mmPq87TifWeSVITUCYQILMoUiRQqRI4copmBmRNxrGSRiB2cGEdwnD2ro13b/ORDH/7Ot96xZ8/9QHF4052D/rhO+P7VE929s1905awHH9iw4syTOgaEMet7n199xdXLx7Klr/3jR+rNnPnZ3Z//qQHQDwyQrDFaX3PP8JqnRhode2T+ttHG4FBtsmZC1TSrmnOcSuIEKMQTeyInuUFZIOCyVjFYBAuzgc0ABjlyrJR39XTO7qZND378u198667N31RtMjM9B+pgTMBdD09cdenyuV2NplUWHT9/eNfU1PDoSedd8XO/f9/GbRNHQMHjpw5A+2ahBNOJwWLD/WmRp/OXdcyfzylFyckRkRFznkZNWT1HYYiwOBBRefEETBGOpTzU6ojhCJxXM5034Jq7H7vr03/x1F0f0mJqGrLPkUaGCIeoT2zKf+6WM4rYWnjCKXt371yy+MQ/fOe2L9++cf9FmBkA/QSNx9hubns0f+rutF10zF1E3XOVnCgyZnaOyRkxORHvHRuROnYOAjU2EmUGmIgskujA3F5X7H7qtvc9+B//q7bnqXLy+py36J3wnpHmWKPjhuev7BhgbeMDH5v4+395oDwrewT+Dj+tAHp6x4itOdlcf197/UMVaP/CpZx25EUgNRIhLy5z7BwLi3iIKKkZSp9jMQaxSnfXvCoN3/mZB//5rcMPfx0xP4x3x35yDInw6g17C8uuff7p37h97PfffofaMSXze2xENEKcGqk/8b2wc3Olq7d73iJ0dIJL8r6RIxUowab39MuLvuqrSX93mu5ct/oDb934uX+IU6PPbcx6JgwR0cNPDI2MpB//3Lo9w5NHUrzs6KC0HsHEiIg4yfrOuGDu1bd2nH5WXDwnzO4snDFpRsxMURjsqsi6ajlv2zr4hU/s/Pwni8mxp3+Fo7yKOJLw/lkC0A/CiEiy5SdUzzxn7pVXD5x1dve8ef2zujoqCKpTQ+NDDzy291vfHPrGV5qD2+nHWbl/Dm3/Fc4j+jh/5gBE03uB+wEhSVZZsLCyeHHvkgUdlaQ9Nj61cev45i0xbz03L/Wx9Sx/FgG0v4/CfKCQVHJ3jvqY9dya/xn+2Q+20gKAZhzPweLmzCOYsRkAzdgMgGZsBkAzNgOgGZuxGQDN2AyAZmwGQDM2A6AZm7EZAM3YDIBmbAZAMzYDoBmbsRkAzdgMgGZsBkAzNgOgGZuxGQDN2AyAZmwGQDM2A6AZmwHQjM3Yf8P+fwyJfmyCm09XAAAAAElFTkSuQmCC', '/icon-512.png': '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', '/icon-maskable-512.png': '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' };
const iconBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
const ICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 192"><rect width="192" height="192" rx="40" fill="#03050C"/><image href="data:image/png;base64,' + ICONS['/icon-192.png'] + '" width="192" height="192"/></svg>';
const MANIFEST = (brand) => JSON.stringify({ id: '/', name: brand, short_name: brand, description: 'Send a quotation in 60 seconds, run AI agents and get paid.', start_url: '/', scope: '/', display: 'standalone', orientation: 'portrait', background_color: '#03050C', theme_color: '#03050C', categories: ['business', 'productivity'], icons: [{ src: '/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' }, { src: '/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' }, { src: '/icon-maskable-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' }] });

// ---------- API ----------
async function api(req, env, ctx, url) {
  const p = url.pathname, m = req.method, brand = brandOf(env), q = url.searchParams;
  const readBody = async (limit = 400000) => {
    if (m === 'GET' || m === 'DELETE') return {};
    const t = await req.text(); if (t.length > limit) throw httpErr(413, 'Payload too large');
    try { return t ? JSON.parse(t) : {}; } catch { throw httpErr(400, 'Invalid JSON body'); }
  };
  // every authenticated request: verify signature + expiry + token version, then resolve workspace and role from the database
  const maybeUser = async () => {
    const tok = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, ''); if (!tok) return null;
    let u = null;
    if (tok.startsWith('qvm_live_')) { const k = await one(env, 'SELECT owner FROM keys WHERE hash=?', await sha(tok)); u = k ? await one(env, 'SELECT * FROM users WHERE email=?', k.owner) : null; }
    else { const t = await verifyToken(env, tok); if (!t) return null; u = await one(env, 'SELECT * FROM users WHERE email=?', t.sub); if (!u || (u.tv | 0) !== t.v) return null; }
    return u ? wsInfo(env, u) : null;
  };
  const needUser = async () => { const u = await maybeUser(); if (!u) throw httpErr(401, 'Sign in required'); return u; };
  const write = async (u) => { if (u.role === 'Viewer') throw httpErr(403, 'Role Viewer cannot change data'); };
  const admin = async (u) => { if (u.role !== 'Admin') throw httpErr(403, 'Admin role required'); };
  const needVerified = (u) => { if (!u.email_verified) throw httpErr(403, 'Verify your email first. Open the link we sent you, or request a new one from Personal info.', { verify: true }); };
  const isOwner = (u) => !!env.OWNER_EMAIL && u.email === String(env.OWNER_EMAIL).trim().toLowerCase();
  const needOwner = (u) => { if (!env.OWNER_EMAIL) throw httpErr(403, 'Set OWNER_EMAIL to review payments'); if (!isOwner(u)) throw httpErr(403, 'Owner only'); };
  const keysUsed = async (e) => (await one(env, 'SELECT COUNT(*) n FROM keys WHERE owner=?', e)).n;
  const seatsUsed = async (e) => 1 + (await one(env, 'SELECT COUNT(*) n FROM teams WHERE owner=?', e)).n;
  const limitsOf = async (u) => { const c = capOf(u); return { runs: c.runs + (u.bonus_runs | 0), keys: { used: await keysUsed(u.ws), limit: c.keys }, seats: { used: await seatsUsed(u.ws), limit: c.seats } }; };
  const newUser = async (f) => { await run(env, 'INSERT INTO users(email,name,phone,salt,hash,social,email_verified,created) VALUES(?,?,?,?,?,?,?,?)', f.email, f.name, f.phone || '', f.salt || '', f.hash || '', f.social || '', f.verified ? 1 : 0, Date.now()); await vipPending(env, f.email).catch(() => {}); };
  const mailOwner = (qt, subject, text) => background(ctx, sendMail(env, qt.owner, subject, mailHtml(brand, subject, text, baseOf(env, url) + '/', 'Open dashboard')));
  const mailReady = () => mailReadyEnv(env);
  let mm;

  if (p === '/api/health') {
    return json({ ok: true, brand, time: Date.now(), db: true, storage: 'D1', kv: !!env.QV_KV, vault: !!env.QV_VAULT, mail: mailReady(), passkeys: true, ai: !!env.ANTHROPIC_API_KEY, stripe: !!(env.STRIPE_SECRET_KEY && env.STRIPE_WEBHOOK_SECRET), google: !!env.GOOGLE_CLIENT_ID, github: !!(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET), sentry: !!env.SENTRY_DSN, telegram: !!(env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID), turnstile: !!(env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET_KEY), lemon: !!(env.LEMON_API_KEY && env.LEMON_STORE_ID && env.LEMON_WEBHOOK_SECRET), audit: true });
  }
  if (p === '/api/config' && m === 'GET') {
    return json({ brand, turnstileSiteKey: env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET_KEY ? env.TURNSTILE_SITE_KEY : '', lemon: !!(env.LEMON_API_KEY && env.LEMON_STORE_ID && env.LEMON_WEBHOOK_SECRET), refBonus: { referrer: REF_BONUS, newUser: REF_NEW }, googleClientId: env.GOOGLE_CLIENT_ID || '', github: !!(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET), ai: !!env.ANTHROPIC_API_KEY, stripe: !!(env.STRIPE_SECRET_KEY && env.STRIPE_WEBHOOK_SECRET), plans: PLANS, free: FREE, commissionPct: COMMISSION_PCT, mail: mailReady(), passkeys: true, vault: !!env.QV_VAULT, glossary: GLOSSARY,
      platformPay: { bkash: env.BKASH_NUMBER || '', nagad: env.NAGAD_NUMBER || '', rocket: env.ROCKET_NUMBER || '', lightning: !!lnAddrOk(env.BTC_LIGHTNING_ADDRESS) } });
  }
  if (p === '/api/log' && m === 'POST') {
    if (limited(req, 'log', 20, 60000)) return json({ ok: false });
    const b = await readBody(20000); const u = await maybeUser();
    background(ctx, sentry(env, String(b.message || 'client error'), { stack: String(b.stack || '').slice(0, 2000), page: String(b.page || '').slice(0, 200), ua: req.headers.get('user-agent'), user: u ? u.email : null }));
    return json({ ok: true });
  }
  if (p === '/api/notify/signup' && m === 'POST') {
    if (limited(req, 'notify', 10, 60000)) return fail(429, 'Too many requests');
    const b = await readBody(5000), em = String(b.email || '').trim().toLowerCase();
    if (emailOk(em)) authAlert(env, ctx, req, 'new sign-up (device mode)', 'Local', { name: b.name, email: em, phone: b.phone });
    return json({ ok: true });
  }
  // Message to Founder: stored in D1 and relayed to Telegram
  if ((p === '/api/feedback' || p === '/api/founder') && m === 'POST') {
    if (limited(req, 'fb', 5, 60000)) return fail(429, 'Too many messages. Try again in a minute.');
    const b = await readBody(20000), msg = String(b.message || '').trim().slice(0, 3000), u = await maybeUser();
    if (msg.length < 3) return fail(400, 'Write a message first');
    const type = ['feedback', 'bug', 'idea', 'question', 'message'].includes(b.type) ? b.type : 'message', name = String(b.name || (u && u.name) || 'Guest').slice(0, 80), email = String(b.email || (u && u.email) || '').trim().slice(0, 120);
    await run(env, 'INSERT INTO feedback(id,type,name,email,message,at) VALUES(?,?,?,?,?,?)', rid(), type, name, email, msg, Date.now());
    const g = geoOf(req), sent = await tg(env, [`${{ bug: '🐞', idea: '💡', question: '❓', feedback: '📝' }[type] || '📩'} ${brand} · ${type.toUpperCase()}`, SEP, `👤 Name: ${clip(name, 80)}`, `📧 Email: ${clip(email, 120)}`, `🌍 Country: ${g.country ? flagOf(g.cc) + ' ' + g.country : '-'}`, `🌐 IP address: ${g.ip || '-'}`, `💻 Device: ${deviceOf(req.headers.get('user-agent')).type} · ${deviceOf(req.headers.get('user-agent')).browser}`, SEP, ...bodyRows(msg), SEP, `🛡️ Powered by ${brand}`].join('\n'));
    return json({ ok: true, relayed: sent });
  }

  // ----- auth -----
  if (p === '/api/auth/register' && m === 'POST') {
    if (limited(req, 'auth', 20, 60000)) return fail(429, 'Too many attempts. Try again in a minute.');
    const b = await readBody(), email = String(b.email || '').trim().toLowerCase(), phone = String(b.phone || '').trim(), pw = String(b.password || '');
    if (!emailOk(email)) return fail(400, 'A valid email is required');
    if (pw.length < 8) return fail(400, 'Password must be at least 8 characters');
    if (!phoneOk(phone)) return fail(400, 'A valid phone number is required');
    if (await one(env, 'SELECT 1 x FROM users WHERE email=?', email)) return fail(409, 'Account already exists');
    const salt = rid(8), name = String(b.name || email.split('@')[0]).trim().slice(0, 60) || email.split('@')[0];
    await newUser({ email, name, phone, salt, hash: await hashPw(pw, salt), how: 'email' });
    await applyRef(env, email, b.ref);
    await audit(env, email, email, 'account.create', 'email');
    authAlert(env, ctx, req, 'new sign-up', 'Email', { name, email, phone });
    background(ctx, sendVerify(env, { email, name }, baseOf(env, url)));
    return json({ token: await signToken(env, email, 0), name, verified: false });
  }
  if (p === '/api/auth/login' && m === 'POST') {
    if (limited(req, 'auth', 20, 60000)) return fail(429, 'Too many attempts. Try again in a minute.');
    const b = await readBody(), email = String(b.email || '').trim().toLowerCase(), u = await one(env, 'SELECT * FROM users WHERE email=?', email), pw = String(b.password || '');
    const lk = 'lf:' + await sha(email), fails = env.QV_KV ? +(await env.QV_KV.get(lk)) || 0 : 0;
    if (fails >= 8) return fail(429, 'Too many failed sign-ins for this account. Wait 15 minutes or reset your password.');
    const bump = () => env.QV_KV ? env.QV_KV.put(lk, String(fails + 1), { expirationTtl: 900 }) : null;
    const ok = u && u.hash ? safeEq(await hashPw(pw, u.salt), u.hash) : (await hashPw(pw, 'x'), false);
    if (!ok) { await bump(); if (u) await audit(env, u.email, u.email, 'auth.login.failed', 'password'); return fail(401, 'Wrong email or password'); }
    if (u.totp_on) {
      if (!b.code) return fail(401, 'Enter your 6-digit authenticator code', { mfa: true });
      if (!(await secondFactor(env, u, b.code))) { await bump(); await audit(env, u.email, u.email, 'auth.login.failed', 'mfa'); return fail(401, 'Wrong authenticator code', { mfa: true }); }
    }
    if (fails && env.QV_KV) await env.QV_KV.delete(lk);
    await audit(env, u.email, u.email, 'auth.login', u.totp_on ? 'password+mfa' : 'password');
    authAlert(env, ctx, req, 'sign-in', u.totp_on ? 'Email + MFA' : 'Email', u);
    return json({ token: await signToken(env, u.email, u.tv), name: u.name, verified: !!u.email_verified });
  }
  if (p === '/api/auth/verify/send' && m === 'POST') {
    const u = await needUser(); if (u.email_verified) return json({ already: true });
    if (limited(req, 'mail', 6, 60000)) return fail(429, 'Too many requests. Try again in a minute.');
    if (await cooldown(env, 'cd:ev:' + await sha(u.email), 60)) return fail(429, 'A link was sent a moment ago. Check your inbox and spam folder.');
    const sent = await sendVerify(env, u, baseOf(env, url));
    return sent ? json({ sent: true }) : fail(502, 'The email could not be sent right now. Please try again later.');
  }
  if (p === '/api/auth/verify' && m === 'GET') {
    const to = (frag) => new Response(null, { status: 302, headers: { location: baseOf(env, url) + '/#' + frag, 'cache-control': 'no-store' } });
    try {
      const t = q.get('token'), rec = await peekToken(env, 'ev', t);
      if (!rec || !rec.email) return to('qv_err=' + encodeURIComponent('That verification link has expired. Request a new one from Personal info.'));
      await run(env, 'UPDATE users SET email_verified=1 WHERE email=?', rec.email); await dropToken(env, 'ev', t); background(ctx, grantReferral(env, ctx, rec.email));
      return to('qv_msg=verified');
    } catch { return to('qv_err=' + encodeURIComponent('Verification is temporarily unavailable.')); }
  }
  if (p === '/api/auth/forgot' && m === 'POST') {
    if (limited(req, 'mail', 6, 60000)) return fail(429, 'Too many requests. Try again in a minute.');
    const email = String((await readBody(5000)).email || '').trim().toLowerCase(), u = emailOk(email) ? await one(env, 'SELECT * FROM users WHERE email=?', email) : null;
    if (u && u.hash && !(await cooldown(env, 'cd:pr:' + await sha(email), 60))) {
      background(ctx, (async () => {
        const t = await mintToken(env, 'pr', { email: u.email, tv: u.tv | 0 }, 3600);
        await sendMail(env, u.email, `Reset your ${brand} password`, mailHtml(brand, 'Reset your password', 'We received a request to reset your password. The link works once and expires in 1 hour.', `${baseOf(env, url)}/#qv_reset=${t}`, 'Choose a new password'));
      })());
    }
    return json({ ok: true, message: 'If an account exists for that email, a reset link is on its way.' });
  }
  if (p === '/api/auth/reset' && m === 'POST') {
    if (limited(req, 'auth', 20, 60000)) return fail(429, 'Too many attempts. Try again in a minute.');
    const b = await readBody(5000), pw = String(b.password || '');
    if (pw.length < 8) return fail(400, 'Password must be at least 8 characters');
    const rec = await peekToken(env, 'pr', b.token); if (!rec) return fail(400, 'This reset link is invalid or has expired. Request a new one.');
    const u = await one(env, 'SELECT * FROM users WHERE email=?', rec.email); if (!u || (u.tv | 0) !== rec.tv) return fail(400, 'This reset link is invalid or has expired. Request a new one.');
    if (u.totp_on && !(await secondFactor(env, u, b.code))) return fail(401, 'Enter your authenticator or recovery code to reset the password', { mfa: true });
    const salt = rid(8);
    await run(env, 'UPDATE users SET salt=?,hash=?,tv=tv+1,email_verified=1 WHERE email=?', salt, await hashPw(pw, salt), u.email); await dropToken(env, 'pr', b.token);
    await audit(env, u.email, u.email, 'auth.password.reset', 'all sessions revoked');
    background(ctx, securityMail(env, u, 'Your password was just reset and all devices were signed out.'));
    return json({ ok: true });
  }
  if (p === '/api/auth/password' && m === 'POST') {
    const u = await needUser(), b = await readBody(5000), pw = String(b.password || '');
    if (limited(req, 'auth', 20, 60000)) return fail(429, 'Too many attempts. Try again in a minute.');
    if (!u.hash) return fail(400, 'This account signs in with Google or GitHub, so it has no password to change');
    if (pw.length < 8) return fail(400, 'Password must be at least 8 characters');
    if (!safeEq(await hashPw(String(b.current || ''), u.salt), u.hash)) return fail(401, 'Your current password is wrong');
    if (u.totp_on && !(await secondFactor(env, u, b.code))) return fail(401, 'Enter your authenticator or recovery code', { mfa: true });
    const salt = rid(8);
    await run(env, 'UPDATE users SET salt=?,hash=?,tv=tv+1 WHERE email=?', salt, await hashPw(pw, salt), u.email);
    await audit(env, u.ws, u.email, 'auth.password.change', 'other sessions revoked');
    background(ctx, securityMail(env, u, 'Your password was changed and all other devices were signed out.'));
    return json({ token: await signToken(env, u.email, (u.tv | 0) + 1) });
  }
  if (p === '/api/auth/logout-all' && m === 'POST') {
    const u = await needUser(); await run(env, 'UPDATE users SET tv=tv+1 WHERE email=?', u.email);
    await audit(env, u.ws, u.email, 'auth.logout.all', 'session version bumped');
    return json({ ok: true, token: await signToken(env, u.email, (u.tv | 0) + 1) });
  }
  if (p === '/api/auth/google' && m === 'POST') {
    if (!env.GOOGLE_CLIENT_ID) return fail(503, 'Google sign-in is not configured');
    if (limited(req, 'auth', 20, 60000)) return fail(429, 'Too many attempts. Try again in a minute.');
    const gb = await readBody(), tok = String(gb.access_token || ''); let ti, g;
    try {
      ti = await (await fetch('https://oauth2.googleapis.com/tokeninfo?access_token=' + encodeURIComponent(tok), { signal: AbortSignal.timeout(8000) })).json();
      g = await (await fetch('https://openidconnect.googleapis.com/v1/userinfo', { headers: { authorization: 'Bearer ' + tok }, signal: AbortSignal.timeout(8000) })).json();
    } catch { return fail(502, 'Google could not be reached'); }
    const email = String(g.email || '').toLowerCase();
    if ((ti.aud !== env.GOOGLE_CLIENT_ID && ti.azp !== env.GOOGLE_CLIENT_ID) || g.email_verified !== true || !emailOk(email)) return fail(401, 'Google sign-in could not be verified');
    const u = await one(env, 'SELECT hash,name,tv,phone FROM users WHERE email=?', email);
    if (u && u.hash) return fail(409, 'This email already has a password account. Sign in with your password.');
    const name = u ? u.name : String(g.name || email.split('@')[0]).slice(0, 60);
    if (!u) { await newUser({ email, name, social: 'google', how: 'Google', verified: true }); await applyRef(env, email, gb.ref); background(ctx, grantReferral(env, ctx, email)); }
    await audit(env, email, email, 'auth.login', 'google');
    authAlert(env, ctx, req, u ? 'sign-in' : 'new sign-up', 'Google', { name, email, phone: u && u.phone });
    return json({ token: await signToken(env, email, u ? u.tv : 0), name });
  }
  const ghBase = baseOf(env, url), ghCb = ghBase + '/api/auth/github/callback';
  const ghCookie = (v, age) => `qv_gh=${v}; Path=/api/auth/github; HttpOnly; SameSite=Lax; Max-Age=${age}` + (ghBase.startsWith('https') ? '; Secure' : '');
  if (p === '/api/auth/github' && m === 'GET') {
    if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) return fail(503, 'GitHub sign-in is not configured');
    const st = rid(16);
    return new Response(null, { status: 302, headers: { location: 'https://github.com/login/oauth/authorize?' + new URLSearchParams({ client_id: env.GITHUB_CLIENT_ID, redirect_uri: ghCb, scope: 'read:user user:email', state: st }), 'set-cookie': ghCookie(st, 600) } });
  }
  if (p === '/api/auth/github/callback' && m === 'GET') {
    const back = (msg, tok) => new Response(null, { status: 302, headers: { location: ghBase + '/#' + (tok ? 'qv_gh=' + tok : 'qv_err=' + encodeURIComponent(msg)), 'set-cookie': ghCookie('', 0) } });
    const ck = /(?:^|;\s*)qv_gh=(\w+)/.exec(req.headers.get('cookie') || ''), code = q.get('code') || '', state = q.get('state') || '';
    if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) return back('GitHub sign-in is not configured');
    if (!ck || !code || !safeEq(ck[1], state)) return back('GitHub sign-in expired. Please try again.');
    let me, ems;
    try {
      const tr = await (await fetch('https://github.com/login/oauth/access_token', { method: 'POST', headers: { accept: 'application/json', 'content-type': 'application/json' }, body: JSON.stringify({ client_id: env.GITHUB_CLIENT_ID, client_secret: env.GITHUB_CLIENT_SECRET, code, redirect_uri: ghCb }), signal: AbortSignal.timeout(8000) })).json();
      if (!tr.access_token) return back('GitHub did not approve the sign-in');
      const gh = { authorization: 'Bearer ' + tr.access_token, accept: 'application/vnd.github+json', 'user-agent': brand };
      me = await (await fetch('https://api.github.com/user', { headers: gh, signal: AbortSignal.timeout(8000) })).json();
      ems = await (await fetch('https://api.github.com/user/emails', { headers: gh, signal: AbortSignal.timeout(8000) })).json();
    } catch { return back('GitHub could not be reached'); }
    const pe = Array.isArray(ems) ? ems.find((x) => x.primary && x.verified) : null, email = String((pe && pe.email) || '').toLowerCase();
    if (!emailOk(email)) return back('Your GitHub account needs a verified primary email');
    const u = await one(env, 'SELECT hash,tv,phone FROM users WHERE email=?', email);
    if (u && u.hash) return back('This email already has a password account. Sign in with your password.');
    const ghName = String(me.name || me.login || email.split('@')[0]).slice(0, 60);
    if (!u) { await newUser({ email, name: ghName, social: 'github', how: 'GitHub', verified: true }); background(ctx, grantReferral(env, ctx, email)); }
    await audit(env, email, email, 'auth.login', 'github');
    authAlert(env, ctx, req, u ? 'sign-in' : 'new sign-up', 'GitHub', { name: ghName, email, phone: u && u.phone });
    return back('', await signToken(env, email, u ? u.tv : 0));
  }

  // ----- passkeys (WebAuthn) -----
  if (p === '/api/webauthn/register/options' && m === 'POST') {
    const u = await needUser(); if (limited(req, 'wa', 20, 60000)) return fail(429, 'Too many attempts. Try again in a minute.');
    const have = await all(env, 'SELECT id FROM passkeys WHERE owner=?', u.email); if (have.length >= 10) return fail(409, 'Passkey limit reached (10). Remove one first.');
    const rp = rpOf(env, url), challenge = b64u(crypto.getRandomValues(new Uint8Array(32))), cid = rid(12);
    await kv(env).put('wa:' + cid, JSON.stringify({ t: 'reg', email: u.email, challenge }), { expirationTtl: 300 });
    return json({ cid, publicKey: { rp: { name: brand, id: rp.id }, user: { id: b64u(enc.encode(await sha(u.email)).slice(0, 32)), name: u.email, displayName: u.name || u.email }, challenge, pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], timeout: 60000, attestation: 'none', authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' }, excludeCredentials: have.map((x) => ({ type: 'public-key', id: x.id })) } });
  }
  if (p === '/api/webauthn/register/verify' && m === 'POST') {
    const u = await needUser(); if (limited(req, 'wa', 20, 60000)) return fail(429, 'Too many attempts. Try again in a minute.');
    const b = await readBody(30000), rec = await takeKv(env, 'wa:' + String(b.cid || ''));
    if (!rec || rec.t !== 'reg' || rec.email !== u.email) return fail(400, 'Passkey request expired. Start again.');
    const rp = rpOf(env, url); waClient(b.clientDataJSON, 'webauthn.create', rec.challenge, rp);
    const att = await parseAttestation(ub(b.attestationObject), rp.id);
    if (b.id && b.id !== att.id) return fail(400, 'Passkey id mismatch');
    if (await one(env, 'SELECT 1 x FROM passkeys WHERE id=?', att.id)) return fail(409, 'This passkey is already registered');
    await run(env, 'INSERT INTO passkeys(id,owner,jwk,counter,name,created) VALUES(?,?,?,?,?,?)', att.id, u.email, JSON.stringify(att.jwk), att.counter, String(b.name || 'Passkey').trim().slice(0, 40) || 'Passkey', Date.now());
    await audit(env, u.ws, u.email, 'passkey.add', String(b.name || 'Passkey').slice(0, 40));
    background(ctx, securityMail(env, u, 'A new passkey was added to your account.'));
    return json({ registered: true, id: att.id });
  }
  if (p === '/api/webauthn/login/options' && m === 'POST') {
    if (limited(req, 'wa', 30, 60000)) return fail(429, 'Too many attempts. Try again in a minute.');
    const email = String((await readBody(5000)).email || '').trim().toLowerCase(), rp = rpOf(env, url), challenge = b64u(crypto.getRandomValues(new Uint8Array(32))), cid = rid(12);
    const have = emailOk(email) ? await all(env, 'SELECT id FROM passkeys WHERE owner=?', email) : [];
    await kv(env).put('wa:' + cid, JSON.stringify({ t: 'auth', challenge }), { expirationTtl: 300 });
    return json({ cid, publicKey: { challenge, rpId: rp.id, timeout: 60000, userVerification: 'required', allowCredentials: have.map((x) => ({ type: 'public-key', id: x.id })) } });
  }
  if (p === '/api/webauthn/login/verify' && m === 'POST') {
    if (limited(req, 'wa', 20, 60000)) return fail(429, 'Too many attempts. Try again in a minute.');
    const b = await readBody(30000), bad = () => fail(401, 'Passkey sign-in failed');
    try {
      const rec = await takeKv(env, 'wa:' + String(b.cid || '')); if (!rec || rec.t !== 'auth') return bad();
      const pk = await one(env, 'SELECT * FROM passkeys WHERE id=?', String(b.id || '').slice(0, 1400)); if (!pk) return bad();
      const rp = rpOf(env, url), clientRaw = waClient(b.clientDataJSON, 'webauthn.get', rec.challenge, rp);
      const r = await verifyAssertion(parse(pk.jwk, {}), rp.id, ub(b.authenticatorData), clientRaw, ub(b.signature));
      if (!r || ((pk.counter > 0 || r.counter > 0) && r.counter <= pk.counter)) return bad();
      const u = await one(env, 'SELECT * FROM users WHERE email=?', pk.owner); if (!u) return bad();
      await run(env, 'UPDATE passkeys SET counter=? WHERE id=?', r.counter, pk.id);
      await audit(env, u.email, u.email, 'auth.login', 'passkey');
      authAlert(env, ctx, req, 'sign-in', 'Passkey', u);
      return json({ token: await signToken(env, u.email, u.tv), name: u.name });
    } catch (e) { if (e && e.status === 503) throw e; return bad(); }
  }
  if (p === '/api/passkeys' && m === 'GET') { const u = await needUser(); return json(await all(env, 'SELECT id,name,created FROM passkeys WHERE owner=? ORDER BY created DESC', u.email)); }
  if ((mm = p.match(/^\/api\/passkeys\/([\w-]{8,1400})$/)) && m === 'DELETE') {
    const u = await needUser(), r = await run(env, 'DELETE FROM passkeys WHERE id=? AND owner=?', mm[1], u.email);
    if (!r.meta || !r.meta.changes) return fail(404, 'Passkey not found');
    await audit(env, u.ws, u.email, 'passkey.remove', mm[1].slice(0, 20)); background(ctx, securityMail(env, u, 'A passkey was removed from your account.')); return json({ removed: true });
  }

  // ----- profile, MFA -----
  if (p === '/api/me' && m === 'GET') {
    const u = await roll(env, await needUser());
    return json({ ...profileOf(u), plan: planOf(u), planUntil: (u.eff || u).plan_until || 0, role: u.role, workspace: u.ws, used: u.used, limit: capOf(u).runs + (u.bonus_runs | 0), bonusRuns: u.bonus_runs | 0, daily: DAILY[planOf(u)] || DAILY.free, referral: { code: await ensureRefCode(env, u), link: baseOf(env, url) + '/#ref=' + u.ref_code, invited: (await one(env, 'SELECT COUNT(*) n FROM users WHERE ref_by=?', u.email)).n, rewarded: (await one(env, 'SELECT COUNT(*) n FROM users WHERE ref_by=? AND ref_paid=1', u.email)).n, referrerBonus: REF_BONUS, newUserBonus: REF_NEW }, tokens: u.tokens, created: u.created, limits: await limitsOf(u), isOwner: isOwner(u), passkeys: (await one(env, 'SELECT COUNT(*) n FROM passkeys WHERE owner=?', u.email)).n, recoveryLeft: parse(u.recovery, []).length });
  }
  if (p === '/api/me' && m === 'PUT') {
    const u = await needUser(), b = await readBody();
    if (b.name !== undefined) { const n = String(b.name).trim().slice(0, 60); if (!n) return fail(400, 'Name cannot be empty'); u.name = n; }
    if (b.phone !== undefined) { const ph = String(b.phone).trim(); if (!phoneOk(ph)) return fail(400, 'A valid phone number is required'); u.phone = ph; }
    if (b.company !== undefined) u.company = String(b.company).trim().slice(0, 80);
    if (b.addr !== undefined) u.addr = String(b.addr).trim().slice(0, 200);
    if (b.logo !== undefined) { const lg = String(b.logo).trim(); if (lg && !/^https:\/\/[^\s"'<>]{4,290}$/.test(lg)) return fail(400, 'Logo must be a https:// image link'); u.logo = lg; }
    if (b.cur !== undefined) { if (!['USD', 'BDT', 'BTC'].includes(b.cur)) return fail(400, 'Currency must be USD, BDT or BTC'); u.cur = b.cur; }
    if (b.pay !== undefined) {
      const x = b.pay || {}, o = {};
      if (x.stripe) { if (!/^https:\/\/(buy|checkout)\.stripe\.com\/[\w\-/?=&%.]+$/.test(String(x.stripe).trim())) return fail(400, 'Stripe link must be a https://buy.stripe.com/... Payment Link'); o.stripe = String(x.stripe).trim(); }
      for (const k of MOBILE) if (x[k]) { if (!phoneOk(String(x[k]).trim())) return fail(400, `Enter a valid ${k} number`); o[k] = String(x[k]).trim(); }
      if (x.lightning) { if (!lnAddrOk(String(x.lightning).trim())) return fail(400, 'Lightning address must look like you@wallet.com'); o.lightning = String(x.lightning).trim(); }
      u.pay_json = JSON.stringify(o);
      await audit(env, u.ws, u.email, 'settings.payment.update', 'payout details');
    }
    await run(env, 'UPDATE users SET name=?,phone=?,company=?,addr=?,cur=?,pay_json=?,logo=? WHERE email=?', u.name, u.phone, u.company, u.addr, u.cur, u.pay_json, u.logo || '', u.email);
    return json(profileOf(u));
  }
  if (p === '/api/mfa/setup' && m === 'POST') {
    const u = await needUser(); if (u.totp_on) return fail(409, 'MFA is already enabled');
    const secret = b32enc(crypto.getRandomValues(new Uint8Array(20)));
    await run(env, 'UPDATE users SET totp_secret=? WHERE email=?', secret, u.email);
    return json({ secret, uri: `otpauth://totp/${encodeURIComponent(brand)}:${encodeURIComponent(u.email)}?secret=${secret}&issuer=${encodeURIComponent(brand)}&digits=6&period=30` });
  }
  if (p === '/api/mfa/enable' && m === 'POST') {
    const u = await needUser(), b = await readBody();
    if (limited(req, 'mfa', 10, 60000)) return fail(429, 'Too many attempts');
    if (!u.totp_secret || !(await totpOk(u.totp_secret, b.code))) return fail(400, 'That code is not valid. Check the time on your phone and try again.');
    const rc = await newRecoveryCodes();
    await run(env, 'UPDATE users SET totp_on=1,recovery=? WHERE email=?', JSON.stringify(rc.hashes), u.email);
    await audit(env, u.ws, u.email, 'mfa.enable', 'totp');
    background(ctx, securityMail(env, u, 'Two-factor authentication was turned on.'));
    return json({ mfa: true, recovery: rc.codes, note: 'Save these recovery codes now. Each works once and they are not shown again.' });
  }
  if (p === '/api/mfa/disable' && m === 'POST') {
    const u = await needUser(), b = await readBody();
    if (limited(req, 'mfa', 10, 60000)) return fail(429, 'Too many attempts');
    if (!u.totp_on) return json({ mfa: false });
    if (!(await secondFactor(env, u, b.code))) return fail(400, 'That code is not valid');
    await run(env, "UPDATE users SET totp_on=0,totp_secret='',recovery='[]' WHERE email=?", u.email);
    await audit(env, u.ws, u.email, 'mfa.disable', 'totp');
    background(ctx, securityMail(env, u, 'Two-factor authentication was turned off.'));
    return json({ mfa: false });
  }
  if (p === '/api/summary' && m === 'GET') {
    const u = await roll(env, await needUser()), e = u.ws;
    const qs = await one(env, "SELECT COUNT(*) n,COALESCE(SUM(views),0) v,COALESCE(SUM(signups),0) s,SUM(CASE WHEN status='accepted' OR status='paid' THEN 1 ELSE 0 END) a,SUM(CASE WHEN status='paid' THEN 1 ELSE 0 END) p,COALESCE(SUM(CASE WHEN status='paid' THEN total ELSE 0 END),0) rev FROM quotes WHERE owner=?", e);
    const rn = await one(env, 'SELECT COUNT(*) n FROM runs WHERE owner=?', e), au = await one(env, "SELECT COUNT(*) n FROM history WHERE owner=? AND type='audit'", e);
    return json({ quotes: qs.n, views: qs.v, signups: qs.s, accepted: qs.a || 0, paid: qs.p || 0, revenue: qs.rev, runs: rn.n, audits: au.n, used: u.used, limit: capOf(u).runs, plan: planOf(u) });
  }

  // ----- E2EE vault: the browser encrypts with AES-256-GCM; the server stores ciphertext only (private to each user) -----
  if (p === '/api/vault/meta' && (m === 'GET' || m === 'PUT')) {
    const u = await needUser(), mk = 'vm:' + (await sha(u.email)).slice(0, 32);
    if (m === 'GET') { const v = await vaultKv(env).get(mk); return json(v ? parse(v, { exists: false }) : { exists: false }); }
    await write(u); const b = await readBody(20000), salt = String(b.salt || ''), chk = b.check || {};
    if (!/^[A-Za-z0-9_-]{16,64}$/.test(salt) || !/^[A-Za-z0-9_-]{16}$/.test(String(chk.iv || '')) || !/^[A-Za-z0-9_-]{16,200}$/.test(String(chk.ct || ''))) return fail(400, 'Invalid vault parameters');
    if (await vaultKv(env).get(mk) && b.rotate !== true) return fail(409, 'A vault already exists. Unlock it, or send rotate:true after re-encrypting your items.');
    const meta = { exists: true, kdf: 'PBKDF2-SHA256', iter: intParam(b.iter, 600000, 100000, 2000000), salt, check: { iv: chk.iv, ct: chk.ct }, v: 1, at: Date.now() };
    await vaultKv(env).put(mk, JSON.stringify(meta)); await audit(env, u.ws, u.email, b.rotate === true ? 'vault.rotate' : 'vault.create', 'AES-256-GCM, key stays in browser'); return json(meta);
  }
  if (p === '/api/vault' && m === 'GET') {
    const u = await needUser(), pre = `v:${(await sha(u.email)).slice(0, 32)}:`, l = await vaultKv(env).list({ prefix: pre, limit: 200 });
    return json({ items: l.keys.map((k) => ({ id: k.name.slice(pre.length), ...(k.metadata || {}) })).sort((a, b) => (b.at || 0) - (a.at || 0)) });
  }
  if ((mm = p.match(/^\/api\/vault\/([\w-]{6,40})$/))) {
    const u = await needUser(), pre = `v:${(await sha(u.email)).slice(0, 32)}:`, key = pre + mm[1];
    if (m === 'GET') { const v = await vaultKv(env).get(key); return v ? json(parse(v, {})) : fail(404, 'Vault item not found'); }
    if (m === 'PUT') {
      await write(u); const b = await readBody(300000), iv = String(b.iv || ''), ct = String(b.ct || ''), label = String(b.label || '').slice(0, 80);
      if (!/^[A-Za-z0-9_-]{16}$/.test(iv) || !/^[A-Za-z0-9_-]{22,262144}$/.test(ct)) return fail(400, 'Invalid ciphertext. Send base64url iv (12 bytes) and ct.');
      if (!(await vaultKv(env).get(key)) && (await vaultKv(env).list({ prefix: pre, limit: 200 })).keys.length >= 200) return fail(402, 'Vault is full (200 items). Delete an item first.');
      const at = Date.now(); await vaultKv(env).put(key, JSON.stringify({ iv, ct, label, at, v: 1 }), { metadata: { label, at, size: ct.length } });
      await audit(env, u.ws, u.email, 'vault.item.write', mm[1]);
      return json({ id: mm[1], at });
    }
    if (m === 'DELETE') { await write(u); await vaultKv(env).delete(key); await audit(env, u.ws, u.email, 'vault.item.delete', mm[1]); return json({ deleted: true }); }
  }

  // ----- translations (cached per language in KV) -----
  if ((mm = p.match(/^\/api\/i18n\/([\w-]{2,12})$/))) {
    const lang = mm[1]; if (!langOk(lang)) return fail(400, 'Unknown language code');
    const low = lang.toLowerCase(), base = low.split('-')[0], dir = RTL_LANGS.has(low) || RTL_LANGS.has(base) ? 'rtl' : 'ltr', ck = 'i18n:' + low;
    if (m === 'GET') {
      if (!env.QV_KV) return json({ lang, dir, strings: null });
      const pack = parse(await env.QV_KV.get(ck), null);
      return json({ lang, dir, strings: pack ? Object.fromEntries(Object.entries(pack).map(([k, v]) => [k, v.v])) : null });
    }
    if (m === 'POST') {
      if (limited(req, 'i18n', 4, 60000)) return fail(429, 'Too many translation requests. Try again in a minute.');
      const b = await readBody(60000), src = b.strings && typeof b.strings === 'object' ? b.strings : {};
      const entries = Object.entries(src).filter(([k, v]) => /^[\w.-]{1,60}$/.test(k) && typeof v === 'string' && v.trim() && v.length <= 200).slice(0, 80);
      if (!entries.length) return fail(400, 'No strings to translate');
      if (base === 'en') return json({ lang, dir, strings: Object.fromEntries(entries), missing: [] });
      if (!env.ANTHROPIC_API_KEY) return fail(503, 'AI model is not configured on the server');
      const pack = parse(await kv(env).get(ck), {}) || {}, todo = [];
      for (const [k, v] of entries) { const h = (await sha(v)).slice(0, 10); if (!pack[k] || pack[k].h !== h) todo.push({ key: k, text: v, h }); }
      if (todo.length) {
        const day = 'i18n:day:' + new Date().toISOString().slice(0, 10), n = +(await kv(env).get(day)) || 0;
        if (n >= intParam(env.I18N_DAILY_MAX, 300, 1, 100000)) return fail(429, 'Today\'s translation budget is used up. Try again tomorrow.');
        if (Object.keys(pack).length + todo.length > 900) return fail(413, 'Translation pack is full');
        await kv(env).put(day, String(n + 1), { expirationTtl: 172800 });
        const got = await translateStrings(env, lang, todo);
        for (const t of todo) if (got[t.key]) pack[t.key] = { h: t.h, v: got[t.key] };
        await kv(env).put(ck, JSON.stringify(pack));
      }
      return json({ lang, dir, strings: Object.fromEntries(entries.filter(([k]) => pack[k]).map(([k]) => [k, pack[k].v])), missing: entries.filter(([k]) => !pack[k]).map(([k]) => k) });
    }
  }

  // ----- team workspace: shared data pool, invites, roles, audit trail -----
  if (p === '/api/ws/state' && m === 'GET') {
    const u = await needUser();
    const mem = await all(env, 'SELECT t.email,t.role,t.accepted,x.name FROM teams t LEFT JOIN users x ON x.email=t.email WHERE t.owner=? ORDER BY t.invited', u.ws);
    const ow = u.eff || u;
    return json({ owner: u.ws, role: u.role, members: [{ email: u.ws, name: ow.name, role: 'Admin', accepted: 1 }, ...mem.map((x) => ({ email: x.email, name: x.name || '', role: x.role, accepted: !!x.accepted }))], invites: await all(env, 'SELECT owner,role FROM teams WHERE email=? AND accepted=0', u.email) });
  }
  if (p === '/api/ws/docs' && m === 'GET') {
    const u = await needUser(), since = Math.max(0, +q.get('since') || 0);
    const rows = await all(env, 'SELECT kind,id,data,del,by,at FROM ws_docs WHERE owner=? AND at>? ORDER BY at LIMIT 500', u.ws, since);
    return json({ docs: rows.map((r) => ({ kind: r.kind, id: r.id, data: r.del ? null : parse(r.data, {}), del: !!r.del, by: r.by, at: r.at })), now: rows.length ? rows[rows.length - 1].at : since });
  }
  if ((mm = p.match(/^\/api\/ws\/docs\/(agent|share|hist)\/([\w-]{1,40})$/))) {
    const u = await needUser(), kind = mm[1], id = mm[2]; await write(u);
    const cur = await one(env, 'SELECT data,del FROM ws_docs WHERE owner=? AND kind=? AND id=?', u.ws, kind, id);
    if (m === 'PUT') {
      const b = await readBody(40000); let d = b.data && typeof b.data === 'object' && !Array.isArray(b.data) ? b.data : null; if (!d) return fail(400, 'data must be an object');
      if (kind === 'agent') { const name = String(d.name || '').trim().slice(0, 60), task = String(d.task || '').trim().slice(0, 2000); if (!name || !task) return fail(400, 'Name and task are required'); d = { name, task, rentUntil: clamp(+d.rentUntil || 0, 0, 9e15) }; }
      const s = JSON.stringify(d); if (s.length > 30000) return fail(413, 'Document too large');
      if (cur && !cur.del && kind === 'hist') return json({ id, kept: true }); // history is append-only
      if (cur && !cur.del && cur.data === s) return json({ id, unchanged: true });
      await run(env, 'INSERT INTO ws_docs(owner,kind,id,data,by,at,del) VALUES(?,?,?,?,?,?,0) ON CONFLICT(owner,kind,id) DO UPDATE SET data=excluded.data,by=excluded.by,at=excluded.at,del=0', u.ws, kind, id, s, u.email, Math.max(Date.now(), 1));
      if (kind === 'agent') await audit(env, u.ws, u.email, cur && !cur.del ? 'agent.update' : 'agent.create', d.name);
      else if (kind === 'share') await audit(env, u.ws, u.email, cur && !cur.del ? 'quote.update' : 'quote.create', id);
      return json({ id, saved: true });
    }
    if (m === 'DELETE') {
      if (kind === 'hist') return fail(403, 'History is append-only');
      if (!cur || cur.del) return json({ deleted: true });
      await run(env, 'UPDATE ws_docs SET del=1,data=?,by=?,at=? WHERE owner=? AND kind=? AND id=?', '{}', u.email, Date.now(), u.ws, kind, id);
      if (kind === 'agent') await run(env, 'DELETE FROM agent_memory WHERE owner=? AND agent_id=?', u.ws, id);
      await audit(env, u.ws, u.email, kind === 'agent' ? 'agent.delete' : 'quote.delete', id);
      return json({ deleted: true });
    }
  }
  if (p === '/api/ws/invite' && m === 'POST') {
    const u = await needUser(); await admin(u); if (limited(req, 'invite', 20, 60000)) return fail(429, 'Too many invitations. Try again in a minute.');
    const b = await readBody(5000), email = String(b.email || '').trim().toLowerCase(), role = String(b.role || '');
    if (!emailOk(email)) return fail(400, 'Enter a valid email'); if (!ROLES.includes(role)) return fail(400, 'Role must be Admin, Editor or Viewer');
    if (email === u.ws) return fail(400, 'That is the workspace owner');
    if (await seatsUsed(u.ws) >= capOf(u).seats && !(await one(env, 'SELECT 1 x FROM teams WHERE email=? AND owner=?', email, u.ws))) return fail(402, `Your plan includes ${capOf(u).seats} team seats. Upgrade to invite more people.`);
    const ex = await one(env, 'SELECT owner,accepted FROM teams WHERE email=?', email);
    if (ex && ex.owner !== u.ws && ex.accepted) return fail(409, 'That person already belongs to another workspace');
    if (await one(env, 'SELECT 1 x FROM teams WHERE owner=?', email)) return fail(409, 'That person owns a workspace with members of their own');
    await run(env, 'INSERT INTO teams(email,owner,role,accepted,invited) VALUES(?,?,?,0,?) ON CONFLICT(email) DO UPDATE SET owner=excluded.owner,role=excluded.role,accepted=0,invited=excluded.invited', email, u.ws, role, Date.now());
    await audit(env, u.ws, u.email, 'team.invite', `${email} as ${role}`);
    const mailed = await sendMail(env, email, `${u.name} invited you to ${brand}`, mailHtml(brand, 'Workspace invitation', `${u.name} (${u.email}) invited you to a shared workspace as ${role}. Sign in with this email and accept the invitation inside the app.`, baseOf(env, url), 'Open ' + brand));
    return json({ invited: true, mailed });
  }
  if (p === '/api/ws/role' && m === 'PUT') {
    const u = await needUser(); await admin(u); const b = await readBody(5000), email = String(b.email || '').trim().toLowerCase(), role = String(b.role || '');
    if (!ROLES.includes(role)) return fail(400, 'Role must be Admin, Editor or Viewer');
    const t = await one(env, 'SELECT role FROM teams WHERE email=? AND owner=?', email, u.ws); if (!t) return fail(404, 'Member not found');
    await run(env, 'UPDATE teams SET role=? WHERE email=? AND owner=?', role, email, u.ws);
    await audit(env, u.ws, u.email, 'team.role.change', `${email}: ${t.role} -> ${role}`);
    return json({ email, role });
  }
  if ((mm = p.match(/^\/api\/ws\/member\/([^/]{3,120})$/)) && m === 'DELETE') {
    const u = await needUser(); await admin(u); const email = decodeURIComponent(mm[1]).toLowerCase();
    const r = await run(env, 'DELETE FROM teams WHERE email=? AND owner=?', email, u.ws); if (!r.meta || !r.meta.changes) return fail(404, 'Member not found');
    await audit(env, u.ws, u.email, 'team.member.remove', email); return json({ removed: true });
  }
  if (p === '/api/ws/accept' && m === 'POST') {
    const u = await needUser(), b = await readBody(5000), owner = String(b.owner || '').trim().toLowerCase();
    const t = await one(env, 'SELECT role FROM teams WHERE email=? AND owner=? AND accepted=0', u.email, owner); if (!t) return fail(404, 'No pending invitation from that workspace');
    if (await one(env, 'SELECT 1 x FROM teams WHERE owner=?', u.email)) return fail(409, 'Remove the members of your own workspace before joining another one');
    await run(env, 'UPDATE teams SET accepted=1 WHERE email=? AND owner=?', u.email, owner);
    await audit(env, owner, u.email, 'team.invite.accept', t.role); return json({ joined: true, role: t.role });
  }
  if (p === '/api/ws/decline' && m === 'POST') {
    const u = await needUser(), b = await readBody(5000), owner = String(b.owner || '').trim().toLowerCase();
    const r = await run(env, 'DELETE FROM teams WHERE email=? AND owner=? AND accepted=0', u.email, owner);
    if (r.meta && r.meta.changes) await audit(env, owner, u.email, 'team.invite.decline', ''); return json({ declined: true });
  }
  if (p === '/api/ws/audit-log' && m === 'GET') {
    const u = await needUser(); await admin(u);
    const rows = await all(env, 'SELECT * FROM audit_log WHERE owner=? ORDER BY seq LIMIT 5000', u.ws), bad = await chainCheck(rows);
    return json({ chain: bad ? 'broken' : 'intact', brokenAt: bad || null, total: rows.length, items: rows.slice(-intParam(q.get('limit'), 100, 1, 500)).reverse().map((r) => ({ seq: r.seq, at: r.at, actor: r.actor, action: r.action, target: r.target, hash: r.hash.slice(0, 16) })) });
  }
  if (p === '/api/ws/export' && m === 'GET') {
    const u = await needUser(); await admin(u); if (limited(req, 'export', 5, 60000)) return fail(429, 'Too many exports. Try again in a minute.');
    await audit(env, u.ws, u.email, 'data.export', 'workspace export');
    return json({ exportedAt: Date.now(), workspace: u.ws, by: u.email, note: 'Vault items are end-to-end encrypted and are not part of this export.',
      members: await all(env, 'SELECT email,role,accepted,invited FROM teams WHERE owner=?', u.ws),
      docs: (await all(env, 'SELECT kind,id,data,by,at FROM ws_docs WHERE owner=? AND del=0', u.ws)).map((r) => ({ ...r, data: parse(r.data, {}) })),
      quotes: (await all(env, 'SELECT * FROM quotes WHERE owner=?', u.ws)).map(quoteView),
      history: (await all(env, 'SELECT id,type,title,summary,detail,at FROM history WHERE owner=? ORDER BY at DESC', u.ws)).map((r) => ({ ...r, detail: parse(r.detail, {}) })),
      runs: (await all(env, 'SELECT id,agent,input,output,tokens,at FROM runs WHERE owner=? ORDER BY at DESC LIMIT 1000', u.ws)) });
  }
  if (p === '/api/team' && m === 'GET') { // legacy list
    const u = await needUser(); return json(await all(env, 'SELECT email,role,accepted,invited FROM teams WHERE owner=?', u.ws));
  }

  // ----- quotes and invoices -----
  if (p === '/api/quotes' && m === 'POST') {
    const u = await needUser(); await write(u); const b = await readBody();
    return json(await createQuote(env, u, b, b.kind === 'invoice' ? 'invoice' : 'quote'));
  }
  if (p === '/api/quotes' && m === 'GET') {
    const u = await needUser(); return json((await all(env, 'SELECT * FROM quotes WHERE owner=? ORDER BY created DESC LIMIT 200', u.ws)).map(quoteView));
  }
  if ((mm = p.match(/^\/api\/quotes\/([\w-]+)$/)) && m === 'DELETE') {
    const u = await needUser(); await write(u); const r = await run(env, 'DELETE FROM quotes WHERE id=? AND owner=?', mm[1], u.ws);
    if (!r.meta || !r.meta.changes) return fail(404, 'Quote not found'); await audit(env, u.ws, u.email, 'quote.delete', mm[1]); return json({ deleted: true });
  }

  // ----- public quote actions (no sign-in; the link is the credential) -----
  if ((mm = p.match(/^\/api\/public\/quotes\/([\w-]+)\/(methods|accept|lightning|proof)$/))) {
    if (limited(req, 'pub', 40, 60000)) return fail(429, 'Too many requests. Try again in a minute.');
    const qt = await one(env, 'SELECT * FROM quotes WHERE id=?', mm[1]); if (!qt) return fail(404, 'Link not found');
    const owner = await one(env, 'SELECT * FROM users WHERE email=?', qt.owner), pay = payInfo(owner);
    if (mm[2] === 'methods' && m === 'GET') return json({ status: qt.status, total: qt.total, currency: qt.currency, sats: qt.sats, stripe: pay.stripe || '', mobile: Object.fromEntries(MOBILE.filter((k) => pay[k]).map((k) => [k, pay[k]])), lightning: !!(pay.lightning && qt.sats > 0), seller: owner.company || owner.name });
    if (mm[2] === 'accept' && m === 'POST') {
      const b = await readBody(); if (qt.status === 'paid') return json({ status: 'paid' });
      const name = String(b.name || '').trim().slice(0, 80); if (name.length < 2) return fail(400, 'Enter your name to accept');
      if (qt.status !== 'accepted') { await run(env, "UPDATE quotes SET status='accepted',accepted_by=?,accepted_at=? WHERE id=?", name, Date.now(), qt.id); eventCard(env, ctx, '✅', 'QUOTE ACCEPTED', [['📄', 'Quote', qt.title], ['👤', 'Accepted by', name], ['💰', 'Total', money(qt.total, qt.currency)], ['🔗', 'Ref', qt.id]], req); mailOwner(qt, `✅ ${name} accepted "${qt.title}"`, `${name} accepted "${qt.title}" (${money(qt.total, qt.currency)}).`); await notifyOwnerHook(env, ctx, qt.owner, 'quote.accepted', { quote: qt.id, by: name }); }
      return json({ status: 'accepted' });
    }
    if (mm[2] === 'lightning' && m === 'GET') {
      if (!(pay.lightning && qt.sats > 0)) return fail(404, 'Lightning is not offered for this link');
      const invoice = await lnInvoice(pay.lightning, qt.sats);
      return json({ sats: qt.sats, address: pay.lightning, invoice, qr: invoice ? 'lightning:' + invoice : 'lightning:' + pay.lightning });
    }
    if (mm[2] === 'proof' && m === 'POST') {
      const b = await readBody(), prov = String(b.provider || ''), tx = String(b.txid || '').trim().toUpperCase().replace(/\s/g, '');
      if (!['stripe', 'lightning', ...MOBILE].includes(prov)) return fail(400, 'Unknown payment method');
      if (prov === 'lightning' ? !/^[A-Z0-9]{16,128}$/.test(tx) : !/^[A-Z0-9]{6,40}$/.test(tx)) return fail(400, prov === 'lightning' ? 'Enter the payment hash or preimage (16-128 letters or digits)' : 'Enter the transaction ID or receipt number');
      if (qt.status === 'paid') return fail(409, 'This link is already paid');
      const ukey = `${prov}:${tx}`; if (await one(env, 'SELECT 1 x FROM payments WHERE ukey=?', ukey)) return fail(409, 'This transaction ID was already submitted');
      const rec = { id: rid(), at: Date.now() };
      await run(env, "INSERT INTO payments(id,ukey,kind,txid,provider,quote_id,amount,currency,email,payer,status,at) VALUES(?,?,?,?,?,?,?,?,?,?,'pending',?)", rec.id, ukey, 'quote', tx, prov, qt.id, prov === 'lightning' ? qt.sats : qt.total, prov === 'lightning' ? 'SATS' : qt.currency, qt.owner, String(b.name || '').slice(0, 80), rec.at);
      eventCard(env, ctx, '💳', 'QUOTE PAYMENT PROOF', [['📄', 'Quote', qt.title], ['💰', 'Amount', money(qt.total, qt.currency)], ['🏦', 'Method', prov], ['🧾', 'TxID', tx], ['👤', 'Payer', b.name]], req); mailOwner(qt, `💳 Payment proof for "${qt.title}"`, `A payment proof (${prov}, ${tx}) was submitted for "${qt.title}". Review it in Quotes.`);
      return json({ received: true, message: 'Payment details received. The seller confirms them before the link shows as paid.' });
    }
    return fail(405, 'Method not allowed');
  }

  // ----- payment review (quote payments: workspace Admin; plan payments: the platform owner) -----
  if (p === '/api/payments/review' && m === 'GET') {
    const u = await needUser();
    const mine = u.role === 'Viewer' ? [] : await all(env, "SELECT p.*,q.title FROM payments p LEFT JOIN quotes q ON q.id=p.quote_id WHERE p.kind='quote' AND p.email=? AND p.status='pending' ORDER BY p.at DESC LIMIT 100", u.ws);
    const plans = isOwner(u) ? await all(env, "SELECT * FROM payments WHERE kind='plan' AND status='pending' ORDER BY at DESC LIMIT 100") : [];
    return json({ quotePayments: mine, planPayments: plans });
  }
  if ((mm = p.match(/^\/api\/payments\/(approve|reject)\/(\w+)$/)) && m === 'POST') {
    const u = await needUser(), rec = await one(env, 'SELECT * FROM payments WHERE id=?', mm[2]);
    if (!rec) return fail(404, 'Payment not found'); if (rec.status !== 'pending') return fail(409, 'Already ' + rec.status);
    if (rec.kind === 'plan') needOwner(u); else { await admin(u); if (rec.email !== u.ws) return fail(403, 'Not your payment to review'); }
    if (mm[1] === 'approve') {
      if (rec.kind === 'plan') { await run(env, 'UPDATE users SET plan=?,plan_until=? WHERE email=?', rec.plan, Date.now() + (rec.cycle === 'yearly' ? 366 : 31) * 864e5, rec.payer); await creditRef(env, ctx, rec); }
      else { await run(env, "UPDATE quotes SET status='paid',paid_at=? WHERE id=?", Date.now(), rec.quote_id); await notifyOwnerHook(env, ctx, rec.email, 'quote.paid', { quote: rec.quote_id, provider: rec.provider }); }
    }
    await run(env, 'UPDATE payments SET status=?,reviewed_by=? WHERE id=?', mm[1] === 'approve' ? 'approved' : 'rejected', u.email, rec.id);
    await audit(env, u.ws, u.email, 'payment.' + mm[1], `${rec.kind}:${rec.provider}:${rec.txid}`);
    return json({ id: rec.id, status: mm[1] === 'approve' ? 'approved' : 'rejected' });
  }
  if (p === '/api/payments/mine' && m === 'GET') {
    const u = await needUser(); return json(await all(env, "SELECT id,kind,provider,plan,cycle,amount,currency,status,at FROM payments WHERE kind='plan' AND payer=? ORDER BY at DESC LIMIT 50", u.email));
  }

  // ----- agents and runs -----
  if (p === '/api/agents' && m === 'GET') {
    const u = await maybeUser(), ws = u ? u.ws : '';
    const rows = (await all(env, 'SELECT id,owner,name,prompt,tools,rent_until,created FROM agents WHERE owner=? OR owner=? ORDER BY created DESC', 'system', ws)).map((a) => ({ ...a, tools: parse(a.tools, []), system: a.owner === 'system' }));
    const docs = u ? (await all(env, "SELECT id,data,at FROM ws_docs WHERE owner=? AND kind='agent' AND del=0 ORDER BY at DESC", ws)).map((r) => { const d = parse(r.data, {}); return { id: r.id, owner: ws, name: d.name, prompt: d.task, tools: [], rent_until: d.rentUntil || 0, created: r.at, system: false }; }) : [];
    return json([...rows, ...docs]);
  }
  if (p === '/api/agents' && m === 'POST') {
    const u = await needUser(); await write(u); const b = await readBody();
    if (!b.name || !b.prompt) return fail(400, 'Name and task are required');
    const tools = (Array.isArray(b.tools) ? b.tools : []).filter((t) => TOOL_NAMES.includes(t)), id = rid();
    await run(env, 'INSERT INTO agents(id,owner,name,prompt,tools,created) VALUES(?,?,?,?,?,?)', id, u.ws, String(b.name).slice(0, 60), String(b.prompt).slice(0, 2000), JSON.stringify(tools), Date.now());
    await audit(env, u.ws, u.email, 'agent.create', String(b.name).slice(0, 60));
    return json({ id });
  }
  if ((mm = p.match(/^\/api\/agents\/([\w-]+)$/)) && m === 'DELETE') {
    const u = await needUser(); await write(u); const r = await run(env, 'DELETE FROM agents WHERE id=? AND owner=?', mm[1], u.ws);
    if (!r.meta || !r.meta.changes) return fail(404, 'Agent not found'); await run(env, 'DELETE FROM agent_memory WHERE owner=? AND agent_id=?', u.ws, mm[1]); await audit(env, u.ws, u.email, 'agent.delete', mm[1]); return json({ deleted: true });
  }
  if ((mm = p.match(/^\/api\/agents\/([\w-]+)\/memory$/))) {
    const u = await needUser();
    if (m === 'GET') return json(await all(env, 'SELECT id,note,at FROM agent_memory WHERE owner=? AND agent_id=? ORDER BY at DESC LIMIT 50', u.ws, mm[1]));
    if (m === 'POST') {
      await write(u); const note = String((await readBody(5000)).note || '').trim().slice(0, 400); if (!note) return fail(400, 'Write a note first');
      await run(env, 'INSERT INTO agent_memory(id,owner,agent_id,note,at) VALUES(?,?,?,?,?)', rid(), u.ws, mm[1], note, Date.now());
      await run(env, 'DELETE FROM agent_memory WHERE owner=? AND agent_id=? AND id NOT IN (SELECT id FROM agent_memory WHERE owner=? AND agent_id=? ORDER BY at DESC LIMIT 50)', u.ws, mm[1], u.ws, mm[1]);
      return json({ saved: true });
    }
    if (m === 'DELETE') {
      await write(u); const id = q.get('id');
      if (id) await run(env, 'DELETE FROM agent_memory WHERE id=? AND owner=? AND agent_id=?', id, u.ws, mm[1]); else await run(env, 'DELETE FROM agent_memory WHERE owner=? AND agent_id=?', u.ws, mm[1]);
      return json({ deleted: true });
    }
  }
  // run an agent: body { input, agent:{name,prompt}, byok:{provider,key} }; answer { output, tokens, gateway, steps, ms }
  if ((mm = p.match(/^\/api\/agents\/([\w-]{1,40})\/run$/)) && m === 'POST') {
    const viaKey = /^Bearer\s+qvm_live_/i.test(req.headers.get('authorization') || '');
    const u = await roll(env, await needUser()); await write(u); needVerified(u);
    const plan = planOf(u); if (limited(req, 'run:' + plan, RATE_LIMITS[plan] || 30, 60000, u.email)) return fail(429, 'Too many runs per minute for your plan. Slow down or upgrade.');
    const b = await readBody(200000), input = String(b.input || '').trim().slice(0, 12000); if (!input) return fail(400, 'Input is required');
    // bot protection: a Turnstile token (or a 15-minute pass issued after one) is required for browser sessions; API keys are exempt
    let passOut = '';
    if (!viaKey && env.TURNSTILE_SECRET_KEY) {
      const pass = await peekToken(env, 'tp', b.pass);
      if (!(pass && pass.email === u.email)) {
        if (!(await turnstileOk(env, req, b.turnstile))) return fail(403, 'Security check failed. Please complete the verification and try again.', { turnstile: true });
        passOut = await mintToken(env, 'tp', { email: u.email }, 900);
      }
    }
    const byok = byokOf(b.byok), id = mm[1];
    let agent = await one(env, 'SELECT id,owner,name,prompt,tools FROM agents WHERE id=? AND (owner=? OR owner=?)', id, 'system', u.ws);
    if (agent) agent.tools = parse(agent.tools, []);
    else {
      const doc = await one(env, "SELECT data FROM ws_docs WHERE owner=? AND kind='agent' AND id=? AND del=0", u.ws, id), d = doc ? parse(doc.data, {}) : {}, ca = b.agent && typeof b.agent === 'object' ? b.agent : {};
      const name = String(d.name || ca.name || '').trim().slice(0, 60), prompt = String(d.task || ca.prompt || '').trim().slice(0, 6000);
      if (!name || !prompt) return fail(404, 'Agent not found');
      agent = { id, owner: u.ws, name, prompt, tools: [] }; // client-defined agents never get tools
    }
    if (agent.rent_until && agent.rent_until < Date.now()) return fail(402, 'This rented agent has expired');
    const cap = capOf(u);
    const bonus = u.bonus_runs | 0, day = new Date().toISOString().slice(0, 10), budgetKey = 'ai:spend:' + day;
    if (!byok && u.used >= cap.runs + bonus) return fail(402, `You used all ${cap.runs + bonus} managed runs this month. Upgrade your plan, or connect your own API key.`, { limit: cap.runs + bonus, used: u.used });
    let spent = 0;
    if (!byok) {
      const dl = DAILY[plan] || DAILY.free, t = await one(env, "SELECT COUNT(*) n, COALESCE(SUM(cost),0) c FROM runs WHERE owner=? AND gateway='managed' AND at>=?", u.ws, Date.parse(day + 'T00:00:00Z'));
      if (t.n >= dl.runs) return fail(429, `Daily limit reached: ${dl.runs} managed runs per day on your plan. It resets at 00:00 UTC. Upgrade, or connect your own API key.`, { daily: true, limit: dl.runs });
      if (t.c >= dl.usd) return fail(429, 'Daily AI spending limit reached for your plan. It resets at 00:00 UTC. Upgrade, or connect your own API key.', { daily: true });
      if (env.QV_KV) { spent = (+(await env.QV_KV.get(budgetKey)) || 0) / 1e6; if (spent >= (+env.DAILY_AI_BUDGET_USD || 50)) return fail(503, 'AI capacity for today is used up. Please try again after 00:00 UTC.'); }
    }
    const r = await runAgent(env, u, agent, input, byok), cost = +(r.tokens / 1000 * RATE_PER_1K).toFixed(6), at = Date.now(), rid1 = rid();
    await run(env, 'INSERT INTO runs(id,owner,agent,input,output,steps,tokens,cost,gateway,ms,at) VALUES(?,?,?,?,?,?,?,?,?,?,?)', rid1, u.ws, agent.name, input.slice(0, 4000), r.text.slice(0, 20000), JSON.stringify(r.steps), r.tokens, cost, byok ? byok.provider : 'managed', r.ms, at);
    await run(env, 'UPDATE users SET used=used+?,tokens=tokens+?,cost=cost+? WHERE email=?', byok ? 0 : 1, r.tokens, cost, u.email);
    if (!byok && env.QV_KV) background(ctx, env.QV_KV.put(budgetKey, String(Math.round((spent + cost) * 1e6)), { expirationTtl: 172800 }));
    if (id !== 'qv-research') await logHistory(env, { owner: u.ws, type: 'run', title: agent.name, summary: `${r.tokens} tokens by ${u.email}`, detail: { runId: rid1, input: input.slice(0, 300), output: r.text.slice(0, 1500), by: u.email }, at });
    return json({ id: rid1, output: r.text, steps: r.steps, tokens: r.tokens, ms: r.ms, gateway: byok ? byok.provider : '', used: u.used + (byok ? 0 : 1), limit: cap.runs + bonus, ...(passOut ? { pass: passOut } : {}) });
  }
  if (p === '/api/runs' && m === 'GET') {
    const u = await needUser(); return json(await all(env, 'SELECT id,agent,input,output,tokens,gateway,ms,at FROM runs WHERE owner=? ORDER BY at DESC LIMIT ?', u.ws, intParam(q.get('limit'), 50, 1, 200)));
  }
  // ----- Morning Team inbound webhooks (public: Shopify and Facebook cannot send a Bearer token) -----
  if ((mm = p.match(/^\/api\/morning\/in\/(shopify|facebook|instagram|whatsapp)\/([a-f0-9]{32})$/))) {
    await ensureTeam(env);
    const hk = await one(env, 'SELECT * FROM team_hooks WHERE token=?', mm[2]); if (!hk) return fail(404, 'Unknown link');
    if (limited(req, 'tin', 600, 60000, mm[2])) return fail(429, 'Too many requests');
    if (mm[1] !== 'shopify' && m === 'GET') return q.get('hub.mode') === 'subscribe' && q.get('hub.verify_token') === mm[2] ? new Response(String(q.get('hub.challenge') || ''), { status: 200, headers: { 'content-type': 'text/plain' } }) : fail(403, 'Verify token mismatch');
    if (m !== 'POST') return fail(405, 'POST only');
    const raw = await req.text(); if (raw.length > 1e6) return fail(413, 'Payload too large');
    const sg = mm[1] === 'shopify' ? hk.shopify_secret : mm[1] === 'whatsapp' ? hk.wa_secret : hk.fb_secret; // Facebook and Instagram share the Meta app secret
    if (sg && !teamEq(mm[1] === 'shopify' ? await teamSig(sg, raw, 'b64') : 'sha256=' + await teamSig(sg, raw, 'hex'), (mm[1] === 'shopify' ? req.headers.get('x-shopify-hmac-sha256') : req.headers.get('x-hub-signature-256')) || '')) return fail(401, 'Bad signature');
    let j; try { j = JSON.parse(raw); } catch { return fail(400, 'Invalid JSON'); }
    const rows = mm[1] === 'shopify' ? teamShopify(j, req.headers.get('x-shopify-topic') || '', req.headers.get('x-shopify-webhook-id') || rid()) : mm[1] === 'instagram' ? teamInstagram(j) : mm[1] === 'whatsapp' ? teamWhatsApp(j, hk.wa_phone) : teamFacebook(j), now = Date.now();
    for (const r of rows) await run(env, 'INSERT OR REPLACE INTO team_feed(id,owner,kind,body,at,ref) VALUES(?,?,?,?,?,?)', mm[2].slice(0, 8) + '-' + r.id, hk.owner, r.kind, r.body.slice(0, 2000), now, r.ref ? JSON.stringify(r.ref) : '');
    if (rows.length) await run(env, 'DELETE FROM team_feed WHERE owner=? AND (at<? OR id NOT IN (SELECT id FROM team_feed WHERE owner=? ORDER BY at DESC LIMIT 300))', hk.owner, now - 7 * 864e5, hk.owner);
    return json({ ok: true, stored: rows.length }); // ignored topics also return 200 so Shopify never disables the webhook
  }
  // ----- Morning Team: knowledge files, data feed, scheduled agent pack, approval inbox -----
  if (p === '/api/morning' || p.startsWith('/api/morning/')) {
    const u = await needUser(); await ensureTeam(env);
    if (p === '/api/morning' && m === 'GET') {
      const ov = Object.fromEntries((await all(env, 'SELECT agent,prompt,src FROM team_prompts WHERE owner=?', u.ws)).map((r) => [r.agent, r])), cfg = await teamCfg(env, u.ws), feed = await all(env, 'SELECT kind,COUNT(*) n FROM team_feed WHERE owner=? AND at>? GROUP BY kind', u.ws, Date.now() - 36 * 36e5), hook = await one(env, 'SELECT url FROM hooks WHERE owner=?', u.ws);
      return json({
        cfg: { enabled: cfg.enabled | 0, hour: cfg.hour | 0, tz: cfg.tz | 0, agents: teamOn(cfg).map((a) => a[0]), last_at: +cfg.last_at || 0, last_day: cfg.last_day || '', last_note: cfg.last_note || '' },
        pack: TEAM_PACK.map((a) => ({ id: a[0], name: a[1], mod: a[2], need: a[3], base: a[4], prompt: ov[a[0]] ? ov[a[0]].prompt : a[4], custom: !!ov[a[0]], src: ov[a[0]] ? ov[a[0]].src || '' : '' })), rules: TEAM_RULES,
        know: await all(env, 'SELECT name,body,at FROM team_know WHERE owner=? ORDER BY name', u.ws),
        inbox: (await all(env, 'SELECT id,batch,agent,title,body,status,at,meta FROM team_inbox WHERE owner=? ORDER BY at DESC LIMIT 60', u.ws)).map(({ meta, ...r }) => { const mt = parse(meta, null); return mt && Array.isArray(mt.replies) && mt.replies.length ? { ...r, replies: mt.replies.map((x) => ({ k: x.k, who: x.who, text: x.text, state: x.state, err: x.err || '', can: !!x.ref, ch: x.ref ? TEAM_CH[x.ref.t] || '' : '' })) } : r; }),
        feed: Object.fromEntries(feed.map((r) => [r.kind, r.n])),
        notify: { telegram: !!(env.OWNER_EMAIL && u.ws === String(env.OWNER_EMAIL).trim().toLowerCase() && env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID), post: await teamPostFlags(env, u.ws), webhook: !!hook },
        ai: !!env.ANTHROPIC_API_KEY, role: u.role,
        inbound: u.role === 'Admin' ? await teamInbound(env, u.ws, baseOf(env, url)) : null,
      });
    }
    if (p === '/api/morning/config' && m === 'POST') {
      await admin(u); const b = await readBody(5000);
      const hour = intParam(b.hour, 6, 0, 23), tz = intParam(b.tz, 360, -720, 840), ag = (Array.isArray(b.agents) ? b.agents : []).filter((x) => TEAM_PACK.some((a) => a[0] === x));
      if (!ag.length) return fail(400, 'Pick at least one agent');
      await run(env, 'INSERT OR IGNORE INTO team_cfg(owner) VALUES(?)', u.ws);
      await run(env, 'UPDATE team_cfg SET enabled=?,hour=?,tz=?,agents=? WHERE owner=?', b.enabled ? 1 : 0, hour, tz, JSON.stringify(ag.length === TEAM_PACK.length ? [] : ag), u.ws);
      await audit(env, u.ws, u.email, 'team.config', b.enabled ? 'on' : 'off');
      return json({ ok: true });
    }
    if (p === '/api/morning/prompt' && m === 'POST') {
      await write(u); const b = await readBody(4000), id = String(b.id || ''), pr = String(b.prompt || '').trim().slice(0, 1200);
      if (!TEAM_PACK.some((a) => a[0] === id)) return fail(400, 'Unknown team agent');
      if (!pr) await run(env, 'DELETE FROM team_prompts WHERE owner=? AND agent=?', u.ws, id);
      else { if (pr.length < 20) return fail(400, 'Write at least a sentence of instructions'); await run(env, 'INSERT OR REPLACE INTO team_prompts(owner,agent,prompt,src,at) VALUES(?,?,?,?,?)', u.ws, id, pr, b.src === 'pack' ? 'pack' : '', Date.now()); }
      await audit(env, u.ws, u.email, 'team.prompt', id);
      return json({ ok: true });
    }
    // try one agent on sample input: nothing is saved to the inbox and nothing is sent anywhere; it uses one managed run
    if (p === '/api/morning/test' && m === 'POST') {
      await roll(env, u); await write(u); needVerified(u);
      if (limited(req, 'ttest', 20, 600000, u.email)) return fail(429, 'Too many tests. Wait a few minutes.');
      const b = await readBody(10000), a = TEAM_PACK.find((x) => x[0] === String(b.id || '')), input = String(b.input || '').trim().slice(0, 6000);
      if (!a) return fail(400, 'Unknown team agent'); if (!input) return fail(400, 'Input is required');
      const why = await teamQuota(env, u); if (why) return fail(429, why);
      const t0 = Date.now(), text = await teamExec(env, u, a, input);
      return json({ output: text, ms: Date.now() - t0 });
    }
    // sell the whole pack: the buyer gets the seller's current prompts and the NAMES of the knowledge files (never the seller's own facts)
    if (p === '/api/morning/pack/list' && m === 'POST') {
      await write(u); needVerified(u); const b = await readBody(4000), buy = clamp(+b.buy || 0, 0, 1e5);
      if (!(buy > 0)) return fail(400, 'Set a price in USD');
      if ((await one(env, 'SELECT COUNT(*) n FROM market WHERE email=?', u.email)).n >= 20) return fail(409, 'You can list up to 20 agents');
      const ov = await all(env, 'SELECT agent,prompt,src FROM team_prompts WHERE owner=?', u.ws);
      if (ov.some((r) => r.src === 'pack')) return fail(409, 'Read the prompts you imported and mark them as reviewed before you sell the pack');
      const pm = Object.fromEntries(ov.map((r) => [r.agent, r.prompt])), names = (await all(env, 'SELECT name FROM team_know WHERE owner=? ORDER BY name LIMIT 24', u.ws)).map((r) => r.name);
      const pack = { agents: TEAM_PACK.map((a) => ({ id: a[0], prompt: pm[a[0]] || a[4] })), know: (names.length ? names : ['brand voice', 'products and prices', 'offers', 'suppliers', 'policies and delivery']).map((n) => ({ name: n })) };
      const note = String(b.note || '').trim().slice(0, 400), id = rid(6);
      const task = `Morning Team pack: 6 AI agents (${TEAM_PACK.map((a) => a[1]).join(', ')}) that read your knowledge files and your comments, stock and sales data every morning, draft the work and wait for your approval. After the payment is confirmed it is installed on your Team page with ready prompts and ${pack.know.length} empty knowledge files for you to fill.${note ? ' ' + note : ''}`.slice(0, 2000);
      await run(env, 'INSERT INTO market(id,by,email,name,task,tools,buy,rent,sales,created) VALUES(?,?,?,?,?,?,?,?,0,?)', id, u.name, u.email, 'Morning Team pack (6 agents)', task, '[]', buy, 0, Date.now());
      await run(env, 'INSERT INTO team_packs(item,pack,at) VALUES(?,?,?)', id, JSON.stringify(pack), Date.now());
      await audit(env, u.ws, u.email, 'market.list', id);
      return json({ id });
    }
    if (p === '/api/morning/inbound' && m === 'POST') {
      await admin(u); const b = await readBody(3000), cur = await one(env, 'SELECT * FROM team_hooks WHERE owner=?', u.ws), sec = (v) => String(v || '').trim().slice(0, 200);
      if (!cur || b.action === 'rotate') await run(env, 'INSERT OR REPLACE INTO team_hooks(owner,token,shopify_secret,fb_secret,at) VALUES(?,?,?,?,?)', u.ws, rid(16), cur ? cur.shopify_secret : '', cur ? cur.fb_secret : '', Date.now());
      const tk = (v) => String(v || '').trim().slice(0, 900);
      if (b.action === 'secrets') await run(env, "UPDATE team_hooks SET shopify_secret=COALESCE(NULLIF(?,''),shopify_secret),fb_secret=COALESCE(NULLIF(?,''),fb_secret),fb_token=COALESCE(NULLIF(?,''),fb_token),ig_token=COALESCE(NULLIF(?,''),ig_token),wa_token=COALESCE(NULLIF(?,''),wa_token),wa_secret=COALESCE(NULLIF(?,''),wa_secret),wa_phone=COALESCE(NULLIF(?,''),wa_phone) WHERE owner=?", sec(b.shopify_secret), sec(b.fb_secret), tk(b.fb_token), tk(b.ig_token), tk(b.wa_token), sec(b.wa_secret), String(b.wa_phone || '').replace(/\D/g, '').slice(0, 30), u.ws);
      if (b.action === 'clear' || b.action === 'fbclear') { const col = { facebook: 'fb_token', instagram: 'ig_token', whatsapp: 'wa_token' }[b.which || 'facebook']; if (col) await run(env, `UPDATE team_hooks SET ${col}='' WHERE owner=?`, u.ws); }
      if (b.action === 'check' || b.action === 'fbcheck') { // asks the platform whose token this is; nothing is posted
        const which = b.which || 'facebook', h = (await one(env, 'SELECT fb_token,ig_token,wa_token,wa_phone FROM team_hooks WHERE owner=?', u.ws)) || {}, v = teamFbV(env);
        const get = async (url, bearer) => { const r = await fetch(url, { headers: bearer ? { authorization: 'Bearer ' + bearer } : {}, signal: AbortSignal.timeout(10000) }).catch(() => null); return { r, j: r ? await r.json().catch(() => ({})) : {} }; };
        let x, name = '';
        if (which === 'facebook') { if (!h.fb_token) return fail(400, 'Save a Facebook Page token first'); x = await get(`https://graph.facebook.com/${v}/me?fields=id,name&access_token=${encodeURIComponent(h.fb_token)}`); name = x.j.name; }
        else if (which === 'instagram') {
          if (h.ig_token) { x = await get(`https://graph.instagram.com/${v}/me?fields=user_id,username`, h.ig_token); name = x.j.username; }
          else if (h.fb_token) { x = await get(`https://graph.facebook.com/${v}/me?fields=name,instagram_business_account{username}&access_token=${encodeURIComponent(h.fb_token)}`); if (x.r && x.r.ok && !x.j.error && !(x.j.instagram_business_account && x.j.instagram_business_account.username)) return fail(400, 'This Facebook Page has no Instagram professional account linked to it'); name = x.j.instagram_business_account && x.j.instagram_business_account.username; }
          else return fail(400, 'Save the Facebook Page token (or an Instagram token) first');
        } else {
          if (!h.wa_token || !h.wa_phone) return fail(400, 'Save the WhatsApp token and the Phone number ID first');
          x = await get(`https://graph.facebook.com/${v}/${encodeURIComponent(h.wa_phone)}?fields=display_phone_number,verified_name`, h.wa_token); name = [x.j.verified_name, x.j.display_phone_number].filter(Boolean).join(' · ');
        }
        if (!x.r || !x.r.ok || x.j.error) return fail(400, teamFbErr(x.j.error, x.r ? '' : 'The platform did not answer. Try again.'));
        return json({ ok: true, name: String(name || '').slice(0, 90) });
      }
      await audit(env, u.ws, u.email, 'team.inbound', String(b.action || 'create').slice(0, 20));
      return json({ ok: true });
    }
    if (p === '/api/morning/know' && m === 'POST') {
      await write(u); const b = await readBody(12000), name = String(b.name || '').replace(/[\r\n<>]/g, ' ').trim().slice(0, 40), body = String(b.body || '').trim().slice(0, 4000);
      if (!name || !body) return fail(400, 'Name and text are required');
      const have = await one(env, 'SELECT 1 x FROM team_know WHERE owner=? AND name=?', u.ws, name);
      if (!have && (await one(env, 'SELECT COUNT(*) n FROM team_know WHERE owner=?', u.ws)).n >= 24) return fail(409, 'You can keep up to 24 knowledge files');
      await run(env, 'INSERT OR REPLACE INTO team_know(owner,name,body,at) VALUES(?,?,?,?)', u.ws, name, body, Date.now());
      return json({ ok: true });
    }
    if (p === '/api/morning/know' && m === 'DELETE') { await write(u); await run(env, 'DELETE FROM team_know WHERE owner=? AND name=?', u.ws, String(q.get('name') || '')); return json({ deleted: true }); }
    // data in: from the page, or from Shopify / Zapier / n8n with a qvm_live_ API key
    if (p === '/api/morning/feed' && m === 'POST') {
      await write(u); if (limited(req, 'tfeed', 60, 60000, u.email)) return fail(429, 'Too many requests');
      const b = await readBody(20000), kind = String(b.kind || ''), text = String(b.text || '').trim().slice(0, 8000);
      if (!['comments', 'stock', 'sales'].includes(kind) || !text) return fail(400, 'kind must be comments, stock or sales, and text is required');
      await run(env, 'INSERT INTO team_feed(id,owner,kind,body,at) VALUES(?,?,?,?,?)', rid(), u.ws, kind, text, Date.now());
      await run(env, 'DELETE FROM team_feed WHERE owner=? AND (at<? OR id NOT IN (SELECT id FROM team_feed WHERE owner=? ORDER BY at DESC LIMIT 300))', u.ws, Date.now() - 7 * 864e5, u.ws);
      return json({ ok: true });
    }
    if (p === '/api/morning/step' && m === 'POST') {
      await roll(env, u); await write(u); needVerified(u);
      if (limited(req, 'tstep', 40, 600000, u.email)) return fail(429, 'Too many runs. Wait a few minutes.');
      const b = await readBody(2000), batch = String(b.batch || ''); if (!/^[a-f0-9]{8}$/.test(batch)) return fail(400, 'Invalid batch');
      return json(await teamStep(env, u, String(b.id || ''), batch));
    }
    if (p === '/api/morning/finish' && m === 'POST') {
      await write(u); const b = await readBody(3000), batch = String(b.batch || ''); if (!/^[a-f0-9]{8}$/.test(batch)) return fail(400, 'Invalid batch');
      await teamFinish(env, u, batch, String(b.notes || '').slice(0, 300), '');
      return json({ ok: true });
    }
    if ((mm = p.match(/^\/api\/morning\/inbox\/([\w-]{3,20})\/(approve|reject)$/)) && m === 'POST') {
      await write(u); const row = await one(env, 'SELECT * FROM team_inbox WHERE id=? AND owner=?', mm[1], u.ws); if (!row) return fail(404, 'Draft not found');
      if (row.status !== 'pending') return fail(409, 'Already ' + row.status);
      const b = await readBody(30000), ok = mm[2] === 'approve', meta = parse(row.meta, null);
      if (ok && meta && Array.isArray(meta.replies) && meta.replies.length) {
        // replies to Facebook comments and Messenger messages: the ticked ones are posted to the Page, the rest stay as text
        const hk = (await one(env, 'SELECT fb_token,ig_token,wa_token,wa_phone FROM team_hooks WHERE owner=?', u.ws)) || {}, tok = hk.fb_token || hk.ig_token || hk.wa_token, res = await teamPostReplies(env, { fb: hk.fb_token, ig: hk.ig_token, wa: hk.wa_token, wp: hk.wa_phone }, meta, Array.isArray(b.replies) ? b.replies : []);
        const text = meta.replies.map((r) => `[${r.k}] ${r.text}`).join('\n\n').slice(0, 8000);
        await run(env, 'UPDATE team_inbox SET status=?,body=?,meta=?,decided=? WHERE id=?', res.failed ? 'pending' : 'approved', text, JSON.stringify(meta), res.failed ? 0 : Date.now(), row.id);
        await audit(env, u.ws, u.email, 'team.approve', row.agent + ' posted=' + res.posted);
        const sent = res.failed ? false : await teamNotify(env, u, 'team.approved', { agent: row.agent, title: row.title, message: text.slice(0, 3500), posted: res.posted }, `✅ Approved · ${row.title} · ${res.posted} reply(ies) posted${tok ? '' : ' (no token saved: copy them by hand)'}\n\n${text.slice(0, 3300)}`);
        return json({ id: row.id, status: res.failed ? 'pending' : 'approved', posted: res.posted, failed: res.failed, firstError: res.firstError, sent });
      }
      const text = String(b.text || row.body).slice(0, 8000);
      await run(env, 'UPDATE team_inbox SET status=?,body=?,decided=? WHERE id=?', ok ? 'approved' : 'rejected', text, Date.now(), row.id);
      await audit(env, u.ws, u.email, 'team.' + mm[2], row.agent);
      const sent = ok ? await teamNotify(env, u, 'team.approved', { agent: row.agent, title: row.title, message: text.slice(0, 3500) }, `✅ Approved · ${row.title}\n\n${text.slice(0, 3500)}`) : false;
      return json({ id: row.id, status: ok ? 'approved' : 'rejected', sent });
    }
    return fail(404, 'Not found');
  }
  if (p === '/api/history' && m === 'GET') {
    const u = await needUser(), ty = q.get('type');
    return json((await all(env, 'SELECT id,type,title,summary,detail,at FROM history WHERE owner=? ' + (HISTORY_TYPES.includes(ty) ? 'AND type=? ' : '') + 'ORDER BY at DESC LIMIT ?', u.ws, ...(HISTORY_TYPES.includes(ty) ? [ty] : []), intParam(q.get('limit'), 100, 1, 300))).map((r) => ({ ...r, detail: parse(r.detail, {}) })));
  }

  // owner-only: shows which integrations are live and what is still missing (no secret values are ever returned)
  if (p === '/api/admin/readiness' && m === 'GET') {
    const u = await needUser(); needOwner(u);
    const chk = (name, ok, hint) => ({ name, ok: !!ok, hint: ok ? '' : hint });
    let dbOk = false; try { dbOk = !!(await one(env, 'SELECT 1 x')); } catch { /* reported below */ }
    return json({ checks: [
      chk('D1 database (DB)', dbOk, 'Bind a D1 database named DB'), chk('KV (QV_KV)', env.QV_KV, 'Bind the QV_KV namespace'), chk('Vault KV (QV_VAULT)', env.QV_VAULT, 'Bind the QV_VAULT namespace'),
      chk('JWT_SECRET', env.JWT_SECRET && env.JWT_SECRET.length >= 16, 'Set JWT_SECRET to 16+ random characters'), chk('Owner email', env.OWNER_EMAIL, 'Set OWNER_EMAIL so you can review manual payments'), chk('Public URL', env.PUBLIC_URL, 'Set PUBLIC_URL (needed for reminder emails and cron)'),
      chk('Email dispatch', mailReady(), 'Set MAIL_WEBHOOK_SECRET (for the mail webhook) or GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET and GMAIL_REFRESH_TOKEN'), chk('AI model', env.ANTHROPIC_API_KEY, 'Set ANTHROPIC_API_KEY'),
      chk('Turnstile (AI bot protection)', env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET_KEY, 'Set TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY; until then AI runs are not bot-protected'),
      chk('Google sign-in', env.GOOGLE_CLIENT_ID, 'Set GOOGLE_CLIENT_ID and add your domain to Authorized JavaScript origins'), chk('GitHub sign-in', env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET, 'Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET; callback URL is ' + baseOf(env, url) + '/api/auth/github/callback'),
      chk('Telegram alerts', env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID, 'Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID'),
      chk('Stripe checkout', env.STRIPE_SECRET_KEY && env.STRIPE_WEBHOOK_SECRET, 'Set STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET and STRIPE_PRICE_<PLAN>'), chk('Lemon Squeezy (optional)', env.LEMON_API_KEY && env.LEMON_STORE_ID && env.LEMON_WEBHOOK_SECRET, 'Set LEMON_API_KEY, LEMON_STORE_ID, LEMON_WEBHOOK_SECRET and LEMON_VARIANT_<PLAN>'),
      chk('bKash number', env.BKASH_NUMBER, 'Set BKASH_NUMBER'), chk('Nagad number', env.NAGAD_NUMBER, 'Set NAGAD_NUMBER'), chk('Rocket number', env.ROCKET_NUMBER, 'Set ROCKET_NUMBER'), chk('Bitcoin Lightning', lnAddrOk(env.BTC_LIGHTNING_ADDRESS), 'Set BTC_LIGHTNING_ADDRESS (you@wallet.com)'),
      chk('Sandbox billing is off', !/^(1|true|yes)$/i.test(String(env.SANDBOX_BILLING || '')), 'Remove SANDBOX_BILLING in production'),
    ] });
  }
  // ----- API keys (shown once, stored as SHA-256) -----
  if (p === '/api/keys' && m === 'GET') { const u = await needUser(); await admin(u); return json(await all(env, 'SELECT id,hint,created FROM keys WHERE owner=? ORDER BY created DESC', u.ws)); }
  if (p === '/api/keys' && m === 'POST') {
    const u = await needUser(); await admin(u); const cap = capOf(u);
    if (await keysUsed(u.ws) >= cap.keys) return fail(402, `Your plan includes ${cap.keys} API key(s). Upgrade to create more.`);
    const key = 'qvm_live_' + rid(24), id = rid(6);
    await run(env, 'INSERT INTO keys(hash,id,owner,hint,created) VALUES(?,?,?,?,?)', await sha(key), id, u.ws, '…' + key.slice(-4), Date.now());
    await audit(env, u.ws, u.email, 'apikey.create', id);
    return json({ id, key, hint: '…' + key.slice(-4), note: 'Copy this key now. It is not shown again.' });
  }
  if ((mm = p.match(/^\/api\/keys\/([\w-]{3,40})$/)) && m === 'DELETE') {
    const u = await needUser(); await admin(u); const r = await run(env, 'DELETE FROM keys WHERE id=? AND owner=?', mm[1], u.ws);
    if (!r.meta || !r.meta.changes) return fail(404, 'Key not found'); await audit(env, u.ws, u.email, 'apikey.revoke', mm[1]); return json({ revoked: true });
  }

  // ----- webhook endpoint (signed with HMAC-SHA256, header x-qvmpxt-signature) -----
  if (p === '/api/hooks' && m === 'GET') { const u = await needUser(), h = await one(env, 'SELECT url FROM hooks WHERE owner=?', u.ws); return json({ url: h ? h.url : '', set: !!h }); }
  if (p === '/api/hooks' && m === 'PUT') {
    const u = await needUser(); await admin(u); if (planOf(u) === 'free') return fail(402, 'Webhook endpoints are included from the Starter plan.');
    const b = await readBody(5000), hu = String(b.url || '').trim().slice(0, 500); if (!validHookUrl(hu)) return fail(400, 'Enter a public http(s) URL (no localhost or private addresses)');
    const cur = await one(env, 'SELECT secret FROM hooks WHERE owner=?', u.ws), secret = cur ? cur.secret : 'whsec_' + rid(24);
    await run(env, 'INSERT INTO hooks(owner,url,secret) VALUES(?,?,?) ON CONFLICT(owner) DO UPDATE SET url=excluded.url', u.ws, hu, secret);
    await audit(env, u.ws, u.email, 'webhook.save', hu.slice(0, 80));
    return json({ url: hu, secret: cur ? undefined : secret, note: cur ? 'Endpoint updated. Your signing secret is unchanged.' : 'Copy the signing secret now. It is not shown again.' });
  }
  if (p === '/api/hooks' && m === 'DELETE') { const u = await needUser(); await admin(u); await run(env, 'DELETE FROM hooks WHERE owner=?', u.ws); await audit(env, u.ws, u.email, 'webhook.remove', ''); return json({ deleted: true }); }
  if (p === '/api/hooks/test' && m === 'POST') {
    const u = await needUser(); await write(u); if (limited(req, 'hooktest', 10, 60000)) return fail(429, 'Too many tests. Try again in a minute.');
    const h = await one(env, 'SELECT url,secret FROM hooks WHERE owner=?', u.ws); if (!h) return fail(404, 'Save an endpoint first');
    const r = await fireHook(h, 'webhook.test', { by: u.email }); return json({ delivered: r.status >= 200 && r.status < 300, status: r.status, error: r.error });
  }

  // ----- billing: manual proofs (mobile money, BTC), Stripe Checkout, Stripe webhook, sandbox -----
  const planCycle = (b) => { const plan = String(b.plan || '').toLowerCase(), cycle = b.cycle === 'yearly' || b.cycle === 'y' ? 'yearly' : 'monthly'; if (!PLANS[plan]) throw httpErr(400, 'Choose starter, growth or enterprise'); return { plan, cycle }; };
  const activate = (email, plan, cycle) => run(env, 'UPDATE users SET plan=?,plan_until=? WHERE email=?', plan, Date.now() + (cycle === 'yearly' ? 366 : 31) * 864e5, email);
  if (p === '/api/billing/proof' && m === 'POST') {
    const u = await needUser(); await admin(u); if (limited(req, 'bproof', 10, 60000)) return fail(429, 'Too many submissions. Try again in a minute.');
    const b = await readBody(5000), { plan, cycle } = planCycle(b), prov = String(b.provider || '').toLowerCase(), tx = String(b.txid || '').trim().toUpperCase().replace(/\s/g, '');
    if (!['btc', 'lightning', ...MOBILE].includes(prov)) return fail(400, 'Unknown payment method');
    if (prov === 'btc' || prov === 'lightning' ? !/^[A-Z0-9]{16,128}$/.test(tx) : !/^[A-Z0-9]{6,40}$/.test(tx)) return fail(400, 'Enter the transaction ID or receipt number');
    const ukey = `${prov}:${tx}`; if (await one(env, 'SELECT 1 x FROM payments WHERE ukey=?', ukey)) return fail(409, 'This transaction ID was already submitted');
    const pl = PLANS[plan], i = cycle === 'yearly' ? 1 : 0, mobile = MOBILE.includes(prov), amount = mobile ? pl.bdt[i] : prov === 'btc' || prov === 'lightning' ? pl.btc[i] : pl[cycle === 'yearly' ? 'yearly' : 'price'];
    const rec = { id: rid(), at: Date.now() };
    await run(env, "INSERT INTO payments(id,ukey,kind,txid,provider,plan,cycle,amount,currency,email,payer,status,at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'pending',?)", rec.id, ukey, 'plan', tx, prov, plan, cycle, amount, mobile ? 'BDT' : 'BTC', 'platform', u.email, rec.at);
    await audit(env, u.ws, u.email, 'billing.proof', `${plan}/${cycle} via ${prov}`);
    eventCard(env, ctx, '💳', 'PLAN PAYMENT PROOF', [['👤', 'User', u.name], ['📧', 'Email', u.email], ['📦', 'Plan', `${plan} (${cycle})`], ['🏦', 'Method', prov], ['🧾', 'TxID', tx], ['💰', 'Amount', `${amount} ${mobile ? 'BDT' : 'BTC'}`]], req);
    return json({ received: true, id: rec.id, message: 'Payment details received. Your plan turns on as soon as the founder confirms the transaction.' });
  }
  if (p === '/api/billing/checkout' && m === 'POST') {
    const u = await needUser(); await admin(u);
    const b = await readBody(5000), { plan, cycle } = planCycle(b);
    if (String(b.provider || '').toLowerCase() === 'lemon') {
      const variant = env['LEMON_VARIANT_' + plan.toUpperCase() + (cycle === 'yearly' ? '_YEARLY' : '')];
      if (!(env.LEMON_API_KEY && env.LEMON_STORE_ID && env.LEMON_WEBHOOK_SECRET)) return fail(503, 'Lemon Squeezy checkout is not configured on this server');
      if (!variant) return fail(503, `No Lemon Squeezy variant is set for ${plan} (${cycle})`);
      let lr, lj; try { lr = await fetch('https://api.lemonsqueezy.com/v1/checkouts', { method: 'POST', headers: { accept: 'application/vnd.api+json', 'content-type': 'application/vnd.api+json', authorization: 'Bearer ' + env.LEMON_API_KEY }, body: JSON.stringify({ data: { type: 'checkouts', attributes: { checkout_data: { email: u.email, name: u.name || '', custom: { email: u.email, plan, cycle } }, product_options: { redirect_url: baseOf(env, url) + '/#qv_msg=' + encodeURIComponent('Payment received. Your plan updates in a moment.') } }, relationships: { store: { data: { type: 'stores', id: String(env.LEMON_STORE_ID) } }, variant: { data: { type: 'variants', id: String(variant) } } } } }), signal: AbortSignal.timeout(15000) }); lj = await lr.json(); } catch { return fail(502, 'Lemon Squeezy did not respond. Try again.'); }
      const link = lj && lj.data && lj.data.attributes && lj.data.attributes.url;
      if (!lr.ok || !link) return fail(502, String((lj && lj.errors && lj.errors[0] && lj.errors[0].detail) || 'Lemon Squeezy rejected the request').replace(env.LEMON_API_KEY, '***').slice(0, 200));
      await audit(env, u.ws, u.email, 'billing.checkout', `${plan}/${cycle} lemon`); return json({ url: link });
    }
    if (!env.STRIPE_SECRET_KEY) return fail(503, 'Card checkout is not configured on this server');
    const price = env['STRIPE_PRICE_' + plan.toUpperCase() + (cycle === 'yearly' ? '_YEARLY' : '')];
    if (!price) return fail(503, `No Stripe price is set for ${plan} (${cycle})`);
    const base = baseOf(env, url), f = new URLSearchParams({ mode: 'subscription', 'line_items[0][price]': price, 'line_items[0][quantity]': '1', success_url: base + '/#qv_msg=' + encodeURIComponent('Payment received. Your plan updates in a moment.'), cancel_url: base + '/#qv_msg=' + encodeURIComponent('Checkout cancelled'), client_reference_id: u.email, 'metadata[email]': u.email, 'metadata[plan]': plan, 'metadata[cycle]': cycle, 'subscription_data[metadata][email]': u.email });
    if (u.stripe_customer) f.set('customer', u.stripe_customer); else f.set('customer_email', u.email);
    let r, j; try { r = await fetch('https://api.stripe.com/v1/checkout/sessions', { method: 'POST', headers: { authorization: 'Bearer ' + env.STRIPE_SECRET_KEY, 'content-type': 'application/x-www-form-urlencoded' }, body: f, signal: AbortSignal.timeout(15000) }); j = await r.json(); } catch { return fail(502, 'Stripe did not respond. Try again.'); }
    if (!r.ok || !j.url) return fail(502, String((j.error && j.error.message) || 'Stripe rejected the request').replace(env.STRIPE_SECRET_KEY, '***').slice(0, 200));
    await audit(env, u.ws, u.email, 'billing.checkout', `${plan}/${cycle}`); return json({ url: j.url });
  }
  if (p === '/api/stripe/webhook' && m === 'POST') {
    if (!env.STRIPE_WEBHOOK_SECRET) return fail(503, 'Stripe webhook is not configured');
    const raw = await req.text(), sg = String(req.headers.get('stripe-signature') || ''), parts = Object.fromEntries(sg.split(',').map((x) => x.split('=')).filter((x) => x.length === 2)), t = +parts.t;
    const want = t ? hex(await hmacRaw(env.STRIPE_WEBHOOK_SECRET, `${t}.${raw}`)) : '';
    if (!t || Math.abs(Date.now() / 1000 - t) > 300 || !parts.v1 || !safeEq(parts.v1, want)) return fail(400, 'Bad signature');
    const ev = parse(raw, null), o = ev && ev.data && ev.data.object; if (!o) return json({ received: true });
    if (ev.type === 'checkout.session.completed' && o.payment_status !== 'unpaid') {
      const md = o.metadata || {}, email = String(md.email || o.client_reference_id || '').toLowerCase(), plan = String(md.plan || ''), cycle = md.cycle === 'yearly' ? 'yearly' : 'monthly';
      if (PLANS[plan] && email && await one(env, 'SELECT 1 x FROM users WHERE email=?', email)) {
        const ins = await run(env, "INSERT OR IGNORE INTO payments(id,ukey,kind,txid,provider,plan,cycle,amount,currency,email,payer,status,reviewed_by,at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'approved','stripe',?)", rid(), 'stripe:' + o.id, 'plan', o.id, 'stripe', plan, cycle, (o.amount_total || 0) / 100, String(o.currency || 'usd').toUpperCase(), 'platform', email, Date.now());
        if (ins.meta && ins.meta.changes) { await activate(email, plan, cycle); if (o.customer) await run(env, 'UPDATE users SET stripe_customer=? WHERE email=?', String(o.customer), email); await audit(env, email, 'stripe', 'billing.paid', `${plan}/${cycle}`); eventCard(env, ctx, '💎', 'STRIPE PAYMENT', [['📧', 'Email', email], ['📦', 'Plan', `${plan} (${cycle})`], ['💰', 'Amount', `${(o.amount_total || 0) / 100} ${String(o.currency || 'usd').toUpperCase()}`]]); }
      }
    } else if (ev.type === 'invoice.paid' && o.billing_reason === 'subscription_cycle' && o.customer) {
      const us = await one(env, 'SELECT email,plan,plan_until FROM users WHERE stripe_customer=?', String(o.customer));
      if (us && us.plan !== 'free' && await run(env, "INSERT OR IGNORE INTO payments(id,ukey,kind,txid,provider,plan,amount,currency,email,payer,status,reviewed_by,at) VALUES(?,?,?,?,?,?,?,?,?,?,'approved','stripe',?)", rid(), 'stripe:' + o.id, 'plan', o.id, 'stripe', us.plan, (o.amount_paid || 0) / 100, String(o.currency || 'usd').toUpperCase(), 'platform', us.email, Date.now()).then((r) => r.meta && r.meta.changes))
        { const pe = +((((o.lines || {}).data || [])[0] || {}).period || {}).end * 1000, now = Date.now(); await run(env, 'UPDATE users SET plan_until=? WHERE email=?', pe > now && pe < now + 400 * 864e5 ? Math.max(pe + 864e5, us.plan_until || 0) : Math.max(now, us.plan_until || 0) + 31 * 864e5, us.email); }
    } else if (ev.type === 'customer.subscription.deleted' && o.customer) await run(env, "UPDATE users SET plan='free',plan_until=0 WHERE stripe_customer=?", String(o.customer));
    return json({ received: true });
  }
  if (p === '/api/lemon/webhook' && m === 'POST') {
    if (!env.LEMON_WEBHOOK_SECRET) return fail(503, 'Lemon Squeezy webhook is not configured');
    const raw = await req.text(), sig = String(req.headers.get('x-signature') || '').toLowerCase();
    if (!sig || !safeEq(sig, hex(await hmacRaw(env.LEMON_WEBHOOK_SECRET, raw)))) return fail(400, 'Bad signature');
    const ev = parse(raw, null), name = ev && ev.meta && ev.meta.event_name, cd = (ev && ev.meta && ev.meta.custom_data) || {}, d = (ev && ev.data) || {}, at = d.attributes || {};
    const email = String(cd.email || at.user_email || '').toLowerCase(), plan = String(cd.plan || ''), cycle = cd.cycle === 'yearly' ? 'yearly' : 'monthly';
    if (!name || !email || !(await one(env, 'SELECT 1 x FROM users WHERE email=?', email))) return json({ received: true });
    if (name === 'order_created' && at.status === 'paid' && PLANS[plan]) {
      const ins = await run(env, "INSERT OR IGNORE INTO payments(id,ukey,kind,txid,provider,plan,cycle,amount,currency,email,payer,status,reviewed_by,at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'approved','lemon',?)", rid(), 'lemon:order:' + d.id, 'plan', String(d.id), 'lemon', plan, cycle, (at.total || 0) / 100, String(at.currency || 'USD').toUpperCase(), 'platform', email, Date.now());
      if (ins.meta && ins.meta.changes) { await activate(email, plan, cycle); await audit(env, email, 'lemon', 'billing.paid', `${plan}/${cycle}`); eventCard(env, ctx, '🍋', 'LEMON SQUEEZY PAYMENT', [['📧', 'Email', email], ['📦', 'Plan', `${plan} (${cycle})`], ['💰', 'Amount', `${(at.total || 0) / 100} ${String(at.currency || 'USD').toUpperCase()}`]]); }
    } else if (name === 'subscription_payment_success' && at.billing_reason === 'renewal') {
      const last = await one(env, "SELECT plan,cycle FROM payments WHERE email=? AND provider='lemon' AND kind='plan' ORDER BY at DESC LIMIT 1", email), us = await one(env, 'SELECT plan,plan_until FROM users WHERE email=?', email);
      if (last && us && us.plan !== 'free') {
        const ins = await run(env, "INSERT OR IGNORE INTO payments(id,ukey,kind,txid,provider,plan,cycle,amount,currency,email,payer,status,reviewed_by,at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'approved','lemon',?)", rid(), 'lemon:pay:' + d.id, 'plan', String(d.id), 'lemon', last.plan, last.cycle, (at.total || 0) / 100, String(at.currency || 'USD').toUpperCase(), 'platform', email, Date.now());
        if (ins.meta && ins.meta.changes) await run(env, 'UPDATE users SET plan_until=? WHERE email=?', Math.max(Date.now(), us.plan_until || 0) + (last.cycle === 'yearly' ? 366 : 31) * 864e5, email);
      }
    } else if (name === 'subscription_expired' && await one(env, "SELECT 1 x FROM payments WHERE email=? AND provider='lemon' AND kind='plan'", email)) {
      await run(env, "UPDATE users SET plan='free',plan_until=0 WHERE email=?", email);
    }
    return json({ received: true });
  }
  // test mode only: set SANDBOX_BILLING=1 to let a signed-in Admin switch plans without paying. Never enable in production.
  if (p === '/api/billing/sandbox' && m === 'POST') {
    const u = await needUser(); await admin(u); if (!/^(1|true|yes)$/i.test(String(env.SANDBOX_BILLING || ''))) return fail(403, 'Sandbox billing is off');
    const { plan, cycle } = planCycle(await readBody(2000)); await activate(u.ws, plan, cycle);
    await run(env, "INSERT INTO payments(id,ukey,kind,txid,provider,plan,cycle,amount,currency,email,payer,status,reviewed_by,at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'approved','sandbox',?)", rid(), 'sandbox:' + rid(8), 'plan', 'sandbox', 'sandbox', plan, cycle, 0, 'USD', 'platform', u.ws, Date.now());
    await audit(env, u.ws, u.email, 'billing.sandbox', `${plan}/${cycle}`); return json({ plan, sandbox: true });
  }

  // ----- earnings wallet: approved marketplace sales + referral commissions - payouts; sellers request, the founder pays -----
  const wallet = async (email) => {
    const w = { USD: { sales: 0, ref: 0, out: 0 }, BDT: { sales: 0, ref: 0, out: 0 } };
    w.USD.sales = +(((await one(env, "SELECT COALESCE(SUM(net),0) s FROM orders WHERE seller=? AND status='approved'", email)) || {}).s || 0).toFixed(2);
    for (const r of await all(env, 'SELECT currency c,COALESCE(SUM(amount),0) s FROM ref_earn WHERE referrer=? GROUP BY currency', email)) if (w[r.c]) w[r.c].ref = +r.s.toFixed(2);
    for (const r of await all(env, "SELECT currency c,COALESCE(SUM(amount),0) s FROM payouts WHERE email=? AND status IN ('pending','paid') GROUP BY currency", email)) if (w[r.c]) w[r.c].out = +r.s.toFixed(2);
    for (const c of CURRENCIES) w[c].available = +(w[c].sales + w[c].ref - w[c].out).toFixed(2);
    return w;
  };
  if (p === '/api/earnings' && m === 'GET') {
    const u = await needUser();
    return json({ wallet: await wallet(u.email), refPct: REF_PCT, min: PAYOUT_MIN, methods: PAYOUT_METHODS, payouts: await all(env, 'SELECT id,amount,currency,method,status,at,paid_at FROM payouts WHERE email=? ORDER BY at DESC LIMIT 50', u.email), refs: await all(env, 'SELECT referred,amount,currency,at FROM ref_earn WHERE referrer=? ORDER BY at DESC LIMIT 30', u.email) });
  }
  if (p === '/api/payouts' && m === 'POST') {
    const u = await needUser(); await write(u); needVerified(u); if (limited(req, 'payout', 5, 3600000)) return fail(429, 'Too many requests. Try again later.');
    const b = await readBody(4000), cur = String(b.currency || 'USD').toUpperCase(), method = String(b.method || '').toLowerCase(), acct = String(b.account || '').trim().slice(0, 120), amt = Math.round((+b.amount || 0) * 100) / 100;
    if (!CURRENCIES.includes(cur)) return fail(400, 'Unknown currency'); if (!PAYOUT_METHODS.includes(method)) return fail(400, 'Unknown payout method'); if (acct.length < 5) return fail(400, 'Enter your payout number or account');
    if (!(amt >= PAYOUT_MIN[cur])) return fail(400, `Minimum payout is ${PAYOUT_MIN[cur]} ${cur}`);
    if ((await one(env, "SELECT COUNT(*) n FROM payouts WHERE email=? AND status='pending'", u.email)).n >= 3) return fail(409, 'You already have 3 pending requests. Wait until they are paid.');
    const w = await wallet(u.email); if (amt > w[cur].available) return fail(400, `You can request up to ${w[cur].available} ${cur}`);
    const id = 'PO' + rid(4).toUpperCase(); await run(env, "INSERT INTO payouts(id,email,amount,currency,method,account,status,at) VALUES(?,?,?,?,?,?,'pending',?)", id, u.email, amt, cur, method, acct, Date.now());
    await audit(env, u.ws, u.email, 'payout.request', `${id} ${amt} ${cur}`);
    eventCard(env, ctx, '🏦', 'PAYOUT REQUEST', [['🆔', 'Request', id], ['📧', 'Seller', u.email], ['💰', 'Amount', `${amt} ${cur}`], ['📲', 'Method', method], ['🔢', 'Account', acct]], req);
    return json({ id, status: 'pending', message: 'Payout request received. The Founder will send the money and mark it paid.' });
  }
  if (p === '/api/payouts/queue' && m === 'GET') {
    const u = await needUser(); needOwner(u); return json(await all(env, "SELECT id,email,amount,currency,method,account,status,at FROM payouts WHERE status='pending' ORDER BY at ASC LIMIT 100"));
  }
  if ((mm = p.match(/^\/api\/payouts\/(PO[\w]{3,20})\/(paid|reject)$/)) && m === 'POST') {
    const u = await needUser(); needOwner(u); const o = await one(env, 'SELECT * FROM payouts WHERE id=?', mm[1]); if (!o) return fail(404, 'Request not found'); if (o.status !== 'pending') return fail(409, 'Already ' + o.status);
    const st = mm[2] === 'paid' ? 'paid' : 'rejected'; await run(env, 'UPDATE payouts SET status=?,paid_at=? WHERE id=?', st, st === 'paid' ? Date.now() : 0, o.id);
    await audit(env, u.ws, u.email, 'payout.' + st, o.id);
    if (st === 'paid') background(ctx, sendMail(env, o.email, `Your ${brandOf(env)} payout was sent`, mailHtml(brandOf(env), 'Payout sent', `We sent ${o.amount} ${o.currency} to your ${o.method} account (${o.id}).`, '', '')));
    return json({ id: o.id, status: st });
  }

  // ----- marketplace and orders (15% platform commission; the founder confirms payment, then the agent is delivered) -----
  if (p === '/api/market' && m === 'GET') { const me = await maybeUser(); return json((await all(env, 'SELECT id,by,email,name,task,tools,buy,rent,sales,created FROM market ORDER BY sales DESC,created DESC LIMIT 100')).map(({ email, ...r }) => ({ ...r, mine: !!me && email === me.email, tools: parse(r.tools, []) }))); }
  if (p === '/api/market/orders/queue' && m === 'GET') {
    const u = await needUser(); needOwner(u); return json(await all(env, "SELECT o.id,o.item,o.mode,o.buyer,o.seller,o.gross,o.provider,o.txid,o.at,m.name FROM orders o LEFT JOIN market m ON m.id=o.item WHERE o.status='pending' ORDER BY o.at ASC LIMIT 100"));
  }
  if (p === '/api/market' && m === 'POST') {
    const u = await needUser(); await write(u); needVerified(u); const b = await readBody(10000);
    const name = String(b.name || '').trim().slice(0, 60), task = String(b.task || '').trim().slice(0, 2000), buy = clamp(+b.buy || 0, 0, 1e5), rent = clamp(+b.rent || 0, 0, 1e5);
    if (!name || task.length < 10) return fail(400, 'Give your agent a name and a clear task (10+ characters)'); if (!(buy > 0 || rent > 0)) return fail(400, 'Set a buy price, a monthly rent price, or both');
    if ((await one(env, 'SELECT COUNT(*) n FROM market WHERE email=?', u.email)).n >= 20) return fail(409, 'You can list up to 20 agents');
    const id = rid(6); await run(env, 'INSERT INTO market(id,by,email,name,task,tools,buy,rent,sales,created) VALUES(?,?,?,?,?,?,?,?,0,?)', id, u.name, u.email, name, task, JSON.stringify((Array.isArray(b.tools) ? b.tools : []).filter((t) => TOOL_NAMES.includes(t))), buy, rent, Date.now());
    await audit(env, u.ws, u.email, 'market.list', id); return json({ id });
  }
  if ((mm = p.match(/^\/api\/market\/([\w-]{3,40})$/)) && m === 'DELETE') {
    const u = await needUser(), r = await run(env, 'DELETE FROM market WHERE id=? AND email=?', mm[1], u.email);
    if (!r.meta || !r.meta.changes) return fail(404, 'Listing not found'); await audit(env, u.ws, u.email, 'market.delist', mm[1]); return json({ deleted: true });
  }
  if (p === '/api/market/orders' && m === 'GET') {
    const u = await needUser(); return json(await all(env, 'SELECT id,item,mode,buyer,seller,gross,fee,net,settled,status,provider,at FROM orders WHERE buyer=? OR seller=? ORDER BY at DESC LIMIT 100', u.email, u.email));
  }
  if ((mm = p.match(/^\/api\/market\/([\w-]{3,40})\/order$/)) && m === 'POST') {
    const u = await needUser(); await write(u); needVerified(u); if (limited(req, 'order', 10, 60000)) return fail(429, 'Too many orders. Try again in a minute.');
    const it = await one(env, 'SELECT * FROM market WHERE id=?', mm[1]); if (!it) return fail(404, 'Listing not found'); if (it.email === u.email) return fail(400, 'You cannot order your own listing');
    const b = await readBody(5000), mode = b.mode === 'rent' ? 'rent' : 'buy', price = mode === 'rent' ? it.rent : it.buy; if (!(price > 0)) return fail(400, mode === 'rent' ? 'This agent is not offered for rent' : 'This agent is not for sale');
    const prov = String(b.provider || '').toLowerCase(), tx = String(b.txid || '').trim().toUpperCase().replace(/\s/g, '');
    if (!['btc', 'lightning', ...MOBILE].includes(prov)) return fail(400, 'Unknown payment method'); if (!/^[A-Z0-9]{6,128}$/.test(tx)) return fail(400, 'Enter the transaction ID or receipt number');
    if (await one(env, 'SELECT 1 x FROM orders WHERE txid=? AND provider=?', tx, prov)) return fail(409, 'This transaction ID was already submitted');
    const c = splitCommission(price), id = rid(6);
    await run(env, "INSERT INTO orders(id,item,mode,buyer,seller,gross,fee,net,settled,at,txid,provider,status) VALUES(?,?,?,?,?,?,?,?,0,?,?,?,'pending')", id, it.id, mode, u.email, it.email, c.gross, c.fee, c.net, Date.now(), tx, prov);
    await audit(env, u.ws, u.email, 'market.order', `${id} ${mode} ${it.id}`);
    eventCard(env, ctx, '🛒', 'MARKETPLACE ORDER', [['🆔', 'Order', id], ['📧', 'Buyer', u.email], ['🤖', 'Agent', it.name], ['🔁', 'Mode', mode], ['💰', 'Gross', `${c.gross} (fee ${c.fee})`], ['🏦', 'Method', prov], ['🧾', 'TxID', tx]], req);
    return json({ id, ...c, status: 'pending', message: 'Order received. The agent is added to your workspace as soon as the payment is confirmed.' });
  }
  if ((mm = p.match(/^\/api\/market\/orders\/([\w-]{3,40})\/(settle|reject)$/)) && m === 'POST') {
    const u = await needUser(); needOwner(u); const o = await one(env, 'SELECT * FROM orders WHERE id=?', mm[1]); if (!o) return fail(404, 'Order not found'); if (o.status !== 'pending') return fail(409, 'Already ' + o.status);
    if (mm[2] === 'reject') { await run(env, "UPDATE orders SET status='rejected' WHERE id=?", o.id); await audit(env, u.ws, u.email, 'market.order.reject', o.id); return json({ id: o.id, status: 'rejected' }); }
    const it = await one(env, 'SELECT * FROM market WHERE id=?', o.item); if (!it) return fail(410, 'The listing no longer exists');
    const t = await one(env, 'SELECT owner FROM teams WHERE email=? AND accepted=1', o.buyer), ws = t ? t.owner : o.buyer, rentUntil = o.mode === 'rent' ? Date.now() + 31 * 864e5 : 0;
    const pk = await teamPackOf(env, it.id);
    if (pk) await teamInstallPack(env, ws, pk);
    else await run(env, 'INSERT INTO ws_docs(owner,kind,id,data,by,at,del) VALUES(?,?,?,?,?,?,0) ON CONFLICT(owner,kind,id) DO UPDATE SET data=excluded.data,by=excluded.by,at=excluded.at,del=0', ws, 'agent', 'mk-' + o.id, JSON.stringify({ name: it.name, task: it.task, rentUntil }), 'marketplace', Date.now());
    await run(env, "UPDATE orders SET status='approved',settled=1 WHERE id=?", o.id); await run(env, 'UPDATE market SET sales=sales+1 WHERE id=?', it.id);
    await audit(env, ws, u.email, 'market.order.settle', o.id); await audit(env, u.ws, u.email, 'market.order.settle', o.id);
    return json({ id: o.id, status: 'approved', delivered: true });
  }

  return fail(404, 'Not found');
}

// ---------- public pages: quote link, PDF, sitemap ----------
const NON_LATIN = /[^\x20-\x7e\u09f3\n]/;
function sharePage(brand, qt, owner, base) {
  const items = parse(qt.items, []), sub = subOf(items), taxAmt = +(qt.total - sub).toFixed(2), cur = qt.currency === 'BDT' ? '\u09f3' : '$', doc = qt.kind === 'invoice' ? 'Invoice' : 'Quotation';
  const fm = (n) => cur + Number(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const rows = items.map((i) => `<tr><td>${esc(i.name)}</td><td class="n">${+i.qty}</td><td class="n">${fm(i.price)}</td><td class="n">${fm(i.qty * i.price)}</td></tr>`).join('');
  const css = ':root{--bg:#f6f7fb;--card:#fff;--tx:#0b1020;--mu:#5b6478;--ac:#4f46e5;--ln:#e3e6ef;--ok:#047857;--bad:#b91c1c}@media(prefers-color-scheme:dark){:root{--bg:#070b18;--card:#0f1730;--tx:#f1f5f9;--mu:#94a3b8;--ac:#818cf8;--ln:#24305a;--ok:#34d399;--bad:#f87171}}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:16px/1.6 system-ui,-apple-system,"Noto Sans Bengali","Hind Siliguri","Nirmala UI",sans-serif;padding:max(16px,env(safe-area-inset-top)) 16px 40px}main{max-width:720px;margin:auto}.card{background:var(--card);border:1px solid var(--ln);border-radius:16px;padding:20px;margin:14px 0}h1{margin:0 0 4px;font-size:26px}h2{font-size:17px;margin:0 0 10px}.mu{color:var(--mu);margin:2px 0}table{width:100%;border-collapse:collapse}th,td{padding:8px 6px;border-bottom:1px solid var(--ln);text-align:left}.n{text-align:right;white-space:nowrap}.tot{font-size:22px;font-weight:800;text-align:right;margin-top:12px}.chip{display:inline-block;padding:2px 10px;border-radius:99px;border:1px solid var(--ln);font-size:13px;color:var(--ac);font-weight:700;text-transform:uppercase}button,.btn{display:inline-block;background:var(--ac);color:#fff;border:0;border-radius:10px;padding:10px 16px;font:inherit;font-weight:700;cursor:pointer;text-decoration:none;margin:4px 6px 4px 0}.btn.alt,button.alt{background:transparent;color:var(--ac);border:1px solid var(--ac)}input{width:100%;padding:10px;border-radius:10px;border:1px solid var(--ln);background:var(--bg);color:var(--tx);font:inherit;margin:6px 0}.ok{color:var(--ok)}.bad{color:var(--bad)}code{word-break:break-all;font-size:12px}@media print{body{background:#fff;color:#000}.noprint{display:none}.card{border-color:#ccc}}.pbx{display:inline-block;padding:7px 14px;border:1px solid var(--ln);border-radius:10px;color:var(--mu);font-size:11px;letter-spacing:.16em;text-transform:uppercase;text-decoration:none}.pbx b{color:var(--ac);letter-spacing:.2em}.logo{display:block;max-height:52px;max-width:180px;margin:0 0 10px}';
  const js = "const ID=" + JSON.stringify(qt.id) + ",$=s=>document.querySelector(s),api=(p,o)=>fetch('/api/public/quotes/'+ID+'/'+p,o).then(async r=>{const j=await r.json().catch(()=>({}));if(!r.ok)throw Error(j.error||'Request failed');return j}),msg=(t,bad)=>{const e=$('#msg');e.textContent=t;e.className=bad?'bad':'ok'},el=(t,x,c)=>{const e=document.createElement(t);if(x)e.textContent=x;if(c)e.className=c;return e};"
    + "const post=(p,b)=>api(p,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)});"
    + "function proof(box,prov,label){const i=el('input');i.placeholder=label;const b=el('button','I have paid');b.onclick=async()=>{try{const nm=($('#nm')||{}).value||'';const r=await post('proof',{provider:prov,txid:i.value,name:nm});msg(r.message)}catch(e){msg(e.message,1)}};box.append(i,b)}"
    + "async function pay(){const m=await api('methods');if(m.status==='paid'){$('#pay').replaceChildren(el('p','This link is paid. Thank you!','ok'));return}const box=$('#pay');"
    + "if(m.stripe){const d=el('div');d.append(el('h3','Card (Stripe)'));const a=el('a','Pay with card','btn');a.href=m.stripe;a.target='_blank';a.rel='noopener';d.append(a);proof(d,'stripe','Stripe receipt or payment ID');box.append(d)}"
    + "for(const k of Object.keys(m.mobile||{})){const d=el('div');d.append(el('h3',k.charAt(0).toUpperCase()+k.slice(1)));d.append(el('p','Send '+m.currency+' '+m.total+' to '+m.mobile[k]+', then paste the transaction ID.','mu'));proof(d,k,'Transaction ID');box.append(d)}"
    + "if(m.lightning){const d=el('div');d.append(el('h3','Bitcoin Lightning'));try{const l=await api('lightning');d.append(el('p',l.sats+' sats','mu'));const c=el('code',l.invoice||l.address);d.append(c);const a=el('a','Open in wallet','btn alt');a.href=l.qr;d.append(a)}catch(e){d.append(el('p',e.message,'bad'))}proof(d,'lightning','Payment hash or preimage');box.append(d)}"
    + "if(!box.children.length)box.append(el('p','The seller has not added payment methods yet. Please contact them directly.','mu'))}"
    + "$('#acc')&&($('#acc').onclick=async()=>{try{const r=await post('accept',{name:$('#nm').value});$('#st').textContent=r.status;msg('Accepted. Thank you!');$('#acc').hidden=true}catch(e){msg(e.message,1)}});"
    + "pay().catch(e=>msg(e.message,1));if(location.search.indexOf('print=1')>-1)setTimeout(()=>print(),400);";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="robots" content="noindex"><title>${esc(qt.title)} \u00b7 ${esc(brand)}</title><link rel="icon" href="/icon.svg"><style>${css}</style></head><body><main><div class="card">${/^https:\/\//.test(owner.logo || '') ? `<img class="logo" src="${esc(owner.logo)}" alt="${esc(owner.company || owner.name)}" referrerpolicy="no-referrer">` : ''}<span class="chip" id="st">${esc(qt.status)}</span><h1>${esc(doc)}: ${esc(qt.title)}</h1><p class="mu">From ${esc(owner.company || owner.name)}${qt.client ? ' \u00b7 For ' + esc(qt.client) : ''}</p><p class="mu">${new Date(qt.created).toISOString().slice(0, 10)} \u00b7 Ref ${esc(qt.id)}${qt.due_at ? ' \u00b7 Due ' + new Date(qt.due_at).toISOString().slice(0, 10) : ''}</p></div>`
    + `<div class="card"><table><tr><th>Item</th><th class="n">Qty</th><th class="n">Price</th><th class="n">Amount</th></tr>${rows}</table>${qt.tax ? `<p class="mu n">Subtotal ${fm(sub)}<br>Tax ${+qt.tax}% ${fm(taxAmt)}</p>` : ''}<div class="tot">${fm(qt.total)}</div>${qt.notes ? `<p class="mu" style="white-space:pre-wrap">${esc(qt.notes)}</p>` : ''}</div>`
    + `<div class="card noprint"><h2>Your name</h2><input id="nm" maxlength="80" placeholder="Full name" autocomplete="name">${qt.status === 'sent' ? '<button id="acc">Accept this ' + esc(doc.toLowerCase()) + '</button>' : ''}<a class="btn alt" href="/s/${esc(qt.id)}/pdf">Download PDF</a><button class="alt" onclick="print()">Print</button><p id="msg" class="mu" role="status"></p></div><div class="card noprint"><h2>Pay</h2><div id="pay"><p class="mu">Loading payment options\u2026</p></div></div><div style="text-align:center;margin:20px 0 6px"><a class="pbx" href="https://www.google.com/search?q=${encodeURIComponent(brand)}" target="_blank" rel="noopener noreferrer">Powered by <b>${esc(brand)}</b></a><p class="mu noprint" style="font-size:13px"><a href="${esc(base || '')}/#ref=${esc(qt.id)}" style="color:var(--ac)">Send your own quotation in 60 seconds, get paid \u2192</a></p></div></main><script>${js}</script></body></html>`;
}
const notFoundPage = (brand) => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Not found \u00b7 ${esc(brand)}</title><body style="font:16px system-ui;text-align:center;padding:60px"><h1>This link is not available</h1><p>It may have been removed by the sender.</p></body>`;
const html = (body, status = 200) => new Response(body, { status, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-robots-tag': 'noindex, nofollow' } });

let TAIL_READY = false;
async function ensureTail(env) {
  if (TAIL_READY) return; // per-isolate flag
  const cols = ((await env.DB.prepare("SELECT name FROM pragma_table_info('orders')").all()).results || []).map((r) => r.name);
  for (const [c, d] of [['txid', "TEXT DEFAULT ''"], ['provider', "TEXT DEFAULT ''"], ['status', "TEXT DEFAULT 'pending'"]]) if (!cols.includes(c)) await env.DB.prepare(`ALTER TABLE orders ADD COLUMN ${c} ${d}`).run();
  const qc = ((await env.DB.prepare("SELECT name FROM pragma_table_info('quotes')").all()).results || []).map((r) => r.name);
  for (const [c, d] of [['due_at', 'INTEGER DEFAULT 0'], ['remind_n', 'INTEGER DEFAULT 0'], ['remind_at', 'INTEGER DEFAULT 0'], ['viewed_at', 'INTEGER DEFAULT 0']]) if (!qc.includes(c)) await env.DB.prepare(`ALTER TABLE quotes ADD COLUMN ${c} ${d}`).run();
  TAIL_READY = true;
}

async function pages(req, env, ctx, url) {
  const p = url.pathname, brand = brandOf(env), base = baseOf(env, url);
  let mm;
  if ((mm = p.match(/^\/s\/([\w-]{3,40})(\/pdf)?$/)) && (req.method === 'GET' || req.method === 'HEAD')) {
    const qt = await one(env, 'SELECT * FROM quotes WHERE id=?', mm[1]); if (!qt) return html(notFoundPage(brand), 404);
    const owner = await one(env, 'SELECT * FROM users WHERE email=?', qt.owner) || { name: '', company: '' };
    if (!mm[2]) { if (req.method === 'GET' && !BOT_UA.test(req.headers.get('user-agent') || '') && !url.searchParams.has('print')) background(ctx, trackView(env, ctx, qt, owner, base, brand)); return html(sharePage(brand, qt, owner, base)); }
    // PDF text is Helvetica only; Bengali or other scripts would turn into "?", so those go to the print page (the browser shapes the text correctly)
    const texts = [qt.title, qt.client, qt.notes, owner.company, owner.name, ...parse(qt.items, []).map((i) => i.name)].map((x) => String(x || ''));
    if (texts.some((s) => NON_LATIN.test(s))) return new Response(null, { status: 302, headers: { location: `/s/${qt.id}?print=1`, 'cache-control': 'no-store' } });
    return new Response(quotePdf(brand, qt, owner, base), { headers: { 'content-type': 'application/pdf', 'content-disposition': `inline; filename="${qt.kind}-${qt.id}.pdf"`, 'cache-control': 'no-store' } });
  }
  if (p === '/sw.js') return new Response(SW_SOURCE(brand), { headers: { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-cache', 'service-worker-allowed': '/' } });
  if (p === '/manifest.webmanifest') return new Response(MANIFEST(brand), { headers: { 'content-type': 'application/manifest+json; charset=utf-8', 'cache-control': 'public, max-age=3600' } });
  if (ICONS[p]) return new Response(iconBytes(ICONS[p]), { headers: { 'content-type': 'image/png', 'cache-control': 'public, max-age=86400' } });
  if (p === '/icon.svg') return new Response(ICON_SVG, { headers: { 'content-type': 'image/svg+xml', 'cache-control': 'public, max-age=86400' } });
  return null;
}

// ---------- SEO: server-rendered, crawlable public pages ----------
// The app itself is a single-page app with #/hash routes. Google ignores everything after "#", so every public page
// below is also served here as real HTML at its own clean URL, with its own title, description, canonical link, structured
// data and internal links. /sitemap.xml lists all of them. Bump SITE_UPDATED when you change page content.
const SITE_UPDATED = '2026-11-10', LEGAL_UPDATED = '2026-11-09';
const FOUNDER = 'M Maruf Chowdhury', FOUNDER_ROLE = 'Founder & Chief Architect, QVMPXT', FOUNDER_COUNTRY = 'Bangladesh';
const FOUNDER_PHONE = '+8801347272307', FOUNDER_WA = '8801347272307', FOUNDER_EMAIL = 'marufchowdhury579@gmail.com';
const SEO_DESC = 'QVMPXT: send a quotation in 60 seconds and get paid. AI agents, quote links, compliance audits and an agent marketplace. Pay by card, Bitcoin or bKash / Nagad / Rocket.';
const SEO_BN = 'QVMPXT: ৬০ সেকেন্ডে কোটেশন পাঠান, পেমেন্ট নিন। এআই এজেন্ট, কোটেশন লিংক, কমপ্লায়েন্স অডিট ও এজেন্ট মার্কেটপ্লেস। কার্ড, বিটকয়েন এবং বিকাশ / নগদ / রকেটে পেমেন্ট গ্রহণ করুন।';
const NAV_LINKS = [['/', 'Home'], ['/meet-maruf', 'Connect with MARUF'], ['/products', 'Products'], ['/solutions', 'Solutions'], ['/pricing', 'Pricing'], ['/contact', 'Contact']];
const PLAN_FEATURES = {
  starter: ['Everything in Free', '300 agent runs / month', 'Priority run queue', '5 team seats with role-based access', '3 API keys', 'Webhook for run events'],
  growth: ['Everything in Starter', '2,000 agent runs / month', '15 team seats with role-based access', '10 API keys'],
  enterprise: ['Everything in Growth', '20,000 agent runs / month', 'Unlimited team seats with role-based access', 'Unlimited API keys'],
};
// old or guessed URLs that should 301 to the real page
const SEO_ALIASES = { maruf: 'meet-maruf', founder: 'meet-maruf', about: 'meet-maruf', 'about-us': 'meet-maruf', 'meet-the-founder': 'meet-maruf', agents: 'ai-agents', agent: 'ai-agents', market: 'marketplace', saas: 'quotations', quotes: 'quotations', quote: 'quotations', pay: 'payments', billing: 'pricing', plans: 'pricing', audit: 'compliance-audits', audits: 'compliance-audits', iam: 'security', stats: 'developers', api: 'developers', dev: 'developers', 'privacy-policy': 'privacy', 'terms-of-service': 'terms', 'refund-policy': 'refund', 'contact-us': 'contact' };
const LEGAL_PAGES = {"privacy":["Privacy Policy",[["Who we are","QVMPXT is operated by M Maruf Chowdhury, Founder & Chief Architect. This policy explains what we collect, why, and the choices you have."],["What we collect","Account details you give us (name, email, phone number), your sign-in method (password, Google, GitHub or passkey), your plan and billing records (plan, amount, payment method and transaction ID), and the content you create (quotations, agents, runs and notes). Passwords are never stored in readable form: the server keeps only a salted PBKDF2-SHA256 hash. Passkeys store only a public key."],["Security and sign-in alerts","When you sign up or sign in, the founder receives a private security alert containing your name, email, phone number, browser and device type, and an approximate location (country and city) taken from the network request. We use this only to run, protect and support the service. It never includes your password or session token."],["Encrypted vault","With end-to-end encryption on, vault notes and audit input are encrypted in your browser with AES-256-GCM. The key comes from your passphrase and never leaves your browser. We store only ciphertext, so we cannot read it and cannot recover a forgotten passphrase."],["Who processes data for us","Cloudflare (hosting, database and bot protection), Stripe (card payments), Google and GitHub (sign-in), and Telegram (private founder alerts). Bitcoin, bKash, Nagad and Rocket payments are confirmed by us from the transaction ID you submit. We do not sell personal data and we do not share it for advertising."],["Quotation recipients","When you share a quotation link, the recipient sees its contents and the QVMPXT branding. We count views on the link so you can follow up. We do not give the recipient your other data."],["Your rights","You can edit your profile in Settings, export your workspace at any time, and ask us to delete your account and data through Message to the Founder (available when signed in). We keep payment records for as long as tax and accounting rules require."],["Retention and changes","We keep account data while your account is open and delete it after a deletion request, except records we must keep by law. If this policy changes in a material way we will show a notice in the app."]]],"terms":["Terms of Service",[["Acceptance","By creating an account or using QVMPXT you agree to these terms, the Privacy Policy and the Refund Policy. If you use QVMPXT for a business, you confirm you can bind that business."],["Your account","Give accurate details and keep your sign-in methods secure. You are responsible for activity on your account. AI features may require a verified email address, and use is limited per plan to protect the service."],["Acceptable use","Use the platform lawfully. Do not send unlawful, deceptive or abusive content, attack or overload the service, resell access without permission, or use it to harm others. We may suspend accounts that break these rules."],["Your content","You own your data and content. You give us only the permission needed to store, process and display it to run the service and to show quotation links you choose to share."],["Quotations and payments between you and your clients","QVMPXT provides the tool to create, share and track quotations. Any agreement or payment between you and your client is between the two of you. QVMPXT is not a party to it and does not guarantee payment."],["Plans and billing","Paid plans renew monthly or yearly until cancelled. Prices are in US dollars, or in Bangladeshi taka where bKash, Nagad or Rocket is used. Marketplace sales carry a 15% platform commission. Cancelling stops the next renewal; access continues to the end of the paid period."],["AI output","AI features can make mistakes. Check results before relying on them, especially for financial, legal or compliance decisions. QVMPXT does not provide legal, tax or financial advice."],["Availability and liability","We work to keep the service available but do not promise uninterrupted access. To the extent the law allows, QVMPXT is not liable for indirect or consequential losses, and our total liability is limited to the amount you paid in the three months before the claim."],["Changes and contact","We may update these terms and will show a notice for material changes. Questions can be sent through Message to the Founder when signed in."]]],"refund":["Refund Policy",[["Subscriptions","If you are not satisfied, ask for a refund of your first payment for a plan within 7 days of paying. Renewals are refundable within 48 hours of the renewal charge if the plan was not used after it. After that, cancel any time and keep access until the period ends."],["Usage","Refunds are not given for AI runs and tokens already used. If a technical fault on our side stopped a paid feature from working, we will fix it, extend your period or refund the affected time."],["How refunds are paid","Card payments (Stripe) go back to the original card. bKash, Nagad and Rocket payments go back to the same wallet number in taka. Bitcoin refunds are sent in BTC for the amount received, less network fees, to an address you give us. Banks and wallets may need several business days to show the money."],["Duplicate or wrong charges","If you were charged twice or the wrong amount, tell us with your transaction ID and we will correct it in full."],["Marketplace and quotation payments","Marketplace purchases and rentals are refunded by the seller under the listing terms; the 15% commission is returned with any full refund. Payments clients make to you for a quotation are between you and your client, so refunds for those are handled by you."],["How to ask","Open Message to the Founder (menu, when signed in) and include your account email, the transaction ID and the reason. We reply after verifying the payment."]]]};
const legalSections = (k) => LEGAL_PAGES[k][1].map(([h, p]) => ({ h, p }));

const SEO_PAGES = {
  'meet-maruf': {
    app: 'maruf', kind: 'profile', pri: '0.9', cf: 'monthly', lm: SITE_UPDATED, label: 'Connect with MARUF',
    title: 'Meet Maruf | M Maruf Chowdhury, Founder of QVMPXT',
    desc: 'Meet M Maruf Chowdhury (Maruf), Founder & Chief Architect of QVMPXT from Bangladesh. His vision, mission, skills and how to contact him.',
    eyebrow: 'Meet the founder', h1: FOUNDER + ': Founder & Chief Architect of QVMPXT',
    lead: 'Building a sovereign AI and payments ecosystem for people everywhere: practical tools that help anyone quote, automate and get paid.',
    bn: 'এম মারুফ চৌধুরী (M Maruf Chowdhury) বাংলাদেশের উদ্যোক্তা এবং QVMPXT-এর প্রতিষ্ঠাতা ও চিফ আর্কিটেক্ট। তিনি এমন একটি সহজ ও নিরাপদ প্ল্যাটফর্ম তৈরি করছেন যেখানে যে কেউ কোটেশন পাঠাতে, এআই অটোমেশন চালাতে এবং পেমেন্ট নিতে পারে।',
    sections: [
      { h: 'Skills & strengths', p: 'What Maruf brings to building QVMPXT.', cards: [
        ['Product Thinking: from real-world observation', 'Turns everyday problems people face into simple, usable products.'],
        ['Quick Learner: with hands-on execution', 'Learns by building, ships fast and improves from real feedback.'],
        ['Natural Networker & Public Speaker', 'Connects easily with people and explains ideas in plain, confident words.'],
        ['Founder Mindset: early-stage builder', 'Owns the whole journey from first idea to a live product.'],
        ['AI Workflow Architect', 'Designs agent and automation workflows that save real time.'],
        ['Sovereign System Strategist', 'Plans systems that keep data, control and trust with their owners.'],
      ] },
      { h: 'Vision', p: 'A world where anyone, anywhere, can offer their work, win trust and get paid without needing a big company or a perfect bank account behind them.' },
      { h: 'Mission', p: 'Put advanced AI agents, instant global payments and secure automation into one simple, private, future-proof platform that stays easy for everyday people.' },
      { quote: ["Age doesn't limit ideas. Action does. Let's connect.", FOUNDER] },
      { h: 'About QVMPXT', p: 'QVMPXT lets freelancers, small businesses and teams send a branded quotation link in 60 seconds, run AI agents, audit records for compliance and get paid by card, Bitcoin or bKash / Nagad / Rocket.', links: [['Explore products', '/products'], ['See pricing', '/pricing']] },
      { h: "Let's connect", p: 'Questions, ideas or partnership? Message directly.', links: [['Chat on WhatsApp', 'https://wa.me/' + FOUNDER_WA, 1], ['Contact page', '/contact']] },
    ],
  },
  contact: {
    app: 'contact', kind: 'contact', pri: '0.7', cf: 'yearly', lm: SITE_UPDATED, label: 'Contact',
    title: 'Contact QVMPXT | WhatsApp, Phone & Email',
    desc: 'Contact QVMPXT and its founder Maruf by WhatsApp, phone or email. We read every message.',
    eyebrow: 'Contact', h1: 'Contact us', lead: 'We read every message. WhatsApp is the fastest way to reach Maruf.',
    sections: [
      { h: 'Ways to reach us', cards: [
        ['WhatsApp', 'The fastest way to reach Maruf: ' + FOUNDER_PHONE, 'https://wa.me/' + FOUNDER_WA],
        ['Phone', FOUNDER_PHONE, 'tel:' + FOUNDER_PHONE],
        ['Email', FOUNDER_EMAIL, 'mailto:' + FOUNDER_EMAIL],
        ['Message to the founder', 'Signed-in users can send a note from inside the app (menu > Message to the Founder).', '/#/contact'],
      ] },
      { h: 'Before you write', paras: ['For a refund, include your account email, the transaction ID and the reason. See our Refund Policy for the timelines.', 'For a business partnership, tell us a little about your company and what you have in mind.'], links: [['Refund Policy', '/refund'], ['Meet Maruf', '/meet-maruf']] },
    ],
  },
  products: {
    app: 'products', kind: 'page', pri: '0.8', cf: 'monthly', lm: SITE_UPDATED, label: 'Products',
    title: 'Products & Services | QVMPXT',
    desc: 'The building blocks of QVMPXT: AI agents, agent marketplace, quote links, payments and invoices, compliance audits, secure vault and a developer console.',
    eyebrow: 'Products', h1: 'Products & Services', lead: 'The building blocks of the QVMPXT ecosystem.',
    sections: [{ cards: [
      ['AI Agents', 'Voice commands, document OCR, a visual flow builder and a live research crawler.', '/ai-agents'],
      ['Agent Marketplace', 'List, rent or buy AI workflows. A 15% platform commission is routed automatically.', '/marketplace'],
      ['Quote Links', 'Branded, shareable quotes. Every view shows Powered by QVMPXT.', '/quotations'],
      ['Payments & Invoices', 'Stripe card, Bitcoin (including Lightning) and BDT mobile money with PDF invoices.', '/payments'],
      ['Compliance Audits', 'Rule checks plus anomaly detection with a readable report.', '/compliance-audits'],
      ['Vault & Access Control', 'Client-side AES-256-GCM vault, MFA, passkeys and role-based permissions.', '/security'],
      ['Developer Console', 'API keys, webhooks, system status and an activity logger.', '/developers'],
      ['Storage & Compute', 'See your workloads, quotas and the storage behind your workspace.'],
    ] }],
  },
  solutions: {
    app: 'solutions', kind: 'page', pri: '0.8', cf: 'monthly', lm: SITE_UPDATED, label: 'Solutions',
    title: 'Solutions for Freelancers, Agencies & Teams | QVMPXT',
    desc: 'QVMPXT solutions for freelancers, small businesses, agencies, compliance-minded teams, developers and builders who sell AI workflows.',
    eyebrow: 'Solutions', h1: 'Solutions', lead: 'Pick the situation that sounds like yours.',
    sections: [{ cards: [
      ['Freelancers & creators', 'Send a professional quote link in 60 seconds and get paid in the currency your client prefers.', '/quotations'],
      ['Small businesses', 'Take card, Bitcoin or mobile-money payments and keep PDF invoices in one place.', '/payments'],
      ['Agencies & teams', 'Share agents and quotes across a team with Admin, Editor and Viewer roles.', '/security'],
      ['Compliance-minded work', 'Scan content against rules and keep an audit trail of important actions.', '/compliance-audits'],
      ['Developers', 'Create API keys, test signed webhooks and connect QVMPXT to your own tools.', '/developers'],
      ['Builders who sell workflows', 'List an AI workflow on the marketplace and earn when others rent or buy it.', '/marketplace'],
    ] }],
  },
  pricing: {
    app: 'pay', kind: 'pricing', pri: '0.9', cf: 'monthly', lm: SITE_UPDATED, label: 'Pricing',
    title: 'Pricing: Free, Starter, Growth & Enterprise | QVMPXT',
    desc: 'QVMPXT plans from free to Enterprise. Starter $9, Growth $29, Enterprise $99 per month. Pay by card, Bitcoin or bKash / Nagad / Rocket (BDT).',
    eyebrow: 'Pricing', h1: 'Simple pricing that grows with you', lead: 'Start free. Upgrade only when you grow. Pay in USD by card, in Bitcoin (including Lightning) or in Bangladeshi taka with bKash, Nagad or Rocket. Yearly billing saves about two months.',
    sections: 'pricing',
  },
  'ai-agents': {
    app: 'agents', kind: 'page', pri: '0.8', cf: 'monthly', lm: SITE_UPDATED, label: 'AI Agents',
    title: 'AI Agents with Voice, OCR & Automation | QVMPXT',
    desc: 'Build and run AI agents by typing or by voice. Document OCR, live research, a visual flow builder, memory and tools that create quotes, invoices and audits.',
    eyebrow: 'AI Agents', h1: 'AI agents that do real work', lead: 'Describe a task once and let an agent run it again and again, from your keyboard, your voice or the API.',
    sections: [
      { h: 'What agents can do', list: [
        'Create a quotation or an invoice from a plain-language job description and return a shareable link plus a PDF.',
        'Audit pasted records for duplicates, missing approvals and anomalies, then explain the findings in plain language.',
        'Remember client preferences, rates and terms between runs (agent memory).',
        'Send a signed notification to your own webhook endpoint.',
        'Analyze documents with OCR, run live research and chain steps on a visual flow builder.',
      ] },
      { h: 'Use your own model key', p: 'Managed runs are powered by Claude. You can also connect your own OpenAI, Claude or DeepSeek API key, and your key runs do not use up the managed quota.' },
      { h: 'Plans and limits', p: 'Free includes 50 managed runs a month. Starter has 300, Growth 2,000 and Enterprise 20,000. Daily fair-use limits protect the service.', links: [['See pricing', '/pricing'], ['Open AI Agents', '/#/agents', 1]] },
      { h: 'Related', links: [['Agent marketplace', '/marketplace'], ['Developer API', '/developers'], ['Quotations', '/quotations']] },
    ],
  },
  marketplace: {
    app: 'market', kind: 'page', pri: '0.7', cf: 'monthly', lm: SITE_UPDATED, label: 'Marketplace',
    title: 'AI Agent Marketplace: List, Rent or Buy | QVMPXT',
    desc: 'List, rent or buy ready-made AI workflows on the QVMPXT agent marketplace. A 15% platform commission is split out automatically.',
    eyebrow: 'Marketplace', h1: 'The AI agent marketplace', lead: 'Turn a workflow that works into something others can rent or buy.',
    sections: [
      { h: 'How it works', list: ['Sellers list an agent with a buy price, a monthly rent price, or both.', 'Buyers pay by Bitcoin, Lightning, bKash, Nagad or Rocket and submit the transaction ID.', 'Once the payment is confirmed, the agent is delivered straight into the buyer\u2019s workspace. Rentals run for 31 days.', 'The platform keeps a 15% commission and the seller receives the rest.'] },
      { h: 'Good to know', p: 'Verified email is required to list or order. Each seller can list up to 20 agents. Refunds follow the listing terms and the 15% commission is returned with any full refund.', links: [['Refund Policy', '/refund'], ['Open the marketplace', '/#/market', 1]] },
      { h: 'Related', links: [['AI agents', '/ai-agents'], ['Payments', '/payments']] },
    ],
  },
  quotations: {
    app: 'saas', kind: 'page', pri: '0.9', cf: 'monthly', lm: SITE_UPDATED, label: 'Quotations',
    title: 'Send a Quotation in 60 Seconds, Get Paid | QVMPXT',
    desc: 'Create a branded quotation or invoice link in 60 seconds. Clients view, accept and pay on any device. Track views, get reminders and download a PDF.',
    eyebrow: 'Quote links', h1: 'Send a quotation in 60 seconds, get paid', lead: 'No heavy setup and nothing to install. Your client opens a link on any device, no account needed.',
    sections: [
      { h: 'From idea to paid in three steps', cards: [
        ['1. Create', 'Describe the work or let an AI agent draft your quote and documents.'],
        ['2. Share', 'Send a branded quote link. Your client opens it on any device.'],
        ['3. Get paid', 'Receive payment in the currency that suits your client, then track it in your history and invoices.'],
      ] },
      { h: 'What you get', list: [
        'Itemized quotes and invoices in USD or BDT, with tax and your logo.',
        'A shareable link and a downloadable PDF for every document.',
        'View tracking, so you know when your client opened it.',
        'One-tap acceptance by name, then payment by card, Bitcoin or mobile money.',
        'Automatic email reminders for overdue quotes and invoices (up to three).',
      ], links: [['Payments', '/payments'], ['Pricing', '/pricing'], ['Make a quote', '/#/saas', 1]] },
    ],
  },
  payments: {
    app: 'pay', kind: 'page', pri: '0.8', cf: 'monthly', lm: SITE_UPDATED, label: 'Payments',
    title: 'Payments: Card, Bitcoin, bKash, Nagad & Rocket | QVMPXT',
    desc: 'Get paid by card (Stripe), Bitcoin including Lightning, or bKash, Nagad and Rocket in Bangladeshi taka. PDF invoices for every plan.',
    eyebrow: 'Payments', h1: 'Local and global payments together', lead: 'bKash, Nagad and Rocket sit beside card and Bitcoin, so more of your clients can actually pay.',
    sections: [
      { h: 'Payment methods', cards: [
        ['Card (Stripe)', 'Pay a plan or a quotation with a credit or debit card.'],
        ['Bitcoin and Lightning', 'Pay on-chain or over the Lightning Network.'],
        ['bKash, Nagad and Rocket', 'Pay in Bangladeshi taka and submit the transaction ID for confirmation.'],
      ] },
      { h: 'Invoices and proof of payment', p: 'Every quotation and invoice has a PDF. When a client pays with a manual method, the seller reviews the transaction ID and marks the document as paid.', links: [['Quotations', '/quotations'], ['Pricing', '/pricing'], ['Refund Policy', '/refund']] },
    ],
  },
  'compliance-audits': {
    app: 'audit', kind: 'page', pri: '0.7', cf: 'monthly', lm: SITE_UPDATED, label: 'Compliance Audits',
    title: 'Compliance Audits & Anomaly Detection | QVMPXT',
    desc: 'Scan records for duplicate ids, missing approvals, weekend postings and statistical outliers. Get a risk score and a tamper-evident audit trail.',
    eyebrow: 'Compliance', h1: 'Compliance audits and anomaly detection', lead: 'Paste your records, get a readable report, highest risk first.',
    sections: [
      { h: 'What is checked', list: ['Duplicate ids.', 'Amounts above 1,000 without an approver, and above 10,000 without approval.', 'Entries posted on a weekend.', 'Statistical outliers compared with the average of the dataset.'] },
      { h: 'A trail you can trust', p: 'Sensitive actions are written to an append-only, hash-chained audit log. Rows cannot be edited or deleted, and any tampering breaks the chain. Audit input can also be end-to-end encrypted in your browser.', links: [['Security', '/security'], ['Open audits', '/#/audit', 1]] },
    ],
  },
  security: {
    app: 'iam', kind: 'page', pri: '0.7', cf: 'monthly', lm: SITE_UPDATED, label: 'Security',
    title: 'Security: Vault, MFA, Passkeys & Roles | QVMPXT',
    desc: 'AES-256-GCM encrypted vault, authenticator MFA, passkeys, role-based access and an immutable audit log. Your keys stay in your browser.',
    eyebrow: 'Security', h1: 'Privacy first, by design', lead: 'Built for real working life, so security does not need a security team.',
    sections: [
      { h: 'Protections', cards: [
        ['Encrypted vault', 'Notes are encrypted in your browser with AES-256-GCM. The key comes from your passphrase and never leaves your device. The server stores ciphertext only.'],
        ['MFA and passkeys', 'Authenticator-app codes with one-time recovery codes, plus passkeys (WebAuthn) for passwordless sign-in.'],
        ['Role-based access', 'Admin, Editor and Viewer roles are enforced on the server for every request.'],
        ['Immutable audit log', 'Append-only and hash-chained, so changes to history can be detected.'],
        ['Account safety', 'Passwords are stored only as salted PBKDF2-SHA256 hashes. Sessions can be revoked on all devices.'],
        ['Bot protection', 'Cloudflare Turnstile guards AI runs against abuse.'],
      ] },
      { h: 'Read more', links: [['Privacy Policy', '/privacy'], ['Terms of Service', '/terms'], ['Compliance audits', '/compliance-audits']] },
    ],
  },
  developers: {
    app: 'stats', kind: 'page', pri: '0.6', cf: 'monthly', lm: SITE_UPDATED, label: 'Developers',
    title: 'Developer API, Webhooks & API Keys | QVMPXT',
    desc: 'Create API keys, run agents over HTTP and receive HMAC-signed webhooks for quotes and agent events. Connect QVMPXT to your own tools.',
    eyebrow: 'Developers', h1: 'Connect QVMPXT to your own tools', lead: 'API keys, signed webhooks and a system status endpoint.',
    sections: [
      { h: 'API keys', p: 'Create keys in the developer console. A key starts with qvm_live_, is shown once and is stored only as a SHA-256 hash. Send it as a Bearer token to run agents and read your data.' },
      { h: 'Signed webhooks', p: 'Save a public https endpoint (from the Starter plan). Every delivery is signed with HMAC-SHA256 in the x-qvmpxt-signature header. Events include quote.viewed, quote.accepted, quote.paid, quote.reminder and agent.message.' },
      { h: 'Status', p: 'GET /api/health reports which services are live.', links: [['Pricing', '/pricing'], ['AI agents', '/ai-agents'], ['Open the console', '/#/stats', 1]] },
    ],
  },
  privacy: { app: 'privacy', kind: 'legal', pri: '0.4', cf: 'yearly', lm: LEGAL_UPDATED, label: 'Privacy Policy', title: 'Privacy Policy | QVMPXT', desc: 'How QVMPXT collects, uses and protects your data, and the choices you have.', eyebrow: 'Legal', h1: 'Privacy Policy', lead: 'Last updated 9 November 2026.', sections: legalSections('privacy') },
  terms: { app: 'terms', kind: 'legal', pri: '0.4', cf: 'yearly', lm: LEGAL_UPDATED, label: 'Terms of Service', title: 'Terms of Service | QVMPXT', desc: 'The terms for using QVMPXT: accounts, acceptable use, plans and billing, AI output and liability.', eyebrow: 'Legal', h1: 'Terms of Service', lead: 'Last updated 9 November 2026.', sections: legalSections('terms') },
  refund: { app: 'refund', kind: 'legal', pri: '0.4', cf: 'yearly', lm: LEGAL_UPDATED, label: 'Refund Policy', title: 'Refund Policy | QVMPXT', desc: 'QVMPXT refund policy for subscriptions, usage, duplicate charges, marketplace and quotation payments.', eyebrow: 'Legal', h1: 'Refund Policy', lead: 'Last updated 9 November 2026.', sections: legalSections('refund') },
};
const FOOT_GROUPS = [
  ['Company', ['meet-maruf', 'contact']],
  ['Product', ['ai-agents', 'marketplace', 'quotations', 'payments', 'compliance-audits', 'security', 'developers']],
  ['Explore', ['products', 'solutions', 'pricing']],
  ['Legal', ['privacy', 'terms', 'refund']],
];

const jsonLd = (o) => '<script type="application/ld+json">' + JSON.stringify(o).replace(/</g, '\\u003c') + '</script>';
const SEO_CSS = ':root{--bg:#03050c;--card:#0a1226;--tx:#f1f5f9;--mu:#94a3b8;--ln:rgba(148,163,184,.24);--cy:#00f0ff;--in:#6366f1}@media(prefers-color-scheme:light){:root{--bg:#f6f7fb;--card:#fff;--tx:#0b1020;--mu:#4b5568;--ln:#dfe3ee;--cy:#0369a1;--in:#4f46e5}}*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}body{margin:0;background:var(--bg);color:var(--tx);font:16px/1.65 system-ui,-apple-system,"Segoe UI","Noto Sans Bengali","Hind Siliguri","Nirmala UI",sans-serif;padding-top:env(safe-area-inset-top)}a{color:var(--cy)}.w{max-width:1000px;margin:auto;padding:0 16px}header{border-bottom:1px solid var(--ln);position:sticky;top:0;background:var(--bg);z-index:5}.hd{display:flex;align-items:center;gap:8px 18px;flex-wrap:wrap;padding:10px 0}.brand{display:flex;align-items:center;gap:10px;font-weight:800;letter-spacing:.14em;text-decoration:none;color:var(--tx)}.brand svg{width:34px;height:34px}nav.m{display:flex;gap:2px 16px;flex-wrap:wrap;margin-left:auto}nav.m a{color:var(--mu);text-decoration:none;padding:4px 2px;font-size:15px}nav.m a:hover,nav.m a[aria-current]{color:var(--cy)}.crumb{font-size:13px;color:var(--mu);margin-top:18px}.crumb a{color:var(--mu)}.eye{display:inline-block;color:var(--cy);font-size:12px;letter-spacing:.16em;text-transform:uppercase;font-weight:700;margin-top:14px}h1{font-size:clamp(28px,5vw,42px);line-height:1.15;margin:8px 0 12px}h2{font-size:24px;margin:38px 0 10px}h3{font-size:17px;margin:0 0 6px}.lead{color:var(--mu);font-size:18px;max-width:46em}.grid{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));margin-top:14px}.card{background:var(--card);border:1px solid var(--ln);border-radius:14px;padding:16px}.card p{margin:0;color:var(--mu)}.card a{text-decoration:none}.price{font-size:26px;font-weight:800;margin:2px 0 6px}.price small{font-size:14px;font-weight:400;color:var(--mu)}ul{padding-left:20px}li{margin:5px 0}blockquote{margin:22px 0;padding:16px 20px;border-left:3px solid var(--cy);background:var(--card);border-radius:10px;font-size:20px}blockquote cite{display:block;font-size:14px;color:var(--mu);margin-top:8px;font-style:normal}.btn{display:inline-block;background:var(--in);color:#fff;padding:11px 18px;border-radius:10px;text-decoration:none;font-weight:700;margin:8px 8px 4px 0}.btn.alt{background:transparent;color:var(--cy);border:1px solid var(--cy)}.band{margin:44px 0 10px;padding:26px;border:1px solid var(--ln);border-radius:16px;background:var(--card);text-align:center}.band h2{margin-top:0}.bn{margin-top:26px;padding:14px 16px;border:1px dashed var(--ln);border-radius:12px;color:var(--mu)}footer{margin-top:50px;border-top:1px solid var(--ln);padding:26px 0 44px;color:var(--mu);font-size:14px}.fg{display:grid;gap:20px;grid-template-columns:repeat(auto-fit,minmax(170px,1fr))}footer b{display:block;color:var(--tx);margin-bottom:6px}footer a{display:block;color:var(--mu);text-decoration:none;padding:2px 0}footer a:hover{color:var(--cy)}.cp{margin-top:22px}';

function seoSection(s) {
  const link = (l) => `<a class="btn${l[2] ? '' : ' alt'}" href="${esc(l[1])}"${/^https?:/.test(l[1]) ? ' target="_blank" rel="noopener noreferrer"' : ''}>${esc(l[0])}</a>`;
  return '<section>' + (s.h ? `<h2>${esc(s.h)}</h2>` : '') + (s.p ? `<p${s.h ? '' : ' class="lead"'}>${esc(s.p)}</p>` : '')
    + (s.paras ? s.paras.map((x) => `<p>${esc(x)}</p>`).join('') : '')
    + (s.list ? `<ul>${s.list.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : '')
    + (s.cards ? `<div class="grid">${s.cards.map((c) => `<article class="card"><h3>${c[2] ? `<a href="${esc(c[2])}"${/^https?:/.test(c[2]) ? ' target="_blank" rel="noopener noreferrer"' : ''}>${esc(c[0])}</a>` : esc(c[0])}</h3><p>${esc(c[1])}</p></article>`).join('')}</div>` : '')
    + (s.quote ? `<blockquote>\u201c${esc(s.quote[0])}\u201d<cite>\u2014 ${esc(s.quote[1])}</cite></blockquote>` : '')
    + (s.links ? `<p>${s.links.map(link).join('')}</p>` : '') + '</section>';
}
function pricingSections() {
  const fm = (n) => Number(n).toLocaleString('en-US'), card = (name, price, sub, feats) => `<article class="card"><h3>${esc(name)}</h3><div class="price">${price}</div><p>${esc(sub)}</p><ul>${feats.map((f) => `<li>${esc(f)}</li>`).join('')}</ul></article>`;
  const free = card('Free', '$0 <small>/ month</small>', 'Try everything at no cost.', [`${FREE.runs} managed AI runs / month`, `${FREE.seats} team seats`, `${FREE.keys} API key`, 'Quote links, PDF and payments']);
  const paid = Object.entries(PLANS).map(([id, p]) => card(id[0].toUpperCase() + id.slice(1), `$${p.price} <small>/ month</small>`, `or $${p.yearly} / year \u00b7 \u09f3${fm(p.bdt[0])} / month in BDT`, PLAN_FEATURES[id] || []));
  return `<section><h2>Plans</h2><div class="grid">${free}${paid.join('')}</div></section>`
    + seoSection({ h: 'How you can pay', list: ['Card (Stripe), in US dollars.', 'Bitcoin, including the Lightning Network.', 'bKash, Nagad and Rocket in Bangladeshi taka.'], links: [['Read the Refund Policy', '/refund'], ['Compare in the app', '/#/pay', 1]] });
}

// A complete, self-contained HTML document for a public page (no database access, so it stays fast and always works)
function seoDoc(env, url, slug, pg, opts = {}) {
  const base = seoBase(env, url), brand = brandOf(env), canon = slug ? `${base}/${slug}` : base + '/', crumbName = pg.label || pg.h1;
  const robots = opts.noindex ? 'noindex,follow' : 'index,follow,max-snippet:-1,max-image-preview:large,max-video-preview:-1';
  const org = { '@type': 'Organization', '@id': base + '/#org', name: brand, url: base + '/', logo: { '@type': 'ImageObject', url: base + '/icon.svg' }, founder: { '@id': `${base}/meet-maruf#person` } };
  const site = { '@type': 'WebSite', '@id': base + '/#website', url: base + '/', name: brand, alternateName: ['Qvmpxt', 'QVMPXT AI', 'QVMPXT Sovereign AI & Financial Ecosystem'], inLanguage: 'en', publisher: { '@id': base + '/#org' } };
  const graph = [site, org];
  if (!opts.noindex) {
    const typ = { profile: 'ProfilePage', contact: 'ContactPage' }[pg.kind] || 'WebPage';
    graph.push({ '@type': typ, '@id': canon + '#page', url: canon, name: pg.title, description: pg.desc, inLanguage: 'en', isPartOf: { '@id': base + '/#website' }, dateModified: pg.lm || SITE_UPDATED, breadcrumb: { '@id': canon + '#crumbs' }, ...(pg.kind === 'profile' ? { mainEntity: { '@id': `${base}/meet-maruf#person` } } : {}) });
    graph.push({ '@type': 'BreadcrumbList', '@id': canon + '#crumbs', itemListElement: [{ '@type': 'ListItem', position: 1, name: 'Home', item: base + '/' }, { '@type': 'ListItem', position: 2, name: crumbName, item: canon }] });
    if (pg.kind === 'profile') graph.push({ '@type': 'Person', '@id': `${base}/meet-maruf#person`, name: FOUNDER, alternateName: ['Maruf Chowdhury', 'Maruf', 'M Maruf Chowdhury'], jobTitle: FOUNDER_ROLE, description: pg.lead, url: canon, nationality: { '@type': 'Country', name: FOUNDER_COUNTRY }, worksFor: { '@id': base + '/#org' }, knowsAbout: ['Artificial intelligence', 'AI agents', 'Online payments', 'Automation', 'Quotations and invoicing'] });
    if (pg.kind === 'pricing') graph.push({ '@type': 'SoftwareApplication', '@id': base + '/#app', name: brand, applicationCategory: 'BusinessApplication', operatingSystem: 'Web', url: base + '/', offers: [{ '@type': 'Offer', name: 'Free', price: '0', priceCurrency: 'USD', url: canon }, ...Object.entries(PLANS).map(([id, p]) => ({ '@type': 'Offer', name: id[0].toUpperCase() + id.slice(1), price: String(p.price), priceCurrency: 'USD', url: canon }))] });
  }
  const body = pg.sections === 'pricing' ? pricingSections() : (pg.sections || []).map(seoSection).join('');
  const nav = NAV_LINKS.map(([h, l]) => `<a href="${h}"${h === '/' + slug && slug ? ' aria-current="page"' : ''}>${esc(l)}</a>`).join('');
  const foot = FOOT_GROUPS.map(([t, ids]) => `<div><b>${esc(t)}</b>${ids.map((id) => `<a href="/${id}">${esc(SEO_PAGES[id].label)}</a>`).join('')}</div>`).join('');
  const cta = opts.noindex ? '' : `<div class="band"><h2>Ready to send your first quote?</h2><p>Start on the free plan. Upgrade only when you grow.</p><a class="btn" href="${esc(base)}/#/${esc(pg.app || 'saas')}">Open ${esc(brand)}</a><a class="btn alt" href="/pricing">See pricing</a></div>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>${esc(pg.title)}</title><meta name="description" content="${esc(pg.desc)}"><meta name="robots" content="${robots}">`
    + (opts.noindex ? '' : `<link rel="canonical" href="${esc(canon)}"><link rel="alternate" hreflang="en" href="${esc(canon)}"><link rel="alternate" hreflang="x-default" href="${esc(canon)}">`)
    + `<meta name="theme-color" content="#03050C"><meta property="og:site_name" content="${esc(brand)}"><meta property="og:type" content="${pg.kind === 'profile' ? 'profile' : 'website'}"><meta property="og:title" content="${esc(pg.title)}"><meta property="og:description" content="${esc(pg.desc)}"><meta property="og:url" content="${esc(canon)}"><meta name="twitter:card" content="summary"><meta name="twitter:title" content="${esc(pg.title)}"><meta name="twitter:description" content="${esc(pg.desc)}">`
    + `<link rel="icon" type="image/svg+xml" href="/icon.svg" sizes="any"><link rel="manifest" href="/manifest.webmanifest"><link rel="sitemap" type="application/xml" href="/sitemap.xml"><style>${SEO_CSS}</style>${jsonLd({ '@context': 'https://schema.org', '@graph': graph })}</head><body>`
    + `<header><div class="w hd"><a class="brand" href="/" aria-label="${esc(brand)} home"><img src="/icon-192.png" width="34" height="34" alt="" style="border-radius:8px"><span>${esc(brand)}</span></a><nav class="m" aria-label="Main">${nav}</nav></div></header>`
    + `<main class="w">${opts.noindex ? '' : `<p class="crumb"><a href="/">Home</a> \u203a ${esc(crumbName)}</p>`}<span class="eye">${esc(pg.eyebrow || '')}</span><h1>${esc(pg.h1)}</h1><p class="lead">${esc(pg.lead || '')}</p>${body}${pg.bn ? `<p class="bn" lang="bn">${esc(pg.bn)}</p>` : ''}${cta}</main>`
    + `<footer><div class="w"><div class="fg">${foot}</div><p class="cp">\u00a9 2026 ${esc(brand)} Holding. ${esc(FOUNDER)}, ${esc(FOUNDER_ROLE)}. <a href="${esc(base)}/">Open the app</a></p></div></footer></body></html>`;
}
const seoHeaders = (type, extra) => ({ 'content-type': type, 'x-content-type-options': 'nosniff', 'referrer-policy': 'strict-origin-when-cross-origin', 'x-frame-options': 'SAMEORIGIN', ...extra });
const seoRedirect = (url, path) => new Response(null, { status: 301, headers: { location: url.origin + path, 'cache-control': 'public, max-age=3600' } });
const seoNotFound = (env, url) => new Response(seoDoc(env, url, '', { title: 'Page not found | ' + brandOf(env), desc: 'This page does not exist.', eyebrow: '404', h1: 'We could not find that page', lead: 'The link may be old or mistyped. Try one of these pages.', sections: [{ cards: Object.entries(SEO_PAGES).slice(0, 6).map(([id, p]) => [p.label, p.desc, '/' + id]) }] }, { noindex: true }), { status: 404, headers: seoHeaders('text/html; charset=utf-8', { 'cache-control': 'no-store', 'x-robots-tag': 'noindex' }) });

// extra <head> tags and a crawlable site map for the home page (the home page itself is the app, so for guests it shows the sign-in screen)
function seoHomeParts(env, url) {
  const base = seoBase(env, url), brand = brandOf(env);
  const head = `<link rel="canonical" href="${esc(base)}/"><link rel="alternate" hreflang="en" href="${esc(base)}/"><link rel="alternate" hreflang="x-default" href="${esc(base)}/"><meta name="robots" content="index,follow,max-snippet:-1,max-image-preview:large,max-video-preview:-1"><meta property="og:url" content="${esc(base)}/"><meta property="og:site_name" content="${esc(brand)}"><meta name="twitter:card" content="summary"><link rel="icon" type="image/svg+xml" href="/icon.svg" sizes="any"><link rel="sitemap" type="application/xml" href="/sitemap.xml">`
    + jsonLd({ '@context': 'https://schema.org', '@graph': [
      { '@type': 'WebSite', '@id': base + '/#website', url: base + '/', name: brand, alternateName: ['Qvmpxt', 'QVMPXT AI', 'QVMPXT Sovereign AI & Financial Ecosystem'], inLanguage: 'en', publisher: { '@id': base + '/#org' } },
      { '@type': 'Organization', '@id': base + '/#org', name: brand, url: base + '/', logo: { '@type': 'ImageObject', url: base + '/icon.svg' }, founder: { '@id': `${base}/meet-maruf#person` } },
      { '@type': 'Person', '@id': `${base}/meet-maruf#person`, name: FOUNDER, alternateName: ['Maruf Chowdhury', 'Maruf'], jobTitle: FOUNDER_ROLE, url: base + '/meet-maruf', worksFor: { '@id': base + '/#org' } },
      { '@type': 'SiteNavigationElement', name: Object.values(SEO_PAGES).map((p) => p.label), url: Object.keys(SEO_PAGES).map((id) => `${base}/${id}`) },
    ] });
  const hide = 'position:absolute!important;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0 0 0 0);clip-path:inset(50%);white-space:nowrap;border:0';
  const block = `<div id="qv-seo" style="${hide}"><h1>${esc(brand)}: Send a quotation in 60 seconds, get paid</h1><p>${esc(SEO_DESC)}</p><p lang="bn">${esc(SEO_BN)}</p><nav aria-label="${esc(brand)} pages"><ul>${Object.entries(SEO_PAGES).map(([id, p]) => `<li><a href="/${id}">${esc(p.label)}</a>: ${esc(p.desc)}</li>`).join('')}</ul></nav></div><noscript><p>${esc(brand)} needs JavaScript to run the app. You can still read about it: <a href="/products">Products</a>, <a href="/pricing">Pricing</a>, <a href="/meet-maruf">Connect with MARUF</a>.</p></noscript>`;
  return { head, block };
}
function seoHome(env, url, r) {
  const ct = r && r.headers.get('content-type') || '';
  if (!r || !r.ok || !/text\/html/i.test(ct) || typeof HTMLRewriter === 'undefined') {
    if (r && r.ok && /text\/html/i.test(ct)) return r;
    // static assets missing: still serve a real home page instead of an error
    return new Response(seoDoc(env, url, '', { title: brandOf(env) + ' | Send quotation in 60 seconds, get paid', desc: SEO_DESC, eyebrow: 'Sovereign AI & Financial Ecosystem', h1: 'Smart Solutions, Limitless Possibilities: Your Complete AI Ecosystem', lead: SEO_DESC, bn: SEO_BN, app: 'saas', kind: 'page', label: 'Home', sections: [{ cards: Object.entries(SEO_PAGES).map(([id, p]) => [p.label, p.desc, '/' + id]) }] }), { status: 200, headers: seoHeaders('text/html; charset=utf-8', { 'cache-control': 'public, max-age=300' }) });
  }
  const { head, block } = seoHomeParts(env, url);
  const out = new HTMLRewriter().on('head', { element(e) { e.append(head, { html: true }); } }).on('body', { element(e) { e.append(block, { html: true }); } }).transform(r);
  const h = new Headers(r.headers); h.delete('content-length'); h.set('x-content-type-options', 'nosniff'); h.set('referrer-policy', 'strict-origin-when-cross-origin'); h.set('x-frame-options', 'SAMEORIGIN'); h.set('x-robots-tag', 'index, follow');
  return new Response(out.body, { status: r.status, headers: h });
}
function seoSitemap(env, url, head) {
  const base = seoBase(env, url), seen = new Set();
  // one <url> per real, indexable page, each with its own absolute clean URL (no hash routes, no redirects, no duplicates)
  const u = [['/', SITE_UPDATED, 'weekly', '1.0'], ...Object.entries(SEO_PAGES).map(([id, p]) => ['/' + id, p.lm || SITE_UPDATED, p.cf || 'monthly', p.pri || '0.6'])]
    .filter(([path]) => !seen.has(path) && seen.add(path));
  const xml = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + u.map(([path, lm, cf, pr]) => `  <url><loc>${esc(base + path)}</loc><lastmod>${lm}</lastmod><changefreq>${cf}</changefreq><priority>${pr}</priority></url>`).join('\n') + '\n</urlset>\n';
  return new Response(head ? null : xml, { headers: { 'content-type': 'application/xml; charset=utf-8', 'cache-control': 'public, max-age=3600', 'x-content-type-options': 'nosniff', 'access-control-allow-origin': '*' } });
}
// routes that need no database: sitemap, robots, favicon, clean-URL public pages and their redirects
function seoRoute(req, env, url) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return null;
  const p = url.pathname, base = seoBase(env, url);
  if (p === '/sitemap.xml') return seoSitemap(env, url, req.method === 'HEAD');
  if (/^\/(sitemap[_-]?index|sitemaps?|sitemap\.xml\/)$/i.test(p) || (p !== '/sitemap.xml' && p.toLowerCase() === '/sitemap.xml')) return seoRedirect(url, '/sitemap.xml');
  if (p === '/robots.txt') return new Response(`User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /s/\nDisallow: /*?print=\n\nSitemap: ${base}/sitemap.xml\n`, { headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'public, max-age=3600', 'x-content-type-options': 'nosniff' } });
  if (p === '/favicon.ico') return seoRedirect(url, '/icon.svg');
  if (p === '/index.html') return seoRedirect(url, '/');
  const clean = p.length > 1 ? p.replace(/\/+$/, '').toLowerCase() : p, slug = clean.slice(1), own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  if (!slug || slug.includes('/')) return null;
  if (own(SEO_ALIASES, slug)) return seoRedirect(url, '/' + SEO_ALIASES[slug]);
  if (!own(SEO_PAGES, slug)) return null;
  const pg = SEO_PAGES[slug];
  if (clean !== p) return seoRedirect(url, '/' + slug);
  return new Response(req.method === 'HEAD' ? null : seoDoc(env, url, slug, pg), { headers: seoHeaders('text/html; charset=utf-8', { 'cache-control': 'public, max-age=600, s-maxage=3600, stale-while-revalidate=86400', 'x-robots-tag': 'index, follow', link: `<${base}/${slug}>; rel="canonical"` }) });
}

function cors(env, req, res) {
  const o = req.headers.get('origin'), allow = String(env.ALLOWED_ORIGIN || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!o || !allow.includes(o)) return res;
  const h = new Headers(res.headers); h.set('access-control-allow-origin', o); h.set('vary', 'origin'); h.set('access-control-allow-headers', 'authorization,content-type'); h.set('access-control-allow-methods', 'GET,POST,PUT,DELETE,OPTIONS');
  return new Response(res.body, { status: res.status, headers: h });
}

// =====================================================================================================================
// FOUNDER MODE backend. Serves the Founder Mode module that is already inside index.html (all routes: /api/founder/...).
// Touches no public route, table or design.
//
// Cloudflare Pages -> Settings -> Variables and Secrets:
//   FOUNDER_PASSWORD    master password, 10+ characters
//   FOUNDER_PIN         exactly 6 digits
//   FOUNDER_PASSPHRASE  secret phrase, 10+ characters
//   FOUNDER_SECRET_KEY  random string, 32+ characters (encrypts session tokens)
//   FOUNDER_SYNC_KEY_<PROJECT>  optional, 32+ characters, lets that project's server sync (e.g. FOUNDER_SYNC_KEY_CLASSPHERA)
//   D1: QVMPXT_DB (optional). If absent, the existing DB binding is used, then CLASSPHERA_DB.
//
// Lost every passkey and recovery code? In the D1 console run:
//   DELETE FROM founder_passkeys; DELETE FROM founder_recovery; DELETE FROM founder_sessions;
//
// Project servers (server side only, never browser code):
//   GET  /api/projects/state?project=classphera   Authorization: Bearer <that project's sync key>
//   POST /api/projects/usage?project=classphera   {active_users, tasks_today, tasks_7d, institutions:[{external_id,name,students,ai_used}]}  (max 25)
// =====================================================================================================================
const FD_IDLE = 20 * 60000, FD_MAX = 3600000, FD_STAGE = 5 * 60000;
const fdDb = (env) => env.QVMPXT_DB || env.DB || env.CLASSPHERA_DB;
const fdMissing = (env) => [
  ['FOUNDER_PASSWORD', String(env.FOUNDER_PASSWORD || '').length >= 10],
  ['FOUNDER_PIN', /^\d{6}$/.test(String(env.FOUNDER_PIN || ''))],
  ['FOUNDER_PASSPHRASE', String(env.FOUNDER_PASSPHRASE || '').length >= 10],
  ['FOUNDER_SECRET_KEY', String(env.FOUNDER_SECRET_KEY || '').length >= 32],
  ['D1 binding', !!fdDb(env)],
].filter((x) => !x[1]).map((x) => x[0]);
const fdReady = (env) => !fdMissing(env).length;

const fdOne = (env, sql, ...a) => fdDb(env).prepare(sql).bind(...a).first();
const fdAll = async (env, sql, ...a) => (await fdDb(env).prepare(sql).bind(...a).all()).results || [];
const fdRun = (env, sql, ...a) => fdDb(env).prepare(sql).bind(...a).run();
const fdChanged = (r) => !!(r && r.meta && r.meta.changes);

const FD_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS founder_passkeys(id TEXT PRIMARY KEY,jwk TEXT,counter INTEGER DEFAULT 0,name TEXT,created INTEGER,used INTEGER DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS founder_recovery(hash TEXT PRIMARY KEY,created INTEGER)`,
  `CREATE TABLE IF NOT EXISTS founder_challenges(id TEXT PRIMARY KEY,kind TEXT,challenge TEXT,exp INTEGER)`,
  `CREATE TABLE IF NOT EXISTS founder_sessions(sid TEXT PRIMARY KEY,ua TEXT,ip TEXT,method TEXT,created INTEGER,seen INTEGER,exp INTEGER)`,
  `CREATE TABLE IF NOT EXISTS founder_attempts(id TEXT PRIMARY KEY,ip TEXT,at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_fd_attempts ON founder_attempts(at,ip)`,
  `CREATE TABLE IF NOT EXISTS founder_projects(id TEXT PRIMARY KEY,name TEXT,url TEXT DEFAULT '',category TEXT DEFAULT '',api_ref TEXT DEFAULT '',notes TEXT DEFAULT '',status TEXT DEFAULT 'live',maintenance INTEGER DEFAULT 0,builtin INTEGER DEFAULT 0,sync_hash TEXT DEFAULT '',active_users INTEGER DEFAULT 0,tasks_today INTEGER DEFAULT 0,last_sync INTEGER DEFAULT 0,created INTEGER)`,
  `CREATE TABLE IF NOT EXISTS founder_orgs(id TEXT PRIMARY KEY,project TEXT,external_id TEXT DEFAULT '',name TEXT,contact TEXT DEFAULT '',plan TEXT DEFAULT '',purchased TEXT DEFAULT '',method TEXT DEFAULT '',currency TEXT DEFAULT 'BDT',total REAL DEFAULT 0,status TEXT DEFAULT 'active',students INTEGER DEFAULT 0,student_limit INTEGER DEFAULT 0,ai_used INTEGER DEFAULT 0,ai_limit INTEGER DEFAULT 0,ai_month TEXT DEFAULT '',features TEXT DEFAULT '{}',created INTEGER,updated INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_fd_orgs ON founder_orgs(project,external_id)`,
  `CREATE TABLE IF NOT EXISTS founder_payments(id TEXT PRIMARY KEY,org TEXT,project TEXT,amount REAL,currency TEXT,method TEXT,ref TEXT,at INTEGER,voids TEXT UNIQUE)`,
  `CREATE INDEX IF NOT EXISTS ix_fd_pay ON founder_payments(org,at)`,
  `CREATE TABLE IF NOT EXISTS founder_audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,at INTEGER,action TEXT,target TEXT,detail TEXT,ip TEXT,prev TEXT UNIQUE,hash TEXT)`,
  `CREATE TABLE IF NOT EXISTS founder_org_erase(project TEXT,external_id TEXT,at INTEGER,PRIMARY KEY(project,external_id,at))`,
  `CREATE TABLE IF NOT EXISTS founder_org_tomb(project TEXT,external_id TEXT,name TEXT,at INTEGER,PRIMARY KEY(project,external_id))`,
  `CREATE TRIGGER IF NOT EXISTS founder_audit_no_update BEFORE UPDATE ON founder_audit BEGIN SELECT RAISE(ABORT,'founder_audit is append-only'); END`,
  `CREATE TRIGGER IF NOT EXISTS founder_audit_no_delete BEFORE DELETE ON founder_audit BEGIN SELECT RAISE(ABORT,'founder_audit is append-only'); END`,
];
let FD_INIT = null;
function fdInit(env) {
  if (!FD_INIT) FD_INIT = (async () => {
    const db = fdDb(env);
    await db.batch(FD_SCHEMA.map((s) => db.prepare(s)));
    await db.batch(FD_SCHEMA2.map((s) => db.prepare(s)));
    for (const [t, c, d] of FD_ALTERS2) { const cols = ((await db.prepare(`SELECT name FROM pragma_table_info('${t}')`).all()).results || []).map((r) => r.name); if (!cols.includes(c)) await db.prepare(`ALTER TABLE ${t} ADD COLUMN ${c} ${d}`).run(); }
    await db.batch([
      'CREATE TABLE IF NOT EXISTS founder_threads(project TEXT,target TEXT,n INTEGER,last_at INTEGER,PRIMARY KEY(project,target))',
      'CREATE INDEX IF NOT EXISTS ix_fd_thr ON founder_threads(last_at)',
      'CREATE INDEX IF NOT EXISTS ix_fd_msg_t ON founder_msgs(project,target,at)',
      'CREATE INDEX IF NOT EXISTS ix_fd_msg_at ON founder_msgs(at)',
      'CREATE INDEX IF NOT EXISTS ix_fd_org_ext ON founder_orgs(project,external_id)',
      'CREATE TRIGGER IF NOT EXISTS tr_fd_thr_add AFTER INSERT ON founder_msgs BEGIN INSERT INTO founder_threads VALUES(NEW.project,NEW.target,1,NEW.at) ON CONFLICT(project,target) DO UPDATE SET n=n+1,last_at=MAX(last_at,excluded.last_at); END',
      'CREATE TRIGGER IF NOT EXISTS tr_fd_thr_del AFTER DELETE ON founder_msgs BEGIN UPDATE founder_threads SET n=n-1,last_at=COALESCE((SELECT MAX(at) FROM founder_msgs WHERE project=OLD.project AND target=OLD.target),0) WHERE project=OLD.project AND target=OLD.target; DELETE FROM founder_threads WHERE project=OLD.project AND target=OLD.target AND n<=0; END',
      'INSERT OR IGNORE INTO founder_threads SELECT project,target,COUNT(*),MAX(at) FROM founder_msgs WHERE NOT EXISTS(SELECT 1 FROM founder_threads) GROUP BY project,target',
    ].map((s) => db.prepare(s)));
    await db.batch([['classphera', 'ClasSphera', ''], ['taskifyra', 'Taskifyra', '']]
      .map(([id, name, cat]) => db.prepare('INSERT OR IGNORE INTO founder_projects(id,name,category,builtin,created) VALUES(?,?,?,1,?)').bind(id, name, cat, Date.now())));
    // the front end supplies the built-in descriptions
    await db.prepare("UPDATE founder_projects SET category='' WHERE builtin=1 AND category IN ('Education platform','Task management')").run();
    for (const [table, col, ddl] of [['founder_projects', 'ai_enabled', 'INTEGER DEFAULT 1'], ['founder_projects', 'ai_limit', 'INTEGER DEFAULT 0'], ['founder_projects', 'tasks_7d', 'INTEGER DEFAULT 0'], ['founder_projects', 'db_ref', "TEXT DEFAULT ''"], ['founder_orgs', 'due_date', "TEXT DEFAULT ''"], ['founder_audit', 'project', "TEXT DEFAULT ''"]]) {
      const cols = ((await db.prepare(`SELECT name FROM pragma_table_info('${table}')`).all()).results || []).map((r) => r.name);
      if (!cols.includes(col)) await db.prepare(`ALTER TABLE ${table} ADD COLUMN ${col} ${ddl}`).run();
    }
  })().catch((e) => { FD_INIT = null; throw e; });
  return FD_INIT;
}

// ---------- append-only, hash-chained audit trail ----------
const fdHash = (prev, r) => sha(JSON.stringify([prev, r.at, r.action, r.target, r.detail, r.ip, ...(r.project ? [r.project] : [])]));
async function fdAudit(env, req, action, target = '', detail = '', project = '') {
  const r = { at: Date.now(), action, target: String(target).slice(0, 160), detail: String(detail).slice(0, 600), ip: req.headers.get('cf-connecting-ip') || '', project };
  for (let i = 0; i < 5; i++) {
    const last = await fdOne(env, 'SELECT hash FROM founder_audit ORDER BY seq DESC LIMIT 1'), prev = last ? last.hash : '';
    try { await fdRun(env, 'INSERT INTO founder_audit(at,action,target,detail,ip,project,prev,hash) VALUES(?,?,?,?,?,?,?,?)', r.at, r.action, r.target, r.detail, r.ip, r.project, prev, await fdHash(prev, r)); return; }
    catch (e) { if (i === 4) throw e; }
  }
}

// ---------- encrypted tokens (AES-256-GCM). Changing any of the four secrets invalidates every token ----------
async function fdKey(env) {
  const raw = await hmacRaw(env.FOUNDER_SECRET_KEY, JSON.stringify(['founder-v1', env.FOUNDER_PASSWORD, env.FOUNDER_PIN, env.FOUNDER_PASSPHRASE]));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function fdSeal(env, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12)), ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await fdKey(env), enc.encode(JSON.stringify(data)));
  return b64u(iv) + '.' + b64u(ct);
}
async function fdOpen(env, tok, type) {
  try {
    const [i, c] = String(tok || '').split('.');
    const d = JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(i) }, await fdKey(env), unb64u(c))));
    return d.t === type && d.exp > Date.now() ? d : null;
  } catch { return null; }
}
const fdUa = (req) => sha('ua:' + (req.headers.get('user-agent') || ''));

// persistent brute-force guard: 5 failures per IP in 15 minutes, 40 from everywhere in 1 hour
async function fdGuard(env, req) {
  const ip = req.headers.get('cf-connecting-ip') || 'local', now = Date.now(), id = rid(12);
  await fdRun(env, 'DELETE FROM founder_attempts WHERE at<?', now - 3600000);
  await fdRun(env, 'INSERT INTO founder_attempts(id,ip,at) VALUES(?,?,?)', id, ip, now);
  const mine = (await fdOne(env, 'SELECT COUNT(*) n FROM founder_attempts WHERE ip=? AND at>?', ip, now - 900000)).n;
  const every = (await fdOne(env, 'SELECT COUNT(*) n FROM founder_attempts WHERE at>?', now - 3600000)).n;
  if (mine > 5 || every > 40) { await fdRun(env, 'DELETE FROM founder_attempts WHERE id=?', id); throw httpErr(429, 'Vault locked after too many attempts. Try again later.', { retryAfter: mine > 5 ? 900 : 3600 }); }
  return () => fdRun(env, 'DELETE FROM founder_attempts WHERE id=?', id); // call on success
}
async function fdSession(env, ctx, req, method) {
  const sid = rid(24), now = Date.now();
  await fdRun(env, 'DELETE FROM founder_sessions WHERE exp<?', now);
  await fdRun(env, 'INSERT INTO founder_sessions(sid,ua,ip,method,created,seen,exp) VALUES(?,?,?,?,?,?,?)', sid, await fdUa(req), req.headers.get('cf-connecting-ip') || '', method, now, now, now + FD_MAX);
  await fdAudit(env, req, 'auth.success', method);
  background(ctx, tg(env, `🔐 QVMPXT Founder Mode opened (${method})\n🌐 IP: ${req.headers.get('cf-connecting-ip') || 'unknown'}\n🕒 ${new Date(now).toISOString()}`));
  return { token: await fdSeal(env, { t: 'session', sid, exp: now + FD_MAX }), expiresIn: FD_MAX / 1000 };
}
async function fdNeed(env, req) {
  const d = await fdOpen(env, req.headers.get('x-founder-token'), 'session');
  const s = d && await fdOne(env, 'SELECT * FROM founder_sessions WHERE sid=?', d.sid), now = Date.now();
  if (!s || s.exp < now || s.seen < now - FD_IDLE || s.ua !== await fdUa(req)) throw httpErr(401, 'Founder session required');
  await fdRun(env, 'UPDATE founder_sessions SET seen=? WHERE sid=?', now, s.sid);
  return s;
}
async function fdChallenge(env, kind) {
  const id = rid(12), challenge = b64u(crypto.getRandomValues(new Uint8Array(32)));
  await fdRun(env, 'DELETE FROM founder_challenges WHERE exp<?', Date.now());
  await fdRun(env, 'INSERT INTO founder_challenges(id,kind,challenge,exp) VALUES(?,?,?,?)', id, kind, challenge, Date.now() + FD_STAGE);
  return { id, challenge };
}
async function fdTake(env, id, kind) {
  const c = await fdOne(env, 'SELECT * FROM founder_challenges WHERE id=? AND kind=?', String(id || ''), kind);
  if (!c || c.exp < Date.now() || !fdChanged(await fdRun(env, 'DELETE FROM founder_challenges WHERE id=?', c.id))) throw httpErr(410, 'Passkey request expired. Start again.');
  return c.challenge;
}
async function fdCreateOptions(env, url, kind) {
  const rp = rpOf(env, url), c = await fdChallenge(env, kind), have = await fdAll(env, 'SELECT id FROM founder_passkeys');
  return { cid: c.id, options: { rp: { name: 'QVMPXT Founder', id: rp.id }, user: { id: b64u(enc.encode('qvmpxt-founder')), name: 'founder', displayName: FOUNDER }, challenge: c.challenge, pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], timeout: 60000, attestation: 'none', excludeCredentials: have.map((x) => ({ type: 'public-key', id: x.id })), authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' } } };
}
async function fdAttest(env, url, b, kind) {
  const challenge = await fdTake(env, b.cid, kind), rp = rpOf(env, url);
  waClient(b.clientDataJSON, 'webauthn.create', challenge, rp);
  return parseAttestation(ub(b.attestationObject), rp.id);
}
async function fdNewCodes(env) {
  const { codes, hashes } = await newRecoveryCodes(), db = fdDb(env);
  await db.batch([db.prepare('DELETE FROM founder_recovery'), ...hashes.map((h) => db.prepare('INSERT INTO founder_recovery(hash,created) VALUES(?,?)').bind(h, Date.now()))]);
  return codes;
}

// ---------- input cleaning ----------
const fdStr = (v, max = 120) => String(v ?? '').trim().slice(0, max);
const fdNum = (v, label, max = 1e12) => { const n = Number(v || 0); if (!Number.isFinite(n) || n < 0 || n > max) throw httpErr(400, `${label} must be a number from 0 to ${max}`); return Math.round(n * 100) / 100; };
const fdInt = (v, label) => Math.round(fdNum(v, label, 1e9));
const fdUrl = (v) => { const s = fdStr(v, 300); if (!s) return ''; try { const u = new URL(/^[a-z]+:\/\//i.test(s) ? s : 'https://' + s); if (/^https?:$/.test(u.protocol) && !u.username && !u.password) return u.href; } catch {} throw httpErr(400, 'Enter a valid http or https address (without a password in it)'); };
const fdDate = (v, label) => { const s = fdStr(v, 10); if (s && (!/^\d{4}-\d{2}-\d{2}$/.test(s) || isNaN(Date.parse(s)))) throw httpErr(400, `Use a valid ${label}`); return s; };
const fdMonth = (t = Date.now()) => new Date(t).toISOString().slice(0, 7);
const fdAdd = (map, cur, v) => { if (v) map[cur] = Math.round(((map[cur] || 0) + v) * 100) / 100; return map; };
const fdSum = (list, key) => list.reduce((m, x) => fdAdd(m, x.currency, x[key]), {});

// ---------- read model ----------
async function fdProjects(env) {
  return (await fdAll(env, 'SELECT * FROM founder_projects ORDER BY builtin DESC, created')).map((p) => {
    const out = { id: p.id, kind: p.id === 'classphera' ? 'classphera' : 'generic', name: p.name, status: p.maintenance ? 'maintenance' : p.status === 'paused' ? 'suspended' : 'live', maintenance: !!p.maintenance, aiEnabled: p.ai_enabled !== 0, createdAt: p.created,
      metrics: p.last_sync ? { activeUsers: p.active_users, tasksToday: p.tasks_today, tasks7d: p.tasks_7d } : {}, lastSync: p.last_sync };
    // empty values are left out so the front end keeps its own defaults for the built-in projects
    for (const [k, v] of [['url', p.url], ['category', p.category], ['api', p.api_ref], ['db', p.db_ref], ['notes', p.notes]]) if (v) out[k] = v;
    return out;
  });
}
async function fdOrgs(env, where = '', ...a) {
  const month = fdMonth(), today = new Date().toISOString().slice(0, 10);
  await fdVipSweep(env);
  return (await fdAll(env, `SELECT o.*, COALESCE((SELECT SUM(amount) FROM founder_payments p WHERE p.org=o.id),0) paid, (SELECT ref FROM founder_payments p WHERE p.org=o.id ORDER BY at DESC LIMIT 1) last_ref FROM founder_orgs o ${where} ORDER BY o.created DESC`, ...a)).map((o) => {
    const paid = Math.round(o.paid * 100) / 100, due = Math.max(0, Math.round((o.total - paid) * 100) / 100);
    return { id: o.id, project: o.project, externalId: o.external_id, name: o.name, contact: o.contact, itype: o.itype || '', country: o.country || '', city: o.city || '', area: o.area || '', noWorkspace: o.has_ws === 0, plan: o.plan, status: o.status, purchasedAt: o.purchased || '', dueDate: o.due_date || '', method: o.method, currency: o.currency, total: o.total, paid, due,
      overdue: due > 0 && !!o.due_date && o.due_date < today, ref: o.last_ref || '', students: o.students, studentLimit: o.student_limit, aiUsed: o.ai_month === month ? o.ai_used : 0, aiLimit: o.ai_limit, features: parse(o.features, {}), createdAt: o.created, vip: fdVip(o), vipUntil: o.vip_until || '', syncedAt: o.synced_at || 0 };
  });
}
async function fdPlatform(env) {
  const q = async (sql, ...a) => { try { return (await env.DB.prepare(sql).bind(...a).all()).results || []; } catch { return null; } };
  if (!env.DB) return { ok: false, users: 0, payments: [], monthCost: null, lastRun: 0 };
  const users = await q('SELECT COUNT(*) n FROM users');
  // platform revenue = approved plan payments only (quote payments belong to sellers; sandbox is test data)
  const payments = await q("SELECT id,email,plan,provider,txid,amount,currency,at FROM payments WHERE kind='plan' AND status='approved' AND provider!='sandbox' ORDER BY at DESC LIMIT 1000");
  const d = new Date(), ai = await q("SELECT COALESCE(SUM(cost),0) cost, MAX(at) last FROM runs WHERE gateway='managed' AND at>=?", Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1));
  return { ok: !!users, users: users ? users[0].n : 0, payments: payments || [], monthCost: ai ? Math.round(ai[0].cost * 10000) / 10000 : null, lastRun: ai ? ai[0].last || 0 : 0 };
}
async function fdLogs(env, limit) {
  return (await fdAll(env, 'SELECT seq,at,action,target,detail,project,ip FROM founder_audit ORDER BY seq DESC LIMIT ?', limit)).map((r) => ({ at: r.at, actor: r.ip ? 'founder (' + r.ip + ')' : 'founder', action: r.action, target: r.target, detail: r.detail, project: r.project || '' }));
}
async function fdOverview(env) {
  const t0 = Date.now(), projects = await fdProjects(env), latency = Date.now() - t0, all = await fdOrgs(env), orgs = fdKept(all), plat = await fdPlatform(env);
  const revenue = fdSum(all, 'paid'); for (const x of plat.payments) fdAdd(revenue, x.currency, x.amount);
  return { projects: { active: projects.filter((p) => p.status === 'live').length, total: projects.length }, orgs: orgs.length, users: plat.users, students: orgs.reduce((a, o) => a + o.students, 0), revenue, dues: fdSum(orgs, 'due'), currency: 'BDT',
    // "ai" reports configuration only: no paid test call is made
    health: { system: plat.ok ? 'ok' : 'degraded', ai: env.ANTHROPIC_API_KEY ? 'ok' : 'warn', db: 'ok', kv: env.QV_KV ? 'ok' : 'warn', latency, checkedAt: Date.now() },
    pulse: projects.map((p) => ({ id: p.id, kind: p.kind, name: p.name, status: p.status, category: p.category, ...(p.lastSync ? { users: p.metrics.activeUsers } : {}) })), recent: await fdLogs(env, 6) };
}
const fdEntry = (o, names) => ({ id: o.id, at: o.purchasedAt || o.createdAt, project: names[o.project] || o.project, customer: o.name, plan: o.plan, method: o.method, amount: o.total, paid: o.paid, due: o.due, currency: o.currency, status: o.due <= 0 ? 'paid' : o.overdue ? 'overdue' : o.paid > 0 ? 'partial' : 'due', ref: o.ref });
async function fdLedger(env) {
  const names = Object.fromEntries((await fdProjects(env)).map((p) => [p.id, p.name])), orgs = (await fdOrgs(env)).filter((o) => o.status !== 'kicked' || o.paid > 0).map((o) => (o.status === 'kicked' ? { ...o, due: 0, overdue: false } : o)), plat = await fdPlatform(env);
  const entries = [...orgs.map((o) => fdEntry(o, names)), ...plat.payments.map((x) => ({ id: 'qv-' + x.id, at: x.at, project: 'QVMPXT', customer: x.email, plan: x.plan, method: x.provider, amount: x.amount, paid: x.amount, due: 0, currency: x.currency, status: 'paid', ref: x.txid }))]
    .sort((a, b) => new Date(b.at) - new Date(a.at));
  const received = [...(await fdAll(env, 'SELECT amount,currency,at FROM founder_payments')), ...plat.payments], thisMonth = fdMonth(), cur = entries.length ? entries[0].currency : 'BDT';
  const months = Array.from({ length: 6 }, (_, i) => { const d = new Date(); return fdMonth(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - 5 + i, 1)); });
  const monthly = months.map((m) => ({ m, revenue: received.filter((x) => x.currency === cur && fdMonth(x.at) === m).reduce((a, x) => a + x.amount, 0), dues: orgs.filter((o) => o.currency === cur && fdMonth(new Date(o.purchasedAt || o.createdAt).getTime()) === m).reduce((a, o) => a + o.due, 0) })).filter((x) => x.revenue || x.dues);
  return { entries, totals: { revenue: fdSum(entries, 'paid'), dues: fdSum(entries, 'due'), month: received.filter((x) => fdMonth(x.at) === thisMonth).reduce((m, x) => fdAdd(m, x.currency, x.amount), {}), overdue: orgs.filter((o) => o.overdue).length }, monthly };
}
async function fdAi(env) {
  const orgs = fdKept(await fdOrgs(env)), plat = await fdPlatform(env), rows = await fdAll(env, 'SELECT id,name,ai_limit,ai_enabled FROM founder_projects ORDER BY builtin DESC, created');
  const projects = rows.map((p) => { const mine = orgs.filter((o) => o.project === p.id); return { id: p.id, name: p.name, used: mine.reduce((a, o) => a + o.aiUsed, 0), limit: p.ai_limit || mine.reduce((a, o) => a + o.aiLimit, 0), aiEnabled: p.ai_enabled !== 0 }; });
  return { projects, totals: { used: projects.reduce((a, p) => a + p.used, 0), limit: projects.reduce((a, p) => a + p.limit, 0), cost: plat.monthCost, currency: 'USD' } };
}

// ---------- institutions ----------
function fdOrgFields(b) {
  const name = fdStr(b.name, 140); if (!name) throw httpErr(400, 'Institution name is required');
  return { name, external_id: fdStr(b.externalId, 80), contact: fdStr(b.contact, 160), plan: fdStr(b.plan, 60), purchased: fdDate(b.purchasedAt, 'purchase date'), due_date: fdDate(b.dueDate, 'due date'), method: fdStr(b.method, 40), currency: b.currency === 'USD' ? 'USD' : 'BDT', total: fdNum(b.total, 'Total price'), students: fdInt(b.students, 'Students'), student_limit: fdInt(b.studentLimit, 'Student limit'), ai_limit: fdInt(b.aiLimit, 'AI limit') };
}
const fdOrgRow = async (env, id) => (await fdOne(env, 'SELECT * FROM founder_orgs WHERE id=?', fdStr(id, 60))) || (() => { throw httpErr(404, 'Institution not found'); })();
const fdOrgView = async (env, id) => (await fdOrgs(env, 'WHERE o.id=?', id))[0];
async function fdPay(env, req, o, b) {
  const amount = fdNum(b.amount, 'Amount'); if (!amount) throw httpErr(400, 'Enter the amount received');
  const method = fdStr(b.method, 40) || o.method, ref = fdStr(b.ref, 120);
  // balance check and insert are one statement, so a double click cannot overpay
  const r = await fdRun(env, 'INSERT INTO founder_payments(id,org,project,amount,currency,method,ref,at) SELECT ?,?,?,?,?,?,?,? WHERE ? <= (SELECT total FROM founder_orgs WHERE id=?) - COALESCE((SELECT SUM(amount) FROM founder_payments WHERE org=?),0) + 0.001', rid(), o.id, o.project, amount, o.currency, method, ref, Date.now(), amount, o.id, o.id);
  if (!fdChanged(r)) throw httpErr(409, 'Amount is larger than the remaining due');
  await fdAudit(env, req, 'payment.received', o.name, `${amount} ${o.currency}${method ? ' via ' + method : ''}${ref ? ' · ref ' + ref : ''}`, o.project);
}

// ---------- project servers (one secret per project, set as a Cloudflare variable) ----------
async function fdProjectApi(req, env, ctx, url) {
  const id = fdStr(url.searchParams.get('project'), 60), key = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
  const real = /^[a-z0-9-]+$/.test(id) ? String(env['FOUNDER_SYNC_KEY_' + id.toUpperCase().replace(/-/g, '_')] || '') : '';
  if (real.length < 32 || !safeEq(await sha(key), await sha(real))) return fail(401, 'Project key required');
  const pr = await fdOne(env, 'SELECT * FROM founder_projects WHERE id=?', id); if (!pr) return fail(404, 'Project not found');
  const p = url.pathname;
  if (p === '/api/projects/state' && req.method === 'GET') {
    await fdRun(env, 'UPDATE founder_projects SET cmd_at=? WHERE id=?', Date.now(), id);
    return json({ project: { id: pr.id, name: pr.name, status: pr.status, maintenance: !!pr.maintenance, aiEnabled: pr.ai_enabled !== 0, aiLimit: pr.ai_limit }, institutions: (await fdOrgs(env, 'WHERE o.project=?', id)).map((o) => ({ id: o.id, externalId: o.externalId, name: o.name, status: o.status, plan: o.plan, studentLimit: o.studentLimit, aiLimit: o.aiLimit, features: o.features })) });
  }
  if (p === '/api/projects/usage' && req.method === 'POST') {
    const text = await req.text(); if (text.length > 100000) return fail(413, 'Payload too large');
    const b = parse(text, null); if (!b) return fail(400, 'Invalid JSON body');
    const list = Array.isArray(b.institutions) ? b.institutions : []; if (list.length > 25) return fail(400, 'Send at most 25 institutions per request');
    const has = (v) => v !== undefined && v !== null, keep = (k, col) => (has(b[k]) ? fdInt(b[k], k) : pr[col]);
    await fdRun(env, 'UPDATE founder_projects SET active_users=?, tasks_today=?, tasks_7d=?, last_sync=? WHERE id=?', keep('active_users', 'active_users'), keep('tasks_today', 'tasks_today'), keep('tasks_7d', 'tasks_7d'), Date.now(), id);
    // one read plus one batch: stays inside the D1 per-request query limit of the Workers Free plan
    const known = new Map((await fdAll(env, 'SELECT * FROM founder_orgs WHERE project=?', id)).map((o) => [o.external_id, o])), db = fdDb(env), writes = [], seen = new Set();
    const tomb = new Set((await fdAll(env, 'SELECT external_id FROM founder_org_tomb WHERE project=?', id)).map((t) => t.external_id));
    let updated = 0, created = 0;
    for (const x of list) {
      const ext = fdStr(x && x.external_id, 80); if (!ext || seen.has(ext)) continue; seen.add(ext);
      const o = known.get(ext); if (!o && tomb.has(ext)) continue; const students = has(x.students) ? fdInt(x.students, 'students') : o ? o.students : 0;
      const used = has(x.ai_used) ? fdInt(x.ai_used, 'ai_used') : o ? o.ai_used : 0, month = has(x.ai_used) ? fdMonth() : o ? o.ai_month : '';
      if (o) { const diff = fdUsageDiff(o, students, used, month); if (diff) writes.push(fdActStmt(env, o.id, id, 'sync', diff)); writes.push(db.prepare('UPDATE founder_orgs SET students=?, ai_used=?, ai_month=?, synced_at=?, updated=? WHERE id=?').bind(students, used, month, Date.now(), Date.now(), o.id)); updated++; }
      else if (fdStr(x.name)) { writes.push(db.prepare('INSERT INTO founder_orgs(id,project,external_id,name,students,ai_used,ai_month,created,updated) VALUES(?,?,?,?,?,?,?,?,?)').bind(rid(), id, ext, fdStr(x.name, 140), students, used, month, Date.now(), Date.now())); created++; }
    }
    if (writes.length) await db.batch(writes);
    return json({ received: true, updated, created });
  }
  return (await fdBridge(req, env, ctx, url, pr, p)) || fail(404, 'Not found');
}

// ---------- Founder gate watch ----------
// The screen stays exactly as before ("Not available right now."). When the vault cannot open because of a SERVER-side
// problem (not a wrong password), the founder gets a detailed Bengali report on Telegram. Never includes any secret value:
// only the NAMES of missing settings. Same reason + same IP is reported once per 10 minutes.
const FD_ALERT_SEEN = new Map();
function fdGateAlert(env, ctx, req, url, status, errMsg) {
  try {
    if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;
    status = Number(status) || 500;
    if (status < 400 || status === 401 || status === 410 || status === 429) return; // wrong password / expired step / rate limit are normal
    const g = geoOf(req), d = deviceOf(req.headers.get('user-agent')), now = Date.now(), key = status + '|' + (g.ip || '-');
    for (const [k, t] of FD_ALERT_SEEN) if (now - t > 600000) FD_ALERT_SEEN.delete(k);
    if (FD_ALERT_SEEN.has(key)) return;
    FD_ALERT_SEEN.set(key, now);
    const HINT = {
      FOUNDER_PASSWORD: 'FOUNDER_PASSWORD (কমপক্ষে ১০ অক্ষর)', FOUNDER_PIN: 'FOUNDER_PIN (ঠিক ৬ ডিজিট)',
      FOUNDER_PASSPHRASE: 'FOUNDER_PASSPHRASE (কমপক্ষে ১০ অক্ষর)', FOUNDER_SECRET_KEY: 'FOUNDER_SECRET_KEY (কমপক্ষে ৩২ অক্ষর)',
      'D1 binding': 'D1 ডাটাবেস বাইন্ডিং (QVMPXT_DB / DB / CLASSPHERA_DB)',
    };
    let why, detail, fix;
    if (status === 503) {
      const miss = fdMissing(env);
      why = 'Cloudflare-এ ফাউন্ডার সেটিং অসম্পূর্ণ (503)';
      detail = miss.length ? 'নেই বা শর্ত মেলেনি: ' + miss.map((n) => HINT[n] || n).join(', ') : 'ডাটাবেস বাইন্ডিং পাওয়া যায়নি';
      fix = 'Cloudflare Pages > Settings > Variables and Secrets (Production) এ উপরের মানগুলো বসান, তারপর Redeploy করুন।';
    } else if (status === 403) {
      why = 'ভিন্ন ডোমেইন থেকে অনুরোধ আটকানো হয়েছে (403)';
      detail = `অনুরোধের Origin: ${clip(req.headers.get('origin'), 120)} | প্রত্যাশিত: ${rpOf(env, url).origin}`;
      fix = 'মূল ডোমেইন থেকে খুলুন, অথবা PUBLIC_URL / WEBAUTHN_RP_ID সেটিং ঠিক করুন।';
    } else if (status >= 500) {
      why = `সার্ভার বা ডাটাবেসে ত্রুটি (${status})`;
      detail = clip(errMsg, 200);
      fix = 'Cloudflare > Workers & Pages > Logs এবং D1 ড্যাশবোর্ড (লিমিট/বাইন্ডিং) দেখুন।';
    } else {
      why = `অপ্রত্যাশিত উত্তর (${status})`; detail = clip(errMsg, 200); fix = 'Cloudflare লগ দেখুন।';
    }
    const bd = new Date(now + 6 * 3600000).toISOString().replace('T', ' ').slice(0, 19), where = [g.city, g.region].filter(Boolean).join(', ');
    const text = card(brandOf(env), `🚨 ${brandOf(env)} · ফাউন্ডার ভল্টে ঢোকা যায়নি`, [
      ['👤', 'নাম', `${FOUNDER} (ফাউন্ডার লগইন চেষ্টা)`],
      ['❓', 'কারণ', why],
      ['🧩', 'বিস্তারিত', detail],
      ['🛠️', 'সমাধান', fix],
      ['🔗', 'রুট', url.pathname],
      ['🌍', 'দেশ', g.country ? `${flagOf(g.cc)} ${g.country}` : '-'],
      ['🏙️', 'ঠিকানা (শহর)', where || '-'],
      ['🌐', 'আইপি', g.ip || '-'],
      ['📡', 'নেটওয়ার্ক', g.net || '-'],
      ['💻', 'ডিভাইস', [d.type, d.os, d.model].filter(Boolean).join(' · ')],
      ['🧭', 'ব্রাউজার', d.browser],
      ['⏰', 'সময় (বাংলাদেশ)', bd],
    ]);
    background(ctx, tg(env, text));
  } catch { /* an alert must never break the sign-in route */ }
}

// ---------- founder API (contract defined by the Founder Mode module in index.html) ----------
async function founderApi(req, env, ctx, url) {
  const p = url.pathname, m = req.method;
  if (p.startsWith('/api/projects/')) {
    if (!fdDb(env)) return fail(503, 'Database is not bound');
    await fdInit(env); return fdProjectApi(req, env, ctx, url);
  }
  const origin = req.headers.get('origin');
  if (m !== 'GET' && origin && origin !== url.origin && origin !== rpOf(env, url).origin) return fail(403, 'Cross-site request blocked');
  const path = p.slice('/api/founder'.length);
  if (!fdReady(env)) return fail(503, 'Founder Mode is not configured. Check these in Cloudflare: ' + (path === '/auth/start' ? fdMissing(env).map((n) => ({ FOUNDER_PASSWORD: 'FOUNDER_PASSWORD (10+)', FOUNDER_PIN: 'FOUNDER_PIN (6 digits)', FOUNDER_PASSPHRASE: 'FOUNDER_PASSPHRASE (10+)', FOUNDER_SECRET_KEY: 'FOUNDER_SECRET_KEY (32+)' }[n] || n)).join(', ') : 'Founder secrets'));
  await fdInit(env);
  let b = {};
  if (m === 'POST' || m === 'PATCH') { const t = await req.text(); if (t.length > 40000) return fail(413, 'Payload too large'); b = t ? parse(t, null) : {}; if (!b || typeof b !== 'object') return fail(400, 'Invalid JSON body'); }

  // ----- sign-in: the only routes that work without a session -----
  const check = async (given, real) => safeEq(await hmac(env.FOUNDER_SECRET_KEY, 'c:' + String(given ?? '')), await hmac(env.FOUNDER_SECRET_KEY, 'c:' + String(real)));
  const denied = async (what) => {
    await fdAudit(env, req, 'auth.failed', what);
    background(ctx, tg(env, `⚠️ QVMPXT Founder Vault: failed sign-in\n🌐 IP: ${req.headers.get('cf-connecting-ip') || 'unknown'}`));
  };
  // first screen: the password alone. Success only returns a short-lived ticket; the other layers are still required
  if (path === '/auth/gate' && m === 'POST') {
    const pass = await fdGuard(env, req);
    if (!await check(b.password, env.FOUNDER_PASSWORD)) { await denied('password'); return fail(401, 'Incorrect password'); }
    await pass();
    return json({ gate: await fdSeal(env, { t: 'gate', ua: await fdUa(req), exp: Date.now() + FD_STAGE }) });
  }
  if (path === '/auth/start' && m === 'POST') {
    const gate = await fdOpen(env, b.gate, 'gate');
    if (!gate || gate.ua !== await fdUa(req)) return fail(410, 'Step expired. Enter your password again.');
    const pass = await fdGuard(env, req);
    const ok = [await check(b.pin, env.FOUNDER_PIN), await check(b.passphrase, env.FOUNDER_PASSPHRASE)];
    if (!ok.every(Boolean)) { await denied('secrets'); return fail(401, 'Verification failed'); }
    await pass();
    const keys = await fdAll(env, 'SELECT id FROM founder_passkeys');
    let next = 'setup', cid, options;
    if (!keys.length) ({ cid, options } = await fdCreateOptions(env, url, 'enroll'));
    else {
      const c = await fdChallenge(env, 'login'); next = 'passkey'; cid = c.id;
      options = { challenge: c.challenge, rpId: rpOf(env, url).id, timeout: 60000, userVerification: 'required', allowCredentials: keys.map((k) => ({ type: 'public-key', id: k.id })) };
    }
    return json({ ticket: await fdSeal(env, { t: 'stage', cid, ua: await fdUa(req), exp: Date.now() + FD_STAGE }), next, options, allowSkip: false });
  }
  if (path.startsWith('/auth/') && path !== '/auth/logout' && m === 'POST') {
    if (path === '/auth/skip') return fail(403, 'Skipping the passkey step is disabled');
    const st = await fdOpen(env, b.ticket, 'stage');
    if (!st || st.ua !== await fdUa(req)) return fail(410, 'Step expired. Enter your secrets again.');
    if (path === '/auth/passkey/register') {
      const att = await fdAttest(env, url, { ...b, cid: st.cid }, 'enroll');
      if (b.id && b.id !== att.id) return fail(400, 'Passkey id mismatch');
      // single statement, so only one first-time enrolment can ever win
      const ins = await fdRun(env, 'INSERT INTO founder_passkeys(id,jwk,counter,name,created) SELECT ?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM founder_passkeys)', att.id, JSON.stringify(att.jwk), att.counter, fdStr(b.name, 40) || 'Founder device', Date.now());
      if (!fdChanged(ins)) return fail(409, 'A passkey is already registered. Sign in with it.');
      const recoveryCodes = await fdNewCodes(env);
      await fdAudit(env, req, 'passkey.enroll', 'first device');
      return json({ ...await fdSession(env, ctx, req, 'passkey-enroll'), recoveryCodes });
    }
    if (path === '/auth/passkey') {
      const pass = await fdGuard(env, req), challenge = await fdTake(env, st.cid, 'login'), rp = rpOf(env, url);
      const pk = await fdOne(env, 'SELECT * FROM founder_passkeys WHERE id=?', fdStr(b.id, 1400));
      let r = null;
      if (pk) { try { r = await verifyAssertion(parse(pk.jwk, {}), rp.id, ub(b.authenticatorData), waClient(b.clientDataJSON, 'webauthn.get', challenge, rp), ub(b.signature)); } catch { r = null; } }
      if (!r || ((pk.counter > 0 || r.counter > 0) && r.counter <= pk.counter)) { await fdAudit(env, req, 'auth.failed', 'passkey'); return fail(403, 'Passkey verification failed'); }
      await pass();
      await fdRun(env, 'UPDATE founder_passkeys SET counter=?, used=? WHERE id=?', r.counter, Date.now(), pk.id);
      return json(await fdSession(env, ctx, req, 'passkey'));
    }
    if (path === '/auth/recovery') {
      const pass = await fdGuard(env, req), code = String(b.code || '').toUpperCase().replace(/[\s-]/g, '');
      if (!fdChanged(await fdRun(env, 'DELETE FROM founder_recovery WHERE hash=?', await sha('rc:' + code)))) { await fdAudit(env, req, 'auth.failed', 'recovery'); return fail(403, 'Recovery code not accepted'); }
      await pass();
      return json(await fdSession(env, ctx, req, 'recovery-code'));
    }
    return fail(404, 'Not found');
  }

  // ----- everything below needs a verified session -----
  const s = await fdNeed(env, req);
  const key = m + ' ' + path;
  let mm;
  { const vp = await vipRoutes(env, req, ctx, url, key, b); if (vp) return vp; }
  if (key === 'GET /session') return json({ ok: true, exp: s.exp });
  if (key === 'POST /auth/logout') {
    if (b.all) await fdRun(env, 'DELETE FROM founder_sessions'); else await fdRun(env, 'DELETE FROM founder_sessions WHERE sid=?', s.sid);
    await fdAudit(env, req, b.all ? 'auth.logout_all' : 'auth.logout'); return json({ ok: true });
  }
  { const cmd = await fdCommand(env, req, ctx, url, key, m, path, b); if (cmd) return cmd; }
  if (key === 'GET /payq') return json(await fdPayqList(env));
  if (key === 'POST /payq/decide') { const r = await fdPayqDecide(env, req, b); return r instanceof Response ? r : json(r); }
  if (key === 'GET /panic') return json(await fdPanicState(env));
  if (key === 'POST /panic') { const r = await fdPanicSet(env, req, b); return r instanceof Response ? r : json(r); }
  { const sh = await fdShield(env, req, key, b, url); if (sh) return sh; }
  if (key === 'GET /revenue') return json(await fdRevenue(env));
  if (key === 'GET /renewals') return json(await fdRenewals(env));
  if (key === 'GET /overview') return json(await fdOverview(env));
  if (key === 'GET /ledger') return json(await fdLedger(env));
  if (key === 'GET /ai') return json(await fdAi(env));
  if (key === 'GET /audit') return json({ logs: await fdLogs(env, intParam(url.searchParams.get('limit'), 60, 1, 500)) });
  if (key === 'GET /projects') return json({ projects: await fdProjects(env) });

  if (key === 'POST /projects') {
    const name = fdStr(b.name, 60); if (name.length < 2) return fail(400, 'Enter a project name');
    const id = (name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 30) || 'project') + '-' + rid(3);
    const dbRef = fdStr(b.db, 60);
    await fdRun(env, 'INSERT INTO founder_projects(id,name,url,category,api_ref,db_ref,notes,created) VALUES(?,?,?,?,?,?,?,?)', id, name, fdUrl(b.url), fdStr(b.category, 60), fdUrl(b.api), dbRef, fdStr(b.notes, 500), Date.now());
    await fdAudit(env, req, 'project.create', name, '', id);
    return json({ project: (await fdProjects(env)).find((x) => x.id === id) });
  }
  if (m === 'PATCH' && (mm = path.match(/^\/projects\/([a-z0-9-]{1,60})$/))) {
    const pr = await fdOne(env, 'SELECT * FROM founder_projects WHERE id=?', mm[1]); if (!pr) return fail(404, 'Project not found');
    if (typeof b.maintenance === 'boolean') { await fdRun(env, 'UPDATE founder_projects SET maintenance=? WHERE id=?', b.maintenance ? 1 : 0, pr.id); await fdAudit(env, req, 'project.maintenance', pr.name, b.maintenance ? 'ON' : 'OFF', pr.id); }
    if (typeof b.aiEnabled === 'boolean') { await fdRun(env, 'UPDATE founder_projects SET ai_enabled=? WHERE id=?', b.aiEnabled ? 1 : 0, pr.id); await fdAudit(env, req, 'project.ai', pr.name, b.aiEnabled ? 'resumed' : 'paused', pr.id); }
    return json({ project: (await fdProjects(env)).find((x) => x.id === pr.id) });
  }
  if (key === 'POST /ai/quota') {
    const pr = await fdOne(env, 'SELECT * FROM founder_projects WHERE id=?', fdStr(b.projectId, 60)); if (!pr) return fail(404, 'Project not found');
    const limit = fdInt(b.limit, 'Quota');
    await fdRun(env, 'UPDATE founder_projects SET ai_limit=? WHERE id=?', limit, pr.id); await fdAudit(env, req, 'ai.quota', pr.name, `${pr.ai_limit} → ${limit}`, pr.id); return json({ ok: true });
  }

  if (key === 'GET /classphera/institutions') {
    const all = await fdOrgs(env, "WHERE o.project='classphera'");
    return json({ institutions: fdKept(all), removed: all.filter((o) => o.status === 'kicked'), plans: ['Starter', 'Institution', 'Campus', 'Sovereign', 'Institution Pro'] });
  }
  if (key === 'POST /classphera/institutions') {
    const f = fdOrgFields(b), cols = Object.keys(f), id = rid(), now = Date.now(), paid = fdNum(b.paid, 'Amount paid');
    if (paid > f.total) return fail(400, 'Amount paid cannot be larger than the total price');
    if (f.external_id && await fdOne(env, "SELECT 1 x FROM founder_orgs WHERE project='classphera' AND external_id=?", f.external_id)) return fail(409, 'That external ID is already used');
    await fdRun(env, `INSERT INTO founder_orgs(${cols.join(',')},id,project,created,updated) VALUES(${cols.map(() => '?').join(',')},?,'classphera',?,?)`, ...Object.values(f), id, now, now);
    if (f.external_id) await fdRun(env, "DELETE FROM founder_org_tomb WHERE project='classphera' AND external_id=?", f.external_id);
    if (f.plan) await fdRun(env, 'UPDATE founder_orgs SET ctl=1 WHERE id=?', id);
    if (paid > 0) await fdRun(env, 'INSERT INTO founder_payments(id,org,project,amount,currency,method,ref,at) VALUES(?,?,?,?,?,?,?,?)', rid(), id, 'classphera', paid, f.currency, f.method, 'Initial payment', now);
    await fdAudit(env, req, 'institution.create', f.name, `plan ${f.plan || '-'}, total ${f.total} ${f.currency}, paid ${paid}`, 'classphera');
    return json({ institution: await fdOrgView(env, id) });
  }
  if (m === 'POST' && (mm = path.match(/^\/classphera\/institutions\/([\w-]{1,60})\/action$/))) {
    const o = await fdOrgRow(env, mm[1]), now = Date.now();
    if (b.action === 'delete') {
      const pay = await fdOne(env, 'SELECT COALESCE(SUM(amount),0) s, COUNT(*) n FROM founder_payments WHERE org=?', o.id), db = fdDb(env), st = [db.prepare('DELETE FROM founder_push WHERE org=?').bind(o.id), db.prepare('DELETE FROM founder_dlv WHERE org=?').bind(o.id), db.prepare('DELETE FROM founder_reads WHERE org=?').bind(o.id), db.prepare('DELETE FROM founder_activity WHERE org=?').bind(o.id), db.prepare('DELETE FROM founder_payments WHERE org=?').bind(o.id), db.prepare('DELETE FROM founder_orgs WHERE id=?').bind(o.id)];
      // remember the ClasSphera external ID so the automatic usage sync does not silently bring it back; adding the institution again from the Control Room clears this
      // Delete is permanent: the project server erases that account's data. A kicked institution is cut at its kick time, so a later account with the same name is never touched
      const cut = o.status === 'kicked' && o.kicked_at > 0 ? o.kicked_at : now;
      if (o.external_id) st.push(db.prepare('INSERT OR REPLACE INTO founder_org_tomb(project,external_id,name,at) VALUES(?,?,?,?)').bind(o.project, o.external_id, o.name, cut));
      // the erase order has its own list that adding or editing a record never removes; only a record the project server has really reported gets one
      if (o.external_id && o.synced_at > 0) st.push(db.prepare('INSERT OR IGNORE INTO founder_org_erase(project,external_id,at) VALUES(?,?,?)').bind(o.project, o.external_id, cut));
      if (o.external_id && !o.external_id.includes('#')) st.push(db.prepare('DELETE FROM founder_msgs WHERE project=? AND target=?').bind(o.project, o.external_id));
      await db.batch(st);
      await fdAudit(env, req, 'institution.delete', o.name, `id ${o.id}; plan ${o.plan || '-'}; ${pay.n} payment record(s) deleted, total ${pay.s} ${o.currency}`, o.project);
      return json({ ok: true, deleted: o.id });
    }
    if (b.action === 'status' && (o.status === 'kicked' || o.status === 'banned')) return fail(409, o.status === 'kicked' ? 'This institution is removed. Use Restore first.' : 'This institution is banned. Use Restore access first.');
    if (b.action === 'status') { const v = b.value === 'suspended' ? 'suspended' : b.value === 'active' ? 'active' : null; if (!v) return fail(400, 'Unknown status'); await fdRun(env, 'UPDATE founder_orgs SET status=?,updated=? WHERE id=?', v, now, o.id); await fdAudit(env, req, 'institution.status', o.name, `${o.status} → ${v}`, o.project); }
    else if (b.action === 'paid') await fdPay(env, req, o, b);
    else if (b.action === 'quota') {
      const ai = b.ai == null ? o.ai_limit : fdInt(b.ai, 'AI quota'), st = b.students == null ? o.student_limit : fdInt(b.students, 'Student limit');
      await fdRun(env, 'UPDATE founder_orgs SET ai_limit=?,student_limit=?,updated=? WHERE id=?', ai, st, now, o.id); await fdAudit(env, req, 'institution.quota', o.name, `AI ${o.ai_limit} → ${ai}; students ${o.student_limit} → ${st}`, o.project);
    } else if (b.action === 'feature') {
      const k = fdStr(b.feature, 40), f = parse(o.features, {}); if (!/^[a-z0-9_]{1,40}$/.test(k) || k === '__proto__') return fail(400, 'Unknown feature');
      f[k] = !!b.enabled; if (Object.keys(f).length > 30) return fail(409, 'Feature limit reached (30)');
      await fdRun(env, 'UPDATE founder_orgs SET features=?,updated=? WHERE id=?', JSON.stringify(f), now, o.id); await fdAudit(env, req, 'institution.feature', o.name, `${k}: ${f[k] ? 'on' : 'off'}`, o.project);
    } else if (b.action === 'edit') {
      const f = fdOrgFields(b), cols = Object.keys(f), paid = (await fdOne(env, 'SELECT COALESCE(SUM(amount),0) s, COUNT(*) n FROM founder_payments WHERE org=?', o.id));
      if (paid.n && f.currency !== o.currency) return fail(409, 'Currency cannot change after a payment is recorded');
      if (f.total + 0.001 < paid.s) return fail(409, 'Total price cannot be lower than the amount already paid');
      if (f.external_id && await fdOne(env, 'SELECT 1 x FROM founder_orgs WHERE project=? AND external_id=? AND id!=?', o.project, f.external_id, o.id)) return fail(409, 'That external ID is already used');
      await fdRun(env, `UPDATE founder_orgs SET ${cols.map((c) => c + '=?').join(',')},updated=? WHERE id=?`, ...Object.values(f), now, o.id);
      if (f.external_id) await fdRun(env, 'DELETE FROM founder_org_tomb WHERE project=? AND external_id=?', o.project, f.external_id);
      if (f.plan !== o.plan) await fdRun(env, 'UPDATE founder_orgs SET vip_prev=NULL,ctl=? WHERE id=?', f.plan ? 1 : 0, o.id);
      await fdAudit(env, req, 'institution.edit', f.name, cols.filter((c) => String(o[c] ?? '') !== String(f[c])).map((c) => `${c}: ${o[c]} → ${f[c]}`).join('; '), o.project);
    } else return fail(400, 'Unknown action');
    return json({ institution: await fdOrgView(env, o.id) });
  }
  if (m === 'POST' && (mm = path.match(/^\/ledger\/([\w-]{1,60})\/paid$/))) {
    const o = await fdOrgRow(env, mm[1]), cur = await fdOrgView(env, o.id);
    await fdPay(env, req, o, { amount: b.amount ?? cur.due, method: b.method, ref: b.ref });
    return json({ entry: fdEntry(await fdOrgView(env, o.id), Object.fromEntries((await fdProjects(env)).map((x) => [x.id, x.name]))) });
  }

  // ----- security -----
  if (key === 'GET /security') {
    const syncKeys = Object.fromEntries((await fdProjects(env)).filter((x) => x.kind === 'classphera' || x.id === 'taskifyra').map((x) => { const n = 'FOUNDER_SYNC_KEY_' + x.id.toUpperCase(); return [n + ' (optional)', String(env[n] || '').length >= 32]; }));
    return json({ passkeys: await fdAll(env, 'SELECT id,name,created createdAt,used lastUsed FROM founder_passkeys ORDER BY created'), recoveryLeft: (await fdOne(env, 'SELECT COUNT(*) n FROM founder_recovery')).n, session: { exp: s.exp },
      layers: { password: true, pin: true, passphrase: true, secret: true },
      bindings: { FOUNDER_PASSWORD: true, FOUNDER_PIN: true, FOUNDER_PASSPHRASE: true, FOUNDER_SECRET_KEY: true, 'D1 database': true, QV_KV: !!env.QV_KV, ANTHROPIC_API_KEY: !!env.ANTHROPIC_API_KEY, ...syncKeys } });
  }
  if (key === 'POST /security/passkey/options') {
    const { cid, options } = await fdCreateOptions(env, url, 'add');
    return json({ ticket: await fdSeal(env, { t: 'add', cid, exp: Date.now() + FD_STAGE }), options });
  }
  if (key === 'POST /security/passkey') {
    const t = await fdOpen(env, b.ticket, 'add'); if (!t) return fail(410, 'Passkey request expired. Start again.');
    if ((await fdOne(env, 'SELECT COUNT(*) n FROM founder_passkeys')).n >= 8) return fail(409, 'Passkey limit reached (8)');
    const att = await fdAttest(env, url, { ...b, cid: t.cid }, 'add'), name = fdStr(b.name, 40) || 'Device';
    if (await fdOne(env, 'SELECT 1 x FROM founder_passkeys WHERE id=?', att.id)) return fail(409, 'This passkey is already registered');
    await fdRun(env, 'INSERT INTO founder_passkeys(id,jwk,counter,name,created) VALUES(?,?,?,?,?)', att.id, JSON.stringify(att.jwk), att.counter, name, Date.now());
    await fdAudit(env, req, 'passkey.add', name); return json({ ok: true });
  }
  if (m === 'DELETE' && (mm = path.match(/^\/security\/passkey\/([\w%-]{1,1500})$/))) {
    const id = decodeURIComponent(mm[1]), old = await fdOne(env, 'SELECT name FROM founder_passkeys WHERE id=?', id); if (!old) return fail(404, 'Passkey not found');
    if (!fdChanged(await fdRun(env, 'DELETE FROM founder_passkeys WHERE id=? AND (SELECT COUNT(*) FROM founder_passkeys)>1', id))) return fail(409, 'The last passkey cannot be removed. Register another device first.');
    await fdAudit(env, req, 'passkey.remove', old.name); return json({ ok: true });
  }
  if (key === 'POST /security/recovery') { const recoveryCodes = await fdNewCodes(env); await fdAudit(env, req, 'recovery.regenerate'); return json({ recoveryCodes }); }
  return fail(404, 'Not found');
}

// =====================================================================================================================
// LIVE COMMAND EMPIRE (additive). Telemetry, deep institution control, threat radar, High-Command messages, bridge API.
// Project servers use the same FOUNDER_SYNC_KEY_<PROJECT> bearer key as before. Nothing public is touched.
//   POST /api/projects/telemetry  push live numbers + new sign-ups      GET  /api/projects/commands  pull orders (ban, VIP, locks, IP blocks, messages)
//   POST /api/projects/activity   push what institutions are doing {events:[{external_id,text,at}]} (max 25)
//   POST /api/projects/security   push attack events                    GET  /api/projects/state     (unchanged)
// =====================================================================================================================
const FD_SCHEMA2 = [
  `CREATE TABLE IF NOT EXISTS founder_kv(k TEXT PRIMARY KEY,v TEXT)`,
  `CREATE TABLE IF NOT EXISTS founder_push(id TEXT PRIMARY KEY,project TEXT,org TEXT,source TEXT DEFAULT 'inbox',endpoint TEXT,p256dh TEXT,auth TEXT,created INTEGER,ok_at INTEGER DEFAULT 0,fails INTEGER DEFAULT 0)`,
  `CREATE INDEX IF NOT EXISTS ix_fd_push ON founder_push(project,org)`,
  `CREATE TABLE IF NOT EXISTS founder_dlv(id TEXT PRIMARY KEY,msg TEXT,sub TEXT,org TEXT,status TEXT,tries INTEGER DEFAULT 0,next_at INTEGER DEFAULT 0,at INTEGER,sent_at INTEGER DEFAULT 0,ack_at INTEGER DEFAULT 0,code INTEGER DEFAULT 0)`,
  `CREATE INDEX IF NOT EXISTS ix_fd_dlv ON founder_dlv(status,next_at)`,
  `CREATE INDEX IF NOT EXISTS ix_fd_dlvm ON founder_dlv(msg)`,
  `CREATE TABLE IF NOT EXISTS founder_reads(msg TEXT,org TEXT,at INTEGER,PRIMARY KEY(msg,org))`,
  `CREATE TABLE IF NOT EXISTS founder_pulse(project TEXT PRIMARY KEY,snap TEXT DEFAULT '{}',at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS founder_pulse_hist(id INTEGER PRIMARY KEY AUTOINCREMENT,project TEXT,at INTEGER,users INTEGER,orgs INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_fd_ph ON founder_pulse_hist(project,at)`,
  `CREATE TABLE IF NOT EXISTS founder_events(id TEXT PRIMARY KEY,project TEXT,ip TEXT,country TEXT DEFAULT '',kind TEXT,detail TEXT DEFAULT '',severity TEXT DEFAULT 'high',at INTEGER,handled INTEGER DEFAULT 0)`,
  `CREATE INDEX IF NOT EXISTS ix_fd_ev ON founder_events(at)`,
  `CREATE TABLE IF NOT EXISTS founder_blocks(ip TEXT,project TEXT,reason TEXT DEFAULT '',at INTEGER,PRIMARY KEY(ip,project))`,
  `CREATE TABLE IF NOT EXISTS founder_msgs(id TEXT PRIMARY KEY,project TEXT,target TEXT,kind TEXT,title TEXT,body TEXT,at INTEGER,emailed INTEGER DEFAULT 0)`,
  `CREATE INDEX IF NOT EXISTS ix_fd_msg ON founder_msgs(project,at)`,
  `CREATE TABLE IF NOT EXISTS founder_msg_gone(id TEXT PRIMARY KEY,project TEXT,at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS founder_activity(id TEXT PRIMARY KEY,org TEXT,project TEXT,src TEXT,text TEXT,at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS ix_fd_act ON founder_activity(org,at)`,
];
const FD_ALTERS2 = [['founder_msgs', 'sender', "TEXT DEFAULT ''"], ['founder_msgs', 'channel', "TEXT DEFAULT ''"], ['founder_msgs', 'report', "TEXT DEFAULT ''"], ['founder_orgs', 'vip_until', "TEXT DEFAULT ''"], ['founder_orgs', 'locked', "TEXT DEFAULT '[]'"], ['founder_orgs', 'lock_reason', "TEXT DEFAULT ''"], ['founder_orgs', 'email', "TEXT DEFAULT ''"], ['founder_projects', 'lockdown', 'INTEGER DEFAULT 0'], ['founder_orgs', 'vip_prev', 'TEXT'], ['founder_orgs', 'vip_since', "TEXT DEFAULT ''"], ['founder_orgs', 'synced_at', 'INTEGER DEFAULT 0'], ['founder_projects', 'cmd_at', 'INTEGER DEFAULT 0'], ['founder_orgs', 'kicked_at', 'INTEGER DEFAULT 0'], ['founder_orgs', 'ctl', 'INTEGER DEFAULT 0'], ['founder_orgs', 'vip_prev_ctl', 'INTEGER DEFAULT 0'], ['founder_orgs', 'paid_plan', "TEXT DEFAULT ''"], ['founder_orgs', 'plan_until', "TEXT DEFAULT ''"], ['founder_orgs', 'cycle', "TEXT DEFAULT ''"], ['founder_orgs', 'plan_usd', 'REAL DEFAULT 0'], ['founder_orgs', 'last_plan', "TEXT DEFAULT ''"], ['founder_orgs', 'itype', "TEXT DEFAULT ''"], ['founder_orgs', 'country', "TEXT DEFAULT ''"], ['founder_orgs', 'city', "TEXT DEFAULT ''"], ['founder_orgs', 'area', "TEXT DEFAULT ''"], ['founder_orgs', 'has_ws', 'INTEGER DEFAULT 1'], ['founder_projects', 'signups_off', 'INTEGER DEFAULT 0'], ['founder_projects', 'panic_until', 'INTEGER DEFAULT 0'], ['founder_projects', 'panic_reason', "TEXT DEFAULT ''"], ['founder_projects', 'panic_at', 'INTEGER DEFAULT 0']];
// kicked institutions stay in the table (payment history, orders to the project server) but leave every active list and count
const fdKept = (list) => list.filter((o) => o.status !== 'kicked');
// an expired VIP grant puts the earlier plan back
const fdVipSweep = (env) => fdRun(env, "UPDATE founder_orgs SET plan=vip_prev,ctl=vip_prev_ctl,vip_prev=NULL,vip_until='',vip_since='' WHERE vip_prev IS NOT NULL AND vip_until!='' AND vip_until!='lifetime' AND vip_until<?", new Date().toISOString().slice(0, 10));
const fdActStmt = (env, org, project, src, text, at = Date.now()) => fdDb(env).prepare('INSERT INTO founder_activity(id,org,project,src,text,at) VALUES(?,?,?,?,?,?)').bind(rid(), org, project, src, fdStr(text, 240), at);
const fdAct = (env, o, text) => fdActStmt(env, o.id, o.project, 'founder', text).run();
// what the project server reports changed since the last sync
function fdUsageDiff(o, students, used, month) {
  const out = [], before = o.ai_month === month ? o.ai_used : 0;
  if (students !== o.students) out.push(`Students ${o.students} → ${students}`);
  if (month === fdMonth() && used !== before) out.push(`AI used this month ${before} → ${used}`);
  return out.join(' · ');
}
const fdIpOk = (v) => /^[0-9a-fA-F:.]{3,45}$/.test(String(v || ''));
const fdVip = (o) => o.vip_until === 'lifetime' || (!!o.vip_until && o.vip_until >= new Date().toISOString().slice(0, 10));

// ---- project server side: push telemetry / security, pull orders ----
async function fdBridge(req, env, ctx, url, pr, p) {
  const db = fdDb(env), now = Date.now(), has = (v) => v !== undefined && v !== null;
  if (p === '/api/projects/telemetry' && req.method === 'POST') {
    const text = await req.text(); if (text.length > 200000) return fail(413, 'Payload too large');
    const b = parse(text, null); if (!b) return fail(400, 'Invalid JSON body');
    const list = Array.isArray(b.institutions) ? b.institutions.slice(0, 200) : [], snap = {
      activeUsers: fdInt(b.active_users, 'active_users'), students: fdInt(b.students_total, 'students_total'),
      plans: Object.fromEntries(Object.entries(b.plans || {}).slice(0, 20).map(([k, v]) => [fdStr(k, 40), fdInt(v, 'plans')])),
      revenue: (Array.isArray(b.revenue_by_method) ? b.revenue_by_method : []).slice(0, 20).map((r) => ({ method: fdStr(r.method, 30), currency: fdStr(r.currency, 5) || 'BDT', amount: fdNum(r.amount, 'amount') })),
      monthly: (Array.isArray(b.revenue_monthly) ? b.revenue_monthly : []).slice(0, 24).filter((r) => r && /^\d{4}-\d{2}$/.test(String(r.m))).map((r) => ({ m: String(r.m), currency: fdStr(r.currency, 5) || 'USD', amount: fdNum(r.amount, 'amount') })),
    };
    const known = new Map((await fdAll(env, 'SELECT * FROM founder_orgs WHERE project=?', pr.id)).map((o) => [o.external_id, o])), writes = [], seen = new Set(); let created = 0;
    const tomb = new Map((await fdAll(env, 'SELECT external_id,at FROM founder_org_tomb WHERE project=?', pr.id)).map((t) => [t.external_id, t.at])), fresh = [];
    for (const x of list) {
      const ext = fdStr(x && x.external_id, 80); if (!ext || seen.has(ext)) continue; seen.add(ext);
      let o = known.get(ext); const born = Date.parse((x && x.created) || '') || 0;
      // an account created after the removal is a new registration that reused the name: it gets its own record
      if (o && o.status === 'kicked' && o.kicked_at > 0 && born > o.kicked_at) { writes.push(db.prepare('UPDATE founder_orgs SET external_id=? WHERE id=?').bind(fdStr(ext, 60) + '#' + o.id, o.id)); o = undefined; }
      if (!o && tomb.has(ext)) { if (born <= tomb.get(ext)) continue; writes.push(db.prepare('DELETE FROM founder_org_tomb WHERE project=? AND external_id=?').bind(pr.id, ext)); }
      const st = has(x.students) ? fdInt(x.students, 'students') : o ? o.students : 0, used = has(x.ai_used) ? fdInt(x.ai_used, 'ai_used') : o ? o.ai_used : 0;
      // billing facts reported by the project: when the paid plan ends, the billing cycle, the last amount paid and the last paid plan (null keeps what is stored)
      const bPu = has(x.plan_until) ? fdDate(x.plan_until, 'plan_until') : null, bCy = has(x.cycle) ? (/^annual$/i.test(x.cycle) ? 'annual' : /^monthly$/i.test(x.cycle) ? 'monthly' : '') : null, bUsd = has(x.plan_usd) ? fdNum(x.plan_usd, 'plan_usd', 1e7) : null, bLp = has(x.last_plan) ? fdStr(x.last_plan, 60) : null;
      // who and where, as the project knows it (null keeps what is stored)
      const sCt = has(x.contact) ? fdStr(x.contact, 200) : null, sIt = has(x.itype) ? fdStr(x.itype, 40) : null, sCo = has(x.country) ? fdStr(x.country, 80) : null, sCi = has(x.city) ? fdStr(x.city, 80) : null, sAr = has(x.area) ? fdStr(x.area, 120) : null, sWs = has(x.has_workspace) ? (x.has_workspace ? 1 : 0) : null;
      if (o) { const month = has(x.ai_used) ? fdMonth() : o.ai_month, diff = fdUsageDiff(o, st, used, month); if (diff) writes.push(fdActStmt(env, o.id, pr.id, 'sync', diff, now)); writes.push(db.prepare("UPDATE founder_orgs SET students=?1,ai_used=?2,ai_month=?3,email=COALESCE(NULLIF(?4,''),email),synced_at=?5,updated=?6,plan=CASE WHEN ?7<>'' AND ctl=0 AND (vip_until='' OR (vip_until<>'lifetime' AND vip_until<?8)) AND (COALESCE(plan,'') IN ('','Free') OR plan=paid_plan) THEN ?7 ELSE plan END,paid_plan=CASE WHEN ?7<>'' THEN ?7 ELSE paid_plan END,plan_until=COALESCE(?10,plan_until),cycle=COALESCE(?11,cycle),plan_usd=COALESCE(?12,plan_usd),last_plan=COALESCE(?13,last_plan),contact=COALESCE(?14,contact),itype=COALESCE(?15,itype),country=COALESCE(?16,country),city=COALESCE(?17,city),area=COALESCE(?18,area),has_ws=COALESCE(?19,has_ws) WHERE id=?9").bind(st, used, month, fdStr(x.email, 160), now, now, fdStr(x.plan, 60), new Date(now).toISOString().slice(0, 10), o.id, bPu, bCy, bUsd, bLp, sCt, sIt, sCo, sCi, sAr, sWs));
        const paidNow = fdStr(x.plan, 60);
        if (o.ctl && paidNow && !/^free$/i.test(paidNow) && paidNow !== o.paid_plan) writes.push(fdActStmt(env, o.id, pr.id, 'sync', `Payment in project: ${paidNow}. Control room plan ${o.plan || 'none'} stays in force.`, now)); }
      else if (fdStr(x.name)) { created++; fresh.push(x); writes.push(db.prepare('INSERT INTO founder_orgs(id,project,external_id,name,plan,purchased,email,students,ai_used,ai_month,created,updated,synced_at,plan_until,cycle,plan_usd,last_plan,contact,itype,country,city,area,has_ws) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(rid(), pr.id, ext, fdStr(x.name, 140), fdStr(x.plan, 60), fdDate(x.since, 'since') || new Date().toISOString().slice(0, 10), fdStr(x.email, 160), st, used, fdMonth(), now, now, now, bPu || '', bCy || '', bUsd || 0, bLp || '', sCt || '', sIt || '', sCo || '', sCi || '', sAr || '', sWs == null ? 1 : sWs)); }
    }
    writes.push(db.prepare('UPDATE founder_projects SET active_users=?,last_sync=? WHERE id=?').bind(snap.activeUsers, now, pr.id));
    writes.push(db.prepare('INSERT INTO founder_pulse(project,snap,at) VALUES(?,?,?) ON CONFLICT(project) DO UPDATE SET snap=excluded.snap,at=excluded.at').bind(pr.id, JSON.stringify(snap), now));
    const last = await fdOne(env, 'SELECT at FROM founder_pulse_hist WHERE project=? ORDER BY id DESC LIMIT 1', pr.id);
    if (!last || now - last.at > 55000) writes.push(db.prepare('INSERT INTO founder_pulse_hist(project,at,users,orgs) VALUES(?,?,?,?)').bind(pr.id, now, snap.activeUsers, list.length || known.size));
    writes.push(db.prepare('DELETE FROM founder_pulse_hist WHERE at<?').bind(now - 3 * 86400000));
    writes.push(db.prepare('DELETE FROM founder_activity WHERE at<?').bind(now - 90 * 86400000));
    await db.batch(writes);
    if (Array.isArray(b.pending_payments)) await fdPayqSync(env, pr, b.pending_payments, now);
    if (created) background(ctx, tg(env, `🆕 ${pr.name}: ${created} new sign-up${created > 1 ? 's' : ''}\n${fresh.slice(0, 5).map((x) => '• ' + fdStr(x.name, 60) + (x.plan ? ' (' + fdStr(x.plan, 30) + ')' : '')).join('\n')}`));
    return json({ received: true, created });
  }
  if (p === '/api/projects/security' && req.method === 'POST') {
    const b = parse(await req.text(), null); if (!b || !Array.isArray(b.events)) return fail(400, 'Send {events:[...]}');
    const ev = b.events.slice(0, 25).filter((e) => e && fdIpOk(e.ip)); let hot = 0;
    if (ev.length) await db.batch(ev.map((e) => { const sev = ['low', 'medium', 'high', 'critical'].includes(e.severity) ? e.severity : 'high'; if (sev === 'high' || sev === 'critical') hot++; return db.prepare('INSERT INTO founder_events(id,project,ip,country,kind,detail,severity,at) VALUES(?,?,?,?,?,?,?,?)').bind(rid(), pr.id, e.ip, fdStr(e.country, 40), fdStr(e.kind, 40) || 'suspicious', fdStr(e.detail, 300), sev, Number(e.at) > 1e12 ? Number(e.at) : now); }));
    await db.prepare('DELETE FROM founder_events WHERE at<?').bind(now - 30 * 86400000).run();
    if (hot) background(ctx, tg(env, `🚨 THREAT on ${pr.name}\n${ev.slice(0, 3).map((e) => `${e.kind} · ${e.ip} · ${fdStr(e.country, 30) || '?'}\n${fdStr(e.detail, 100)}`).join('\n—\n')}`));
    return json({ received: ev.length });
  }
  if (p === '/api/projects/activity' && req.method === 'POST') {
    const text = await req.text(); if (text.length > 100000) return fail(413, 'Payload too large');
    const b = parse(text, null); if (!b || !Array.isArray(b.events)) return fail(400, 'Send {events:[{external_id,text,at}]}');
    const ids = new Map((await fdAll(env, 'SELECT id,external_id FROM founder_orgs WHERE project=?', pr.id)).map((o) => [o.external_id, o.id]));
    const writes = b.events.slice(0, 25).map((e) => { const ext = fdStr(e && e.external_id, 80), org = ext && ids.get(ext), msg = fdStr(e && e.text, 240), at = Number(e && e.at); return org && msg ? fdActStmt(env, org, pr.id, 'project', msg, at > 1e12 && at <= now + 60000 ? at : now) : null; }).filter(Boolean);
    if (writes.length) await db.batch(writes);
    return json({ received: writes.length });
  }
  if (p === '/api/projects/push-receipt' && req.method === 'POST') {
    const text = await req.text(); if (text.length > 8000) return fail(413, 'Payload too large');
    const b = parse(text, null); if (!b) return fail(400, 'Invalid JSON body');
    await fdAppReport(env, pr.id, b.items); return json({ ok: true });
  }
  if (p === '/api/projects/push-key' && req.method === 'GET') return json({ publicKey: (await fdVapid(env)).pub });
  if (p === '/api/projects/push-subscriptions' && req.method === 'POST') {
    const text = await req.text(); if (text.length > 6000) return fail(413, 'Payload too large');
    const b = parse(text, null); if (!b) return fail(400, 'Invalid JSON body');
    const ext = fdStr(b.external_id, 80), o = ext && await fdOne(env, "SELECT * FROM founder_orgs WHERE project=? AND external_id=? AND status!='kicked'", pr.id, ext);
    if (!o) return fail(404, 'Institution not found');
    if (b.remove) { await fdRun(env, 'DELETE FROM founder_push WHERE id=?', await sha(String((b.subscription && b.subscription.endpoint) || '') + '|' + o.id)); return json({ ok: true }); }
    await fdSubSave(env, o, fdSubClean(b.subscription), 'project');
    return json({ ok: true });
  }
  if (p === '/api/projects/commands' && req.method === 'GET') {
    background(ctx, fdPushTick(env));
    await fdVipSweep(env); await fdPanicSweep(env);
    const pf = (await fdOne(env, 'SELECT lockdown,maintenance,signups_off FROM founder_projects WHERE id=?', pr.id)) || pr;
    await fdRun(env, 'UPDATE founder_projects SET cmd_at=? WHERE id=?', now, pr.id);
    await fdRun(env, "UPDATE founder_orgs SET kicked_at=? WHERE project=? AND status='kicked' AND kicked_at=0", now, pr.id);   // kicked before this field existed
    // permanently deleted institutions are still reported, so the project server can remove them too
    const gone = await fdAll(env, 'SELECT external_id,name,at FROM founder_org_tomb WHERE project=?', pr.id);
    const orgs = await fdAll(env, 'SELECT external_id,name,status,kicked_at,plan,vip_until,locked,lock_reason,student_limit,ai_limit,features,ctl,vip_prev,vip_prev_ctl FROM founder_orgs WHERE project=? AND external_id!=\'\'', pr.id);
    const blocks = await fdAll(env, "SELECT ip FROM founder_blocks WHERE project IN (?, '*')", pr.id), msgs = await fdAll(env, "SELECT id,target,kind,title,body,at,sender FROM founder_msgs WHERE project=? AND at>? AND COALESCE(channel,'')!='email' ORDER BY at DESC LIMIT 60", pr.id, now - 30 * 86400000);
    return json({ project: { id: pr.id, name: pr.name, lockdown: !!pf.lockdown, maintenance: !!pf.maintenance, signupsOff: !!pf.signups_off, aiEnabled: pr.ai_enabled !== 0, aiLimit: pr.ai_limit || 0 }, blockedIps: blocks.map((x) => x.ip), payments: await fdPayqOrders(env, pr.id),
      removed: [...orgs.filter((o) => o.status === 'kicked').map((o) => o.external_id), ...gone.map((g) => g.external_id)],
      institutions: orgs.map((o) => ({ externalId: o.external_id, name: o.name, status: o.status, kickedAt: o.kicked_at || 0, plan: o.plan, vip: fdVip(o), vipUntil: o.vip_until, lockedFeatures: parse(o.locked, []), lockReason: o.lock_reason, studentLimit: o.student_limit, aiLimit: o.ai_limit, features: parse(o.features, {}), planByFounder: !!o.ctl, reserved: o.status === 'kicked', afterVip: o.vip_prev != null ? { plan: o.vip_prev, planByFounder: !!o.vip_prev_ctl } : null })).concat(gone.map((g) => ({ externalId: g.external_id, name: g.name, status: 'kicked', kickedAt: g.at, plan: '', vip: false, vipUntil: '', lockedFeatures: [], lockReason: '', studentLimit: 0, aiLimit: 0, features: {}, deleted: true }))),
      erase: (await fdAll(env, 'SELECT external_id,at FROM founder_org_erase WHERE project=?', pr.id)).map((g) => ({ externalId: String(g.external_id).split('#')[0], at: g.at })),
      deleted: (await fdAll(env, 'SELECT id FROM founder_msg_gone WHERE project=? AND at>? ORDER BY at DESC LIMIT 200', pr.id, now - 180 * 86400000)).map((x) => x.id),
      messages: msgs.map((x) => ({ id: x.id, target: x.target, type: x.kind, label: FD_MSG_KINDS[x.kind] || 'Official Notice', labelBn: FD_MSG_META[fdKind(x.kind)].bn, emoji: FD_MSG_META[fdKind(x.kind)].emoji, color: FD_MSG_META[fdKind(x.kind)].color, urgent: !!FD_MSG_META[fdKind(x.kind)].urgent, sender: x.sender || 'QVMPXT', title: x.title, body: x.body, at: x.at, seal: 'QVMPXT Core High-Command' })), push: { publicKey: (await fdVapid(env)).pub }, at: now });
  }
  return null;
}

// ---- founder side ----
async function fdLive(env) {
  const projects = await fdProjects(env), orgs = fdKept(await fdOrgs(env)), now = Date.now(), out = [];
  const snaps = Object.fromEntries((await fdAll(env, 'SELECT * FROM founder_pulse')).map((r) => [r.project, { ...parse(r.snap, {}), at: r.at }]));
  const pays = await fdAll(env, 'SELECT project,method,currency,SUM(amount) amount FROM founder_payments GROUP BY project,method,currency');
  for (const p of projects) {
    const mine = orgs.filter((o) => o.project === p.id), sn = snaps[p.id] || {}, plans = { ...(sn.plans || {}) };
    if (!Object.keys(plans).length) for (const o of mine) plans[o.plan || '—'] = (plans[o.plan || '—'] || 0) + 1;
    const months = mine.filter((o) => o.purchasedAt).map((o) => Math.max(0, Math.round((now - Date.parse(o.purchasedAt)) / 2592e6)));
    const rev = [...pays.filter((x) => x.project === p.id).map((x) => ({ method: x.method || 'Other', currency: x.currency, amount: x.amount })), ...(sn.revenue || [])];
    const hist = (await fdAll(env, 'SELECT at,users FROM founder_pulse_hist WHERE project=? ORDER BY id DESC LIMIT 60', p.id)).reverse();
    out.push({ id: p.id, name: p.name, status: p.status, lastSync: sn.at || 0, live: !!sn.at && now - sn.at < 5 * 60000, activeUsers: sn.activeUsers ?? p.metrics.activeUsers ?? 0, orgs: mine.length, activeOrgs: mine.filter((o) => o.status === 'active').length,
      students: sn.students ?? mine.reduce((a, o) => a + o.students, 0), plans, avgMonths: months.length ? Math.round(months.reduce((a, b) => a + b, 0) / months.length * 10) / 10 : 0, revenue: rev, hist: hist.map((h) => h.users), lockdown: !!(await fdOne(env, 'SELECT lockdown FROM founder_projects WHERE id=?', p.id)).lockdown });
  }
  const sec = await fdOne(env, 'SELECT COUNT(*) n FROM founder_events WHERE at>? AND handled=0', now - 86400000);
  return { projects: out, totals: { activeUsers: out.reduce((a, p) => a + n0(p.activeUsers), 0), students: out.reduce((a, p) => a + n0(p.students), 0), orgs: out.reduce((a, p) => a + p.orgs, 0), threats24h: sec.n }, at: now };
}
const n0 = (v) => Number(v) || 0;
const fdOrgFull = async (env, id) => { const o = await fdOrgView(env, id), r = await fdOrgRow(env, id); return { ...o, vip: fdVip(r), vipUntil: r.vip_until, lockedFeatures: parse(r.locked, []), lockReason: r.lock_reason, email: r.email, vipSince: r.vip_since || '', vipPrev: r.vip_prev ?? null }; };
async function fdCommandView(env, id) {
  const row = await fdOne(env, 'SELECT id,project,external_id,created FROM founder_orgs WHERE id=?', id);
  const inbox = row ? { messages: await fdOrgMsgs(env, row, 8), devices: (await fdOne(env, 'SELECT COUNT(*) n FROM founder_push WHERE org=?', row.id)).n, token: await fdInboxToken(env, row.id) } : null;
  const institution = await fdOrgFull(env, id), pr = await fdOne(env, 'SELECT cmd_at FROM founder_projects WHERE id=?', institution.project);
  if (inbox && row.external_id) { const pr = await fdOne(env, 'SELECT id,name,url FROM founder_projects WHERE id=?', row.project), link = pr && fdApp(env, pr); if (link) inbox.app = { name: pr.name, ...await fdAppCall(link, { dry: true, target: row.external_id }) }; }
  return { institution, inbox, commandsReadAt: (pr && pr.cmd_at) || 0,
    payments: await fdAll(env, 'SELECT id,amount,currency,method,ref,at,voids FROM founder_payments WHERE org=? ORDER BY at DESC LIMIT 50', id),
    activity: await fdAll(env, 'SELECT src,text,at FROM founder_activity WHERE org=? ORDER BY at DESC LIMIT 30', id) };
}

async function fdCommand(env, req, ctx, url, key, m, path, b) {
  let mm; const now = Date.now();
  if (key === 'GET /live') return json(await fdLive(env));
  if (key === 'GET /threats') {
    const events = await fdAll(env, 'SELECT e.*,(SELECT 1 FROM founder_blocks k WHERE k.ip=e.ip AND k.project IN (e.project,\'*\') LIMIT 1) blocked FROM founder_events e ORDER BY at DESC LIMIT 100');
    const top = await fdAll(env, 'SELECT ip,COUNT(*) hits,MAX(at) last FROM founder_events WHERE at>? GROUP BY ip ORDER BY hits DESC LIMIT 8', now - 86400000);
    return json({ events: events.map((e) => ({ id: e.id, project: e.project, ip: e.ip, country: e.country, kind: e.kind, detail: e.detail, severity: e.severity, at: e.at, blocked: !!e.blocked })), top, blocks: await fdAll(env, 'SELECT * FROM founder_blocks ORDER BY at DESC LIMIT 100'), projects: (await fdProjects(env)).map((p) => ({ id: p.id, name: p.name })), lockdowns: await fdAll(env, 'SELECT id FROM founder_projects WHERE lockdown=1') });
  }
  if (key === 'POST /threats/block') {
    const ip = fdStr(b.ip, 45), project = b.project === '*' ? '*' : fdStr(b.project, 60); if (!fdIpOk(ip)) return fail(400, 'Enter a valid IP address');
    await fdRun(env, 'INSERT OR REPLACE INTO founder_blocks(ip,project,reason,at) VALUES(?,?,?,?)', ip, project || '*', fdStr(b.reason, 160), now); await fdRun(env, 'UPDATE founder_events SET handled=1 WHERE ip=?', ip);
    await fdAudit(env, req, 'threat.block_ip', ip, fdStr(b.reason, 160), project === '*' ? '' : project); return json({ ok: true });
  }
  if (key === 'POST /threats/unblock') { await fdRun(env, 'DELETE FROM founder_blocks WHERE ip=? AND project=?', fdStr(b.ip, 45), fdStr(b.project, 60) || '*'); await fdAudit(env, req, 'threat.unblock_ip', fdStr(b.ip, 45)); return json({ ok: true }); }
  if (key === 'POST /threats/dismiss') { await fdRun(env, 'UPDATE founder_events SET handled=1 WHERE id=?', fdStr(b.id, 30)); return json({ ok: true }); }
  if (m === 'POST' && (mm = path.match(/^\/projects\/([a-z0-9-]{1,60})\/lockdown$/))) {
    const pr = await fdOne(env, 'SELECT * FROM founder_projects WHERE id=?', mm[1]); if (!pr) return fail(404, 'Project not found');
    await fdRun(env, 'UPDATE founder_projects SET lockdown=? WHERE id=?', b.on ? 1 : 0, pr.id); await fdAudit(env, req, 'project.lockdown', pr.name, b.on ? 'ON' : 'OFF', pr.id); return json({ ok: true, lockdown: !!b.on });
  }
  if (m === 'GET' && (mm = path.match(/^\/orgs\/([\w-]{1,60})$/))) return json(await fdCommandView(env, mm[1]));
  if (m === 'POST' && (mm = path.match(/^\/orgs\/([\w-]{1,60})\/admin-reset$/))) {
    /* Founder-only (this whole API is behind the 5-layer founder sign-in). Replaces the old public "founder override" form on the ClasSphera login page. The temporary password is returned once and is never stored or written to the audit log. */
    const o = await fdOrgRow(env, mm[1]);
    if (o.project !== 'classphera') return fail(400, 'Administrator reset is available for ClasSphera institutions only');
    if (b.confirm !== true) return fail(400, 'Confirmation required');
    if (o.status === 'kicked' || o.status === 'banned') return fail(409, 'This institution is removed or banned. Restore it first.');
    const sub = String(o.external_id || '').toLowerCase();
    if (!/^[a-z0-9-]{2,40}$/.test(sub)) return fail(409, 'This record has no valid sub-domain ID. Add it with Edit.');
    const key = String(env.FOUNDER_SYNC_KEY_CLASSPHERA || '');
    if (key.length < 32) return fail(503, 'FOUNDER_SYNC_KEY_CLASSPHERA is not set (32+ characters), so ClasSphera cannot be reached securely.');
    const pr = await fdOne(env, 'SELECT url FROM founder_projects WHERE id=?', o.project);
    let base = 'https://classphera.pages.dev';
    try { const u = new URL(String((pr && pr.url) || '')); if (u.protocol === 'https:') base = u.origin; } catch {}
    let r, j;
    try {
      r = await fetch(base + '/api/qv/admin-reset', { method: 'POST', headers: { authorization: 'Bearer ' + key, 'content-type': 'application/json' }, body: JSON.stringify({ sub }), redirect: 'manual', signal: AbortSignal.timeout(15000) });
      j = await r.json().catch(() => ({}));
    } catch { return fail(502, 'Could not reach ClasSphera. Check the project URL and try again.'); }
    if (!r.ok || !j || !j.temp) return fail(r && r.status === 404 ? 404 : 502, (j && j.error) || 'ClasSphera did not accept the request. Make sure the new ClasSphera worker is deployed and QVMPXT_SYNC_KEY matches FOUNDER_SYNC_KEY_CLASSPHERA.');
    await fdAudit(env, req, 'institution.admin_reset', o.name, 'Administrator login regenerated from the Control Room', o.project);
    await fdAct(env, o, 'Administrator login regenerated by the founder');
    return json({ ok: true, temp: j.temp, phone: j.phone || '', mail: j.mail || '', inst: j.inst || o.name, domain: j.domain || (sub + '.classphera.com'), admin: j.admin || {} });
  }
  if (m === 'POST' && (mm = path.match(/^\/orgs\/([\w-]{1,60})\/command$/))) {
    await fdVipSweep(env);
    const o = await fdOrgRow(env, mm[1]), a = b.action, up = (sql, ...v) => fdRun(env, sql + ',updated=? WHERE id=?', ...v, now, o.id);
    if ((a === 'ban' || a === 'kick') && o.status === 'kicked') return fail(409, 'This institution is already removed. Use Restore first.');
    if (a === 'ban' || a === 'kick') { await up('UPDATE founder_orgs SET status=?,kicked_at=?', a === 'kick' ? 'kicked' : 'banned', a === 'kick' ? now : 0); await fdAudit(env, req, 'institution.' + a, o.name, fdStr(b.reason, 200), o.project); await fdAct(env, o, a === 'kick' ? 'Kicked (removed from the project)' : 'Account banned'); }
    else if (a === 'unban') { if (o.external_id.includes('#')) return fail(409, 'A new account has registered with this name, so the old one cannot be restored'); await up('UPDATE founder_orgs SET status=?,kicked_at=0', 'active'); await fdAudit(env, req, 'institution.unban', o.name, '', o.project); await fdAct(env, o, 'Access restored'); }
    else if (a === 'vip') {
      if (o.status === 'kicked') return fail(409, 'Restore this institution before granting VIP');
      if (o.status === 'banned') return fail(409, 'This institution is banned. Use Restore access first.');
      const days = b.lifetime ? 'lifetime' : new Date(now + fdInt(b.days || 30, 'Days') * 86400000).toISOString().slice(0, 10), plan = fdStr(b.plan, 60);
      if (!plan || /^free$/i.test(plan)) return fail(400, 'Choose a paid plan for VIP');
      await up('UPDATE founder_orgs SET vip_until=?,vip_prev_ctl=CASE WHEN vip_prev IS NULL THEN ctl ELSE vip_prev_ctl END,vip_prev=COALESCE(vip_prev,plan),vip_since=?,plan=?,ctl=1,status=\'active\'', days, new Date(now).toISOString().slice(0, 10), plan); await fdAudit(env, req, 'institution.vip', o.name, `${plan} until ${days}`, o.project); await fdAct(env, o, `VIP granted: ${plan} until ${days} (plan before: ${o.plan || 'none'})`);
    } else if (a === 'vip_off') { await up("UPDATE founder_orgs SET plan=COALESCE(vip_prev,plan),ctl=CASE WHEN vip_prev IS NULL THEN ctl ELSE vip_prev_ctl END,vip_prev=NULL,vip_since='',vip_until=''"); await fdAudit(env, req, 'institution.vip_off', o.name, '', o.project); await fdAct(env, o, 'VIP removed'); }
    else if (a === 'lock') {
      const feats = (Array.isArray(b.features) ? b.features : []).map((x) => fdStr(x, 40)).filter((x) => /^[a-z0-9_]{1,40}$/.test(x)).slice(0, 30);
      await up('UPDATE founder_orgs SET locked=?,lock_reason=?', JSON.stringify(feats), fdStr(b.reason, 200)); await fdAudit(env, req, 'institution.lock', o.name, feats.length ? feats.join(', ') + ' · ' + fdStr(b.reason, 120) : 'all unlocked', o.project); await fdAct(env, o, feats.length ? 'Locked: ' + feats.join(', ') : 'All features unlocked');
    } else if (a === 'plan') {
      const f = { plan: fdStr(b.plan, 60) || o.plan, student_limit: b.students == null ? o.student_limit : fdInt(b.students, 'Student limit'), ai_limit: b.ai == null ? o.ai_limit : fdInt(b.ai, 'AI quota') };
      await up('UPDATE founder_orgs SET plan=?,student_limit=?,ai_limit=?,ctl=?', f.plan, f.student_limit, f.ai_limit, o.ctl || f.plan !== o.plan || (f.plan || 'Free') !== (o.paid_plan || 'Free') ? 1 : 0); if (f.plan !== o.plan) await fdRun(env, 'UPDATE founder_orgs SET vip_prev=NULL WHERE id=?', o.id); await fdAct(env, o, `Override: plan ${f.plan || 'none'}, student limit ${f.student_limit}, AI limit ${f.ai_limit}`); await fdAudit(env, req, 'institution.plan', o.name, `plan ${o.plan} → ${f.plan}; students ${o.student_limit} → ${f.student_limit}; AI ${o.ai_limit} → ${f.ai_limit}`, o.project);
    } else if (a === 'void' || a === 'refund') {
      const pay = await fdOne(env, 'SELECT * FROM founder_payments WHERE id=? AND org=?', fdStr(b.paymentId, 40), o.id); if (!pay || pay.amount <= 0) return fail(404, 'Payment not found');
      const amt = a === 'void' ? pay.amount : fdNum(b.amount, 'Refund amount'); if (!amt || amt > pay.amount) return fail(400, 'Refund must be between 0 and the payment amount');
      try { await fdRun(env, 'INSERT INTO founder_payments(id,org,project,amount,currency,method,ref,at,voids) VALUES(?,?,?,?,?,?,?,?,?)', rid(), o.id, o.project, -amt, pay.currency, pay.method, (a === 'void' ? 'VOID ' : 'REFUND ') + (pay.ref || pay.id), now, pay.id); }
      catch { return fail(409, 'This payment was already voided or refunded'); }
      await fdAudit(env, req, 'payment.' + a, o.name, `${amt} ${pay.currency} (${pay.ref || pay.id})`, o.project);
    } else if (a === 'fix_payment') {
      const pay = await fdOne(env, 'SELECT * FROM founder_payments WHERE id=? AND org=?', fdStr(b.paymentId, 40), o.id); if (!pay || pay.amount <= 0) return fail(404, 'Payment not found');
      const amt = fdNum(b.amount, 'Amount'), tot = (await fdOne(env, 'SELECT COALESCE(SUM(amount),0) s FROM founder_payments WHERE org=? AND id!=?', o.id, pay.id)).s + amt; if (!amt || tot > o.total + 0.001) return fail(409, 'Amount would exceed the total price');
      await fdRun(env, 'UPDATE founder_payments SET amount=?,method=?,ref=? WHERE id=?', amt, fdStr(b.method, 40) || pay.method, fdStr(b.ref, 120) || pay.ref, pay.id); await fdAudit(env, req, 'payment.edit', o.name, `${pay.amount} → ${amt}`, o.project);
    } else return fail(400, 'Unknown command');
    return json(await fdCommandView(env, o.id));
  }
  if (key === 'GET /messages') { background(ctx, fdPushTick(env, true)); return json({ messages: await fdMsgList(env), kinds: FD_MSG_KINDS, meta: FD_MSG_META }); }
  if (key === 'GET /email/status') return json(mailConfig(env));
  if (key === 'POST /email/test') {   // sends one real mail and reports every step
    const to = fdStr(b.to, 120); if (!emailOk(to)) return fail(400, 'যে ঠিকানায় পরীক্ষা করবেন সেটি সঠিকভাবে লিখুন');
    const when = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC', brand = brandOf(env);
    const tk = fdKind(b.kind), tm = FD_MSG_META[tk];   // optional "kind" previews any of the templates
    const tmail = qvxDispatch({ kind: tk, sender: brand, title: 'ইমেইল পরীক্ষা সফল', label: tm.label, labelBn: tm.bn, emoji: tm.emoji, color: tm.color, urgent: !!tm.urgent, to, institution: 'Control Room', greeting: 'Hello,', ref: rid(6), at: Date.now(),
      body: `কন্ট্রোল রুম থেকে পাঠানো পরীক্ষামূলক ইমেইল। সময়: ${when}\n\nনতুন ডিজাইনের এই অংশগুলো যাচাই করুন:\n- ব্যান্ড, ব্যাজ ও তথ্যের ঘর\n- অনুচ্ছেদ ও তালিকার ব্যবধান\n- বাটন ও ফুটার\n\nসবকিছু ঠিকঠাক দেখালে ইমেইল ডেলিভারি সম্পূর্ণ সফল।`,
      buttons: [{ label: 'Open Control Room', labelBn: 'কন্ট্রোল রুম খুলুন', url: baseOf(env, url), style: 'primary' }],
      support: { email: String(env.SUPPORT_EMAIL || env.OWNER_EMAIL || FOUNDER_EMAIL || ''), whatsapp: String(env.SUPPORT_WHATSAPP || FOUNDER_WA || '') }, tagline: /classs?phera/i.test(brand) ? QVX_TAG : '' });
    const r = await mailDeliver(env, to, `[${brand}] ইমেইল পরীক্ষা · ${when}`, tmail.html, tmail.text);
    await fdAudit(env, req, 'email.test', to, r.ok ? 'sent via ' + r.via : r.why.slice(0, 120), '');
    return json({ ok: true, sent: r.ok, via: r.via, why: r.why, fix: r.fix, attempts: r.attempts, config: mailConfig(env) });
  }
  if (key === 'POST /email/send') {
    const to = fdStr(b.to, 254), subject = String(b.subject || '').replace(/[\r\n]+/g, ' ').trim(), text = String(b.text || '');
    if (!emailOk(to)) return fail(400, 'ইমেইল ঠিকানাটি সঠিক নয়');
    if (!subject || subject.length > 300) return fail(400, 'বিষয় (subject) লিখুন, সর্বোচ্চ ৩০০ অক্ষর');
    if (!text.trim() || text.length > 50000) return fail(400, 'বার্তা লিখুন');
    // the same dispatch template as every other mail; a plain text only (old callers) is split into sender, title and body
    const k = Object.prototype.hasOwnProperty.call(FD_MSG_META, b.kind) ? b.kind : 'notice', km = FD_MSG_META[k], parts = text.replace(/\r\n?/g, '\n').split('\n');
    const pr = b.project ? await fdOne(env, 'SELECT id,name,url FROM founder_projects WHERE id=?', fdStr(b.project, 60)) : null, lnk = pr && fdApp(env, pr);
    const sender = fdStr(b.sender, 40) || (pr && fdStr(pr.name, 40)) || 'QVMPXT', ttl = fdStr(b.title, 160) || (parts.length > 2 && parts[1].trim()) || subject, bdy = String(b.body || '').trim() ? String(b.body).slice(0, 20000) : parts.length > 2 ? parts.slice(2).join('\n').trim() || text : text;
    const qm = qvxDispatch({ ...qvxExtras({ theme: b.theme, accent: b.accent, lang: b.lang }), kind: k, sender, title: ttl, body: bdy, label: km.label, labelBn: km.bn, emoji: km.emoji, color: km.color, urgent: !!km.urgent, to, ref: rid(6), at: Date.now(),
      support: { email: String(env.SUPPORT_EMAIL || env.OWNER_EMAIL || FOUNDER_EMAIL || ''), whatsapp: String(env.SUPPORT_WHATSAPP || FOUNDER_WA || '') }, tagline: /classs?phera/i.test(sender) ? QVX_TAG : '',
      buttons: lnk ? [{ ...qvxAppLabel(k, pr.name), url: lnk.base, style: 'primary' }] : [] });
    const r = await mailDeliver(env, to, subject, qm.html, qm.text);
    if (!r.ok) return json({ ok: false, error: r.why, fix: r.fix, attempts: r.attempts });
    await fdAudit(env, req, 'email.send', to.slice(0, 120), subject.slice(0, 120), '');
    return json({ ok: true, via: r.via });
  }
  if (key === 'GET /push/targets') {
    const rows = await fdAll(env, "SELECT id,external_id,name FROM founder_orgs WHERE project=? AND status!='kicked' ORDER BY name LIMIT 1000", fdStr(url.searchParams.get('project'), 60));
    return json({ targets: rows.map((o) => ({ id: o.id, value: o.external_id || o.id, name: o.name })) });
  }
  if (key === 'GET /push/reach') {
    const project = fdStr(url.searchParams.get('project'), 60); let target = fdStr(url.searchParams.get('target'), 80) || '*';
    const out = await fdReach(env, baseOf(env, url), project, target), pr = await fdOne(env, 'SELECT id,name,url FROM founder_projects WHERE id=?', project), link = pr && fdApp(env, pr);
    if (link) { if (target !== '*') { const o = await fdOne(env, "SELECT external_id FROM founder_orgs WHERE project=? AND id=? AND external_id!=''", project, target); if (o) target = o.external_id; } out.app = { name: pr.name, ...await fdAppCall(link, { dry: true, target }) }; }
    return json(out);
  }
  if (key === 'POST /push/relink') {
    const o = await fdOrgRow(env, fdStr(b.org, 60));
    await fdRun(env, 'INSERT INTO founder_kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', 'inboxv:' + o.id, rid(8));
    await fdRun(env, "DELETE FROM founder_push WHERE org=? AND source='inbox'", o.id);
    await fdAudit(env, req, 'inbox.relink', o.name, 'old inbox link and its devices removed', o.project);
    return json({ ok: true, link: `${baseOf(env, url)}/inbox#t=${await fdInboxToken(env, o.id)}` });
  }
  if (key === 'GET /hcin' || key === 'GET /hcin/thread') {
    const thread = path === '/hcin/thread', size = 30, sp = url.searchParams;
    const [bt, br] = String(sp.get('before') || '').split('_').map(Number), at = bt || 9e15, row = br || 9e15;
    let items;
    if (thread) {
      items = await fdAll(env, 'SELECT rowid rid,* FROM founder_msgs WHERE project=?1 AND target=?2 AND at<=?3 AND (at<?3 OR rowid<?4) ORDER BY at DESC,rowid DESC LIMIT 31', fdStr(sp.get('project'), 60), fdStr(sp.get('target'), 200), at, row);
    } else {
      const q = fdStr(sp.get('q'), 60).replace(/[\\%_]/g, '\\$&');
      items = await fdAll(env, "SELECT t.rowid rid,t.project,t.target,t.n,t.last_at,(SELECT name FROM founder_orgs o WHERE o.project=t.project AND (o.external_id=t.target OR o.id=t.target) LIMIT 1) name,(SELECT title FROM founder_msgs m WHERE m.project=t.project AND m.target=t.target ORDER BY at DESC LIMIT 1) title FROM founder_threads t WHERE t.last_at<=?1 AND (t.last_at<?1 OR t.rowid<?2) AND (?3='' OR t.target LIKE '%'||?3||'%' ESCAPE '\\' OR EXISTS(SELECT 1 FROM founder_orgs o WHERE o.project=t.project AND (o.external_id=t.target OR o.id=t.target) AND o.name LIKE '%'||?3||'%' ESCAPE '\\')) ORDER BY t.last_at DESC,t.rowid DESC LIMIT 31", at, row, q);
    }
    const more = items.length > size; items = items.slice(0, size);
    const last = items[items.length - 1], next = more ? `${thread ? last.at : last.last_at}_${last.rid}` : '';
    if (thread && items.length) {
      const ids = items.map((x) => x.id), marks = ids.map(() => '?').join(',');
      const stats = new Map((await fdAll(env, `SELECT msg,COUNT(*) devices,SUM(status='sent' OR ack_at>0) sent,SUM(ack_at>0) delivered,SUM(status='queued') queued,SUM(status IN ('failed','gone')) failed FROM founder_dlv WHERE msg IN (${marks}) GROUP BY msg`, ...ids)).map((x) => [x.msg, x]));
      const reads = new Map((await fdAll(env, `SELECT msg,COUNT(*) n FROM founder_reads WHERE msg IN (${marks}) GROUP BY msg`, ...ids)).map((x) => [x.msg, x.n]));
      items = items.map((x) => ({ ...x, report: parse(x.report, null), push: stats.get(x.id) || { devices: 0, sent: 0, delivered: 0, queued: 0, failed: 0 }, reads: reads.get(x.id) || 0 }));
    }
    return json({ items, next });
  }
  if (key === 'POST /messages/delete') {
    const id = fdStr(b.id, 40), msg = await fdOne(env, 'SELECT id,project,target,kind,title FROM founder_msgs WHERE id=?', id) || await fdOne(env, "SELECT id,project,'' target,'' kind,'' title FROM founder_msg_gone WHERE id=?", id);
    if (!msg) return fail(404, 'Message not found');
    const db = fdDb(env);
    // the id is remembered so that the project app also removes its copy at the next sync if it cannot be reached right now
    await db.batch([db.prepare('INSERT OR REPLACE INTO founder_msg_gone(id,project,at) VALUES(?,?,?)').bind(id, msg.project, now),
      db.prepare('DELETE FROM founder_msgs WHERE id=?').bind(id), db.prepare('DELETE FROM founder_dlv WHERE msg=?').bind(id), db.prepare('DELETE FROM founder_reads WHERE msg=?').bind(id)]);
    const pr = await fdOne(env, 'SELECT id,name,url FROM founder_projects WHERE id=?', msg.project), link = pr && fdApp(env, pr);
    let app = null;
    if (link) { const j = await fdAppCall(link, { delete: id }); app = { name: pr.name, ok: !!(j.ok && j.removed), why: j.ok ? (j.removed ? '' : 'old') : j.why || 'error' }; }
    await fdAudit(env, req, 'message.delete', id + ' → ' + (msg.target || '-'), msg.title || '', msg.project);
    return json({ ok: true, deleted: id, app });
  }
  if (key === 'POST /messages') {
    const kind = fdKind(b.kind), title = fdStr(b.title, 120), body = fdStr(b.body, 2000), project = fdStr(b.project, 60); let target = fdStr(b.target, 80);
    if (!title || !body) return fail(400, 'Write a title and a message');
    if (!target) return fail(400, 'প্রাপক বাছাই করুন (Choose a recipient)');
    // older screens send only the email flag
    const channel = ['push', 'email', 'both'].includes(b.channel) ? b.channel : b.email ? 'both' : 'push', wantPush = channel !== 'email', wantMail = channel !== 'push';
    const pr = await fdOne(env, 'SELECT id,name,url FROM founder_projects WHERE id=?', project); if (!pr) return fail(404, 'Project not found');
    if (target !== '*') {   // a single recipient must be a real institution of this project, otherwise nothing is sent
      const o = await fdOne(env, "SELECT id,external_id FROM founder_orgs WHERE project=?1 AND status!='kicked' AND (id=?2 OR external_id=?2) ORDER BY id=?2 DESC LIMIT 1", project, target);
      if (!o) return fail(404, 'এই প্রতিষ্ঠানটি পাওয়া যায়নি (Institution not found in this project)');
      target = o.external_id || o.id;   // the project app knows its own ids
    }
    const link = fdApp(env, pr);
    const sender = b.sender === 'QVMPXT' ? 'QVMPXT' : fdStr(pr.name, 40) || 'QVMPXT', base = baseOf(env, url);
    const id = rid(12), rec = [], subjectLine = `[${FD_MSG_KINDS[kind]}] ${title}`;
    let mails = 0;
    // The mail is one template (qvxDispatch), filled once for the whole message and personalised per recipient. Optional rich fields:
    // b.html (rich body) and b.dispatch {variant, priority, summary, highlight, facts, sections, steps, buttons, badges, help, footerNote, lang}.
    const qvMeta = FD_MSG_META[kind], qvExt = qvxExtras(b.dispatch, b.html);
    const qvSpec = { ...qvExt, kind, sender, title, body, label: qvMeta.label, labelBn: qvMeta.bn, emoji: qvMeta.emoji, color: qvMeta.color, urgent: !!qvMeta.urgent, ref: id, at: now,
      support: { email: String(env.SUPPORT_EMAIL || env.OWNER_EMAIL || FOUNDER_EMAIL || ''), whatsapp: String(env.SUPPORT_WHATSAPP || FOUNDER_WA || '') }, tagline: /classs?phera/i.test(sender) ? QVX_TAG : '' };
    // one mail to one address, with the result kept for the delivery report
    const mailOne = async (name, to, who, btnUrl, btnText, more = {}) => {
      const bt = (v) => (v && typeof v === 'object' ? v : { label: v }), p1 = bt(btnText), p2 = bt(more.altText);
      const buttons = [btnUrl && { label: p1.label, labelBn: p1.labelBn, url: btnUrl, style: 'primary' }, more.altUrl && { label: p2.label, labelBn: p2.labelBn, url: more.altUrl, style: 'secondary' }].filter(Boolean).concat(qvExt.buttons || []).slice(0, 4);
      const qm = qvxDispatch({ ...qvSpec, recipient: who, institution: more.institution || who, to, buttons });
      const r = await mailDeliver(env, to, subjectLine, qm.html, qm.text);
      rec.push({ name, to, ok: r.ok, via: r.via, why: r.why, fix: r.fix });
      return r.ok;
    };
    const noAddress = (name, why, fix) => rec.push({ name, to: '', ok: false, via: '', why, fix });
    await fdRun(env, 'INSERT INTO founder_msgs(id,project,target,kind,title,body,at,sender,channel) VALUES(?,?,?,?,?,?,?,?,?)', id, project, target, kind, title, body, now, sender, channel);
    await fdRun(env, 'INSERT INTO founder_kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', 'base', base);
    let devices = 0;
    if (wantPush) { const queued = await fdEnqueue(env, id, project, target); devices = (queued.meta && queued.meta.changes) || 0; }
    await fdRun(env, 'DELETE FROM founder_dlv WHERE at<?', now - 90 * 86400000);
    if (devices) await fdDrain(env).catch(() => {});
    const noEmailOrgs = [];
    if (wantMail) {
      const rows = await fdAll(env, "SELECT o.id,o.email,o.name,k.v ver FROM founder_orgs o LEFT JOIN founder_kv k ON k.k='inboxv:'||o.id WHERE o.project=? AND o.status!='kicked' AND (?='*' OR o.external_id=? OR o.id=?) ORDER BY o.email='' LIMIT 300", project, target, target, target), secret = await fdInboxSecret(env);
      let tried = 0;
      for (const r of rows) {
        if (!r.email) { noEmailOrgs.push(r.name); continue; }
        if (tried >= 100) { noAddress(r.name, 'একবারে সর্বোচ্চ ১০০টি ইমেইল যায়; এটি বাকি রয়ে গেছে', 'এই প্রতিষ্ঠানকে আলাদা করে পাঠান।'); continue; }
        tried++;
        // an email-only message is not in any inbox, so no button may point there; with an app link and a push, the inbox is offered as the second button
        const inbox = wantPush ? `${base}/inbox#t=${await fdInboxToken(env, r.id, secret, r.ver || '')}` : '', btn = link ? link.base : inbox;
        if (await mailOne(r.name, r.email, r.name, btn, link ? qvxAppLabel(kind, pr.name) : { label: 'Open the official inbox', labelBn: 'অফিসিয়াল ইনবক্স খুলুন' }, link && inbox ? { altUrl: inbox, altText: { label: 'Read it in the official inbox', labelBn: 'অফিসিয়াল ইনবক্সে বার্তাটি দেখুন' } } : {})) mails++;
      }
    }
    let app = null;
    if (link && wantPush) {
      const meta = FD_MSG_META[kind], j = await fdAppCall(link, { message: { id, target, type: kind, label: meta.label, labelBn: meta.bn, emoji: meta.emoji, color: meta.color, urgent: !!meta.urgent, sender, title, body, at: now, noMail: !wantMail || mails > 0 } });
      const res = j.ok && Array.isArray(j.results) ? j.results : [];
      if (res.length) await fdAppReport(env, project, res.filter((x) => x.sent > 0).map((x) => ({ id, external_id: x.external_id, event: 'sent', n: x.sent })));
      app = { ok: !!j.ok, why: j.why || '', on: j.on !== false, sent: res.reduce((a, x) => a + (+x.sent || 0), 0), queued: res.reduce((a, x) => a + (+x.queued || 0), 0), box: j.box || null };
    }
    // no mail went out so far: use the admin addresses the project app knows for this one institution
    let contactsNote = '';
    if (wantMail && !mails && link && target !== '*') {
      let box = app && app.box;
      if (!wantPush) { const d = await fdAppCall(link, { dry: true, target }); if (d.ok) box = d.box || null; else contactsNote = `অ্যাপ থেকে অ্যাডমিনের ঠিকানা আনা যায়নি (${d.why || 'error'})`; }
      if (box && !+box.mail) {
        const tried = new Set(rec.map((x) => x.to.toLowerCase()));
        const orgRow = await fdOne(env, 'SELECT name FROM founder_orgs WHERE project=?1 AND (id=?2 OR external_id=?2) LIMIT 1', project, target), orgName = (orgRow && orgRow.name) || '';
        for (const c of (box.contacts || []).filter((x) => x && emailOk(x.mail) && !tried.has(String(x.mail).toLowerCase())).slice(0, 5)) if (await mailOne('অ্যাডমিন', c.mail, 'Administrator', link.base, qvxAppLabel(kind, pr.name), { institution: orgName })) mails++;
        if (mails && app && app.box) { app.box.mail = mails; app.box.mailReady = true; app.box.mailWhy = ''; }
      }
    }
    const appMails = wantMail && wantPush ? (app && app.box && +app.box.mail) || 0 : 0;
    // the app's own mail service sent the admins a copy although the Control Room's attempt did not
    if (appMails && !mails) rec.push({ name: pr.name + ' অ্যাপ', to: 'অ্যাডমিন', ok: true, via: 'app', why: '', fix: '' });
    else if (wantMail && !mails && app && app.box && app.box.mailError) noAddress(pr.name + ' অ্যাপ', 'অ্যাপের নিজের ইমেইল সার্ভিসও পাঠাতে পারেনি: ' + String(app.box.mailError).slice(0, 220), 'অ্যাপের ইমেইল সেটিং দেখুন।');
    if (wantMail && noEmailOrgs.length && !(appMails && target !== '*')) for (const name of noEmailOrgs.slice(0, 40)) {
      if (target !== '*' && rec.some((x) => x.ok)) break;
      noAddress(name, 'এই প্রতিষ্ঠানের কোনো ইমেইল ঠিকানা কন্ট্রোল রুমে নেই' + (contactsNote ? ' · ' + contactsNote : ''), 'প্রতিষ্ঠানের অ্যাডমিন অ্যাকাউন্টে ইমেইল যোগ করুন; পরের সিঙ্কে ঠিকানাটি চলে আসবে।');
    }
    if (wantMail && !rec.length) noAddress('—', 'পাঠানোর মতো কোনো প্রতিষ্ঠান বা ইমেইল ঠিকানা পাওয়া যায়নি' + (contactsNote ? ' · ' + contactsNote : ''), 'প্রাপক ও তার ইমেইল ঠিকানা যাচাই করুন।');
    const sentCount = mails || appMails, failedRows = rec.filter((x) => !x.ok), missing = Math.max(0, noEmailOrgs.length - 40);
    const mail = wantMail ? { sent: sentCount, failed: failedRows.length + missing, results: [...failedRows, ...rec.filter((x) => x.ok)].slice(0, 100), more: missing, error: sentCount ? '' : (failedRows[0] && failedRows[0].why) || 'কোনো ইমেইল যায়নি', config: mailConfig(env) } : null;
    if (wantMail) await fdRun(env, 'UPDATE founder_msgs SET emailed=?,report=? WHERE id=?', sentCount, JSON.stringify(mail), id);
    const st = await fdOne(env, "SELECT COALESCE(SUM(status='sent'),0) sent, COALESCE(SUM(status='queued'),0) queued FROM founder_dlv WHERE msg=?", id);
    await fdAudit(env, req, 'message.send', FD_MSG_KINDS[kind] + ' → ' + target + ' [' + channel + ']', title, project); return json({ ok: true, id, channel, emailed: sentCount, mail, devices, pushed: st.sent, queued: st.queued, app });
  }
  return null;
}

// ---------- revenue, MRR and renewals ----------
// Monthly list prices in USD. They are used only when the real amount of an institution's last payment is not known yet.
const FD_LIST_USD = { Starter: 35, Institution: 99, Campus: 179, Sovereign: 329, 'Institution Pro': 649 };
const fdDayMs = 86400000, fdToday = () => new Date().toISOString().slice(0, 10);
const fdGap = (iso) => Math.round((Date.parse(iso + 'T00:00:00Z') - Date.parse(fdToday() + 'T00:00:00Z')) / fdDayMs);
const fdPlus = (iso, d) => new Date(Date.parse(iso + 'T00:00:00Z') + d * fdDayMs).toISOString().slice(0, 10);
const fdPaidPlan = (p) => !!p && !/^free$/i.test(p);
const fdRound = (v) => Math.round(v * 100) / 100;
// one row per institution with what it is worth per month and when its plan ends
async function fdBillingRows(env) {
  const orgs = await fdOrgs(env), extra = new Map((await fdAll(env, 'SELECT id,plan_until,cycle,plan_usd,last_plan,paid_plan,email FROM founder_orgs')).map((r) => [r.id, r]));
  const rows = [];
  for (const o of orgs) {
    if (o.status === 'kicked') continue;
    const x = extra.get(o.id) || {}, annual = x.cycle === 'annual', paid = fdPaidPlan(o.plan) && !o.vip;
    let cur = 'USD', month = 0, basis = 'none';
    if (x.plan_usd > 0) { month = annual ? x.plan_usd / 12 : x.plan_usd; basis = 'payment'; }
    else if (o.total > 0) { cur = o.currency || 'BDT'; month = annual ? o.total / 12 : o.total; basis = 'recorded'; }
    else if (FD_LIST_USD[o.plan] && x.paid_plan === o.plan) { month = FD_LIST_USD[o.plan]; basis = 'list'; }
    let until = x.plan_until || '', est = false;
    // a purchase typed in by hand has no end date from the project: one billing period after the purchase date is an estimate
    if (!until && paid && basis === 'recorded' && o.purchasedAt) { until = fdPlus(String(o.purchasedAt).slice(0, 10), annual ? 366 : 31); est = true; }
    const days = until ? fdGap(until) : null, lapsedPlan = !paid && !o.vip && until && days < 0 ? x.last_plan || '' : '';
    if (lapsedPlan && !month && FD_LIST_USD[lapsedPlan]) { month = FD_LIST_USD[lapsedPlan]; basis = 'list'; }
    rows.push({ o, email: x.email || '', cur, month, basis, until, est, days, paid, active: o.status === 'active', annual, lapsedPlan });
  }
  return rows;
}
async function fdRevenue(env) {
  const rows = await fdBillingRows(env), plat = await fdPlatform(env), now = Date.now(), thisM = fdMonth();
  const live = rows.filter((r) => r.paid && r.active && r.month > 0 && (r.days == null || r.days >= 0));
  const mrr = {}, byCur = {}, byPlan = {}, top = [];
  for (const r of live) {
    fdAdd(mrr, r.cur, r.month); byCur[r.cur] = (byCur[r.cur] || 0) + 1;
    const b = byPlan[r.o.plan] || (byPlan[r.o.plan] = { plan: r.o.plan, count: 0, mrr: {} }); b.count++; fdAdd(b.mrr, r.cur, r.month);
    top.push({ id: r.o.id, name: r.o.name, plan: r.o.plan, cur: r.cur, month: fdRound(r.month), cycle: r.annual ? 'annual' : 'monthly', until: r.until });
  }
  top.sort((a, b) => b.month - a.month);
  const arr = Object.fromEntries(Object.entries(mrr).map(([c, v]) => [c, fdRound(v * 12)])), arpa = Object.fromEntries(Object.entries(mrr).map(([c, v]) => [c, fdRound(v / byCur[c])]));
  // cash really received, per month and per source
  const months = Array.from({ length: 6 }, (_, i) => { const d = new Date(); return fdMonth(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - 5 + i, 1)); });
  const cash = [], methods = {}; let pulse = null;
  for (const x of await fdAll(env, 'SELECT amount,currency,method,at FROM founder_payments')) { cash.push({ m: fdMonth(x.at), cur: x.currency, amount: x.amount, src: 'manual' }); const mm = methods[x.method || 'Other'] || (methods[x.method || 'Other'] = {}); fdAdd(mm, x.currency, x.amount); }
  for (const x of plat.payments) { cash.push({ m: fdMonth(x.at), cur: x.currency, amount: x.amount, src: 'qvmpxt' }); const mm = methods[x.provider || 'Other'] || (methods[x.provider || 'Other'] = {}); fdAdd(mm, x.currency, x.amount); }
  try { pulse = parse((await fdOne(env, "SELECT snap FROM founder_pulse WHERE project='classphera'") || {}).snap, null); } catch {}
  if (pulse) {
    for (const x of pulse.monthly || []) cash.push({ m: x.m, cur: x.currency || 'USD', amount: x.amount, src: 'classphera' });
    for (const x of pulse.revenue || []) { const mm = methods[x.method || 'Other'] || (methods[x.method || 'Other'] = {}); fdAdd(mm, x.currency, x.amount); }
  }
  const monthly = months.map((m) => { const src = {}, tot = {}; for (const c of cash) if (c.m === m) { (src[c.src] = src[c.src] || {}); fdAdd(src[c.src], c.cur, c.amount); fdAdd(tot, c.cur, c.amount); } return { m, cash: tot, src }; });
  const lapsed = rows.filter((r) => r.lapsedPlan && r.days >= -30), soon = live.filter((r) => r.days != null && r.days <= 30);
  const orgs = rows.map((r) => r.o);
  // one small snapshot per day so the MRR trend builds up
  let trend = [];
  try {
    await fdRun(env, 'CREATE TABLE IF NOT EXISTS founder_mrr(day TEXT PRIMARY KEY,mrr TEXT,paying INTEGER)');
    await fdRun(env, 'INSERT INTO founder_mrr(day,mrr,paying) VALUES(?,?,?) ON CONFLICT(day) DO UPDATE SET mrr=excluded.mrr,paying=excluded.paying', fdToday(), JSON.stringify(mrr), live.length);
    trend = (await fdAll(env, 'SELECT day,mrr,paying FROM founder_mrr ORDER BY day DESC LIMIT 90')).reverse().map((r) => ({ day: r.day, mrr: parse(r.mrr, {}), paying: r.paying }));
  } catch {}
  return {
    asOf: now, mrr, arr, arpa, paying: live.length, unpriced: rows.filter((r) => r.paid && r.active && !r.month).length,
    byPlan: Object.values(byPlan).sort((a, b) => b.count - a.count), top: top.slice(0, 8), monthly, thisMonth: monthly[monthly.length - 1].cash, lastMonth: monthly[monthly.length - 2].cash, methods,
    dues: fdSum(orgs, 'due'), overdue: orgs.filter((o) => o.overdue).length,
    lapsed: { count: lapsed.length, value: lapsed.reduce((m, r) => fdAdd(m, r.cur, r.month), {}) },
    renewing: { count: soon.length, value: soon.reduce((m, r) => fdAdd(m, r.cur, r.annual ? r.month * 12 : r.month), {}) },
    trend, month: thisM,
  };
}
async function fdRenewals(env) {
  const rows = await fdBillingRows(env), items = [];
  for (const r of rows) {
    const o = r.o; let kind = '', until = '', days = null, est = r.est;
    if (o.vip && o.vipUntil && o.vipUntil !== 'lifetime') { kind = 'vip'; until = o.vipUntil; days = fdGap(until); est = false; }
    else if (r.paid && r.until) { kind = 'plan'; until = r.until; days = r.days; }
    else if (r.lapsedPlan) { kind = 'lapsed'; until = r.until; days = r.days; }
    if (!kind || days == null || days > 90 || days < -60 || (est && days < -7)) continue;
    items.push({ id: o.id, externalId: o.externalId, project: o.project, name: o.name, contact: o.contact, email: r.email, kind, plan: kind === 'lapsed' ? r.lapsedPlan : o.plan, status: o.status, until, days, est, cycle: r.annual ? 'annual' : 'monthly', cur: r.cur, month: fdRound(r.month), renew: fdRound(r.annual ? r.month * 12 : r.month), basis: r.basis, due: o.due, dueCur: o.currency, students: o.students });
  }
  items.sort((a, b) => a.days - b.days);
  const bucket = (f) => { const l = items.filter(f); return { count: l.length, value: l.filter((x) => x.kind !== 'vip').reduce((m, x) => fdAdd(m, x.cur, x.month), {}) }; };
  const timeline = Array.from({ length: 31 }, (_, d) => items.filter((x) => x.kind !== 'lapsed' && x.days === d).length);
  return {
    asOf: Date.now(), items, timeline,
    buckets: { expired: bucket((x) => x.kind === 'lapsed' || (x.kind === 'plan' && x.days < 0)), d3: bucket((x) => x.kind === 'plan' && x.days >= 0 && x.days <= 3), d7: bucket((x) => x.kind === 'plan' && x.days >= 4 && x.days <= 7), d30: bucket((x) => x.kind === 'plan' && x.days >= 8 && x.days <= 30), vip: { count: items.filter((x) => x.kind === 'vip').length, value: {} } },
  };
}

// ---------- payment inbox ----------
// Payments waiting for approval in a project (ClasSphera lists them in every sync). The founder's decision is kept here and
// handed back to the project with its next poll; the project only changes a payment that is still pending, so repeating is harmless.
let FD_PAYQ = false;
async function fdPayqInit(env) {
  if (FD_PAYQ) return;
  await fdRun(env, "CREATE TABLE IF NOT EXISTS founder_payq(key TEXT PRIMARY KEY,project TEXT,pid TEXT,sub TEXT,org TEXT,gateway TEXT,item TEXT,usd REAL,txid TEXT,at TEXT,status TEXT DEFAULT 'pending',decision TEXT DEFAULT '',decided_at INTEGER DEFAULT 0,outcome TEXT DEFAULT '',seen INTEGER DEFAULT 0,resolved_at INTEGER DEFAULT 0)");
  FD_PAYQ = true;
}
async function fdPayqSync(env, pr, list, now) {
  await fdPayqInit(env);
  const db = fdDb(env), rows = list.slice(0, 100).map((x) => ({ pid: fdStr(x && x.id, 60), sub: fdStr(x && x.sub, 80), org: fdStr(x && x.name, 140), gateway: fdStr(x && x.gateway, 40), item: fdStr(x && x.item, 120), usd: fdNum(x && x.usd, 'usd', 1e7), txid: fdStr(x && x.txid, 80), at: fdStr(x && x.at, 40) })).filter((r) => r.pid);
  const writes = rows.map((r) => db.prepare("INSERT INTO founder_payq(key,project,pid,sub,org,gateway,item,usd,txid,at,seen) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET org=excluded.org,gateway=excluded.gateway,item=excluded.item,usd=excluded.usd,txid=excluded.txid,seen=excluded.seen,decision=CASE WHEN founder_payq.status='resolved' THEN '' ELSE founder_payq.decision END,status='pending'").bind(pr.id + ':' + r.pid, pr.id, r.pid, r.sub, r.org, r.gateway, r.item, r.usd, r.txid, r.at, now));
  // what is no longer listed has been settled: by the decision made here, or by someone in the project itself
  writes.push(db.prepare("UPDATE founder_payq SET status='resolved',resolved_at=?,outcome=CASE decision WHEN 'approve' THEN 'approved' WHEN 'reject' THEN 'rejected' ELSE 'other' END WHERE project=? AND status='pending' AND seen<?").bind(now, pr.id, now));
  writes.push(db.prepare("DELETE FROM founder_payq WHERE status='resolved' AND resolved_at<?").bind(now - 90 * 86400000));
  await db.batch(writes);
}
async function fdPayqList(env) {
  await fdPayqInit(env);
  const pending = await fdAll(env, "SELECT key,project,pid,sub,org,gateway,item,usd,txid,at,decision,decided_at FROM founder_payq WHERE status='pending' ORDER BY at ASC LIMIT 200");
  const recent = await fdAll(env, "SELECT key,project,org,gateway,item,usd,txid,outcome,decision,resolved_at FROM founder_payq WHERE status='resolved' AND resolved_at>? ORDER BY resolved_at DESC LIMIT 40", Date.now() - 30 * 86400000);
  const month = new Date().toISOString().slice(0, 7);
  return { asOf: Date.now(), pending, recent, value: fdRound(pending.reduce((a, x) => a + (x.usd || 0), 0)), approvedMonth: recent.filter((x) => x.outcome === 'approved' && new Date(x.resolved_at).toISOString().slice(0, 7) === month).length };
}
async function fdPayqDecide(env, req, b) {
  await fdPayqInit(env);
  const key = fdStr(b.key, 120), d = fdStr(b.decision, 10);
  if (!['approve', 'reject', 'none'].includes(d)) return fail(400, 'Choose approve, reject or none');
  const row = await fdOne(env, "SELECT * FROM founder_payq WHERE key=? AND status='pending'", key);
  if (!row) return fail(404, 'This payment is no longer waiting. Refresh the inbox.');
  await fdRun(env, 'UPDATE founder_payq SET decision=?,decided_at=? WHERE key=?', d === 'none' ? '' : d, d === 'none' ? 0 : Date.now(), key);
  await fdAudit(env, req, 'payment.' + (d === 'none' ? 'undo' : d), row.org, `${row.item} · $${row.usd} · ${row.gateway} · ${row.txid}`, row.project);
  return { ok: true };
}
async function fdPayqOrders(env, project) {
  await fdPayqInit(env);
  return (await fdAll(env, "SELECT pid,decision FROM founder_payq WHERE project=? AND status='pending' AND decision IN ('approve','reject') LIMIT 20", project)).map((r) => ({ id: r.pid, action: r.decision }));
}
// ---------- panic switch ----------
// One ladder for the whole platform: calm, freeze sign-ups, maintenance, lockdown. It only sets the flags the project already obeys.
const FD_LEVELS = ['calm', 'freeze', 'maintenance', 'lockdown'];
async function fdPanicSweep(env) {
  await fdRun(env, "UPDATE founder_projects SET lockdown=0,maintenance=0,signups_off=0,panic_until=0,panic_reason='' WHERE panic_until>0 AND panic_until<?", Date.now());
}
async function fdPanicState(env) {
  await fdPanicSweep(env); await fdPayqInit(env);
  const rows = await fdAll(env, 'SELECT id,name,lockdown,maintenance,signups_off,panic_until,panic_reason,panic_at,last_sync FROM founder_projects ORDER BY name');
  const hist = await fdAll(env, "SELECT at,action,target,detail,project FROM founder_audit WHERE action LIKE 'panic.%' ORDER BY seq DESC LIMIT 15");
  const pend = await fdOne(env, "SELECT COUNT(*) AS n FROM founder_payq WHERE status='pending'");
  return { asOf: Date.now(), payPending: pend ? pend.n : 0, history: hist, projects: rows.map((r) => ({ id: r.id, name: r.name, level: r.lockdown ? 'lockdown' : r.maintenance ? 'maintenance' : r.signups_off ? 'freeze' : 'calm', until: r.panic_until || 0, reason: r.panic_reason || '', since: r.panic_at || 0, lastSync: r.last_sync || 0 })) };
}
async function fdPanicSet(env, req, b) {
  const level = fdStr(b.level, 12), mins = Math.max(0, Math.min(1440, Math.round(Number(b.minutes) || 0))), reason = fdStr(b.reason, 200);
  if (!FD_LEVELS.includes(level)) return fail(400, 'Unknown level');
  const targets = b.project && b.project !== '*' ? await fdAll(env, 'SELECT id,name FROM founder_projects WHERE id=?', fdStr(b.project, 60)) : await fdAll(env, 'SELECT id,name FROM founder_projects');
  if (!targets.length) return fail(404, 'Project not found');
  const now = Date.now(), until = level !== 'calm' && mins ? now + mins * 60000 : 0;
  for (const t of targets) {
    await fdRun(env, 'UPDATE founder_projects SET lockdown=?,maintenance=?,signups_off=?,panic_until=?,panic_reason=?,panic_at=? WHERE id=?', level === 'lockdown' ? 1 : 0, level === 'maintenance' ? 1 : 0, level === 'freeze' ? 1 : 0, until, level === 'calm' ? '' : reason, level === 'calm' ? 0 : now, t.id);
    await fdAudit(env, req, 'panic.' + level, t.name, (mins && level !== 'calm' ? mins + ' min · ' : level === 'calm' ? '' : 'until switched off · ') + reason, t.id);
  }
  return { ok: true, level, until };
}

// =====================================================================================================================
// EMERGENCY SHIELD (additive). Instant incident response for ClasSphera, called from the Control Room.
//   GET  /api/founder/shield?project=classphera   live state (read straight from ClasSphera) + institutions + incident log
//   POST /api/founder/shield  {project, action, minutes, sub, ip, reason, on, confirm}
// It relays to ClasSphera's POST /api/qv/emergency with the same FOUNDER_SYNC_KEY_CLASSPHERA key the other orders use. Unlike the
// panic ladder (which ClasSphera picks up on its next 15 second pull), these take effect the moment the call arrives. Every use is
// written to the hash-chained audit trail. Behind the 5-layer founder sign-in like everything else in /api/founder.
// =====================================================================================================================
const FD_SH_ACT = ['status', 'guard', 'lockdown', 'normal', 'panic', 'clear', 'revoke_all', 'revoke_sub', 'freeze', 'unfreeze', 'block_ip', 'unblock_ip', 'migration'];
const FD_SH_HARD = ['lockdown', 'panic', 'revoke_all', 'clear'];   // these need an explicit confirm from the screen (press and hold)
async function fdShieldCall(app, body) {
  try {
    const r = await fetch(app.base + '/api/qv/emergency', { method: 'POST', headers: { authorization: 'Bearer ' + app.key, 'content-type': 'application/json' }, body: JSON.stringify(body), redirect: 'manual', signal: AbortSignal.timeout(9000) });
    const j = await r.json().catch(() => null);
    if (r.ok && j && j.ok) return { ok: true, data: j };
    return { ok: false, why: r.status === 403 ? 'key' : r.status === 404 ? 'old' : r.status === 503 ? 'config' : 'error', msg: (j && j.error) || '' };
  } catch { return { ok: false, why: 'network', msg: '' }; }
}
const FD_SH_WHY = { key: 'ClasSphera rejected the key. Make sure ClasSphera has EMERGENCY_KEY (or QVMPXT_SYNC_KEY) equal to FOUNDER_SYNC_KEY_CLASSPHERA here.', old: 'ClasSphera has no Emergency Shield yet. Deploy the new ClasSphera _worker.js.', config: 'ClasSphera has no emergency key. Set EMERGENCY_KEY or QVMPXT_SYNC_KEY (32+ characters) there.', network: 'ClasSphera could not be reached.', error: 'ClasSphera did not accept the request.', nokey: 'FOUNDER_SYNC_KEY_CLASSPHERA is not set here (32+ characters), or the project has no address.' };
async function fdShield(env, req, key, b, url) {
  if (key !== 'GET /shield' && key !== 'POST /shield') return null;
  const get = key === 'GET /shield', pid = fdStr(get ? url.searchParams.get('project') : b.project, 60) || 'classphera';
  const pr = await fdOne(env, 'SELECT * FROM founder_projects WHERE id=?', pid); if (!pr) return fail(404, 'Project not found');
  const app = fdApp(env, pr);
  if (get) {
    const orgs = await fdAll(env, "SELECT external_id,name,status FROM founder_orgs WHERE project=? AND external_id!='' AND external_id NOT LIKE '%#%' AND status!='kicked' ORDER BY name LIMIT 500", pid);
    const hist = await fdAll(env, "SELECT at,action,target,detail,ip FROM founder_audit WHERE action LIKE 'shield.%' AND project=? ORDER BY seq DESC LIMIT 30", pid);
    const projects = (await fdAll(env, 'SELECT id,name FROM founder_projects ORDER BY builtin DESC,created')).filter((x) => fdApp(env, x) || x.id === pid).map((x) => ({ id: x.id, name: x.name }));
    let live = null, why = '', msg = '';
    if (!app) why = 'nokey'; else { const r = await fdShieldCall(app, { action: 'status' }); if (r.ok) live = r.data; else { why = r.why; msg = r.msg; } }
    return json({ asOf: Date.now(), project: { id: pr.id, name: pr.name }, projects, live, why, whyText: why ? (FD_SH_WHY[why] || '') + (msg && why !== 'config' && why !== 'key' ? ' (' + msg + ')' : '') : '', orgs, history: hist });
  }
  const act = fdStr(b.action, 20); if (!FD_SH_ACT.includes(act) || act === 'status') return fail(400, 'Unknown action');
  if (FD_SH_HARD.includes(act) && b.confirm !== true) return fail(400, 'Confirmation required');
  const sub = fdStr(b.sub, 40).toLowerCase(), ip = fdStr(b.ip, 45), reason = fdStr(b.reason, 200), mins = Math.max(0, Math.min(43200, Math.round(Number(b.minutes) || 0)));
  const body = { action: act, reason: reason ? reason + ' (from the Control Room)' : 'from the Control Room' };
  if (['revoke_sub', 'freeze', 'unfreeze'].includes(act)) { if (!/^[a-z0-9-]{2,40}$/.test(sub)) return fail(400, 'Choose an institution'); body.sub = sub; }
  if (['block_ip', 'unblock_ip'].includes(act)) { if (!fdIpOk(ip)) return fail(400, 'Enter a valid IP address'); body.ip = ip; }
  if (['guard', 'lockdown', 'panic', 'freeze', 'block_ip'].includes(act)) body.minutes = mins || (act === 'block_ip' ? 1440 : 0);
  if (act === 'migration') body.on = b.on === true;
  const target = sub || ip || pr.name, detail = [mins && body.minutes ? mins + ' min' : '', act === 'migration' ? (body.on ? 'allowed' : 'closed') : '', reason].filter(Boolean).join(' · ');
  if (!app) { await fdAudit(env, req, 'shield.failed', act + ' · ' + target, FD_SH_WHY.nokey, pid); return fail(503, FD_SH_WHY.nokey); }
  const r = await fdShieldCall(app, body);
  if (!r.ok) {
    await fdAudit(env, req, 'shield.failed', act + ' · ' + target, (FD_SH_WHY[r.why] || '') + (r.msg ? ' ' + r.msg : ''), pid);
    return fail(502, (FD_SH_WHY[r.why] || 'ClasSphera did not accept the request.') + (['guard', 'lockdown', 'panic'].includes(act) ? ' Fallback: in the Cloudflare dashboard set the ClasSphera variable EMERGENCY_MODE to ' + (act === 'guard' ? 'guard' : 'lockdown') + '.' : ''), { why: r.why });
  }
  await fdAudit(env, req, 'shield.' + act, target, detail, pid);
  return json({ ok: true, live: r.data });
}

// =====================================================================================================================
// OFFICIAL PUSH + INBOX (additive). 11 High-Command message kinds, standard Web Push (RFC 8030 / 8291 / 8292) with no
// outside service or library, a private "Official Inbox" page per institution, delivery and read receipts.
//   Public  GET /inbox   GET /inbox-sw.js   GET /inbox.webmanifest   /api/inbox/{data,subscribe,unsubscribe,read,ack}
//   Project GET /api/projects/push-key       POST /api/projects/push-subscriptions {external_id, subscription, remove?}
// Optional variables: PUSH_SUBJECT (mailto: or https: contact for push services), PUSH_BATCH (pushes per request, default 12;
// raise it to 40 or more on the Workers Paid plan). Signing keys are created once and kept in D1 (table founder_kv).
// =====================================================================================================================
const FD_MSG_META = {
  notice: { label: 'Official Notice', bn: 'অফিসিয়াল নোটিশ', emoji: '📢', color: '#6366F1' },
  payment: { label: 'Payment Reminder', bn: 'পেমেন্ট রিমাইন্ডার', emoji: '💳', color: '#F59E0B', urgent: true },
  appreciation: { label: 'Appreciation & Praise', bn: 'বিশেষ প্রশংসা', emoji: '🌟', color: '#10B981' },
  warning: { label: 'Red Warning', bn: 'জরুরি সতর্কবার্তা', emoji: '🚨', color: '#F43F5E', urgent: true },
  gift: { label: 'Special Gift', bn: 'বিশেষ উপহার', emoji: '🎁', color: '#EC4899' },
  greeting: { label: 'Warm Greetings', bn: 'শুভেচ্ছা বার্তা', emoji: '💐', color: '#14B8A6' },
  congrats: { label: 'Congratulations', bn: 'অভিনন্দন', emoji: '🎉', color: '#8B5CF6' },
  festival: { label: 'Festival Wishes', bn: 'উৎসবের শুভেচ্ছা', emoji: '🌙', color: '#EAB308' },
  update: { label: 'Product Update', bn: 'নতুন আপডেট', emoji: '🚀', color: '#06B6D4' },
  offer: { label: 'Exclusive Offer', bn: 'বিশেষ অফার', emoji: '🏷️', color: '#F97316' },
  invitation: { label: 'Invitation', bn: 'আমন্ত্রণ', emoji: '💌', color: '#3B82F6' },
};
const FD_MSG_KINDS = Object.fromEntries(Object.entries(FD_MSG_META).map(([k, v]) => [k, v.label]));
const fdKind = (k) => (Object.prototype.hasOwnProperty.call(FD_MSG_META, k) ? k : 'notice');
const FD_PUSH_TTL = 28 * 86400;   // an offline device receives the message when it comes back, for up to 28 days
const FD_BACKOFF = [60000, 300000, 1800000, 7200000, 21600000];
const FD_BADGE = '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';

async function fdKv(env, k, make) {
  let r = await fdOne(env, 'SELECT v FROM founder_kv WHERE k=?', k);
  if (!r && make) { await fdRun(env, 'INSERT OR IGNORE INTO founder_kv(k,v) VALUES(?,?)', k, await make()); r = await fdOne(env, 'SELECT v FROM founder_kv WHERE k=?', k); }
  return r ? r.v : '';
}
async function fdVapid(env) {
  return JSON.parse(await fdKv(env, 'vapid', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    return JSON.stringify({ pub: b64u(await crypto.subtle.exportKey('raw', pair.publicKey)), jwk: await crypto.subtle.exportKey('jwk', pair.privateKey) });
  }));
}
const fdInboxSecret = (env) => fdKv(env, 'inbox_secret', async () => b64u(crypto.getRandomValues(new Uint8Array(32))));
async function fdInboxToken(env, orgId, secret, ver) {
  secret = secret || await fdInboxSecret(env); if (ver === undefined) ver = await fdKv(env, 'inboxv:' + orgId);
  return orgId + '.' + (await hmac(secret, 'inbox:' + orgId + ':' + (ver || ''))).slice(0, 32);
}
async function fdInboxOrg(env, token) {
  const t = String(token || ''), id = t.split('.')[0];
  if (!/^[\w-]{1,60}$/.test(id) || !safeEq(t, await fdInboxToken(env, id))) throw httpErr(404, 'This inbox link is not valid any more. Ask QVMPXT for a new one.');
  const o = await fdOne(env, 'SELECT o.id,o.project,o.external_id,o.name,o.status,o.created,p.name pname FROM founder_orgs o LEFT JOIN founder_projects p ON p.id=o.project WHERE o.id=?', id);
  if (!o || o.status === 'kicked') throw httpErr(410, 'This inbox is closed.');
  return o;
}

// only real browser push services are ever contacted
function fdEndpointOk(v) {
  try {
    const u = new URL(v);
    return u.protocol === 'https:' && !u.username && !u.password && !u.port && v.length <= 1000
      && /(^|\.)(fcm\.googleapis\.com|android\.googleapis\.com|push\.services\.mozilla\.com|notify\.windows\.com|push\.apple\.com)$/.test(u.hostname);
  } catch { return false; }
}
function fdSubClean(s) {
  const endpoint = String((s && s.endpoint) || ''), p256dh = String((s && s.keys && s.keys.p256dh) || ''), auth = String((s && s.keys && s.keys.auth) || '');
  if (!fdEndpointOk(endpoint) || !/^[A-Za-z0-9_-]{87}=?$/.test(p256dh) || !/^[A-Za-z0-9_-]{22}(==)?$/.test(auth)) throw httpErr(400, 'This browser sent an unusable push subscription');
  return { endpoint, p256dh, auth };
}
async function fdSubSave(env, o, s, source) {
  const id = await sha(s.endpoint + '|' + o.id), now = Date.now();
  const fresh = !await fdOne(env, 'SELECT 1 x FROM founder_push WHERE id=?', id);
  await fdRun(env, 'INSERT INTO founder_push(id,project,org,source,endpoint,p256dh,auth,created) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET p256dh=excluded.p256dh,auth=excluded.auth,source=excluded.source,fails=0', id, o.project, o.id, source, s.endpoint, s.p256dh, s.auth, now);
  await fdRun(env, 'DELETE FROM founder_push WHERE org=?1 AND id NOT IN (SELECT id FROM founder_push WHERE org=?1 ORDER BY created DESC LIMIT 30)', o.id);
  return { id, fresh };
}

// ---------- Web Push: payload encryption (aes128gcm) and VAPID signature ----------
const fdCat = (...a) => { const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { out.set(x, i); i += x.length; } return out; };
const fdMac = async (k, d) => new Uint8Array(await hmacRaw(k, d));
async function fdEncrypt(sub, text) {
  const uaPub = unb64u(sub.p256dh), authSecret = unb64u(sub.auth);
  const ua = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const as = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', as.publicKey));
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: ua }, as.privateKey, 256));
  const ikm = await fdMac(await fdMac(authSecret, shared), fdCat(enc.encode('WebPush: info\0'), uaPub, asPub, new Uint8Array([1])));
  const salt = crypto.getRandomValues(new Uint8Array(16)), prk = await fdMac(salt, ikm);
  const cek = (await fdMac(prk, enc.encode('Content-Encoding: aes128gcm\0\x01'))).slice(0, 16), nonce = (await fdMac(prk, enc.encode('Content-Encoding: nonce\0\x01'))).slice(0, 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, fdCat(enc.encode(text), new Uint8Array([2]))));
  return fdCat(salt, new Uint8Array([0, 0, 16, 0, 65]), asPub, ct);
}
async function fdVapidHeader(vapid, endpoint, subject, cache) {
  const aud = new URL(endpoint).origin; if (cache.has(aud)) return cache.get(aud);
  const part = (o) => b64u(enc.encode(JSON.stringify(o))), head = part({ typ: 'JWT', alg: 'ES256' }) + '.' + part({ aud, exp: Math.floor(Date.now() / 1000) + 43200, sub: subject });
  const key = await crypto.subtle.importKey('jwk', vapid.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const v = `vapid t=${head}.${b64u(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head)))}, k=${vapid.pub}`;
  cache.set(aud, v); return v;
}
async function fdPushOne(vapid, subject, cache, sub, payload, urgent) {
  try {
    const r = await fetch(sub.endpoint, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(8000), body: await fdEncrypt(sub, JSON.stringify(payload)),
      headers: { authorization: await fdVapidHeader(vapid, sub.endpoint, subject, cache), 'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream', ttl: String(FD_PUSH_TTL), urgency: urgent ? 'high' : 'normal' } });
    return r.status;
  } catch { return 0; }
}
const fdClip = (s, bytes) => { let out = '', n = 0; for (const c of String(s)) { n += enc.encode(c).length; if (n > bytes) return out + '…'; out += c; } return out; };
function fdPayload(msg, extra) {
  const k = fdKind(msg.kind), meta = FD_MSG_META[k], sender = msg.sender || 'QVMPXT';
  return { v: 1, id: msg.id, kind: k, sender, emoji: meta.emoji, color: meta.color, label: meta.label, labelBn: meta.bn, urgent: !!meta.urgent,
    title: fdClip(`${sender} · ${meta.emoji} ${msg.title}`, 220), body: fdClip(`${meta.bn}\n${msg.body}`, 1600), at: msg.at, ...extra };
}
async function fdSubject(env) {
  const s = String(env.PUSH_SUBJECT || ''); if (/^(mailto:|https:\/\/)/.test(s)) return s;
  const base = String(env.PUBLIC_URL || '') || await fdKv(env, 'base');
  return /^https:\/\//.test(base) ? base : emailOk(env.OWNER_EMAIL) ? 'mailto:' + env.OWNER_EMAIL : 'https://qvmpxt.org';
}
// sends what is waiting. The claim is one atomic statement, so two requests never push the same delivery twice.
async function fdDrain(env) {
  const now = Date.now(), batch = Math.max(1, Math.min(90, Number(env.PUSH_BATCH) || 12));
  const jobs = await fdAll(env, "UPDATE founder_dlv SET next_at=?1,tries=tries+1 WHERE id IN (SELECT id FROM founder_dlv WHERE status='queued' AND next_at<=?2 ORDER BY at LIMIT ?3) RETURNING id,msg,sub,org,tries", now + 90000, now, batch);
  if (!jobs.length) return 0;
  const marks = (a) => a.map(() => '?').join(','), ids = (f) => [...new Set(jobs.map(f))];
  const m = ids((j) => j.msg), s = ids((j) => j.sub), g = ids((j) => j.org);
  const msgs = new Map((await fdAll(env, `SELECT * FROM founder_msgs WHERE id IN (${marks(m)})`, ...m)).map((x) => [x.id, x]));
  const subs = new Map((await fdAll(env, `SELECT * FROM founder_push WHERE id IN (${marks(s)})`, ...s)).map((x) => [x.id, x]));
  const orgs = new Map((await fdAll(env, `SELECT id,status FROM founder_orgs WHERE id IN (${marks(g)})`, ...g)).map((x) => [x.id, x]));
  const vapid = await fdVapid(env), subject = await fdSubject(env), secret = await fdInboxSecret(env), cache = new Map(), db = fdDb(env), writes = [], links = new Map();
  const vers = new Map((await fdAll(env, `SELECT k,v FROM founder_kv WHERE k IN (${marks(g)})`, ...g.map((x) => 'inboxv:' + x))).map((x) => [x.k.slice(7), x.v]));
  for (const id of g) links.set(id, await fdInboxToken(env, id, secret, vers.get(id) || ''));
  const end = (j, status, code) => writes.push(db.prepare('UPDATE founder_dlv SET status=?,code=?,sent_at=? WHERE id=?').bind(status, code, status === 'sent' ? Date.now() : 0, j.id));
  const work = async (j) => {
    const msg = msgs.get(j.msg), sub = subs.get(j.sub), o = orgs.get(j.org);
    if (!msg || !sub || !o || o.status === 'kicked') return end(j, 'cancelled', 0);
    const url = sub.source === 'inbox' ? `/inbox?m=${msg.id}#t=${links.get(j.org)}` : `/?qvmsg=${msg.id}`;
    const code = await fdPushOne(vapid, subject, cache, sub, fdPayload(msg, { url, receipt: j.id }), !!FD_MSG_META[fdKind(msg.kind)].urgent);
    if (code >= 200 && code < 300) { end(j, 'sent', code); writes.push(db.prepare('UPDATE founder_push SET ok_at=?,fails=0 WHERE id=?').bind(Date.now(), sub.id)); }
    else if (code === 404 || code === 410) { end(j, 'gone', code); writes.push(db.prepare('DELETE FROM founder_push WHERE id=?').bind(sub.id)); }
    else if ((code === 0 || code === 429 || code >= 500) && j.tries <= FD_BACKOFF.length) writes.push(db.prepare('UPDATE founder_dlv SET next_at=?,code=? WHERE id=?').bind(Date.now() + FD_BACKOFF[j.tries - 1], code, j.id));
    else { end(j, 'failed', code); writes.push(db.prepare('UPDATE founder_push SET fails=fails+1 WHERE id=?').bind(sub.id)); }
  };
  for (let i = 0; i < jobs.length; i += 6) await Promise.all(jobs.slice(i, i + 6).map(work));
  if (writes.length) await db.batch(writes);
  return jobs.length;
}
let FD_TICK = 0;
async function fdPushTick(env, force) {
  if (!fdDb(env) || (!force && Date.now() - FD_TICK < 30000)) return;
  FD_TICK = Date.now(); await fdDrain(env);   // no schema work on visitor traffic; before the first founder or inbox request there is nothing to send
}
// one delivery row for every registered device of every recipient
const fdEnqueue = (env, msgId, project, target) => fdRun(env, "INSERT INTO founder_dlv(id,msg,sub,org,status,tries,next_at,at) SELECT lower(hex(randomblob(16))),?1,s.id,s.org,'queued',0,0,?2 FROM founder_push s JOIN founder_orgs o ON o.id=s.org WHERE s.project=?3 AND o.status!='kicked' AND (?4='*' OR o.external_id=?4 OR o.id=?4)", msgId, Date.now(), project, target);
// ---------- project apps: a connected app (ClasSphera) delivers through the push permission its own users already gave ----------
function fdApp(env, pr) {
  const id = String((pr && pr.id) || ''), key = /^[a-z0-9-]+$/.test(id) ? String(env['FOUNDER_SYNC_KEY_' + id.toUpperCase().replace(/-/g, '_')] || '') : '';
  if (key.length < 32) return null;
  let base = id === 'classphera' ? 'https://classphera.pages.dev' : '';
  try { const u = new URL(String(pr.url || '')); if (u.protocol === 'https:') base = u.origin; } catch {}
  return base ? { base, key } : null;
}
async function fdAppCall(app, body) {
  try {
    const r = await fetch(app.base + '/api/qv/push', { method: 'POST', headers: { authorization: 'Bearer ' + app.key, 'content-type': 'application/json' }, body: JSON.stringify(body), redirect: 'manual', signal: AbortSignal.timeout(body.dry ? 6000 : 12000) });
    const j = await r.json().catch(() => null);
    return r.ok && j && j.ok ? j : { ok: false, why: r.status === 403 ? 'key' : r.status === 404 || r.ok ? 'old' : 'error' };
  } catch { return { ok: false, why: 'network' }; }
}
// one row per app device, so the ordinary delivery statistics cover the app too; the ids are fixed, so reports in any order never double count
const fdAppRow = (db, msg, org, i, ack) => db.prepare("INSERT OR IGNORE INTO founder_dlv(id,msg,sub,org,status,tries,next_at,at,sent_at,ack_at) VALUES(?,?,'app',?,'sent',1,0,?,?,?)").bind(`app:${msg}:${org}:${i}`, msg, org, Date.now(), Date.now(), ack || 0);
async function fdAppReport(env, project, items) {
  const list = (Array.isArray(items) ? items : []).slice(0, 20).map((x) => ({ id: fdStr(x && x.id, 40), ext: fdStr(x && x.external_id, 80), event: String((x && x.event) || ''), n: Math.max(1, Math.min(60, parseInt(x && x.n, 10) || 1)) })).filter((x) => x.id && x.ext);
  if (!list.length) return;
  const marks = (a) => a.map(() => '?').join(','), ids = [...new Set(list.map((x) => x.id))], exts = [...new Set(list.map((x) => x.ext))];
  const msgs = new Set((await fdAll(env, `SELECT id FROM founder_msgs WHERE project=? AND id IN (${marks(ids)})`, project, ...ids)).map((x) => x.id));
  const orgs = new Map((await fdAll(env, `SELECT id,external_id FROM founder_orgs WHERE project=? AND external_id IN (${marks(exts)})`, project, ...exts)).map((x) => [x.external_id, x.id]));
  const db = fdDb(env), writes = [];
  for (const x of list) {
    const org = orgs.get(x.ext); if (!org || !msgs.has(x.id)) continue;
    if (x.event === 'sent') for (let i = 0; i < x.n && writes.length < 40; i++) writes.push(fdAppRow(db, x.id, org, i));
    else if (x.event === 'read') writes.push(db.prepare('INSERT OR IGNORE INTO founder_reads(msg,org,at) VALUES(?,?,?)').bind(x.id, org, Date.now()));
    else if (x.event === 'delivered') {
      const u = await fdRun(env, "UPDATE founder_dlv SET ack_at=? WHERE id=(SELECT id FROM founder_dlv WHERE msg=? AND org=? AND sub='app' AND ack_at=0 LIMIT 1)", Date.now(), x.id, org);
      if (!(u.meta && u.meta.changes)) { const c = await fdOne(env, "SELECT COUNT(*) n FROM founder_dlv WHERE msg=? AND org=? AND sub='app'", x.id, org); await fdAppRow(db, x.id, org, c.n, Date.now()).run(); }
    }
  }
  if (writes.length) await db.batch(writes);
}
async function fdMsgList(env) {
  const messages = (await fdAll(env, 'SELECT * FROM founder_msgs ORDER BY at DESC LIMIT 60')).map((x) => ({ ...x, report: parse(x.report, null) }));
  const stats = new Map((await fdAll(env, "SELECT msg,COUNT(*) devices,SUM(status='sent' OR ack_at>0) sent,SUM(ack_at>0) delivered,SUM(status='queued') queued,SUM(status IN ('failed','gone')) failed FROM founder_dlv WHERE msg IN (SELECT id FROM founder_msgs ORDER BY at DESC LIMIT 60) GROUP BY msg")).map((x) => [x.msg, x]));
  const reads = new Map((await fdAll(env, 'SELECT msg,COUNT(*) n FROM founder_reads WHERE msg IN (SELECT id FROM founder_msgs ORDER BY at DESC LIMIT 60) GROUP BY msg')).map((x) => [x.msg, x.n]));
  return messages.map((x) => ({ ...x, push: stats.get(x.id) || { devices: 0, sent: 0, delivered: 0, queued: 0, failed: 0 }, reads: reads.get(x.id) || 0 }));
}
async function fdReach(env, base, project, target) {
  const rows = await fdAll(env, "SELECT o.id,o.name,(SELECT COUNT(*) FROM founder_push s WHERE s.org=o.id) devices FROM founder_orgs o WHERE o.project=?1 AND o.status!='kicked' AND (?2='*' OR o.external_id=?2 OR o.id=?2) ORDER BY devices DESC,o.name LIMIT 500", project, target);
  const out = { institutions: rows.length, reachable: rows.filter((r) => r.devices).length, devices: rows.reduce((a, r) => a + r.devices, 0) };
  if (target !== '*' && rows.length === 1) { out.org = { id: rows[0].id, name: rows[0].name }; out.link = `${base}/inbox#t=${await fdInboxToken(env, rows[0].id)}`; }
  return out;
}
async function fdOrgMsgs(env, o, limit) {
  return fdAll(env, "SELECT m.id,m.kind,m.title,m.body,m.sender,m.at,m.target,(SELECT at FROM founder_reads r WHERE r.msg=m.id AND r.org=?1) read_at,(SELECT COUNT(*) FROM founder_dlv d WHERE d.msg=m.id AND d.org=?1 AND d.ack_at>0) delivered FROM founder_msgs m WHERE m.project=?2 AND (m.target=?1 OR (?3!='' AND m.target=?3) OR (m.target='*' AND m.at>=?4)) AND m.at>?5 AND COALESCE(m.channel,'')!='email' ORDER BY m.at DESC LIMIT ?6",
    o.id, o.project, o.external_id || '', (o.created || 0) - 30 * 86400000, Date.now() - 180 * 86400000, limit);
}

// ---------- public inbox API (the private link is the key; nothing else is readable with it) ----------
async function fdInboxApi(req, env, ctx, url) {
  if (!fdDb(env)) return fail(503, 'Database is not bound');
  // the full schema check costs many queries: run it only when the tables are really missing
  await fdOne(env, 'SELECT sender,channel,report FROM founder_msgs LIMIT 1').catch(() => fdInit(env));
  const p = url.pathname.slice('/api/inbox/'.length), open = p === 'ack';   // the receipt may come from a project's own service worker
  const allow = (res) => { if (!open) return res; const h = new Headers(res.headers); h.set('access-control-allow-origin', '*'); return new Response(res.body, { status: res.status, headers: h }); };
  if (req.method !== 'POST') return fail(405, 'Use POST');
  if (limited(req, open ? 'inboxack' : 'inbox', open ? 120 : 60, 60000)) return allow(fail(429, 'Too many requests. Try again in a minute.'));
  const text = await req.text(); if (text.length > 6000) return fail(413, 'Payload too large');
  const b = parse(text, null); if (!b || typeof b !== 'object') return fail(400, 'Invalid JSON body');
  if (p === 'ack') {
    const d = String(b.d || ''); if (!/^[a-f0-9]{32}$/.test(d)) return allow(fail(400, 'Unknown receipt'));
    await fdRun(env, 'UPDATE founder_dlv SET ack_at=? WHERE id=? AND ack_at=0', Date.now(), d);
    return allow(json({ ok: true }));
  }
  const o = await fdInboxOrg(env, b.t);
  if (p === 'data') {
    background(ctx, fdPushTick(env));
    const messages = await fdOrgMsgs(env, o, 60);
    return json({ org: { name: o.name, project: o.pname || o.project }, key: (await fdVapid(env)).pub,
      messages: messages.map((x) => { const k = fdKind(x.kind), v = FD_MSG_META[k]; return { id: x.id, kind: k, emoji: v.emoji, color: v.color, label: v.label, labelBn: v.bn, title: x.title, body: x.body, sender: x.sender || 'QVMPXT', at: x.at, read: !!x.read_at }; }) });
  }
  if (p === 'subscribe') {
    const s = fdSubClean(b.subscription), saved = await fdSubSave(env, o, s, 'inbox');
    let welcome = 0;
    if (saved.fresh || b.test) {
      const sender = o.pname || 'QVMPXT';
      welcome = await fdPushOne(await fdVapid(env), await fdSubject(env), new Map(), s, fdPayload({ id: 'welcome', kind: 'greeting', sender, title: 'নোটিফিকেশন চালু হয়েছে', body: `${o.name}: এখন থেকে ${sender}-এর অফিসিয়াল বার্তা এই ডিভাইসে পৌঁছাবে।`, at: Date.now() }, { url: `/inbox#t=${b.t}` }), false);
      if (!await fdKv(env, 'base')) await fdRun(env, 'INSERT OR IGNORE INTO founder_kv(k,v) VALUES(?,?)', 'base', baseOf(env, url));
    }
    if (saved.fresh) await fdAct(env, o, 'Push notifications turned on (Official Inbox)');
    return json({ ok: true, welcome: welcome >= 200 && welcome < 300 });
  }
  if (p === 'unsubscribe') { await fdRun(env, 'DELETE FROM founder_push WHERE id=?', await sha(String(b.endpoint || '') + '|' + o.id)); return json({ ok: true }); }
  if (p === 'read') {
    const ids = (Array.isArray(b.ids) ? b.ids : []).map((x) => String(x)).slice(0, 60), mine = new Set((await fdOrgMsgs(env, o, 60)).filter((x) => !x.read_at).map((x) => x.id)), db = fdDb(env);
    const w = ids.filter((x) => mine.has(x)).slice(0, 30).map((x) => db.prepare('INSERT OR IGNORE INTO founder_reads(msg,org,at) VALUES(?,?,?)').bind(x, o.id, Date.now()));
    if (w.length) await db.batch(w);
    return json({ ok: true });
  }
  return fail(404, 'Not found');
}

// ---------- the inbox page, its service worker and app manifest ----------
const FD_INBOX_SW = `// QVMPXT Official Inbox service worker
const C='qv-inbox-v1';
self.addEventListener('install',e=>e.waitUntil(caches.open(C).then(c=>c.addAll(['/inbox','/icon-192.png','/push-badge.png'])).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{const r=e.request,u=new URL(r.url);if(r.method!=='GET'||u.origin!==location.origin)return;
 if(r.mode==='navigate'&&u.pathname==='/inbox')e.respondWith(fetch(r).then(x=>{if(x.ok){const k=x.clone();caches.open(C).then(c=>c.put('/inbox',k))}return x}).catch(()=>caches.match('/inbox')));
 else if(u.pathname==='/icon-192.png'||u.pathname==='/push-badge.png')e.respondWith(caches.match(u.pathname).then(h=>h||fetch(r)))});
self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch{}
 e.waitUntil((async()=>{
  await self.registration.showNotification(d.title||'QVMPXT',{body:d.body||'নতুন অফিসিয়াল বার্তা',icon:'/icon-192.png',badge:'/push-badge.png',tag:'qv-'+(d.id||Date.now()),renotify:true,timestamp:d.at||Date.now(),requireInteraction:!!d.urgent,vibrate:d.urgent?[220,90,220,90,320]:[120,60,120],lang:'bn',data:{url:d.url||'/inbox',id:d.id},actions:[{action:'open',title:'বার্তা খুলুন'},{action:'later',title:'পরে'}]});
  const all=await self.clients.matchAll({type:'window',includeUncontrolled:true});all.forEach(c=>c.postMessage({qv:'new',id:d.id}));
  if(navigator.setAppBadge)navigator.setAppBadge().catch(()=>{});
  if(d.receipt)await fetch('/api/inbox/ack',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({d:d.receipt})}).catch(()=>{});
 })())});
self.addEventListener('notificationclick',e=>{e.notification.close();if(e.action==='later')return;
 const url=new URL((e.notification.data&&e.notification.data.url)||'/inbox',location.origin);
 e.waitUntil((async()=>{const all=await self.clients.matchAll({type:'window',includeUncontrolled:true}),w=all.find(c=>new URL(c.url).pathname==='/inbox');
  if(w){await w.focus();w.postMessage({qv:'open',url:url.href});return}await self.clients.openWindow(url.href)})())});`;
const FD_INBOX_PAGE = "<!doctype html><html lang=\"bn\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\"><meta name=\"theme-color\" content=\"#03050C\"><meta name=\"apple-mobile-web-app-capable\" content=\"yes\"><title>QVMPXT Official Inbox</title><link rel=\"icon\" href=\"/icon-192.png\"><link rel=\"apple-touch-icon\" href=\"/icon-192.png\">\n<style>\n:root{--bg:#03050C;--cd:#0D1324;--bd:rgba(148,163,184,.16);--tx:#F1F5F9;--mu:#94A3B8;--gd:#FBBF24}\n*{box-sizing:border-box;margin:0;padding:0}body{background:radial-gradient(900px 420px at 80% -10%,rgba(99,102,241,.22),transparent),radial-gradient(700px 400px at 0 0,rgba(245,158,11,.12),transparent),var(--bg);color:var(--tx);font:15px/1.6 system-ui,-apple-system,\"Noto Sans Bengali\",sans-serif;min-height:100vh;padding:16px 16px calc(40px + env(safe-area-inset-bottom))}\nmain{max-width:620px;margin:auto;display:grid;gap:12px}\nheader{display:flex;gap:12px;align-items:center;padding:6px 0}header img{width:46px;height:46px;border-radius:13px;border:1px solid var(--bd)}header div{min-width:0}h1{font-size:18px;line-height:1.35;overflow-wrap:anywhere}header small{color:var(--mu);font-size:12.5px}\n.seal{display:inline-block;padding:3px 11px;border-radius:99px;background:linear-gradient(135deg,#F59E0B,#FDE68A);color:#1a1205;font-weight:800;font-size:11px;letter-spacing:.02em}\n.box{background:linear-gradient(180deg,rgba(255,255,255,.04),transparent),var(--cd);border:1px solid var(--bd);border-radius:18px;padding:16px}\n.box p{color:var(--mu);font-size:13.5px;margin:4px 0 0}.box b{font-size:15px}\nbutton{font:inherit;cursor:pointer;border:0;border-radius:12px;padding:11px 18px;font-weight:700}\n.go{width:100%;margin-top:12px;background:linear-gradient(135deg,#F59E0B,#FBBF24);color:#1a1205}.gh{background:rgba(255,255,255,.07);color:var(--tx);border:1px solid var(--bd);font-size:13px;padding:7px 13px;margin-top:10px;margin-inline-end:6px}\nbutton:disabled{opacity:.6}button:focus-visible,.m:focus-visible{outline:2px solid var(--gd);outline-offset:2px}\n.m{display:grid;grid-template-columns:46px 1fr;gap:12px;text-align:start;width:100%;color:var(--tx);background:var(--cd);border:1px solid var(--bd);border-radius:18px;padding:14px;position:relative;overflow:hidden;font-weight:400}\n.m:before{content:\"\";position:absolute;inset:0 auto 0 0;width:3px;background:var(--c)}.m.un{border-color:color-mix(in srgb,var(--c) 55%,transparent);background:linear-gradient(120deg,color-mix(in srgb,var(--c) 16%,transparent),transparent 70%),var(--cd)}\n.ic{width:46px;height:46px;border-radius:14px;display:grid;place-items:center;font-size:23px;background:color-mix(in srgb,var(--c) 20%,transparent)}\n.m small{display:block;color:var(--mu);font-size:11.5px}.m small i{font-style:normal;font-weight:800;color:var(--c)}.m strong{display:block;font-size:15px;line-height:1.45;overflow-wrap:anywhere}.m span.pv{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;color:var(--mu);font-size:13px;overflow-wrap:anywhere}\n.dot{position:absolute;top:14px;inset-inline-end:14px;width:9px;height:9px;border-radius:50%;background:var(--c);box-shadow:0 0 10px var(--c)}\ndialog{margin:auto;width:min(560px,calc(100vw - 24px));max-height:90vh;border:1px solid color-mix(in srgb,var(--c) 60%,transparent);border-radius:24px;background:linear-gradient(180deg,color-mix(in srgb,var(--c) 22%,var(--cd)),var(--cd) 55%);color:var(--tx);padding:26px 22px;text-align:center;overflow-y:auto}\ndialog::backdrop{background:rgba(2,4,10,.82);backdrop-filter:blur(6px)}dialog[open]{animation:up .35s ease}@keyframes up{from{transform:translateY(24px);opacity:0}}@media(prefers-reduced-motion:reduce){dialog[open]{animation:none}}\ndialog .big{font-size:58px;line-height:1.2}dialog h2{font-size:20px;line-height:1.5;margin:8px 0;overflow-wrap:anywhere}dialog .tx{white-space:pre-wrap;text-align:start;overflow-wrap:anywhere;margin:16px 0;padding-top:16px;border-top:1px solid var(--bd)}dialog small{color:var(--mu);display:block}\n.emp{text-align:center;color:var(--mu);padding:34px 10px}[hidden]{display:none!important}\n</style></head><body><main>\n<header><img src=\"/icon-192.png\" alt=\"QVMPXT\"><div><h1 id=\"nm\">অফিসিয়াল ইনবক্স</h1><small id=\"sb\">QVMPXT Official Inbox</small></div></header>\n<div id=\"off\" class=\"box\" hidden><b>📴 আপনি অফলাইনে আছেন</b><p>আগে লোড হওয়া বার্তা নিচে দেখা যাচ্ছে। নতুন পুশ ইন্টারনেট ফিরলে পৌঁছাবে।</p></div>\n<section id=\"pu\" class=\"box\" hidden></section>\n<div id=\"ls\"><div class=\"emp\">লোড হচ্ছে…</div></div>\n</main><dialog id=\"dg\" style=\"--c:#6366F1\"></dialog>\n<script>\n(()=>{\nconst $=s=>document.querySelector(s),E=s=>String(s==null?'':s).replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\nconst get=k=>{try{return localStorage.getItem(k)||''}catch{return''}},set=(k,v)=>{try{localStorage.setItem(k,v)}catch{}};\nlet T=new URLSearchParams(location.hash.slice(1)).get('t')||'';if(T)set('qvin_t',T);else T=get('qvin_t');\nlet D=null,want=new URLSearchParams(location.search).get('m'),reg=null,subbed=false,msg='';\nconst when=t=>new Date(t).toLocaleString('bn-BD',{day:'numeric',month:'short',year:'numeric',hour:'numeric',minute:'2-digit'});\nconst api=async(p,b)=>{const r=await fetch('/api/inbox/'+p,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(Object.assign({t:T},b))}),j=await r.json().catch(()=>({}));if(!r.ok)throw Object.assign(Error(j.error||'অনুরোধ ব্যর্থ'),{status:r.status});return j};\nconst ios=/iphone|ipad|ipod/i.test(navigator.userAgent),alone=matchMedia('(display-mode: standalone)').matches||navigator.standalone===true;\nconst can='serviceWorker'in navigator&&'PushManager'in window&&'Notification'in window;\nfunction pushBox(){const e=$('#pu');if(!D){e.hidden=true;return}e.hidden=false;let h;\n if(!can)h=ios&&!alone?'<b>📲 আইফোনে নোটিফিকেশন চালু করতে</b><p>Safari-র Share বোতাম চাপুন → \"Add to Home Screen\" → হোম স্ক্রিনের আইকন থেকে খুলে \"চালু করুন\" চাপুন (iOS 16.4 বা নতুন)।</p>':'<b>এই ব্রাউজারে পুশ নোটিফিকেশন নেই</b><p>লিংকটি Chrome, Edge, Firefox বা Safari-তে খুলুন (WhatsApp/Facebook-এর ভেতরের ব্রাউজারে নয়)।</p>';\n else if(Notification.permission==='denied')h='<b>🔕 নোটিফিকেশন ব্লক করা আছে</b><p>ব্রাউজারের ঠিকানার পাশের তালা আইকন → Permissions → Notifications → Allow করুন, তারপর পেজটি রিলোড করুন।</p>';\n else if(subbed)h='<b>✅ এই ডিভাইসে পুশ নোটিফিকেশন চালু</b><p>অ্যাপ বন্ধ থাকলেও বার্তা আসবে। ফোন অফলাইনে থাকলে ইন্টারনেট ফিরলেই পৌঁছাবে (২৮ দিন পর্যন্ত)।</p><button class=\"gh\" id=\"tst\">পরীক্ষামূলক পুশ</button><button class=\"gh\" id=\"un\">বন্ধ করুন</button>';\n else h='<b>🔔 অফিসিয়াল বার্তা সঙ্গে সঙ্গে পান</b><p>একবার চালু করলেই উপহার, শুভেচ্ছা, নোটিশ ও জরুরি সতর্কবার্তা সরাসরি আপনার ফোনে আসবে।</p><button class=\"go\" id=\"on\">নোটিফিকেশন চালু করুন</button>';\n e.innerHTML=h+(msg?'<p role=\"status\">'+E(msg)+'</p>':'');\n const on=$('#on');if(on)on.onclick=()=>enable(on);const un=$('#un');if(un)un.onclick=()=>disable(un);const ts=$('#tst');if(ts)ts.onclick=()=>send(ts,true)}\nconst key=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));\nasync function worker(){if(!reg){await navigator.serviceWorker.register('/inbox-sw.js',{scope:'/inbox'});reg=await navigator.serviceWorker.getRegistration('/inbox')}\n for(let i=0;i<50&&!reg.active;i++)await new Promise(r=>setTimeout(r,200));return reg}\nasync function subscription(){const r=await worker();let s=await r.pushManager.getSubscription();\n if(s&&s.options&&s.options.applicationServerKey&&btoa(String.fromCharCode(...new Uint8Array(s.options.applicationServerKey))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'')!==D.key){await s.unsubscribe();s=null}\n return s||r.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:key(D.key)})}\nasync function send(b,test){b.disabled=true;msg='';try{const s=await subscription(),j=await api('subscribe',{subscription:s.toJSON(),test});subbed=true;set('qvin_on',T);if(test)msg=j.welcome?'পরীক্ষামূলক পুশ পাঠানো হয়েছে।':'পুশ সার্ভিস এই মুহূর্তে সাড়া দেয়নি। একটু পরে আবার চেষ্টা করুন।'}catch(e){msg='চালু করা যায়নি: '+e.message}pushBox()}\nasync function enable(b){b.disabled=true;if(await Notification.requestPermission()!=='granted'){msg='অনুমতি দেওয়া হয়নি।';return pushBox()}send(b)}\nasync function disable(b){b.disabled=true;try{const s=await(await worker()).pushManager.getSubscription();if(s){await api('unsubscribe',{endpoint:s.endpoint});await s.unsubscribe()}subbed=false;set('qvin_on','');msg=''}catch(e){msg=e.message}pushBox()}\nfunction list(){const L=D.messages;$('#nm').textContent=D.org.name;$('#sb').textContent=D.org.project+' · QVMPXT অফিসিয়াল ইনবক্স';\n const n=L.filter(m=>!m.read).length;document.title=(n?'('+n+') ':'')+'QVMPXT Official Inbox';if(!n&&navigator.clearAppBadge)navigator.clearAppBadge().catch(()=>{});\n $('#ls').style.cssText='display:grid;gap:12px';\n $('#ls').innerHTML=L.length?L.map(m=>'<button class=\"m'+(m.read?'':' un')+'\" style=\"--c:'+E(m.color)+'\" data-id=\"'+E(m.id)+'\"><span class=\"ic\" aria-hidden=\"true\">'+E(m.emoji)+'</span><span><small><i>'+E(m.labelBn)+'</i> · '+E(m.sender)+'</small><strong>'+E(m.title)+'</strong><span class=\"pv\">'+E(m.body)+'</span><small>'+E(when(m.at))+'</small></span>'+(m.read?'':'<span class=\"dot\" aria-label=\"না পড়া\"></span>')+'</button>').join(''):'<div class=\"emp\">📭<br>এখনো কোনো বার্তা আসেনি।</div>'}\nfunction show(id){const m=D&&D.messages.find(x=>x.id===id);if(!m)return;const d=$('#dg');d.style.setProperty('--c',m.color);\n d.innerHTML='<span class=\"seal\">♛ QVMPXT Core High-Command</span><div class=\"big\" aria-hidden=\"true\">'+E(m.emoji)+'</div><small>'+E(m.labelBn)+' · '+E(m.label)+'</small><h2>'+E(m.title)+'</h2><small>প্রেরক: '+E(m.sender)+' · প্রাপক: '+E(D.org.name)+'</small><div class=\"tx\">'+E(m.body)+'</div><small>'+E(when(m.at))+'</small><button class=\"go\" id=\"cl\">বন্ধ করুন</button>';\n if(!d.open)d.showModal();$('#cl').onclick=()=>d.close();if(!m.read){m.read=true;list();api('read',{ids:[m.id]}).catch(()=>{m.read=false})}}\n$('#ls').addEventListener('click',e=>{const b=e.target.closest('[data-id]');if(b)show(b.dataset.id)});\nasync function load(){if(!T){$('#ls').innerHTML='<div class=\"emp\">🔒<br>আপনার প্রতিষ্ঠানের ব্যক্তিগত ইনবক্স লিংকটি দিয়ে খুলুন।</div>';return}\n try{D=await api('data');set('qvin_d',JSON.stringify({T,D}));$('#off').hidden=true}\n catch(e){if(e.status===404||e.status===410){D=null;set('qvin_d','');pushBox();$('#ls').innerHTML='<div class=\"emp\">🔒<br>'+E(e.message)+'</div>';return}\n  try{const c=JSON.parse(get('qvin_d'));if(c.T===T)D=c.D}catch{}\n  if(!D){$('#ls').innerHTML='<div class=\"emp\">সংযোগ পাওয়া যাচ্ছে না।<br><button class=\"gh\" onclick=\"location.reload()\">আবার চেষ্টা</button></div>';return}$('#off').hidden=false}\n list();pushBox();if(want){show(want);want=null}}\nasync function boot(){const l=document.createElement('link');l.rel='manifest';l.href='/inbox.webmanifest?t='+encodeURIComponent(T);document.head.appendChild(l);\n await load();\n if(can&&T){try{const r=await worker(),s=await r.pushManager.getSubscription();subbed=!!s&&get('qvin_on')===T&&Notification.permission==='granted';if(subbed&&D&&navigator.onLine)await send(document.createElement('button'));pushBox()}catch{}}}\nif(can){navigator.serviceWorker.addEventListener('message',async e=>{const d=e.data||{};if(d.qv==='new')load();if(d.qv==='open'){const u=new URL(d.url),t=new URLSearchParams(u.hash.slice(1)).get('t');if(t&&t!==T){T=t;set('qvin_t',t)}want=u.searchParams.get('m');load()}})}\naddEventListener('online',load);addEventListener('offline',()=>{$('#off').hidden=false});addEventListener('hashchange',()=>location.reload());\ndocument.addEventListener('visibilitychange',()=>{if(!document.hidden&&T)load()});setInterval(()=>{if(!document.hidden&&T&&navigator.onLine&&!$('#dg').open)load()},60000);\nboot();\n})();\n</script></body></html>\n";
const fdFile = (body, type, extra) => new Response(body, { headers: { 'content-type': type, 'x-content-type-options': 'nosniff', ...extra } });
function fdInboxRoute(url) {
  const p = url.pathname;
  if (p === '/inbox' || p === '/inbox/') return new Response(FD_INBOX_PAGE, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', 'x-robots-tag': 'noindex, nofollow' } });
  if (p === '/inbox-sw.js') return fdFile(FD_INBOX_SW, 'text/javascript; charset=utf-8', { 'cache-control': 'no-cache', 'service-worker-allowed': '/inbox' });
  if (p === '/push-badge.png') return fdFile(iconBytes(FD_BADGE), 'image/png', { 'cache-control': 'public, max-age=86400' });
  if (p === '/inbox.webmanifest') {
    const t = String(url.searchParams.get('t') || ''), ok = /^[\w-]{1,60}\.[\w-]{32}$/.test(t);
    return fdFile(JSON.stringify({ id: '/inbox', name: 'QVMPXT Official Inbox', short_name: 'QVMPXT Inbox', start_url: ok ? '/inbox#t=' + t : '/inbox', scope: '/inbox', display: 'standalone', background_color: '#03050C', theme_color: '#03050C', icons: [{ src: '/icon-192.png', sizes: '192x192', type: 'image/png' }, { src: '/icon-512.png', sizes: '512x512', type: 'image/png' }] }), 'application/manifest+json; charset=utf-8', { 'cache-control': 'no-store' });
  }
  return null;
}

// ================================================= end of FOUNDER MODE =================================================

// ================================================= MORNING TEAM =================================================
// A pack of small agents that run every morning from knowledge files and a data feed, draft work, and wait for a human "Approve".
// Tables are created here (CREATE IF NOT EXISTS), so no other part of the schema is touched.
const TEAM_RULES = 'Reply in the same language as the knowledge files (Bangla if they are Bangla). Never invent facts, prices, stock or numbers: use only the knowledge files and the data given. You only draft; a human approves everything before it is sent. Keep it short and practical.';
const TEAM_PACK = [
  ['comment-reader', 'Comment Reader', 'Research & Content', 'comments', 'Read the customer comments and questions below. List the 5 most common questions or objections, the 3 strongest buying signals, and one content idea for each common question. Short bullet points.'],
  ['content-writer', 'Content Writer', 'Research & Content', '', "Using the questions and ideas below, write today's ready-to-post Facebook post (hook, 3 short lines, call to action) and a 30-second vertical video script. Match the brand voice and offers in the knowledge files."],
  ['support-replier', 'Comment & DM Replier', 'Support & Ads', 'comments', 'Draft one reply for each comment or message below (at most 12). Friendly, short, in the customer\'s own language. Use only prices, offers and policies from the knowledge files. If you are not sure, write "ASK OWNER: <why>". Every item starts with a tag like [C1]. For each item write its tag on its own line, then the reply. Format: [C1] reply text'],
  ['stock-checker', 'Stock Checker', 'Inventory', 'stock', 'From the stock data below list items that will run out within 7 days, how many to reorder, and a ready-to-send message to the supplier named in the knowledge files. Use only the numbers given.'],
  ['daily-close', 'Daily Close', 'Finance', 'sales', 'From the orders and sales data below write the day close: total sales, number of orders, best and worst items, and anything that looks wrong (refunds, very low margin, duplicate orders). Use only the numbers given.'],
  ['morning-page', 'Morning Page', 'Brief', '', 'Write the owner\'s morning page: 5 short lines about what matters today, then a list called "Needs your approval" with one line per drafted item. If a data feed was empty, say which feed to connect. Simple and clear.'],
];
// ---------- Morning Team inbound: Shopify and Facebook webhooks (public links protected by a private token and, when saved, the signature) ----------
const teamEq = (a, b) => { a = String(a); b = String(b); if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };
async function teamSig(secret, body, enc) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), s = new Uint8Array(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(body)));
  return enc === 'b64' ? btoa(String.fromCharCode(...s)) : [...s].map((x) => x.toString(16).padStart(2, '0')).join('');
}
function teamShopify(j, topic, wid) {
  const cur = j.currency || j.presentment_currency || '', id = j.id || wid;
  if (topic === 'orders/create' || topic === 'orders/cancelled') {
    const items = (j.line_items || []).slice(0, 12).map((i) => `${String(i.title || '').slice(0, 60)}${i.variant_title ? ' (' + String(i.variant_title).slice(0, 30) + ')' : ''} x${i.quantity | 0}`).join(', ');
    return [{ id: `o-${id}-${topic === 'orders/cancelled' ? 'x' : 'c'}`, kind: 'sales', body: `[Shopify] ${topic === 'orders/cancelled' ? 'CANCELLED order ' : 'Order '}${j.name || id} · ${items || 'no items'} · total ${j.total_price || '?'} ${cur} · ${j.financial_status || ''}${j.shipping_address && j.shipping_address.city ? ' · ' + String(j.shipping_address.city).slice(0, 40) : ''}` }];
  }
  if (topic === 'refunds/create') {
    const amt = (j.transactions || []).reduce((s, t) => s + (+t.amount || 0), 0);
    return [{ id: `r-${id}`, kind: 'sales', body: `[Shopify] REFUND on order ${j.order_id || '?'} · ${amt ? amt.toFixed(2) : '?'} ${cur}${j.note ? ' · ' + String(j.note).slice(0, 80) : ''}` }];
  }
  if (topic === 'products/create' || topic === 'products/update') {
    const v = (j.variants || []).slice(0, 30).map((x) => `${x.title && x.title !== 'Default Title' ? x.title + ': ' : ''}${x.inventory_quantity == null ? '?' : x.inventory_quantity}`).join(', ');
    return [{ id: `p-${id}`, kind: 'stock', body: `[Shopify] Stock · ${String(j.title || '').slice(0, 80)} · in stock: ${v}` }];
  }
  return [];
}

// Instagram (object "instagram"): comments on your posts and direct messages
function teamInstagram(j) {
  const out = [];
  for (const e of j.entry || []) {
    for (const c of e.changes || []) { const v = c.value || {}; if (c.field === 'comments' && v.id && v.text && !v.parent_id && !(v.from && String(v.from.id) === String(e.id))) out.push({ id: 'ic-' + v.id, kind: 'comments', body: `[Instagram comment] ${String((v.from && v.from.username) || 'Customer').slice(0, 40)}: ${String(v.text).slice(0, 600)}`, ref: { t: 'ic', id: String(v.id) } }); }
    for (const x of e.messaging || []) { const mg = x.message; if (mg && mg.text && !mg.is_echo && x.sender && String(x.sender.id) !== String(e.id)) out.push({ id: 'im-' + (mg.mid || rid()), kind: 'comments', body: `[Instagram message] ${String(mg.text).slice(0, 600)}`, ref: { t: 'im', id: String(x.sender.id) } }); }
  }
  return out;
}
// WhatsApp Cloud API (object "whatsapp_business_account"): text messages from customers
function teamWhatsApp(j, fallbackPhoneId) {
  const out = [];
  for (const e of j.entry || []) for (const c of e.changes || []) {
    if (c.field !== 'messages') continue; const v = c.value || {}, pn = String((v.metadata && v.metadata.phone_number_id) || fallbackPhoneId || ''), cs = v.contacts || [];
    for (const mg of v.messages || []) {
      if (mg.type !== 'text' || !mg.text || !mg.text.body) continue;
      const ct = cs.find((x) => x && (x.wa_id === mg.from || x.user_id === mg.from_user_id)) || cs[0] || {}, to = String(mg.from || ''), u = String(mg.from_user_id || ct.user_id || '');
      if (!pn || (!to && !u)) continue;
      out.push({ id: 'w-' + mg.id, kind: 'comments', body: `[WhatsApp] ${String((ct.profile && ct.profile.name) || 'Customer').slice(0, 40)}: ${String(mg.text.body).slice(0, 600)}`, ref: { t: 'w', pn, to, u } });
    }
  }
  return out;
}
function teamFacebook(j) {
  const out = [];
  for (const e of j.entry || []) {
    for (const c of e.changes || []) { const v = c.value || {}; if (c.field === 'feed' && v.item === 'comment' && v.verb === 'add' && v.message && !(v.from && v.from.id === e.id)) out.push({ id: 'c-' + (v.comment_id || rid()), kind: 'comments', body: `[Facebook comment] ${String((v.from && v.from.name) || 'Customer').slice(0, 40)}: ${String(v.message).slice(0, 600)}`, ref: v.comment_id ? { t: 'c', id: String(v.comment_id) } : null }); }
    for (const x of e.messaging || []) { const mg = x.message; if (mg && mg.text && !mg.is_echo) out.push({ id: 'm-' + (mg.mid || rid()), kind: 'comments', body: `[Messenger] ${String(mg.text).slice(0, 600)}`, ref: x.sender && x.sender.id ? { t: 'm', id: String(x.sender.id) } : null }); }
  }
  return out;
}

async function teamInbound(env, owner, base) {
  const h = await one(env, 'SELECT token,shopify_secret,fb_secret,fb_token,ig_token,wa_token,wa_secret,wa_phone FROM team_hooks WHERE owner=?', owner); if (!h) return { token: '' };
  const last = async (w) => ((await one(env, `SELECT MAX(at) t FROM team_feed WHERE owner=? AND ${w}`, owner)) || {}).t || 0;
  return { token: h.token, base, secret: { shopify: !!h.shopify_secret, facebook: !!h.fb_secret, whatsapp: !!h.wa_secret }, phone: h.wa_phone || '', post: { facebook: !!h.fb_token, instagram: !!(h.ig_token || h.fb_token), whatsapp: !!h.wa_token }, igOwn: !!h.ig_token,
    last: { shopify: await last("body LIKE '[Shopify]%'"), facebook: await last("(body LIKE '[Facebook%' OR body LIKE '[Messenger]%')"), instagram: await last("body LIKE '[Instagram%'"), whatsapp: await last("body LIKE '[WhatsApp]%'") } };
}
// ---------- Facebook: post the replies the owner approved (Graph API; Page access token saved by the owner) ----------
const teamFbV = (env) => String(env.FB_GRAPH_VERSION || 'v25.0').replace(/[^v0-9.]/g, '').slice(0, 8) || 'v25.0';
function teamFbErr(e, net) {
  if (net) return net; e = e || {};
  const c = e.code | 0, sub = e.error_subcode | 0, msg = String(e.message || 'The platform refused the request');
  if (c === 190) return 'The access token is invalid or expired. Create a new one and save it.';
  if (c === 131047 || sub === 2018278 || /outside.*window|24.?hour|re-?engagement/i.test(msg)) return 'This person wrote more than 24 hours ago, so a free-form reply is not allowed any more.';
  if (c === 131030 || c === 131026) return 'This number is not allowed or is not on WhatsApp.';
  if (c === 10 || c === 200 || c === 299 || c === 3 || /permission/i.test(msg)) return 'The token is missing a permission (Facebook: pages_manage_engagement, pages_messaging. Instagram: instagram_manage_comments, instagram_manage_messages. WhatsApp: whatsapp_business_messaging).';
  if (c === 100 && /does not exist|cannot be loaded|unsupported/i.test(msg)) return 'The comment was deleted or cannot be replied to.';
  if (c === 4 || c === 17 || c === 32 || c === 613 || c === 130429) return 'The platform is limiting requests right now. Try again in a few minutes.';
  return msg.slice(0, 160);
}
async function teamFbCall(env, tok, path, body, opt = {}) {
  try {
    const r = await fetch(`https://${opt.host || 'graph.facebook.com'}/${teamFbV(env)}/${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(opt.bearer ? { authorization: 'Bearer ' + tok } : {}) }, body: JSON.stringify(opt.bearer ? body : { ...body, access_token: tok }), signal: AbortSignal.timeout(10000) });
    const j = await r.json().catch(() => ({}));
    return r.ok && !j.error ? { ok: true } : { ok: false, err: teamFbErr(j.error) };
  } catch { return { ok: false, err: teamFbErr(null, 'The platform did not answer. Try again.') }; }
}
const TEAM_CH = { c: 'facebook', m: 'facebook', ic: 'instagram', im: 'instagram', w: 'whatsapp' }, TEAM_CHN = { facebook: 'Facebook', instagram: 'Instagram', whatsapp: 'WhatsApp' };
// which saved token a reply needs (Instagram uses its own token if saved, otherwise the Facebook Page token)
function teamTokFor(toks, ref) {
  const ch = TEAM_CH[ref.t];
  if (ch === 'facebook') return toks.fb ? { tok: toks.fb } : { err: 'Save the Facebook Page token first' };
  if (ch === 'instagram') return toks.ig ? { tok: toks.ig, own: true } : toks.fb ? { tok: toks.fb } : { err: 'Save the Facebook Page token (or an Instagram token) first' };
  if (ch === 'whatsapp') return toks.wa ? { tok: toks.wa } : { err: 'Save the WhatsApp token first' };
  return { err: 'Unknown channel' };
}
function teamSend(env, tk, ref, text, fallbackPhoneId) {
  const t = ref.t, tok = tk.tok;
  if (t === 'm') return teamFbCall(env, tok, 'me/messages', { recipient: { id: ref.id }, messaging_type: 'RESPONSE', message: { text: text.slice(0, 1900) } });
  if (t === 'c') return teamFbCall(env, tok, encodeURIComponent(ref.id) + '/comments', { message: text });
  if (t === 'ic') return teamFbCall(env, tok, encodeURIComponent(ref.id) + '/replies', { message: text.slice(0, 2000) }, tk.own ? { host: 'graph.instagram.com', bearer: true } : {});
  if (t === 'im') return teamFbCall(env, tok, 'me/messages', { recipient: { id: ref.id }, message: { text: text.slice(0, 950) } }, tk.own ? { host: 'graph.instagram.com', bearer: true } : {});
  const pn = ref.pn || fallbackPhoneId; if (!pn) return Promise.resolve({ ok: false, err: 'Save the WhatsApp Phone number ID first' });
  return teamFbCall(env, tok, encodeURIComponent(pn) + '/messages', { messaging_product: 'whatsapp', recipient_type: 'individual', ...(ref.to ? { to: ref.to } : { recipient: ref.u }), type: 'text', text: { body: text.slice(0, 4000) } }, { bearer: true });
}
// the Replier answers "[C1] text [C2] text ..."; each answer is paired with the comment or message it belongs to
function teamReplies(text, items) {
  const parts = String(text).split(/^\s*\[(C\d{1,2})\]\s*/m), out = [];
  for (let i = 1; i < parts.length; i += 2) { const it = items.find((x) => x.k === parts[i]), t = String(parts[i + 1] || '').trim().slice(0, 1900); if (it && t && !out.some((o) => o.k === it.k)) out.push({ k: it.k, who: it.who, ref: it.ref, text: t, state: 'draft' }); }
  return out;
}
// posts the ticked replies one by one; a reply that was posted is never posted twice
async function teamPostReplies(env, toks, meta, edits) {
  let posted = 0, failed = 0, firstError = '';
  for (const r of meta.replies) {
    const e = edits.find((x) => x && x.k === r.k); if (e && typeof e.text === 'string' && e.text.trim()) r.text = e.text.trim().slice(0, 1900);
    if (r.state === 'posted') continue;
    if (!e || !e.post) { r.state = 'skipped'; continue; }
    const fail1 = (m) => { r.state = 'failed'; r.err = m; failed++; firstError = firstError || m; };
    if (!r.ref) { fail1('Pasted data has no channel ID, copy this reply by hand'); continue; }
    const tk = teamTokFor(toks, r.ref); if (!tk.tok) { fail1(tk.err); continue; }
    const x = await teamSend(env, tk, r.ref, r.text, toks.wp);
    if (x.ok) { r.state = 'posted'; delete r.err; posted++; } else fail1(x.err);
  }
  return { posted, failed, firstError };
}
async function teamPostFlags(env, owner) { const h = (await one(env, 'SELECT fb_token,ig_token,wa_token FROM team_hooks WHERE owner=?', owner)) || {}; return { facebook: !!h.fb_token, instagram: !!(h.ig_token || h.fb_token), whatsapp: !!h.wa_token }; }
// marketplace packs: the seller's prompts and knowledge-file NAMES are stored with the listing and installed on the buyer's Team page when the founder confirms the payment
async function teamPackOf(env, item) { await ensureTeam(env); const r = await one(env, 'SELECT pack FROM team_packs WHERE item=?', item); return r ? parse(r.pack, null) : null; }
async function teamInstallPack(env, ws, pack) {
  await ensureTeam(env); const now = Date.now();
  for (const a of (pack.agents || []).slice(0, 6)) if (a && TEAM_PACK.some((x) => x[0] === a.id) && typeof a.prompt === 'string' && a.prompt.trim().length >= 20) await run(env, 'INSERT OR REPLACE INTO team_prompts(owner,agent,prompt,src,at) VALUES(?,?,?,?,?)', ws, a.id, a.prompt.trim().slice(0, 1200), 'pack', now);
  let n = (await one(env, 'SELECT COUNT(*) n FROM team_know WHERE owner=?', ws)).n;
  for (const k of (pack.know || []).slice(0, 24)) { if (n >= 24) break; const nm = String((k && k.name) || '').replace(/[\r\n<>]/g, ' ').trim().slice(0, 40); if (!nm) continue; const r = await run(env, 'INSERT OR IGNORE INTO team_know(owner,name,body,at) VALUES(?,?,?,?)', ws, nm, `Write your ${nm} here.`, now); if (r.meta && r.meta.changes) n++; }
}
let TEAM_READY = null, LAST_TEAM = 0;
function ensureTeam(env) {
  if (!TEAM_READY) TEAM_READY = env.DB.batch([
    env.DB.prepare('CREATE TABLE IF NOT EXISTS team_know(owner TEXT,name TEXT,body TEXT,at INTEGER,PRIMARY KEY(owner,name))'),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS team_cfg(owner TEXT PRIMARY KEY,enabled INTEGER DEFAULT 0,hour INTEGER DEFAULT 6,tz INTEGER DEFAULT 360,agents TEXT DEFAULT '',last_day TEXT DEFAULT '',running INTEGER DEFAULT 0,last_at INTEGER DEFAULT 0,last_note TEXT DEFAULT '')"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS team_hooks(owner TEXT PRIMARY KEY,token TEXT,shopify_secret TEXT DEFAULT '',fb_secret TEXT DEFAULT '',at INTEGER)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS team_prompts(owner TEXT,agent TEXT,prompt TEXT,src TEXT DEFAULT '',at INTEGER,PRIMARY KEY(owner,agent))"),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS team_packs(item TEXT PRIMARY KEY,pack TEXT,at INTEGER)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS team_feed(id TEXT PRIMARY KEY,owner TEXT,kind TEXT,body TEXT,at INTEGER)'),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS team_inbox(id TEXT PRIMARY KEY,owner TEXT,batch TEXT,agent TEXT,title TEXT,body TEXT,status TEXT DEFAULT 'pending',at INTEGER,decided INTEGER DEFAULT 0)"),
  ]).then(async () => { // columns added later: harmless when they already exist
    for (const q of ["ALTER TABLE team_prompts ADD COLUMN src TEXT DEFAULT ''", "ALTER TABLE team_feed ADD COLUMN ref TEXT DEFAULT ''", "ALTER TABLE team_inbox ADD COLUMN meta TEXT DEFAULT ''", "ALTER TABLE team_hooks ADD COLUMN fb_token TEXT DEFAULT ''", "ALTER TABLE team_hooks ADD COLUMN ig_token TEXT DEFAULT ''", "ALTER TABLE team_hooks ADD COLUMN wa_token TEXT DEFAULT ''", "ALTER TABLE team_hooks ADD COLUMN wa_secret TEXT DEFAULT ''", "ALTER TABLE team_hooks ADD COLUMN wa_phone TEXT DEFAULT ''"]) { try { await env.DB.prepare(q).run(); } catch { /* already there */ } }
  }).catch((e) => { TEAM_READY = null; throw e; });
  return TEAM_READY;
}
async function teamCfg(env, owner) {
  return (await one(env, 'SELECT * FROM team_cfg WHERE owner=?', owner)) || { owner, enabled: 0, hour: 6, tz: 360, agents: '', last_day: '', running: 0, last_at: 0, last_note: '' };
}
const teamOn = (c) => { const l = parse(c.agents, null); return Array.isArray(l) && l.length ? TEAM_PACK.filter((a) => l.includes(a[0])) : TEAM_PACK; };
// brief and approved drafts go to the founder's Telegram (owner workspace only) and to the workspace webhook, if saved
async function teamNotify(env, u, event, payload, text) {
  let sent = false;
  if (env.OWNER_EMAIL && u.ws === String(env.OWNER_EMAIL).trim().toLowerCase()) sent = !!(await tg(env, text));
  const h = await one(env, 'SELECT url,secret FROM hooks WHERE owner=?', u.ws);
  if (h) { const r = await fireHook(h, event, payload); if (r.status >= 200 && r.status < 300) sent = true; }
  return sent;
}
// same limits as POST /api/agents/:id/run: monthly managed runs, per-day runs and spend per plan, platform daily budget
async function teamQuota(env, u) {
  await roll(env, u);
  const plan = planOf(u), cap = capOf(u), bonus = u.bonus_runs | 0, day = new Date().toISOString().slice(0, 10), dl = DAILY[plan] || DAILY.free;
  if ((u.used | 0) >= cap.runs + bonus) return `Monthly managed runs used up (${cap.runs + bonus})`;
  const t = await one(env, "SELECT COUNT(*) n, COALESCE(SUM(cost),0) c FROM runs WHERE owner=? AND gateway='managed' AND at>=?", u.ws, Date.parse(day + 'T00:00:00Z'));
  if (t.n >= dl.runs) return `Daily limit reached (${dl.runs} managed runs per day on your plan)`;
  if (t.c >= dl.usd) return 'Daily AI spending limit reached for your plan';
  if (env.QV_KV) { const sp = (+(await env.QV_KV.get('ai:spend:' + day)) || 0) / 1e6; if (sp >= (+env.DAILY_AI_BUDGET_USD || 50)) return 'AI capacity for today is used up'; }
  return '';
}
// runs one pack agent with the owner's knowledge files and (if saved) edited prompt; does the run accounting. The caller checks the quota first.
async function teamExec(env, u, a, input) {
  const id = a[0], name = a[1], ov = await one(env, 'SELECT prompt FROM team_prompts WHERE owner=? AND agent=?', u.ws, id);
  const know = await all(env, 'SELECT name,body FROM team_know WHERE owner=? ORDER BY name', u.ws);
  const kb = know.map((k) => `### ${k.name}\n${k.body}`).join('\n\n').slice(0, 14000) || '(no knowledge files yet)';
  const agent = { id: 'team-' + id, name: 'Team · ' + name, prompt: ((ov && ov.prompt) || a[4]) + '\n\n' + TEAM_RULES + '\n\nKnowledge files:\n' + kb, tools: [] };
  const r = await runAgent(env, u, agent, input, null), cost = +(r.tokens / 1000 * RATE_PER_1K).toFixed(6), at = Date.now();
  await run(env, 'INSERT INTO runs(id,owner,agent,input,output,steps,tokens,cost,gateway,ms,at) VALUES(?,?,?,?,?,?,?,?,?,?,?)', rid(), u.ws, agent.name, input.slice(0, 4000), r.text.slice(0, 20000), JSON.stringify(r.steps), r.tokens, cost, 'managed', r.ms, at);
  await run(env, 'UPDATE users SET used=used+1,tokens=tokens+?,cost=cost+? WHERE email=?', r.tokens, cost, u.email); u.used = (u.used | 0) + 1;
  if (env.QV_KV) { const k = 'ai:spend:' + new Date().toISOString().slice(0, 10), sp = +(await env.QV_KV.get(k)) || 0; await env.QV_KV.put(k, String(Math.round(sp + cost * 1e6)), { expirationTtl: 172800 }); }
  return r.text;
}
// one agent of the pack. Idempotent per batch, so a resumed or repeated call never runs (or charges) the same agent twice.
async function teamStep(env, u, id, batch) {
  const a = TEAM_PACK.find((x) => x[0] === id); if (!a) throw httpErr(400, 'Unknown team agent');
  const [, name, , need, prompt] = a;
  if (await one(env, 'SELECT id FROM team_inbox WHERE owner=? AND batch=? AND agent=?', u.ws, batch, id)) return { id, name, status: 'done' };
  const feed = await all(env, 'SELECT id,kind,body,ref FROM team_feed WHERE owner=? AND at>? ORDER BY at DESC LIMIT 80', u.ws, Date.now() - 36 * 36e5);
  const got = await all(env, 'SELECT agent,body FROM team_inbox WHERE owner=? AND batch=?', u.ws, batch);
  const by = (k) => feed.filter((x) => x.kind === k).map((x) => x.body).join('\n---\n').slice(0, 7000);
  let input, items = null;
  if (id === 'morning-page') {
    input = `Today: ${new Date().toISOString().slice(0, 10)}\nDrafted by the other agents:\n` + (got.map((g) => `## ${g.agent}\n${String(g.body).slice(0, 1500)}`).join('\n\n') || '(nothing: no data was fed in the last 36 hours)') + `\n\nFeeds received in the last 36 hours: ${['comments', 'stock', 'sales'].map((k) => k + '=' + feed.filter((x) => x.kind === k).length).join(', ')}`;
  } else if (id === 'support-replier') {
    const cs = feed.filter((x) => x.kind === 'comments').slice(0, 12); if (!cs.length) return { id, name, status: 'skipped', note: 'no comments data in the last 36 hours' };
    items = cs.map((x, i) => ({ k: 'C' + (i + 1), who: String(x.body).replace(/^\[[^\]]+\]\s*/, '').slice(0, 80), ref: parse(x.ref, null) }));
    input = cs.map((x, i) => `[C${i + 1}] ${String(x.body).slice(0, 600)}`).join('\n');
  } else if (id === 'content-writer') {
    const g = got.find((x) => x.agent === 'comment-reader'); if (!g) return { id, name, status: 'skipped', note: 'needs the Comment Reader result' };
    input = g.body;
  } else {
    input = need ? by(need) : ''; if (!input) return { id, name, status: 'skipped', note: `no ${need} data in the last 36 hours` };
  }
  const why = await teamQuota(env, u); if (why) return { id, name, status: 'stopped', note: why };
  try {
    const text = await teamExec(env, u, a, input);
    const rp = items ? teamReplies(text, items) : [];
    await run(env, 'INSERT INTO team_inbox(id,owner,batch,agent,title,body,status,at,meta) VALUES(?,?,?,?,?,?,?,?,?)', rid(), u.ws, batch, id, name, String(text).slice(0, 8000), id === 'morning-page' ? 'info' : 'pending', Date.now(), rp.length ? JSON.stringify({ replies: rp }) : '');
    return { id, name, status: 'done' };
  } catch (e) { return { id, name, status: 'failed', note: String(e.message || 'error').slice(0, 100) }; }
}
async function teamFinish(env, u, batch, notes, day) {
  await run(env, 'INSERT OR IGNORE INTO team_cfg(owner) VALUES(?)', u.ws);
  await run(env, `UPDATE team_cfg SET running=0,last_at=?,last_note=?,last_day=CASE WHEN ?!='' THEN ? ELSE last_day END WHERE owner=?`, Date.now(), notes, day, day, u.ws);
  const brief = await one(env, "SELECT body FROM team_inbox WHERE owner=? AND batch=? AND agent='morning-page'", u.ws, batch);
  const n = (await one(env, "SELECT COUNT(*) n FROM team_inbox WHERE owner=? AND batch=? AND status='pending'", u.ws, batch)).n;
  if (brief) await teamNotify(env, u, 'team.brief', { message: String(brief.body).slice(0, 3500), pending: n }, `☀️ Morning Team · ${n} draft(s) wait for your approval\n\n${String(brief.body).slice(0, 3400)}`);
  await run(env, 'DELETE FROM team_inbox WHERE owner=? AND id NOT IN (SELECT id FROM team_inbox WHERE owner=? ORDER BY at DESC LIMIT 120)', u.ws, u.ws);
}
async function teamRun(env, u, batch, day) {
  const notes = [];
  try {
    const cfg = await teamCfg(env, u.ws);
    for (const a of teamOn(cfg)) { const r = await teamStep(env, u, a[0], batch); if (r.status === 'skipped' || r.status === 'failed' || r.status === 'stopped') notes.push(`${r.name}: ${r.note || r.status}`); if (r.status === 'stopped') break; }
  } finally { await teamFinish(env, u, batch, notes.join(' | ').slice(0, 300), day); }
}
// scheduled runs: once per local day, inside a window of 10 hours after the chosen hour (so enabling it late in the day does not fire at once)
async function teamTick(env, force) {
  await ensureTeam(env);
  const now = Date.now(); let n = 0;
  for (const c of await all(env, 'SELECT * FROM team_cfg WHERE enabled=1 LIMIT 50')) {
    const loc = new Date(now + (c.tz | 0) * 6e4), day = loc.toISOString().slice(0, 10), h = loc.getUTCHours();
    if (c.last_day === day || h < c.hour || h > c.hour + 10) continue;
    const claim = await run(env, 'UPDATE team_cfg SET running=? WHERE owner=? AND running<?', now, c.owner, now - 24e4);
    if (!claim.meta || !claim.meta.changes) continue;
    const row = await one(env, 'SELECT * FROM users WHERE email=?', c.owner);
    if (!row) { await run(env, 'UPDATE team_cfg SET running=0 WHERE owner=?', c.owner); continue; }
    await teamRun(env, await wsInfo(env, row), 'c' + day.replace(/-/g, ''), day);
    if (++n >= (force ? 5 : 1)) break;
  }
  return n;
}
async function teamTickMaybe(env) {
  if (Date.now() - LAST_TEAM < 6e5) return; LAST_TEAM = Date.now();
  try { if (!env.QV_KV || await cooldown(env, 'cd:team', 600)) return; await teamTick(env, false); } catch { /* never block a request */ }
}

// ================================================= VIP PLANS (Founder Control Room) =================================================
// The founder can give any QVMPXT account a paid plan for free: for some days, or for life. The earlier plan is remembered and put back when the VIP ends.
// An email that has not signed up yet is saved as "pending" and the VIP is applied the moment that account is created.
let VIP_READY = null, LAST_VIP = 0;
function ensureVip(env) {
  if (!VIP_READY) VIP_READY = env.DB.batch([
    env.DB.prepare("CREATE TABLE IF NOT EXISTS qv_vip(email TEXT PRIMARY KEY,plan TEXT,days INTEGER DEFAULT 0,g_until INTEGER DEFAULT 0,prev_plan TEXT DEFAULT 'free',prev_until INTEGER DEFAULT 0,note TEXT DEFAULT '',state TEXT DEFAULT 'active',at INTEGER,ended_at INTEGER DEFAULT 0)"),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS qv_vip_log(id TEXT PRIMARY KEY,email TEXT,action TEXT,plan TEXT,detail TEXT,at INTEGER)'),
  ]).catch((e) => { VIP_READY = null; throw e; });
  return VIP_READY;
}
const vipLog = (env, email, action, plan, detail) => run(env, 'INSERT INTO qv_vip_log(id,email,action,plan,detail,at) VALUES(?,?,?,?,?,?)', rid(), email, action, plan || '', String(detail || '').slice(0, 300), Date.now());
function vipUserView(u) {
  const pl = planOf(u), cap = pl === 'free' ? FREE : PLANS[pl] || FREE;
  return { email: u.email, name: u.name || '', plan: pl, planUntil: +u.plan_until || 0, used: u.used | 0, limit: cap.runs + (u.bonus_runs | 0), verified: !!u.email_verified, created: +u.created || 0 };
}
async function vipGrant(env, b) {
  await ensureVip(env);
  const email = String(b.email || '').trim().toLowerCase(), plan = String(b.plan || '').toLowerCase(), life = !!b.lifetime, days = life ? 0 : Math.round(+b.days);
  if (!emailOk(email)) throw httpErr(400, 'Enter a valid email address');
  if (!PLANS[plan]) throw httpErr(400, 'Choose Starter, Growth or Enterprise');
  if (!life && !(days >= 1 && days <= 3650)) throw httpErr(400, 'Days must be between 1 and 3650');
  const note = String(b.note || '').trim().slice(0, 200), now = Date.now(), until = life ? 0 : now + days * 864e5;
  const u = await one(env, 'SELECT * FROM users WHERE email=?', email), cur = await one(env, 'SELECT * FROM qv_vip WHERE email=?', email), how = life ? 'for life' : `for ${days} days`;
  if (!u) {
    await run(env, "INSERT OR REPLACE INTO qv_vip(email,plan,days,g_until,prev_plan,prev_until,note,state,at,ended_at) VALUES(?,?,?,0,'free',0,?,'pending',?,0)", email, plan, days, note, now);
    await vipLog(env, email, 'grant_pending', plan, `${how}. Applies at sign-up. ${note}`);
    return { state: 'pending', email, plan, lifetime: life, days };
  }
  const keep = cur && cur.state === 'active', paid = planOf(u) !== 'free', prevPlan = keep ? cur.prev_plan : paid ? u.plan : 'free', prevUntil = keep ? cur.prev_until : paid ? +u.plan_until || 0 : 0;
  await run(env, 'UPDATE users SET plan=?,plan_until=? WHERE email=?', plan, until, email);
  await run(env, "INSERT OR REPLACE INTO qv_vip(email,plan,days,g_until,prev_plan,prev_until,note,state,at,ended_at) VALUES(?,?,?,?,?,?,?,'active',?,0)", email, plan, days, until, prevPlan, prevUntil, note, now);
  await vipLog(env, email, keep ? 'extend' : 'grant', plan, `${how}. ${note}`);
  return { state: 'active', email, plan, lifetime: life, days, until };
}
// puts the earlier plan back, but only while the account still has exactly the plan the VIP gave it (a real payment in between wins)
async function vipRestore(env, row, state) {
  const u = await one(env, 'SELECT plan,plan_until FROM users WHERE email=?', row.email); let back = 'kept';
  if (u && u.plan === row.plan && (+u.plan_until || 0) === (+row.g_until || 0)) {
    const ok = row.prev_plan && row.prev_plan !== 'free' && (!(+row.prev_until) || +row.prev_until > Date.now());
    await run(env, 'UPDATE users SET plan=?,plan_until=? WHERE email=?', ok ? row.prev_plan : 'free', ok ? +row.prev_until || 0 : 0, row.email); back = ok ? row.prev_plan : 'free';
  } else if (state === 'ended') state = 'superseded';
  await run(env, 'UPDATE qv_vip SET state=?,ended_at=? WHERE email=?', state, Date.now(), row.email);
  await vipLog(env, row.email, state === 'revoked' ? 'revoke' : 'ended', row.plan, back === 'kept' ? 'The account now has its own paid plan, which was left as it is' : 'Back to ' + back);
  return back;
}
async function vipRevoke(env, b) {
  await ensureVip(env);
  const email = String(b.email || '').trim().toLowerCase(), row = await one(env, 'SELECT * FROM qv_vip WHERE email=?', email);
  if (!row || !['active', 'pending'].includes(row.state)) throw httpErr(404, 'This email has no active VIP');
  if (row.state === 'pending') { await run(env, "UPDATE qv_vip SET state='revoked',ended_at=? WHERE email=?", Date.now(), email); await vipLog(env, email, 'revoke', row.plan, 'Removed before sign-up'); return { back: 'free' }; }
  return { back: await vipRestore(env, row, 'revoked') };
}
async function vipSweep(env) {
  await ensureVip(env);
  for (const r of await all(env, "SELECT * FROM qv_vip WHERE state='active' AND g_until>0 AND g_until<? LIMIT 50", Date.now())) await vipRestore(env, r, 'ended');
}
async function vipSweepMaybe(env) {
  if (Date.now() - LAST_VIP < 36e5) return; LAST_VIP = Date.now();
  try { await vipSweep(env); } catch { /* never block a request */ }
}
// a VIP saved for an email that was not registered yet starts now
async function vipPending(env, email) {
  await ensureVip(env);
  const row = await one(env, "SELECT * FROM qv_vip WHERE email=? AND state='pending'", String(email).toLowerCase()); if (!row) return;
  const now = Date.now(), until = row.days > 0 ? now + row.days * 864e5 : 0;
  await run(env, 'UPDATE users SET plan=?,plan_until=? WHERE email=?', row.plan, until, row.email);
  await run(env, "UPDATE qv_vip SET state='active',g_until=?,prev_plan='free',prev_until=0,at=? WHERE email=?", until, now, row.email);
  await vipLog(env, row.email, 'applied', row.plan, 'Signed up, VIP started');
}
async function vipOverview(env, owner) {
  await vipSweep(env);
  const rows = await all(env, "SELECT * FROM qv_vip WHERE state IN ('active','pending') ORDER BY at DESC LIMIT 200"), now = Date.now(), items = [];
  for (const r of rows) {
    const u = r.state === 'active' ? await one(env, 'SELECT * FROM users WHERE email=?', r.email) : null, life = r.state === 'active' ? !(+r.g_until) : !(r.days | 0);
    items.push({ email: r.email, state: r.state, plan: r.plan, days: r.days | 0, until: +r.g_until || 0, lifetime: life, note: r.note || '', at: +r.at || 0, prevPlan: r.prev_plan || 'free', user: u ? vipUserView(u) : null });
  }
  const act = items.filter((x) => x.state === 'active');
  const ended = (await one(env, "SELECT COUNT(*) n FROM qv_vip WHERE state IN ('ended','revoked','superseded')")).n | 0;
  return {
    summary: { active: act.length, lifetime: act.filter((x) => x.lifetime).length, pending: items.length - act.length, expiring7: act.filter((x) => x.until && x.until - now <= 7 * 864e5).length, ended },
    items, owner: owner || '',
    log: await all(env, 'SELECT email,action,plan,detail,at FROM qv_vip_log ORDER BY at DESC LIMIT 40'),
    plans: Object.entries(PLANS).map(([k, v]) => ({ key: k, label: k[0].toUpperCase() + k.slice(1), price: v.price, yearly: v.yearly, runs: v.runs, keys: v.keys, seats: v.seats })), free: FREE,
  };
}
async function vipFind(env, q) {
  q = String(q || '').trim().toLowerCase().replace(/[%_\\]/g, ' ').slice(0, 60); if (q.length < 2) return [];
  const out = [];
  for (const u of await all(env, 'SELECT * FROM users WHERE lower(email) LIKE ? OR lower(name) LIKE ? ORDER BY created DESC LIMIT 8', `%${q}%`, `%${q}%`)) { const v = await one(env, "SELECT state FROM qv_vip WHERE email=? AND state IN ('active','pending')", u.email); out.push({ ...vipUserView(u), vip: v ? v.state : '' }); }
  return out;
}
// routes under /api/founder/vip (the Founder session is already checked)
async function vipRoutes(env, req, ctx, url, key, b) {
  if (!key.includes(' /vip')) return null;
  await ensureVip(env);
  if (key === 'GET /vip') return json(await vipOverview(env, env.OWNER_EMAIL ? String(env.OWNER_EMAIL).trim().toLowerCase() : ''));
  if (key === 'GET /vip/find') return json({ users: await vipFind(env, url.searchParams.get('q')) });
  if (key === 'POST /vip/grant') {
    const r = await vipGrant(env, b), how = r.lifetime ? 'for life' : `for ${r.days} days`;
    await fdAudit(env, req, 'vip.grant', r.email, `${r.plan} ${how}${r.state === 'pending' ? ' (pending sign-up)' : ''} ${String(b.note || '').slice(0, 120)}`);
    if (b.notify) {
      const brand = brandOf(env), subject = `You have free ${r.plan[0].toUpperCase() + r.plan.slice(1)} access on ${brand}`, text = r.state === 'pending' ? `You have been given free ${r.plan} access ${how}. Create your account with this email address and it starts automatically.` : `You have been given free ${r.plan} access ${how}. It is already active on your account.`;
      background(ctx, sendMail(env, r.email, subject, mailHtml(brand, subject, text, baseOf(env, url) + '/', 'Open dashboard')));
    }
    return json(r);
  }
  if (key === 'POST /vip/revoke') { const r = await vipRevoke(env, b); await fdAudit(env, req, 'vip.revoke', String(b.email || '').toLowerCase(), 'Back to ' + r.back); return json(r); }
  return null;
}

export default {
  // optional cron trigger (Workers): sends overdue reminders even when nobody visits. Pages ignores this; traffic triggers the same job hourly.
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => { await ensureSchema(env); await vipSweep(env).catch(() => {}); await teamTick(env, true); })().catch(() => {})); // own task: another job failing never stops the Morning Team
    ctx.waitUntil((async () => { await ensureSchema(env); await ensureTail(env); await sweepOverdue(env, baseOf(env, { origin: '' }), brandOf(env)); await fdPushTick(env, true); })().catch(() => {}));
  },
  async fetch(req, env, ctx) {
    const url = new URL(req.url), p = url.pathname;
    try {
      if (req.method === 'OPTIONS' && p.startsWith('/api/')) return cors(env, req, new Response(null, { status: 204 }));
      // Founder Mode has its own routes and tables (the existing POST /api/founder message route is unchanged)
      if (p.startsWith('/api/founder/') || p.startsWith('/api/projects/')) {
        const fr = await founderApi(req, env, ctx, url);
        if (p.startsWith('/api/founder/auth/')) fdGateAlert(env, ctx, req, url, fr.status, '');
        return fr;
      }
      if (p.startsWith('/api/inbox/')) return await fdInboxApi(req, env, ctx, url);
      const ib = fdInboxRoute(url); if (ib) return ib;
      const isApi = p.startsWith('/api/');
      if (isApi || p.startsWith('/s/')) { await ensureSchema(env); await ensureTail(env); background(ctx, maybeSweep(env, baseOf(env, url), brandOf(env))); background(ctx, fdPushTick(env)); background(ctx, teamTickMaybe(env)); background(ctx, vipSweepMaybe(env)); }
      if (isApi) return cors(env, req, await api(req, env, ctx, url));
      const sr = seoRoute(req, env, url); if (sr) return sr;
      const pg = await pages(req, env, ctx, url); if (pg) return pg;
      if (!env.ASSETS) return p === '/' ? seoHome(env, url, null) : seoNotFound(env, url);
      let r = await env.ASSETS.fetch(req);
      if (p === '/') { if (!r.ok) { const r2 = await env.ASSETS.fetch(new Request(new URL('/qvmpxt.html', url), req)).catch(() => null); if (r2 && r2.ok) r = r2; } return seoHome(env, url, r); }
      // unknown page addresses return a real 404 (not the home page with status 200, which Google counts as a soft 404)
      if (r.status === 404 && !/\.[a-z0-9]{1,8}$/i.test(p)) return seoNotFound(env, url);
      const h = new Headers(r.headers); h.set('x-content-type-options', 'nosniff'); h.set('referrer-policy', 'strict-origin-when-cross-origin'); h.set('x-frame-options', 'SAMEORIGIN');
      return new Response(r.body, { status: r.status, headers: h });
    } catch (e) {
      if (p.startsWith('/api/founder/auth/')) fdGateAlert(env, ctx, req, url, (e && e.status) || 500, e && e.message);
      if (e && e.status) return cors(env, req, fail(e.status, e.message, e.extra));
      background(ctx, sentry(env, e, { path: p, method: req.method }));
      return cors(env, req, fail(500, 'Something went wrong on our side. Please try again.'));
    }
  },
};
