// src/db.js
function d1Adapter(d1) {
  if (!d1) throw new Error("D1 binding DB is not configured");
  return {
    async all(sql, ...params) {
      const r = await d1.prepare(sql).bind(...params).all();
      return r.results || [];
    },
    async one(sql, ...params) {
      return await d1.prepare(sql).bind(...params).first();
    },
    async run(sql, ...params) {
      const r = await d1.prepare(sql).bind(...params).run();
      return { changes: r.meta?.changes ?? 0, lastRowId: r.meta?.last_row_id ?? null };
    },
    // Atomic multi-statement write. statements: [{sql, params}].
    // D1 batch() runs them as one transaction: all succeed or none do.
    async batch(statements) {
      if (!statements.length) return [];
      const prepared = statements.map((s) => d1.prepare(s.sql).bind(...s.params || []));
      const results = await d1.batch(prepared);
      return results.map((r) => ({ changes: r.meta?.changes ?? 0, lastRowId: r.meta?.last_row_id ?? null }));
    },
    async exec(sql) {
      return d1.exec(sql);
    }
  };
}
async function audit(db, actorType, actorId, action, entity, entityId = null, detail = {}) {
  await db.run(
    "INSERT INTO audit_logs(actor_type,actor_id,action,entity,entity_id,detail_json,created_at) VALUES(?,?,?,?,?,?,?)",
    actorType,
    actorId,
    action,
    entity,
    entityId,
    JSON.stringify(detail),
    (/* @__PURE__ */ new Date()).toISOString()
  );
}
async function auditSafe(db, actorType, actorId, action, entity, entityId = null, detail = {}) {
  try {
    await audit(db, actorType, actorId, action, entity, entityId, detail);
  } catch (err) {
    console.error("audit write failed (ignored):", err?.message || err);
  }
}

// src/util.js
var nowIso = () => (/* @__PURE__ */ new Date()).toISOString();
var esc = (v = "") => String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
var json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", ...headers } });
var html = (body, status = 200, headers = {}) => new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8", ...headers } });
var redirect = (location, headers = {}) => new Response(null, { status: 303, headers: { location, ...headers } });
var HttpError = class extends Error {
  constructor(status, message, code = "error") {
    super(message);
    this.status = status;
    this.code = code;
  }
};
var bad = (msg = "\u8CC7\u6599\u4E0D\u6B63\u78BA") => new HttpError(400, msg, "bad_request");
var unauthorized = (msg = "\u8ACB\u5148\u767B\u5165") => new HttpError(401, msg, "unauthorized");
var forbidden = (msg = "\u6C92\u6709\u6B0A\u9650") => new HttpError(403, msg, "forbidden");
var notFound = (msg = "\u627E\u4E0D\u5230\u8CC7\u6599") => new HttpError(404, msg, "not_found");
function parseCookies(req) {
  const out = {};
  const raw = req.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) {
      try {
        out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
      }
    }
  }
  return out;
}
function cookie(name, value, maxAge = 60 * 60 * 24 * 7) {
  return `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}
var clearCookie = (name) => `${name}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
function randomToken(bytes = 32) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return btoa(String.fromCharCode(...a)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function timingSafeEqual(a, b) {
  a = String(a);
  b = String(b);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
var cleanText = (v, max = 500) => String(v ?? "").trim().slice(0, max);
var toInt = (v, fallback = null) => {
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) ? n : fallback;
};
var parseJson = (v, fallback = null) => {
  try {
    return typeof v === "string" ? JSON.parse(v) : v ?? fallback;
  } catch {
    return fallback;
  }
};
function normalizePhone(v) {
  return String(v || "").replace(/[\s-]/g, "");
}
function validTaiwanMobile(v) {
  return /^09\d{8}$/.test(normalizePhone(v));
}
function csvEscape(v) {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
}
function toCsv(rows) {
  return "\uFEFF" + rows.map((r) => r.map(csvEscape).join(",")).join("\r\n");
}
var rateBuckets = /* @__PURE__ */ new Map();
function rateLimit(key, limit = 30, windowMs = 6e4) {
  const now = Date.now();
  const arr = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
  arr.push(now);
  rateBuckets.set(key, arr);
  if (arr.length > limit) throw new HttpError(429, "\u64CD\u4F5C\u592A\u983B\u7E41\uFF0C\u8ACB\u7A0D\u5F8C\u518D\u8A66", "rate_limited");
}
function clientIp(req) {
  return req.headers.get("cf-connecting-ip") || req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
}

// src/auth.js
var enc = new TextEncoder();
function b64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}
function unb64(s) {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}
async function verifyPassword(password, stored) {
  try {
    const [scheme, iter, saltB64, hashB64] = String(stored).split("$");
    if (scheme !== "pbkdf2-sha256" || !(Number(iter) >= 1 && Number(iter) <= 1e5)) return false;
    const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unb64(saltB64), iterations: Number(iter), hash: "SHA-256" }, key, 256);
    return timingSafeEqual(b64(bits), hashB64);
  } catch {
    return false;
  }
}
async function createAdminSession(db, userId) {
  const token = randomToken();
  const csrf = randomToken(24);
  const expires = new Date(Date.now() + 7 * 864e5).toISOString();
  await db.run(
    "INSERT INTO admin_sessions(token_hash,user_id,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?)",
    await sha256Hex(token),
    userId,
    csrf,
    expires,
    nowIso()
  );
  return { token, csrf, expires };
}
async function getAdminSession(db, token) {
  if (!token) return null;
  const row = await db.one(`SELECT s.csrf_token,s.expires_at,u.id,u.email,u.display_name,u.role,u.active
    FROM admin_sessions s JOIN admin_users u ON u.id=s.user_id WHERE s.token_hash=?`, await sha256Hex(token));
  if (!row || !row.active || row.expires_at <= nowIso()) return null;
  return row;
}
async function createCustomerSession(db, customerId) {
  const token = randomToken();
  const csrf = randomToken(24);
  const expires = new Date(Date.now() + 30 * 864e5).toISOString();
  await db.run(
    "INSERT INTO customer_sessions(token_hash,customer_id,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?)",
    await sha256Hex(token),
    customerId,
    csrf,
    expires,
    nowIso()
  );
  return { token, csrf, expires };
}
async function getCustomerSession(db, token) {
  if (!token) return null;
  const row = await db.one(`SELECT s.csrf_token,s.expires_at,c.id,c.line_user_id,c.display_name,c.picture_url,c.follow_status
    FROM customer_sessions s JOIN customers c ON c.id=s.customer_id WHERE s.token_hash=?`, await sha256Hex(token));
  if (!row || row.expires_at <= nowIso()) return null;
  return row;
}
function requireAdmin(session) {
  if (!session) throw unauthorized("\u5F8C\u53F0\u8ACB\u5148\u767B\u5165");
  return session;
}
function requireOwner(session) {
  requireAdmin(session);
  if (session.role !== "owner") throw forbidden("\u6B64\u529F\u80FD\u53EA\u9650\u4F7F\u7528\u8005\uFF08owner\uFF09");
}
function requireCustomer(session) {
  if (!session) throw unauthorized("\u8ACB\u5148\u5F9E LINE \u958B\u555F\u4E26\u5B8C\u6210\u8EAB\u5206\u9A57\u8B49");
  return session;
}
function checkCsrf(req, session, body = {}) {
  const supplied = req.headers.get("x-csrf-token") || body._csrf || "";
  if (!session || !timingSafeEqual(supplied, session.csrf_token)) throw forbidden("CSRF \u9A57\u8B49\u5931\u6557\uFF0C\u8ACB\u91CD\u65B0\u6574\u7406\u9801\u9762");
}

// src/line.js
async function fetchWithTimeout(fetchImpl, url, options = {}, timeoutMs = 1e4) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("LINE \u9023\u7DDA\u903E\u6642")), timeoutMs);
  try {
    return await fetchImpl(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}
async function verifyLineIdToken(idToken, env) {
  if (!env.LINE_LOGIN_CHANNEL_ID) throw new HttpError(503, "LINE Login channel \u5C1A\u672A\u8A2D\u5B9A", "line_not_configured");
  if (!idToken) throw new HttpError(401, "\u7F3A\u5C11 LINE ID token", "missing_id_token");
  const fetchImpl = env.LINE_FETCH || fetch;
  const res = await fetchWithTimeout(fetchImpl, "https://api.line.me/oauth2/v2.1/verify", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ id_token: idToken, client_id: env.LINE_LOGIN_CHANNEL_ID })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.sub) throw new HttpError(401, "LINE \u8EAB\u5206\u9A57\u8B49\u5931\u6557", "invalid_id_token");
  if (String(data.aud) !== String(env.LINE_LOGIN_CHANNEL_ID)) throw new HttpError(401, "LINE ID token audience \u4E0D\u7B26", "invalid_audience");
  if (data.exp && data.exp * 1e3 <= Date.now()) throw new HttpError(401, "LINE ID token \u5DF2\u904E\u671F", "expired_id_token");
  return { lineUserId: data.sub, displayName: data.name || null, pictureUrl: data.picture || null };
}
async function verifyWebhookSignature(rawBody, signature, channelSecret) {
  if (!channelSecret) throw new HttpError(503, "LINE channel secret \u5C1A\u672A\u8A2D\u5B9A", "line_not_configured");
  if (!signature) return false;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(channelSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(rawBody));
  const expected = btoa(String.fromCharCode(...new Uint8Array(sig)));
  return timingSafeEqual(expected, signature);
}
function isLineBlockedDetail(status, detail) {
  if (status !== 403) return false;
  let message = String(detail || "");
  try {
    message = JSON.parse(message).message || message;
  } catch {
  }
  return /hasn'?t added|has not added|not (a )?friend|blocked|封鎖|未加好友|尚未加入|not.*follow/i.test(message);
}
async function replyLineMessage(env, replyToken, text) {
  if (!replyToken) return false;
  const messages = Array.isArray(text) ? text : [{ type: "text", text: String(text).slice(0, 5e3) }];
  if (!env.LINE_CHANNEL_ACCESS_TOKEN) {
    throw new HttpError(503, "Messaging API token \u5C1A\u672A\u8A2D\u5B9A\uFF0C\u56DE\u8986\u672A\u9001\u51FA", "line_token_missing");
  }
  const fetchImpl = env.LINE_FETCH || fetch;
  const res = await fetchWithTimeout(fetchImpl, "https://api.line.me/v2/bot/message/reply", {
    method: "POST",
    headers: { authorization: `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}`, "content-type": "application/json" },
    body: JSON.stringify({ replyToken, messages })
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    const err = new HttpError(502, `LINE \u56DE\u8986\u5931\u6557\uFF08HTTP ${res.status}\uFF09`, "line_reply_failed");
    err.detail = detail.slice(0, 500);
    throw err;
  }
  return true;
}
async function pushLineMessage(env, to, text, retryKey = null) {
  const messages = Array.isArray(text) ? text : [{ type: "text", text: String(text).slice(0, 5e3) }];
  if (!env.LINE_CHANNEL_ACCESS_TOKEN) {
    throw new HttpError(503, "Messaging API token \u5C1A\u672A\u8A2D\u5B9A\uFF0C\u8A0A\u606F\u672A\u9001\u51FA", "line_token_missing");
  }
  const fetchImpl = env.LINE_FETCH || fetch;
  const headers = { authorization: `Bearer ${env.LINE_CHANNEL_ACCESS_TOKEN}`, "content-type": "application/json" };
  if (retryKey) headers["x-line-retry-key"] = retryKey;
  const res = await fetchWithTimeout(fetchImpl, "https://api.line.me/v2/bot/message/push", {
    method: "POST",
    headers,
    body: JSON.stringify({ to, messages })
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    const blocked = isLineBlockedDetail(res.status, detail);
    const err = new HttpError(
      blocked ? 403 : 502,
      blocked ? "\u5BA2\u4EBA\u53EF\u80FD\u5DF2\u5C01\u9396\u5B98\u65B9\u5E33\u865F\u6216\u7121\u6CD5\u63A8\u64AD" : `LINE \u63A8\u64AD\u5931\u6557\uFF08HTTP ${res.status}\uFF09`,
      blocked ? "line_blocked" : "line_push_failed"
    );
    err.detail = detail.slice(0, 500);
    throw err;
  }
  return true;
}

// src/html.js
var CSS = `
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Noto Sans TC",sans-serif;background:#fff8ec;color:#33151a}
a{color:#8f1d22}.wrap{width:100%;max-width:760px;margin:0 auto;padding:18px}.wide{width:100%;max-width:1480px;margin:0 auto;padding:20px}
.hero{background:linear-gradient(160deg,#a3242a,#6f1218);color:#fff3d6;border-bottom:5px solid #e8b85c;padding:28px 18px;text-align:center}
.brand{font-family:"Noto Serif TC",serif;font-size:34px;font-weight:900;letter-spacing:3px}.subtitle{color:#ffe0aa;margin-top:6px;line-height:1.6}
.card{background:#fff;border:2px solid #ecd9ae;border-radius:18px;padding:18px;margin:14px 0;box-shadow:0 2px 10px rgba(90,20,20,.06)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}
.btn{display:inline-block;border:0;border-radius:14px;background:#8f1d22;color:#fff3d6;font:inherit;font-size:18px;font-weight:900;padding:14px 18px;cursor:pointer;text-decoration:none;text-align:center}
.btn.alt{background:#fff;color:#8f1d22;border:3px solid #8f1d22}.btn.gold{background:#e8b85c;color:#5b1518}.btn.green{background:#17663a;color:#fff}.btn.danger{background:#b42318;color:#fff}.btn.small{font-size:15px;padding:9px 12px;border-radius:10px}
label{display:block;font-weight:900;font-size:17px;margin:16px 0 7px}input,select,textarea{width:100%;font:inherit;font-size:18px;padding:13px;border:2px solid #d8c9a8;border-radius:13px;background:#fff;color:#33151a}
textarea{min-height:84px}.muted{color:#77665a;line-height:1.65}.badge{display:inline-block;background:#fff3d6;color:#8a5a12;border-radius:99px;padding:4px 10px;font-size:13px;font-weight:900}
.phone-link{color:#17663a;font-weight:900;text-decoration:underline;text-underline-offset:3px;font-variant-numeric:tabular-nums;white-space:nowrap;padding:4px 2px;-webkit-user-select:text;user-select:text}.phone-link:active{color:#8f1d22}
.badge.ok{background:#e7f4ec;color:#17663a}.badge.red{background:#fdecea;color:#a3242a}.badge.gray{background:#eeeeea;color:#6b6259}.big{font-size:28px;font-weight:900}.err{background:#fdecea;color:#8f1d22;border-radius:12px;padding:12px;font-weight:800}
.okbox{background:#e7f4ec;color:#17663a;border-radius:12px;padding:12px;font-weight:800}.warnbox{background:#fff3d6;color:#7a4b08;border-radius:12px;padding:12px;font-weight:800;line-height:1.6}
.nav{display:flex;flex-wrap:wrap;gap:9px;margin:14px 0}.nav a,.nav button{text-align:center}@media(max-width:640px){.nav{display:grid;grid-template-columns:repeat(3,1fr)}.nav a,.nav button{padding:13px 4px;font-size:16px}}.nav a,.nav button{border:2px solid #8f1d22;background:#fff;color:#8f1d22;border-radius:99px;padding:10px 15px;font:inherit;font-weight:900;text-decoration:none;cursor:pointer}
.card,.warnbox,.okbox,.err,td,th,p,summary{overflow-wrap:anywhere}
button:disabled,input:disabled,select:disabled,textarea:disabled{opacity:.55;cursor:not-allowed}
fieldset:disabled{opacity:.75}
details>summary{cursor:pointer;font-weight:900;padding:6px 0}
.nav{position:sticky;top:0;z-index:50;background:#fff8ec;padding:8px 0}
.nav button.active{background:#8f1d22;color:#fff3d6}
/* \u63A5\u9001\u6392\u8ECA\uFF1A\u65C5\u904A\u5718/\u6BB5\u5225\u9078\u64C7\u5340\u51CD\u7D50\u5728\u5206\u9801\u5217\u4E0B\u65B9\uFF0C\u5F80\u4E0B\u914D\u8ECA\u4E00\u76F4\u770B\u5F97\u5230\u662F\u54EA\u4E00\u5718\u54EA\u4E00\u6BB5\u3002
   top \u7528 JS \u91CF\u5230\u7684\u5206\u9801\u5217\u5BE6\u969B\u9AD8\u5EA6\uFF08\u624B\u6A5F\u5206\u9801\u5217\u6703\u63DB\u884C\u8B8A\u9AD8\uFF09\uFF0C\u907F\u514D\u88AB\u5206\u9801\u5217\u906E\u4F4F\u3002 */
.pickup-sticky{position:sticky;top:calc(var(--admin-nav-height,72px) + 4px);z-index:40;background:#fff;border:2px solid #ecd9ae;border-radius:18px;padding:12px 18px 16px;margin:14px 0;box-shadow:0 8px 20px rgba(90,20,20,.16)}
.pickup-sticky h2{margin:2px 0 4px;font-size:24px}
.pickup-sticky label{margin:8px 0 6px}
.pickup-sticky .pickup-filter-row{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end}
.pickup-sticky .pickup-filter-row>*{min-width:0}
.pickup-sticky .pickup-tour-field{flex:1 1 260px;min-width:0}
.pickup-sticky .pickup-tour-field label{white-space:nowrap}
.pickup-sticky select{min-width:0}
.pickup-sticky .pickup-export-btn{flex:0 0 auto;align-self:flex-end;min-height:52px;white-space:nowrap}
.pickup-flight{margin-top:10px;padding:9px 12px;background:#fff8ec;border:1px solid #ecd9ae;border-radius:12px;font-size:16px;line-height:1.6;color:#5b1518}
.pickup-flight b{font-variant-numeric:tabular-nums}
.pickup-flight .muted{font-size:15px}
@media(max-width:640px){.pickup-sticky{padding:10px 12px 12px}.pickup-sticky h2{font-size:21px}.pickup-sticky .pickup-filter-row{flex-direction:column;align-items:stretch;gap:10px}.pickup-sticky .pickup-tour-field{flex:none;width:100%}.pickup-sticky select{width:100%;font-size:16px;padding:11px 8px}.pickup-sticky .pickup-export-btn{width:100%;flex:none;align-self:stretch}.pickup-flight{font-size:15px;padding:8px 10px}}
/* \u767B\u8A18\u540D\u55AE\uFF1A\u7BE9\u9078\u65C5\u904A\u5718\uFF0B\u624B\u52D5\u65B0\u589E\u51CD\u7D50\u5728\u5206\u9801\u5217\u4E0B\u65B9\uFF0C\u5F80\u4E0B\u6372\u540D\u55AE\u4E00\u76F4
   \u770B\u5F97\u5230\u73FE\u5728\u7BE9\u9078\u54EA\u4E00\u5718\u3002\u4F4F\u5BBF\u7D71\u8A08\u7559\u5728\u51CD\u7D50\u5340\u5916\uFF0C\u907F\u514D\u51CD\u7D50\u5340\u592A\u9AD8\u906E\u540D\u55AE\u3002 */
.regs-sticky{position:sticky;top:calc(var(--admin-nav-height,72px) + 4px);z-index:40;background:#fff;border:2px solid #ecd9ae;border-radius:18px;padding:12px 18px 14px;margin:14px 0;box-shadow:0 8px 20px rgba(90,20,20,.16)}
.regs-sticky h2{margin:2px 0 4px;font-size:24px}
.regs-sticky label{margin:8px 0 6px}
.regs-sticky .regs-filter-row{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end}
.regs-sticky .regs-filter-field{flex:1 1 260px;min-width:0}
.regs-sticky select{min-width:0}
.regs-sticky .btn{flex:0 0 auto;min-height:52px}
@media(max-width:640px){.regs-sticky{padding:10px 12px 12px}.regs-sticky h2{font-size:21px}.regs-sticky select{font-size:16px;padding:11px 8px}.regs-sticky .btn{width:100%}}

table{width:100%;border-collapse:collapse;background:#fff}th,td{padding:11px 9px;border-bottom:1px solid #ecd9ae;text-align:left;vertical-align:top}th{color:#77665a;font-size:13px}
.tablewrap{overflow-x:auto;-webkit-overflow-scrolling:touch;border:2px solid #ecd9ae;border-radius:16px;background:#fff}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.row>*{flex:1}.row>.btn{flex:0 0 auto}
/* \u767B\u8A18\u540D\u55AE\uFF1A\u56FA\u5B9A\u6B04\u5BEC\uFF0C\u907F\u514D\u8B49\u4EF6\u6B04\u628A\u96FB\u8A71\u3001\u4F4F\u5BBF\u3001\u6309\u9215\u64E0\u6210\u9010\u5B57\u63DB\u884C\u3002
   \u96FB\u8166\u5BEC\u7248\u4E00\u5C4F\u770B\u5B8C\uFF1B\u7A84\u8996\u7A97\u7531 .tablewrap \u6A6B\u5411\u6372\u52D5\uFF0C\u4E0D\u58D3\u721B\u6B04\u4F4D\u3002 */
.reg-table{table-layout:fixed;min-width:1216px;font-size:15px;line-height:1.5}
.reg-table th,.reg-table td{padding:10px 7px;overflow-wrap:break-word;word-break:normal}
.reg-table th{white-space:nowrap}
.reg-table col.reg-col-tour{width:92px}.reg-table col.reg-col-name{width:142px}
.reg-table col.reg-col-phone{width:112px}.reg-table col.reg-col-people{width:82px}
.reg-table col.reg-col-details{width:132px}.reg-table col.reg-col-room{width:112px}
.reg-table col.reg-col-pickup{width:132px}.reg-table col.reg-col-docs{width:204px}
.reg-table col.reg-col-deposit{width:132px}.reg-table col.reg-col-action{width:76px}
.reg-table .reg-phone{white-space:nowrap;font-variant-numeric:tabular-nums;letter-spacing:.2px}
.reg-table .reg-tour,.reg-table .reg-name,.reg-table .reg-people{overflow-wrap:break-word}
.reg-table .reg-name .badge{white-space:nowrap}
.reg-table .reg-room .badge,.reg-table .reg-pickup .badge,.reg-table .reg-docs .badge{white-space:nowrap}
.reg-table .pickup-badges{display:flex;flex-direction:column;align-items:flex-start;gap:4px;margin-top:4px}
.reg-table .reg-room .btn,.reg-table .reg-action .btn{white-space:nowrap;min-height:44px}
.reg-table .reg-action .btn{display:block;width:100%}
.reg-table .reg-action .btn+.btn{margin-top:8px}
.reg-table .reg-docs{font-size:14px;line-height:1.45}
.reg-table .reg-docs .muted{line-height:1.45}
.reg-table .reg-details,.reg-table .reg-pickup{overflow-wrap:break-word}
.reg-table .deposit-select{width:100%;min-width:0;min-height:44px;white-space:nowrap;padding:9px 30px 9px 10px;font-size:16px}
.reg-table .reg-deposit .badge{display:block;white-space:normal;line-height:1.4;margin-bottom:6px;text-align:center}
.reg-table th:nth-child(1),.reg-table td:nth-child(1){position:sticky;left:0;background:#fff;z-index:2}
.reg-table th:nth-child(2),.reg-table td:nth-child(2){position:sticky;left:92px;background:#fff;z-index:2;box-shadow:2px 0 0 #ecd9ae}
.reg-table th:nth-child(1),.reg-table th:nth-child(2){z-index:3}
/* v0.7.21 \u96FB\u8166\u7248\u540D\u55AE\u653E\u5BEC\uFF1A\u53EA \u2265641px\uFF0C\u624B\u6A5F\u5361\u7247\u4E0D\u52D5\u3002
   \u6B04\u5BEC\u6539\u767E\u5206\u6BD4\u5403\u6EFF\u87A2\u5E55\uFF081366 \u4E0D\u6A6B\u6372\uFF09\uFF0C\u6E1B\u5C11\u9010\u5B57\u63DB\u884C\u3002 */
@media(min-width:641px){
.wide{max-width:1720px;padding:16px}
.reg-table{min-width:0;width:100%;font-size:14.5px;line-height:1.45}
.reg-table th,.reg-table td{padding:8px 6px}
.reg-table col.reg-col-tour{width:6.5%}.reg-table col.reg-col-name{width:10.5%}
.reg-table col.reg-col-phone{width:8.5%}.reg-table col.reg-col-people{width:11%}
.reg-table col.reg-col-details{width:12%}.reg-table col.reg-col-room{width:9.5%}
.reg-table col.reg-col-pickup{width:11%}.reg-table col.reg-col-docs{width:18%}
.reg-table col.reg-col-deposit{width:7.5%}.reg-table col.reg-col-action{width:5.5%}
.reg-table th:nth-child(1),.reg-table td:nth-child(1),.reg-table th:nth-child(2),.reg-table td:nth-child(2){position:static;box-shadow:none}
.reg-table .badge{white-space:nowrap;padding:3px 8px;font-size:13px}
.reg-table .doc-expiry{white-space:nowrap}
.reg-table .doc-warning{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:13px;max-width:100%}
.reg-table .reg-docs{font-size:14px}
.reg-table .deposit-select{padding:8px 22px 8px 8px;font-size:15px}
.reg-table .reg-action .btn{padding:8px 4px;font-size:14px}
/* v0.7.26 \u96FB\u8166\u7248\u6392\u8ECA\u5BA2\u4EBA\u5361\u5E95\u90E8\uFF1A\u5DE6\u908A\u5132\u5B58\u6392\u8ECA\uFF0B\u72C0\u614B\u6A19\u7C64\u3001\u5DE6\u4E0B\u7DE8\u8F2F/\u522A\u9664\uFF0C
   \u624B\u52D5\u88DC\u767C\u5C0F\u6A19\uFF0B\u5169\u9846\u767C\u9001\u6309\u9375\u79FB\u5230\u53F3\u908A\u7A7A\u767D\u5340\uFF0C\u4E0D\u5168\u64E0\u5DE6\u908A\u3002 */
.pickup-card-foot{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-top:8px}
.pickup-card-main{min-width:0}
.pickup-card-save{display:flex;flex-wrap:wrap;align-items:center;gap:6px}
.pickup-card-edit{margin-top:6px}
.pickup-resend{margin-left:auto;flex:0 1 auto;max-width:460px;text-align:right}
.pickup-resend-label{font-weight:700;margin-bottom:2px}
.pickup-resend .btn.small{min-height:44px;white-space:nowrap}
}
.assign{border:3px solid #e8b85c;background:#fff8e8;border-radius:18px;padding:18px;text-align:center}.plate{display:inline-block;background:#222;color:#fff;border-radius:9px;padding:7px 15px;font-size:23px;font-weight:900;letter-spacing:2px}
@media(max-width:640px){.brand{font-size:29px}.wrap,.wide{padding:14px}.btn{width:100%;margin:5px 0}.btn.small{width:auto}table{font-size:15px}th,td{padding:10px 7px}.reg-table{min-width:1216px}.reg-table .btn.small{min-height:44px}}
@media(max-width:640px){.nav{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px}.nav a,.nav button{min-width:0;padding:11px 2px;font-size:clamp(14px,4.2vw,16px);white-space:nowrap}}
@media(max-width:360px){.nav{gap:4px}.nav a,.nav button{padding:10px 1px;font-size:13.5px}}

/* v0.7.8 \u624B\u6A5F\u5F8C\u53F0\u8CC7\u8A0A\u5BC6\u5EA6\uFF1A\u5206\u9801\u4E00\u5217\u6A6B\u6372\u3001\u51CD\u7D50\u5340\u7E2E\u5C0F\u3001\u540D\u55AE\u5361\u7247\u3001
   \u7DE8\u8F2F\u5168\u87A2\u5E55\u3002\u53EA\u52D5 \u2264640px\uFF0C\u96FB\u8166\u7248\u4E0D\u8B8A\uFF1B\u5167\u6587\u226515px\u3001\u6309\u9215\u226544px\u3002 */
@media(max-width:640px){
.hero{padding:14px 12px}.brand{font-size:24px}.subtitle{font-size:14px;margin-top:2px}
.wide{padding:10px}.card{padding:12px;margin:10px 0;border-radius:14px}
.btn{min-height:44px;padding:10px 14px;font-size:16px;margin:4px 0}
label{font-size:15px;margin:10px 0 5px}input,select,textarea{font-size:16px;padding:10px;min-height:44px}
.muted{line-height:1.5}.badge{white-space:nowrap;padding:3px 8px}.phone-link{font-size:17px;padding:8px 3px;display:inline-block}
#tabs.nav{display:flex;flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none;gap:6px;margin:8px 0;padding:6px 0}
#tabs.nav::-webkit-scrollbar{display:none}
#tabs.nav button{flex:0 0 auto;min-height:44px;padding:8px 13px;font-size:15px;white-space:nowrap}
.regs-sticky,.pickup-sticky{padding:8px 10px;margin:8px 0;border-radius:14px;top:calc(var(--admin-nav-height,56px) + 2px)}
.regs-sticky h2,.pickup-sticky h2{display:none}
.regs-sticky label,.pickup-sticky label{display:none}
.regs-sticky .regs-filter-row{display:grid;grid-template-columns:1fr 1fr;gap:8px;align-items:stretch}
.regs-sticky .regs-filter-field{grid-column:1/-1;flex:none}
.regs-sticky select,.pickup-sticky select{min-height:44px;padding:8px;font-size:16px}
.regs-sticky .btn{width:auto;min-height:44px;padding:8px 6px;font-size:15px;margin:0}
.pickup-sticky .pickup-filter-row{display:grid;grid-template-columns:1.15fr .85fr;gap:8px;align-items:stretch}
.pickup-sticky .pickup-tour-field{flex:none;width:auto}
.pickup-sticky .pickup-export-btn{width:auto;min-height:44px;padding:8px 6px;font-size:15px;margin:0;align-self:stretch}
.pickup-flight{margin-top:6px;padding:6px 8px;font-size:13px;line-height:1.45}
.pickup-flight>div{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tablewrap:has(.reg-table){overflow:visible;border:0;background:transparent;border-radius:0}
.reg-table{display:block;min-width:0;width:100%}
.reg-table thead,.reg-table colgroup{display:none}
.reg-table tbody{display:block}
.reg-table tr{display:grid;grid-template-columns:1fr 1fr;gap:2px 12px;background:#fff;border:2px solid #ecd9ae;border-radius:14px;padding:10px 12px;margin:0 0 10px}
.reg-table td{display:block;border:0;padding:3px 0;font-size:15px;position:static!important;box-shadow:none!important}
.reg-table td.reg-tour{grid-column:1/-1;color:#77665a;font-size:13px}
.reg-table td.reg-name{grid-column:1/-1;font-size:18px}
.reg-table td.reg-phone::before{content:"\u624B\u6A5F ";color:#77665a;font-size:13px;font-weight:900}
.reg-table td.reg-people::before{content:"\u4EBA\u6578 ";color:#77665a;font-size:13px;font-weight:900}
.reg-table td.reg-details{grid-column:1/-1}
.reg-table td.reg-room::before{content:"\u4F4F\u5BBF ";color:#77665a;font-size:13px;font-weight:900;display:block}
.reg-table td.reg-pickup::before{content:"\u63A5\u9001 ";color:#77665a;font-size:13px;font-weight:900;display:block}
.reg-table td.reg-docs{grid-column:1/-1;font-size:14px}
.reg-table td.reg-deposit::before{content:"\u8A02\u91D1 ";color:#77665a;font-size:13px;font-weight:900;display:block}
.reg-table td.reg-action{display:flex;gap:8px;align-items:flex-end}
.reg-table td.reg-action .btn{flex:1;width:auto;min-height:44px;margin:0}
.reg-table td.reg-action .btn+.btn{margin-top:0}
.reg-table .reg-room .btn{min-height:44px;width:100%}
.vehicle-card,.pickup-guest-card{padding:10px 12px;margin:8px 0}
.vehicle-card .muted br{display:none}
#pickRows .row{display:grid;grid-template-columns:1fr 1fr;gap:8px}
#pickRows .btn.small{min-height:44px;padding:8px 10px;margin:4px 2px}
#editModal,#pickupEditModal,#regDeleteModal,#pickupDeleteModal,#tourDeleteModal{padding:0!important}
#editModal>div,#pickupEditModal>.card,#regDeleteModal>.card,#pickupDeleteModal>.card,#tourDeleteModal>.card{max-width:none!important;margin:0!important;min-height:100dvh;border-radius:0}
#editModal .card{border:0;border-radius:0;box-shadow:none;margin:0;padding:14px 14px 90px}
#editModalClose{position:sticky;top:0;z-index:6;width:100%;min-height:48px;margin:0;border-radius:0}
#editModal .row,#pickupEditModal .row{flex-direction:column;gap:0}
#editModal .row>*,#pickupEditModal .row>*{width:100%;flex:none}
.modal-actions{position:sticky;bottom:0;z-index:6;display:flex;gap:8px;background:#fff;padding:10px 0 calc(10px + env(safe-area-inset-bottom));margin-top:14px}
.modal-actions .btn{flex:1;width:auto;min-height:52px;margin:0}
#pickupEditModal .row.modal-actions,#regDeleteModal .row.modal-actions,#pickupDeleteModal .row.modal-actions,#tourDeleteModal .row.modal-actions{flex-direction:row}
#saveVehicle,#saveManualPickup{position:sticky;bottom:10px;z-index:6;width:100%;min-height:52px;box-shadow:0 6px 18px rgba(90,20,20,.25)}
}

/* v0.7.9 \u624B\u6A5F\u5F8C\u53F0\u5168\u9762\u7A3D\u6838\uFF1A\u9801\u9996\u58D3\u7E2E\u3001\u65C5\u904A\u5718/\u8868\u55AE\u6B04\u4F4D\u6539\u5361\u7247\u4E0D\u7528\u6A6B\u6372\u3001
   \u8868\u55AE\u5217\u4E0A\u4E0B\u5806\u758A\u3001\u5C0F\u6309\u9215\u81F3\u5C1144px\u3001\u9577 badge \u53EF\u63DB\u884C\u3001\u901A\u77E5\u5340\u5806\u758A\u3002
   \u53EA\u52D5 \u2264640px\uFF0C\u96FB\u8166\u7248\u4E0D\u8B8A\u3002 */
@media(max-width:640px){
.hero-admin{display:flex;align-items:baseline;justify-content:center;gap:8px;padding:7px 10px;border-bottom-width:3px}
.hero-admin .brand{font-size:17px;letter-spacing:1px;white-space:nowrap}
.hero-admin .subtitle{font-size:13px;margin:0;white-space:nowrap}
.admin-head-card{padding:8px 10px;margin:8px 0}
.admin-head-row{flex-direction:row;flex-wrap:nowrap;align-items:center;gap:8px}
.admin-head-row>div{min-width:0}
.admin-head-title{display:inline;font-size:19px}
.admin-head-meta{display:inline;font-size:13px;margin-left:6px}
.admin-head-desc{display:none}
.admin-head-row .badge{font-size:12px;padding:2px 7px}
.admin-logout{flex:0 0 auto}
.admin-logout .btn{min-height:44px;margin:0;padding:8px 12px}
#usage{margin-top:6px!important;padding:6px 10px;font-size:14px}
.usage-details summary{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding:2px 0}
.usage-details .usage-full{margin-top:6px;line-height:1.55}
#updateBanner{font-size:16px!important;padding:11px!important;margin-top:8px!important}
.btn.small{min-height:44px;padding:9px 12px}
.badge-wrap{white-space:normal;overflow-wrap:anywhere;line-height:1.4}
.row{flex-direction:column;align-items:stretch;gap:0}
.row>*{width:100%;flex:none;min-width:0}
.admin-head-row,.modal-actions,#pickRows .row{flex-direction:row}
#panel:has(#tourFormCard){display:flex;flex-direction:column}
#panel:has(#tourFormCard)>.tablewrap{order:-2}
#panel:has(#tourFormCard)>p.muted{order:-1;margin:4px 2px}
.tablewrap:has(.tour-table),.tablewrap:has(.fields-table){overflow:visible;border:0;background:transparent;border-radius:0}
.tour-table,.fields-table{display:block;width:100%}
.tour-table thead,.fields-table thead{display:none}
.tour-table tbody,.fields-table tbody{display:block}
.tour-table tr{display:grid;grid-template-columns:1fr auto;gap:2px 12px;background:#fff;border:2px solid #ecd9ae;border-radius:14px;padding:10px 12px;margin:0 0 10px}
.tour-table td{display:block;border:0;padding:3px 0;font-size:15px;min-width:0}
.tour-table td:nth-child(1){grid-column:1/-1;font-size:17px}
.tour-table td:nth-child(5){grid-column:1/-1;display:flex;flex-wrap:wrap;gap:8px;margin-top:6px}
.tour-table td:nth-child(5) .btn{flex:1 1 30%;min-height:44px;margin:0;white-space:nowrap}
.fields-table tr{display:grid;grid-template-columns:auto 1fr auto auto;gap:4px 10px;align-items:center;background:#fff;border:2px solid #ecd9ae;border-radius:14px;padding:10px 12px;margin:0 0 10px}
.fields-table td{display:block;border:0;padding:3px 0;font-size:15px;min-width:0}
.fields-table td:nth-child(2){grid-column:1/-1;order:-1}
.fields-table td:nth-child(1)::before{content:"\u6392\u5E8F ";color:#77665a;font-size:13px;font-weight:900}
.fields-table td:nth-child(1) input{width:64px!important;display:inline-block}
.fields-table td:nth-child(4)::before{content:"\u5FC5\u586B ";color:#77665a;font-size:13px;font-weight:900}
.fields-table td:nth-child(5)::before{content:"\u986F\u793A ";color:#77665a;font-size:13px;font-weight:900}
.fields-table td:nth-child(6){grid-column:1/-1;display:flex;gap:8px}
.fields-table td:nth-child(6) .btn{flex:1;min-height:44px;margin:0}
.fields-table input[type=checkbox],label>input[type=checkbox]{width:28px!important;height:28px!important;vertical-align:middle}
label:has(>input[type=checkbox]){padding:8px 0;margin:4px 0}
.pickup-flight>div{white-space:normal;overflow:visible;text-overflow:clip}
.pickup-sticky .pickup-export-btn{font-size:14px;line-height:1.25}
.notify-row{gap:0}
.vehicle-card .btn.small,.pickup-guest-card .btn.small{margin:4px 2px}
#regDeleteModal,#pickupDeleteModal,#tourDeleteModal{padding:14px!important}
#regDeleteModal>.card,#pickupDeleteModal>.card,#tourDeleteModal>.card{min-height:0;border-radius:14px;margin:10vh auto 0!important}
.toast-msg{bottom:calc(88px + env(safe-area-inset-bottom))!important}
input[type=file]{font-size:15px;padding:10px 6px}
summary{overflow-wrap:anywhere}
}

/* v0.7.11 \u624B\u6A5F\u5F8C\u53F0\u5168\u5BEC\u4FEE\u6B63\uFF1A\u5167\u5BB9\u53EA\u4F54\u5DE6\u534A\u908A\u3001\u53F3\u534A\u7A7A\u767D\u7684\u6839\u56E0\u662F\u591A\u8655
   grid 1fr \u6C92\u52A0 minmax(0,\u2026)\uFF08\u8ECC\u9053\u6700\u5C0F\u5BEC\uFF1D\u5167\u5BB9\u6700\u5C0F\u5BEC\uFF0C\u9577 badge/\u96FB\u8A71/
   \u6309\u9215\u628A\u7248\u9762\u6490\u5BEC\uFF09\uFF0B .row>*{width:100%} \u8207\u4E26\u6392\u5217\uFF08\u9801\u9996/\u5F48\u7A97\u6309\u9215\u5217\uFF09
   \u885D\u7A81\uFF0C\u700F\u89BD\u5668\u70BA\u585E\u4E0B\u6490\u5BEC\u7684\u7248\u9762\u628A\u6574\u9801\u7E2E\u5C0F\u3002\u4EE5\u4E0B\u9010\u9801\u6839\u9664\u6A6B\u5411\u6EA2\u51FA\uFF1A
   html/body \u88C1\u6389\u6A6B\u5411\u6EA2\u51FA\uFF08clip \u4E0D\u7834\u58DE sticky\uFF09\u3001\u5BB9\u5668\u5168\u5BEC\u3001
   \u6240\u6709 grid \u8ECC\u9053 minmax(0,\u2026)\u3001\u4E26\u6392\u5217\u5B50\u5143\u7D20\u5BEC\u5EA6\u6B78\u96F6\u91CD\u7B97\u3002 */
@media(max-width:640px){
html,body{width:100%;max-width:100%;overflow-x:clip}
.hero,.hero-admin,main.wide,main.wrap{width:100%;max-width:100%}
#panel,#systemPanel,.card,.regs-sticky,.pickup-sticky,.tablewrap{max-width:100%;min-width:0}
img,video,canvas,svg{max-width:100%}
input,select,textarea,button{max-width:100%;min-width:0}
table{max-width:100%}
.reg-table,.tour-table,.fields-table{min-width:0!important;width:100%;max-width:100%}
.reg-table tr{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
.reg-table td{min-width:0;overflow-wrap:anywhere}
.reg-table .badge{white-space:normal;overflow-wrap:anywhere}
.reg-table .reg-phone{white-space:normal;overflow-wrap:anywhere}
.regs-sticky .regs-filter-row{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
.pickup-sticky .pickup-filter-row{grid-template-columns:minmax(0,1.15fr) minmax(0,.85fr)}
#pickRows .row{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
.tour-table tr{grid-template-columns:minmax(0,1fr) auto}
.fields-table tr{grid-template-columns:auto minmax(0,1fr) auto auto}
.grid{grid-template-columns:minmax(0,1fr)}
.admin-head-row>div{flex:1 1 auto;width:auto;min-width:0}
.admin-head-row .admin-logout{width:auto;flex:0 0 auto}
.modal-actions>*{width:auto;min-width:0}
#tabs.nav{max-width:100%}
.plate{max-width:100%;overflow-wrap:anywhere;white-space:normal}
#editModal>div,#pickupEditModal>.card,#regDeleteModal>.card,#pickupDeleteModal>.card,#tourDeleteModal>.card{width:100%;max-width:100%!important}
}
/* v0.7.12 \u624B\u6A5F\u6309\u9215\u6587\u5B57\u4E0D\u88C1\u5207\uFF1A\u65C5\u904A\u5718\u5361\u7247\u64CD\u4F5C\u6539 2x2 \u7B49\u5BEC\uFF0C
   \u9577\u6587\u5B57\uFF08\u5982\u8907\u88FD\u6A5F\u5834\u63A5\u9001\u8868\u55AE\uFF09\u5B8C\u6574\u986F\u793A\uFF0C\u5FC5\u8981\u6642\u63DB\u884C\u7F6E\u4E2D\uFF1B
   \u5168\u7AD9\u6309\u9215\u5141\u8A31\u63DB\u884C\u7F6E\u4E2D\uFF08\u5206\u9801\u5217\u7DAD\u6301\u4E00\u5217\u6372\u52D5\u4E0D\u63DB\u884C\uFF09\u3002 */
@media(max-width:640px){
.btn{white-space:normal;text-align:center;overflow-wrap:anywhere;line-height:1.3}
#tabs.nav button{white-space:nowrap}
.tour-table td:nth-child(5){display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:8px}
.tour-table td:nth-child(5) .btn{width:100%;min-width:0;min-height:48px;margin:0;padding:8px 4px;font-size:15px;white-space:normal;text-align:center;overflow-wrap:anywhere}
.fields-table td:nth-child(6) .btn{flex:1 1 0;min-width:0;white-space:normal;text-align:center}
.reg-table .reg-room .btn,.reg-table .reg-action .btn{white-space:normal;text-align:center}
.pickup-sticky .pickup-export-btn{white-space:normal;text-align:center}
.modal-actions .btn{white-space:normal;text-align:center}
.vehicle-card .btn,.pickup-guest-card .btn{white-space:normal;text-align:center;overflow-wrap:anywhere}
}
/* v0.7.26 \u624B\u6A5F\u7248\u6392\u8ECA\u5BA2\u4EBA\u5361\u5E95\u90E8\u7DAD\u6301\u4E0A\u4E0B\u5806\u758A\uFF1A\u624B\u52D5\u88DC\u767C\u5728\u7DE8\u8F2F/\u522A\u9664\u4E0B\u65B9\uFF0C
   \u6309\u9375\u81F3\u5C1144px\u3001\u53EF\u63DB\u884C\u4E0D\u88C1\u5207\u3002 */
@media(max-width:640px){
.pickup-card-foot{display:flex;flex-direction:column;align-items:stretch;gap:4px;margin-top:6px;min-width:0}
.pickup-card-main{min-width:0}
.pickup-card-save{display:flex;flex-wrap:wrap;align-items:center;gap:6px}
.pickup-card-edit{display:flex;flex-wrap:wrap;gap:6px;margin-top:4px}
.pickup-resend{margin-left:0;max-width:100%;text-align:left}
.pickup-resend-label{font-weight:700;margin:4px 0 2px}
.pickup-resend .btn.small{min-height:44px;white-space:normal;text-align:center}
}
`;
function layout(title, body, { wide = false, head = "" } = {}) {
  return `<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}\uFF5C\u65FA\u65C5\u904A</title><style>${CSS}</style>${head}</head><body>
<header class="hero${wide ? " hero-admin" : ""}"><div class="brand">\u65FA\u65C5\u904A\uFF5C\u5C0F\u4F59\u9818\u968A</div><div class="subtitle">${esc(title)}</div></header>
<main class="${wide ? "wide" : "wrap"}">${body}</main></body></html>`;
}
function customerNav() {
  return `<nav class="nav"><a href="/?page=tours">\u6700\u65B0\u884C\u7A0B</a><a href="/?page=register">\u610F\u9858\u767B\u8A18</a><a href="/?page=contact">\u806F\u7D61\u9818\u968A</a></nav>`;
}
function liffScript(env) {
  const liffId = env.LIFF_ID || "";
  const dev = env.ALLOW_DEV_AUTH === "1" && env.ENVIRONMENT !== "production";
  return `<script>
window.WANG_LIFF_ID=${JSON.stringify(liffId)}; window.WANG_DEV_AUTH=${dev ? "true" : "false"};
window.wangEsc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function wangEnsureSession(){
  let me=await fetch('/api/customer/me').then(r=>r.ok?r.json():null).catch(()=>null);
  // A placeholder display name means the real LINE name was never saved;
  // fall through and refresh the session from LIFF profile below.
  if(me&&me.displayName&&me.displayName!=='LINE \u5BA2\u4EBA'){window.WANG_CSRF=me.csrfToken;window.WANG_ME=me;return me;}
  if(window.WANG_LIFF_ID){
    await new Promise((resolve,reject)=>{const s=document.createElement('script');s.src='https://static.line-scdn.net/liff/edge/2/sdk.js';s.onload=resolve;s.onerror=reject;document.head.appendChild(s);});
    await liff.init({liffId:window.WANG_LIFF_ID});
    if(!liff.isLoggedIn()){liff.login({redirectUri:location.href});return null;}
    const idToken=liff.getIDToken();
    const r=await fetch('/api/customer/session',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({idToken})});
    if(!r.ok) throw new Error((await r.json().catch(()=>({}))).message||'LINE \u8EAB\u5206\u9A57\u8B49\u5931\u6557');
    me=await r.json();window.WANG_CSRF=me.csrfToken;window.WANG_ME=me;return me;
  }
  if(me){window.WANG_CSRF=me.csrfToken;window.WANG_ME=me;return me;}
  return null;
}
async function wangApi(method,url,body){
  const r=await fetch(url,{method,headers:{'content-type':'application/json','x-csrf-token':window.WANG_CSRF||''},body:body?JSON.stringify(body):undefined});
  const data=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(data.message||('\u8ACB\u6C42\u5931\u6557 '+r.status));
  return data;
}
</script>`;
}
function devLoginBox(env) {
  if (!(env.ALLOW_DEV_AUTH === "1" && env.ENVIRONMENT !== "production")) return "";
  return `<div class="warnbox"><b>\u672C\u6A5F\u958B\u767C mock \u767B\u5165</b>\uFF08\u6B63\u5F0F\u74B0\u5883\u9810\u8A2D\u95DC\u9589\uFF09<br>
  <label>\u5047 LINE userId</label><input id="devUser" value="dev-user-001">
  <label>\u5047 LINE \u986F\u793A\u540D\u7A31</label><input id="devName" value="\u6E2C\u8A66\u5BA2\u4EBA">
  <button class="btn gold" id="devLogin" type="button">\u7528\u5047\u8EAB\u5206\u767B\u5165\u6E2C\u8A66</button></div>
  <script>document.getElementById('devLogin').onclick=async()=>{const r=await fetch('/api/customer/session',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({devUserId:devUser.value,displayName:devName.value})});if(r.ok)location.reload();else alert((await r.json()).message);};</script>`;
}
function toursPage(tours) {
  const cards = tours.length ? tours.map((t) => `<article class="card"><span class="badge ${t.registration_open ? "ok" : ""}">${t.registration_open ? "\u958B\u653E\u767B\u8A18" : "\u66AB\u505C\u767B\u8A18"}</span>
    <h2>${esc(t.title)}</h2><p class="muted">${esc(t.destination || "")} ${t.departure_date ? `\u30FB${esc(t.departure_date)} \u51FA\u767C` : ""}${t.return_date ? `\u30FB${esc(t.return_date)} \u56DE\u7A0B` : ""}</p>
    <p>${esc(t.summary || "")}</p>${t.itinerary ? `<details><summary><b>\u884C\u7A0B\u8AAA\u660E</b></summary><p style="white-space:pre-line">${esc(t.itinerary)}</p></details>` : ""}
    ${t.has_itinerary_pdf ? `<p><a class="btn gold" href="/?page=itinerary&tour=${t.id}">\u67E5\u770B\u5B8C\u6574\u884C\u7A0B\u4ECB\u7D39</a></p>` : t.itinerary_url ? `<p><a class="btn gold" href="${esc(t.itinerary_url)}" target="_blank" rel="noopener">\u67E5\u770B\u5B8C\u6574\u884C\u7A0B\u4ECB\u7D39</a></p>` : ""}
    ${t.notes ? `<p class="muted" style="white-space:pre-line">${esc(t.notes)}</p>` : ""}
    <p class="muted">\u5718\u8CBB\u4E0D\u516C\u958B\u986F\u793A\uFF1B\u5B8C\u6210\u610F\u9858\u767B\u8A18\u5F8C\uFF0C\u9818\u968A\u6703\u79C1\u8A0A\u901A\u77E5\u3002</p>
    ${t.registration_open ? `<a class="btn" href="/?page=register&tour=${t.id}">\u767B\u8A18\u9019\u4E00\u5718</a>` : ""}</article>`).join("") : '<div class="card">\u76EE\u524D\u6C92\u6709\u958B\u653E\u4E2D\u7684\u884C\u7A0B\uFF0C\u8ACB\u7A0D\u5F8C\u518D\u770B\uFF0C\u6216\u76F4\u63A5\u5728 LINE \u7559\u8A00\u806F\u7D61\u9818\u968A\u3002</div>';
  return layout("\u6700\u65B0\u884C\u7A0B", customerNav() + cards);
}
function itineraryViewerPage(tour) {
  const body = `<style>
  .pdfwrap{user-select:none;-webkit-user-select:none;-webkit-touch-callout:none}
  .pdfstage{position:relative;overflow:auto;max-height:72vh;background:#5b4a3f;border-radius:14px;padding:clamp(6px,2vw,12px);text-align:center}
  .pdfpage{position:relative;display:inline-block;max-width:100%;background:#fff;box-shadow:0 4px 18px rgba(0,0,0,.35)}
  .pdfpage canvas{display:block;max-width:none}
  .pdfwm{position:absolute;inset:0;overflow:hidden;pointer-events:none;
    display:flex;align-items:center;justify-content:center}
  .pdfwm span{transform:rotate(-28deg);white-space:nowrap;font-weight:900;
    color:rgba(143,29,34,.08);font-size:34px;letter-spacing:4px}
  .pdfbar{display:flex;flex-direction:column;flex-wrap:nowrap;gap:8px;align-items:center;width:100%;margin:12px 0}
  .pdfbar #pdfPageInfo{white-space:nowrap;text-align:center;font-size:14px;padding:5px 14px}
  .pdfbtns{display:flex;flex-wrap:nowrap;gap:clamp(4px,1.5vw,8px);align-items:center;justify-content:center;width:100%}
  .pdfbtns .btn{flex:1 1 0;min-width:0;width:auto;margin:0;white-space:nowrap;
    font-size:clamp(13px,3.8vw,15px);padding:9px clamp(2px,1.5vw,12px)}
  @media(max-width:640px){.card.pdfwrap{padding:14px 10px}.pdfbtns{gap:5px}
    .pdfbtns .btn{font-size:clamp(13px,4vw,15px);padding:9px 2px}}
  @media(max-width:360px){.card.pdfwrap{padding:12px 8px}.pdfbtns{gap:4px}
    .pdfbtns .btn{font-size:12.5px;padding:8px 1px}.pdfbar #pdfPageInfo{font-size:13px}}
  @media print{body *{display:none!important}}
  </style>
  <div class="card pdfwrap" id="pdfWrap">
    <h2>${esc(tour.title)}\u30FB\u5B8C\u6574\u884C\u7A0B\u4ECB\u7D39</h2>
    <p class="muted">\u50C5\u4F9B\u7DDA\u4E0A\u700F\u89BD\u3002PDF \u5167\u5BB9\u6240\u6709\u5B98\u65B9\u5E33\u865F\u597D\u53CB\u90FD\u770B\u5F97\u5230\uFF0C\u8ACB\u52FF\u653E\u5718\u8CBB\u3002</p>
    <div class="pdfstage" id="pdfStage"><div class="pdfpage" id="pdfPage">
      <canvas id="pdfCanvas"></canvas><div class="pdfwm" id="pdfWatermark" aria-hidden="true"><span>\u65FA\u65C5\u904A\uFF5C\u5C0F\u4F59\u9818\u968A</span></div>
    </div></div>
    <div class="pdfbar">
      <span id="pdfPageInfo" class="badge">\u8F09\u5165\u4E2D\u2026</span>
      <div class="pdfbtns">
        <button class="btn alt small" id="pdfPrev" type="button">\u4E0A\u4E00\u9801</button>
        <button class="btn alt small" id="pdfNext" type="button">\u4E0B\u4E00\u9801</button>
        <button class="btn alt small" id="pdfZoomOut" type="button">\u7E2E\u5C0F</button>
        <button class="btn alt small" id="pdfZoomIn" type="button">\u653E\u5927</button>
      </div>
    </div>
    <p class="muted">\u624B\u6A5F\u53EF\u5DE6\u53F3\u6ED1\u52D5\u7FFB\u9801\uFF1B\u653E\u5927\u5F8C\u53EF\u62D6\u52D5\u67E5\u770B\u3002</p>
    <p><a class="btn" href="/?page=tours">\u56DE\u6700\u65B0\u884C\u7A0B</a></p>
  </div>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js"></script>
  <script>
  (function(){
    var wrap=document.getElementById('pdfWrap');
    wrap.addEventListener('contextmenu',function(e){e.preventDefault();});
    wrap.addEventListener('dragstart',function(e){e.preventDefault();});
    var stage=document.getElementById('pdfStage'),canvas=document.getElementById('pdfCanvas'),
      info=document.getElementById('pdfPageInfo'),doc=null,pageNo=1,zoom=1,rendering=false;
    function render(){
      if(!doc||rendering)return;rendering=true;
      doc.getPage(pageNo).then(function(page){
        var base=page.getViewport({scale:1});
        var stagePad=parseFloat(getComputedStyle(stage).paddingLeft)||0;
        var fit=Math.max(1,Math.min(stage.clientWidth-stagePad*2-2,760))/base.width;
        var viewport=page.getViewport({scale:fit*zoom*2});
        canvas.width=viewport.width;canvas.height=viewport.height;
        canvas.style.width=(viewport.width/2)+'px';canvas.style.height=(viewport.height/2)+'px';
        return page.render({canvasContext:canvas.getContext('2d'),viewport:viewport}).promise;
      }).then(function(){
        info.textContent='\u7B2C '+pageNo+' / '+doc.numPages+' \u9801';
        document.getElementById('pdfPrev').disabled=pageNo<=1;
        document.getElementById('pdfNext').disabled=pageNo>=doc.numPages;
        rendering=false;
      }).catch(function(){info.textContent='\u884C\u7A0B\u4ECB\u7D39\u8F09\u5165\u5931\u6557\uFF0C\u8ACB\u7A0D\u5F8C\u518D\u8A66';rendering=false;});
    }
    function go(n){if(!doc)return;pageNo=Math.min(doc.numPages,Math.max(1,n));stage.scrollTop=0;render();}
    document.getElementById('pdfPrev').onclick=function(){go(pageNo-1);};
    document.getElementById('pdfNext').onclick=function(){go(pageNo+1);};
    document.getElementById('pdfZoomIn').onclick=function(){zoom=Math.min(3,zoom*1.25);render();};
    document.getElementById('pdfZoomOut').onclick=function(){zoom=Math.max(0.6,zoom/1.25);render();};
    var resizeTimer=null;
    window.addEventListener('resize',function(){clearTimeout(resizeTimer);resizeTimer=setTimeout(render,150);});
    var touchX=null;
    stage.addEventListener('touchstart',function(e){touchX=e.changedTouches[0].clientX;},{passive:true});
    stage.addEventListener('touchend',function(e){
      if(touchX===null||zoom>1.05)return;
      var dx=e.changedTouches[0].clientX-touchX;touchX=null;
      if(dx<-50)go(pageNo+1);else if(dx>50)go(pageNo-1);
    },{passive:true});
    try{
      var workerCode="importScripts('https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js');";
      pdfjsLib.GlobalWorkerOptions.workerSrc=URL.createObjectURL(new Blob([workerCode],{type:'text/javascript'}));
      fetch('/api/tours/${tour.id}/itinerary.pdf',{credentials:'same-origin'})
        .then(function(r){if(!r.ok)throw new Error('load');return r.arrayBuffer();})
        .then(function(buf){return pdfjsLib.getDocument({data:buf}).promise;})
        .then(function(d){doc=d;render();})
        .catch(function(){info.textContent='\u884C\u7A0B\u4ECB\u7D39\u8F09\u5165\u5931\u6557\uFF0C\u8ACB\u7A0D\u5F8C\u518D\u8A66';});
    }catch(e){info.textContent='\u884C\u7A0B\u4ECB\u7D39\u8F09\u5165\u5931\u6557\uFF0C\u8ACB\u7A0D\u5F8C\u518D\u8A66';}
  })();
  </script>`;
  return layout("\u5B8C\u6574\u884C\u7A0B\u4ECB\u7D39", customerNav() + body);
}
function contactPage() {
  return layout("\u806F\u7D61\u9818\u968A", customerNav() + `<div class="card"><h2>\u76F4\u63A5\u5728 LINE \u7559\u8A00</h2>
  <p>\u56DE\u5230\u300C\u65FA\u65C5\u904A\uFF5C\u5C0F\u4F59\u9818\u968A\u300D\u5B98\u65B9\u5E33\u865F\u804A\u5929\u5BA4\uFF0C\u76F4\u63A5\u8F38\u5165\u554F\u984C\u5373\u53EF\uFF0C\u9818\u968A\u6703\u4EBA\u5DE5\u56DE\u8986\u3002</p>
  <p>\u4E5F\u53EF\u4EE5\u8F38\u5165\u95DC\u9375\u5B57\uFF1A<b>\u6700\u65B0\u884C\u7A0B</b>\u3001<b>\u610F\u9858\u767B\u8A18</b>\u3001<b>\u6A5F\u5834\u63A5\u9001</b>\u3001<b>\u806F\u7D61\u9818\u968A</b>\u3002</p>
  <p class="muted">\u5718\u8CBB\u53EA\u6703\u79C1\u8A0A\u7D66\u5DF2\u5B8C\u6210\u610F\u9858\u767B\u8A18\u7684\u5BA2\u4EBA\uFF0C\u4E0D\u6703\u516C\u958B\u5728\u7FA4\u7D44\u6216\u884C\u7A0B\u9801\u3002</p></div>`);
}
function privacyPage() {
  return layout("\u96B1\u79C1\u6B0A\u8AAA\u660E", customerNav() + `<div class="card">
  <h2>\u65FA\u65C5\u904A\uFF5C\u5C0F\u4F59\u9818\u968A\u96B1\u79C1\u6B0A\u8AAA\u660E</h2>
  <p class="muted">\u66F4\u65B0\u65E5\u671F\uFF1A2026-12-26</p>
  <h3>\u8490\u96C6\u7684\u8CC7\u6599</h3>
  <p>\u7576\u4F60\u900F\u904E LINE \u5B98\u65B9\u5E33\u865F\u958B\u555F\u767B\u8A18\u6216\u63A5\u9001\u9801\u9762\u6642\uFF0C\u7CFB\u7D71\u6703\u53D6\u5F97 LINE \u63D0\u4F9B\u7684\u5167\u90E8\u8B58\u5225\u78BC\u3001\u986F\u793A\u540D\u7A31\u8207\u982D\u50CF\uFF0C\u7528\u4F86\u78BA\u8A8D\u8EAB\u5206\u4E26\u628A\u767B\u8A18\u8CC7\u6599\u7D81\u5B9A\u5230\u4F60\u7684 LINE\u3002\u4F60\u5728\u8868\u55AE\u586B\u5BEB\u7684\u5831\u540D\u59D3\u540D\u3001\u624B\u6A5F\u3001\u53C3\u52A0\u4EBA\u6578\u3001\u540C\u884C\u8005\u3001\u8B77\u7167\u8207\u53F0\u80DE\u8B49\u72C0\u614B\u6216\u6548\u671F\u3001\u4F4F\u5BBF\u9700\u6C42\u8207\u6307\u5B9A\u540C\u623F\u5BA2\u4EBA\u3001\u98F2\u98DF\u9700\u6C42\u3001\u5099\u8A3B\uFF0C\u4EE5\u53CA\u6A5F\u5834\u63A5\u9001\u5730\u5740\u3001\u4EBA\u6578\u3001\u884C\u674E\u8207\u7279\u6B8A\u9700\u6C42\uFF0C\u4E5F\u6703\u4E00\u4F75\u4FDD\u5B58\u3002</p>
  <h3>\u4F7F\u7528\u76EE\u7684</h3>
  <p>\u8CC7\u6599\u53EA\u7528\u65BC\u65C5\u904A\u610F\u9858\u767B\u8A18\u3001\u9818\u968A\u806F\u7D61\u3001\u5718\u8CBB\u8207\u884C\u7A0B\u901A\u77E5\u3001\u8A02\u91D1\u78BA\u8A8D\u3001\u51FA\u5718\u5B89\u6392\u3001\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\u8207\u5FC5\u8981\u7684\u552E\u5F8C\u806F\u7E6B\u3002\u5718\u8CBB\u8207\u63A5\u9001\u8ECA\u8F1B\u8CC7\u8A0A\u53EA\u79C1\u8A0A\u7D66\u5DF2\u767B\u8A18\u7684\u5BA2\u4EBA\uFF0C\u4E0D\u516C\u958B\u7D66\u5176\u4ED6\u5BA2\u4EBA\u3002</p>
  <h3>\u4FDD\u5B58\u8207\u4FDD\u8B77</h3>
  <p>\u8CC7\u6599\u4FDD\u5B58\u5728\u9818\u968A\u63A7\u5236\u7684 Cloudflare Worker \u8207 D1 \u8CC7\u6599\u5EAB\uFF0C\u5F8C\u53F0\u9700\u767B\u5165\u624D\u80FD\u67E5\u770B\u3002\u6211\u5011\u4E0D\u6703\u8CA9\u552E\u4F60\u7684\u500B\u4EBA\u8CC7\u6599\uFF0C\u4E5F\u4E0D\u6703\u628A\u540D\u55AE\u63D0\u4F9B\u7D66\u7121\u95DC\u7B2C\u4E09\u4EBA\u3002LINE \u8207 Cloudflare \u662F\u63D0\u4F9B\u8A0A\u606F\u50B3\u905E\u3001\u8EAB\u5206\u9A57\u8B49\u3001\u7DB2\u7AD9\u8207\u8CC7\u6599\u5EAB\u670D\u52D9\u7684\u8655\u7406\u8005\uFF1B\u51FA\u5718\u6216\u63A5\u9001\u6240\u5FC5\u9700\u6642\uFF0C\u9818\u968A\u53EF\u80FD\u53EA\u628A\u5FC5\u8981\u7684\u59D3\u540D\u3001\u624B\u6A5F\u6216\u63A5\u9001\u5730\u5740\u63D0\u4F9B\u7D66\u5408\u4F5C\u65C5\u884C\u793E\u3001\u822A\u7A7A\u6216\u4EA4\u901A\u696D\u8005\u3002</p>
  <h3>\u4FDD\u5B58\u671F\u9593</h3>
  <p>\u767B\u8A18\u8207\u51FA\u5718\u8CC7\u6599\u4FDD\u5B58\u5230\u8A72\u5718\u7D50\u675F\u53CA\u5B8C\u6210\u5FC5\u8981\u5E33\u52D9\u3001\u5BA2\u8A34\u6216\u6CD5\u898F\u4FDD\u5B58\u671F\u9593\u70BA\u6B62\uFF1B\u4E4B\u5F8C\u522A\u9664\u6216\u53BB\u8B58\u5225\u5316\u3002\u4F60\u5C01\u9396\u5B98\u65B9\u5E33\u865F\u5F8C\uFF0C\u6211\u5011\u6703\u505C\u6B62\u63A8\u64AD\uFF0C\u4E26\u5728\u4E0D\u518D\u9700\u8981\u6642\u522A\u9664\u4E0D\u5FC5\u8981\u7684\u806F\u7D61\u8CC7\u6599\u3002</p>
  <h3>\u4F60\u7684\u6B0A\u5229</h3>
  <p>\u4F60\u53EF\u4EE5\u900F\u904E\u300C\u65FA\u65C5\u904A\uFF5C\u5C0F\u4F59\u9818\u968A\u300DLINE \u5B98\u65B9\u5E33\u865F\u806F\u7D61\u9818\u968A\uFF0C\u8981\u6C42\u67E5\u8A62\u3001\u66F4\u6B63\u3001\u505C\u6B62\u4F7F\u7528\u6216\u522A\u9664\u4F60\u7684\u8CC7\u6599\u3002\u70BA\u78BA\u8A8D\u8EAB\u5206\uFF0C\u6211\u5011\u53EF\u80FD\u8ACB\u4F60\u7528\u539F\u767B\u8A18\u7684 LINE \u6216\u624B\u6A5F\u806F\u7E6B\u3002\u82E5\u8CC7\u6599\u662F\u5B8C\u6210\u5DF2\u5831\u540D\u884C\u7A0B\u3001\u5E33\u52D9\u6216\u6CD5\u898F\u7FA9\u52D9\u6240\u5FC5\u9700\uFF0C\u6211\u5011\u6703\u8AAA\u660E\u7121\u6CD5\u7ACB\u5373\u522A\u9664\u7684\u90E8\u5206\u3002</p>
  <h3>\u806F\u7D61\u65B9\u5F0F</h3>
  <p>\u8ACB\u56DE\u5230 LINE \u5B98\u65B9\u5E33\u865F\u300C\u65FA\u65C5\u904A\uFF5C\u5C0F\u4F59\u9818\u968A\u300D\u804A\u5929\u5BA4\u7559\u8A00\uFF0C\u9818\u968A\u6703\u4EBA\u5DE5\u56DE\u8986\u3002</p>
  </div>`);
}
function termsPage() {
  return layout("\u4F7F\u7528\u689D\u6B3E", customerNav() + `<div class="card">
  <h2>\u65FA\u65C5\u904A\uFF5C\u5C0F\u4F59\u9818\u968A\u4F7F\u7528\u689D\u6B3E</h2>
  <p class="muted">\u66F4\u65B0\u65E5\u671F\uFF1A2026-12-26</p>
  <h3>\u610F\u9858\u767B\u8A18</h3>
  <p>\u672C\u7CFB\u7D71\u7684\u610F\u9858\u767B\u8A18\u7528\u4F86\u7D71\u8A08\u6709\u8208\u8DA3\u53C3\u52A0\u7684\u5BA2\u4EBA\uFF0C\u4E0D\u7B49\u65BC\u5B8C\u6210\u5831\u540D\u3001\u4FDD\u7559\u540D\u984D\u6216\u6210\u7ACB\u65C5\u904A\u5951\u7D04\u3002\u662F\u5426\u6210\u5718\u3001\u5718\u8CBB\u3001\u8A02\u91D1\u3001\u4ED8\u6B3E\u65B9\u5F0F\u3001\u53D6\u6D88\u8207\u9000\u8CBB\u898F\u5247\uFF0C\u4EE5\u9818\u968A\u79C1\u8A0A\u63D0\u4F9B\u7684\u6B63\u5F0F\u884C\u7A0B\u8207\u5951\u7D04\u5167\u5BB9\u70BA\u6E96\u3002</p>
  <h3>\u8CC7\u6599\u6B63\u78BA\u6027</h3>
  <p>\u8ACB\u586B\u5BEB\u6B63\u78BA\u7684\u5831\u540D\u59D3\u540D\u3001\u624B\u6A5F\u8207\u63A5\u9001\u5730\u5740\u3002\u8CC7\u6599\u932F\u8AA4\u53EF\u80FD\u9020\u6210\u7121\u6CD5\u806F\u7D61\u3001\u7121\u6CD5\u4FDD\u7559\u540D\u984D\u6216\u63A5\u9001\u5EF6\u8AA4\uFF1B\u8CC7\u6599\u6709\u8B8A\u52D5\u6642\u8ACB\u76E1\u5FEB\u900F\u904E LINE \u5B98\u65B9\u5E33\u865F\u901A\u77E5\u9818\u968A\u3002</p>
  <h3>\u8A0A\u606F\u901A\u77E5</h3>
  <p>\u5B8C\u6210\u767B\u8A18\u5F8C\uFF0C\u9818\u968A\u53EF\u80FD\u900F\u904E LINE \u79C1\u8A0A\u5718\u8CBB\u3001\u884C\u7A0B\u7570\u52D5\u3001\u96C6\u5408\u8207\u63A5\u9001\u8CC7\u8A0A\u3002\u82E5\u4F60\u5C01\u9396\u5B98\u65B9\u5E33\u865F\uFF0C\u5C07\u6536\u4E0D\u5230\u9019\u4E9B\u901A\u77E5\uFF0C\u9818\u968A\u53EF\u80FD\u6539\u4EE5\u767B\u8A18\u624B\u6A5F\u806F\u7D61\u3002</p>
  <h3>\u6A5F\u5834\u63A5\u9001</h3>
  <p>\u9001\u6A5F\u8207\u63A5\u6A5F\u540C\u4E00\u53F0\u8ECA\u3001\u540C\u4E00\u4F4D\u53F8\u6A5F\uFF0C\u8ECA\u865F\u3001\u8ECA\u578B\u3001\u8ECA\u724C\u8207\u53F8\u6A5F\u8CC7\u8A0A\u4EE5\u9818\u968A\u6700\u5F8C\u79C1\u8A0A\u53CA\u672C\u7CFB\u7D71\u986F\u793A\u70BA\u6E96\u3002\u9001\u6A5F\u8ACB\u63D0\u524D\u5230\u63A5\u9001\u5730\u5740\u7B49\u5019\uFF1B\u63A5\u6A5F\u4E0D\u6392\u6BCF\u4F4D\u5BA2\u4EBA\u6642\u9593\u8207\u9806\u5E8F\uFF0C\u822A\u73ED\u62B5\u9054\u5F8C\u8ACB\u4F9D\u9818\u968A\uFF0F\u53F8\u6A5F\u5F15\u5C0E\u5728\u6A5F\u5834\u96C6\u5408\u4E0A\u8ECA\u3002\u81E8\u6642\u63DB\u8ECA\u6642\uFF0C\u7CFB\u7D71\u6703\u901A\u77E5\u53D7\u5F71\u97FF\u5BA2\u4EBA\uFF1B\u8ACB\u4FDD\u6301\u624B\u6A5F\u66A2\u901A\u3002</p>
  <h3>\u7981\u6B62\u884C\u70BA</h3>
  <p>\u4E0D\u5F97\u5192\u7528\u4ED6\u4EBA\u8EAB\u5206\u767B\u8A18\u3001\u60E1\u610F\u5927\u91CF\u9001\u51FA\u8868\u55AE\u3001\u5E72\u64FE\u7CFB\u7D71\u904B\u4F5C\uFF0C\u6216\u672A\u7D93\u540C\u610F\u53D6\u5F97\u3001\u6563\u5E03\u5176\u4ED6\u5BA2\u4EBA\u7684\u8CC7\u6599\u3002</p>
  <h3>\u806F\u7D61\u65B9\u5F0F</h3>
  <p>\u6709\u554F\u984C\u8ACB\u56DE\u5230 LINE \u5B98\u65B9\u5E33\u865F\u300C\u65FA\u65C5\u904A\uFF5C\u5C0F\u4F59\u9818\u968A\u300D\u804A\u5929\u5BA4\u7559\u8A00\u3002</p>
  </div>`);
}
function registerPage(env, tours, fields, preselect) {
  const visible = fields.filter((f) => f.visible).map((f) => {
    const forcedLabels = {
      people: "\u53C3\u52A0\u4EBA\u6578\uFF08\u5305\u542B\u586B\u8868\u672C\u4EBA\uFF09",
      passport_status: "\u672C\u4EBA\u8B77\u7167\u72C0\u614B\uFF08\u9078\u586B\uFF09",
      passport_expiry: "\u672C\u4EBA\u8B77\u7167\u6548\u671F\uFF08\u9078\u586B\uFF09",
      taiwan_permit_status: "\u672C\u4EBA\u53F0\u80DE\u8B49\u72C0\u614B\uFF08\u9078\u586B\uFF09",
      taiwan_permit_expiry: "\u672C\u4EBA\u53F0\u80DE\u8B49\u6548\u671F\uFF08\u9078\u586B\uFF09"
    };
    if (forcedLabels[f.field_key]) return { ...f, required: f.field_key === "people" ? f.required : 0, label: forcedLabels[f.field_key] };
    const legacyTourLabels = { "\u9078\u64C7\u5718\u5225\uFF08\u53EF\u8907\u9078\uFF09": "\u9078\u64C7\u65C5\u904A\u5718\uFF08\u53EF\u8907\u9078\uFF09", "\u9078\u64C7\u5718\u5225": "\u9078\u64C7\u65C5\u904A\u5718", "\u5718\u5225": "\u65C5\u904A\u5718" };
    if (f.field_key === "tour_ids" && legacyTourLabels[f.label]) return { ...f, label: legacyTourLabels[f.label] };
    return f;
  });
  const companionsBox = `<div id="companionsBox"></div>`;
  let companionsInserted = false;
  let mainDocHeadingInserted = false;
  const fieldHtml = visible.map((f) => {
    if (f.field_key === "companions") return "";
    const req = f.required ? " required" : "";
    if (f.field_key === "tour_ids") {
      if (!tours.length) return `<label>${esc(f.label)}</label><div class="warnbox">\u76EE\u524D\u6C92\u6709\u958B\u653E\u767B\u8A18\u7684\u65C5\u904A\u5718\uFF0C\u8ACB\u7A0D\u5F8C\u518D\u770B\uFF0C\u6216\u56DE LINE \u806F\u7D61\u9818\u968A\u3002</div>`;
      return `<label>${esc(f.label)}${f.required ? " *" : ""}</label>` + tours.map((t) => `<label style="font-weight:700"><input type="checkbox" name="tour_ids" value="${t.id}" data-departure="${esc(t.departure_date || "")}" style="width:24px;height:24px" ${String(preselect) === String(t.id) ? "checked" : ""}> ${esc(t.title)}${t.departure_date ? "\uFF08" + esc(t.departure_date) + "\uFF09" : ""}</label>`).join("");
    }
    if (f.type === "textarea") return `<label>${esc(f.label)}${f.required ? " *" : ""}</label><textarea name="${esc(f.field_key)}"${req} maxlength="${f.field_key === "note" ? 1e3 : 2e3}"></textarea>`;
    if (f.type === "select") {
      const opts = JSON.parse(f.options_json || "[]");
      if (f.field_key === "passport_status" || f.field_key === "taiwan_permit_status") {
        const heading2 = mainDocHeadingInserted ? "" : '<div style="font-size:19px;font-weight:900;margin-top:18px">\u586B\u8868\u672C\u4EBA\u8B49\u4EF6\uFF08\u4E3B\u5831\u540D\u8005\uFF09</div><p class="muted">\u9019\u4E00\u5340\u53EA\u586B\u4F60\u81EA\u5DF1\u7684\u8B77\u7167\uFF0F\u53F0\u80DE\u8B49\uFF0C\u540C\u884C\u8005\u7684\u8B49\u4EF6\u586B\u5728\u4E0A\u9762\u540C\u884C\u8005\u5340\u584A\uFF0C\u4E0D\u8981\u586B\u53CD\u3002</p>';
        mainDocHeadingInserted = true;
        return heading2 + `<label>${esc(f.label)}</label>` + opts.map((o) => `<label style="font-weight:700"><input type="radio" name="${esc(f.field_key)}" value="${esc(o)}" style="width:24px;height:24px"> ${esc(o)}</label>`).join("");
      }
      return `<label>${esc(f.label)}${f.required ? " *" : ""}</label><select name="${esc(f.field_key)}"${req}><option value="">\u8ACB\u9078\u64C7</option>${opts.map((o) => `<option>${esc(o)}</option>`).join("")}</select>`;
    }
    if (f.type === "multiselect") {
      const opts = JSON.parse(f.options_json || "[]");
      return `<label>${esc(f.label)}${f.required ? " *" : ""}</label>` + opts.map((o) => `<label style="font-weight:700"><input type="checkbox" name="${esc(f.field_key)}" value="${esc(o)}" style="width:24px;height:24px"> ${esc(o)}</label>`).join("");
    }
    const type = f.type === "number" ? "number" : f.type === "date" ? "date" : "text";
    const maxLen = { real_name: 80, phone: 20, companions: 500, note: 1e3 }[f.field_key] || 200;
    const extra = f.field_key === "phone" ? ' inputmode="tel" placeholder="09xxxxxxxx"' : f.field_key === "people" ? ' min="1" max="20" value="1"' : ` maxlength="${maxLen}"`;
    let heading = "";
    if (!mainDocHeadingInserted && ["passport_expiry", "taiwan_permit_expiry"].includes(f.field_key)) {
      heading = '<div style="font-size:19px;font-weight:900;margin-top:18px">\u586B\u8868\u672C\u4EBA\u8B49\u4EF6\uFF08\u4E3B\u5831\u540D\u8005\uFF09</div><p class="muted">\u9019\u4E00\u5340\u53EA\u586B\u4F60\u81EA\u5DF1\u7684\u8B77\u7167\uFF0F\u53F0\u80DE\u8B49\uFF0C\u540C\u884C\u8005\u7684\u8B49\u4EF6\u586B\u5728\u4E0A\u9762\u540C\u884C\u8005\u5340\u584A\uFF0C\u4E0D\u8981\u586B\u53CD\u3002</p>';
      mainDocHeadingInserted = true;
    }
    const html2 = heading + `<label>${esc(f.label)}${f.required ? " *" : ""}</label><input type="${type}" name="${esc(f.field_key)}"${req}${extra}>`;
    if (f.field_key === "people") {
      companionsInserted = true;
      return html2 + companionsBox;
    }
    return html2;
  }).join("") + (companionsInserted ? "" : companionsBox);
  return layout("\u610F\u9858\u767B\u8A18", customerNav() + devLoginBox(env) + `
  <div class="card"><div id="who" class="muted">\u78BA\u8A8D\u8EAB\u5206\u4E2D\uFF0C\u8ACB\u7A0D\u5019\u2026</div>
  ${tours.length ? "" : '<div class="warnbox">\u76EE\u524D\u6C92\u6709\u958B\u653E\u767B\u8A18\u7684\u65C5\u904A\u5718\uFF0C\u8868\u55AE\u66AB\u6642\u4E0D\u80FD\u586B\u5BEB\u3002\u8ACB\u7A0D\u5F8C\u518D\u770B\uFF0C\u6216\u56DE LINE \u806F\u7D61\u9818\u968A\uFF1A<a href="/?page=contact">\u806F\u7D61\u9818\u968A</a></div>'}
  <form id="regForm"><fieldset id="regFieldset" disabled style="border:0;padding:0;margin:0;min-width:0">${fieldHtml}  <div class="card" style="margin:14px 0"><div style="font-size:19px;font-weight:900">\u4F4F\u5BBF\u9700\u6C42</div>
  <label style="font-weight:700"><input type="radio" name="room_type" value="single" style="width:24px;height:24px"> \u55AE\u4EBA\u623F</label>
  <label style="font-weight:700"><input type="radio" name="room_type" value="double" style="width:24px;height:24px"> \u96D9\u4EBA\u623F</label>
  <label style="font-weight:700"><input type="radio" name="room_type" value="unspecified" checked style="width:24px;height:24px"> \u7531\u9818\u968A\u5B89\u6392</label>
  <div id="roommateBox" style="display:none"><label>\u8DDF\u54EA\u4F4D\u5BA2\u4EBA\u540C\u623F\uFF08\u8ACB\u586B\u5C0D\u65B9\u59D3\u540D\uFF09*</label>
  <input name="roommate_name" maxlength="80" placeholder="\u4F8B\uFF1A\u738B\u5C0F\u660E\uFF08\u5C0D\u65B9\u81EA\u5DF1\u5831\u540D\u4E5F\u53EF\u4EE5\u586B\uFF09">
  <p class="muted">\u5C0D\u65B9\u4E5F\u8981\u5728\u4ED6\u7684\u767B\u8A18\u88E1\u586B\u96D9\u4EBA\u623F\u4E26\u6307\u5B9A\u4F60\uFF0C\u9818\u968A\u624D\u77E5\u9053\u4F60\u5011\u8981\u7761\u540C\u4E00\u623F\u3002</p></div></div>
  <div class="card" style="margin:14px 0"><div style="font-size:19px;font-weight:900">\u662F\u5426\u9700\u8981\u6A5F\u5834\u63A5\u9001</div>
  <label style="font-weight:700"><input type="radio" name="pickup_needed" value="need" style="width:24px;height:24px"> \u9700\u8981\u6A5F\u5834\u63A5\u9001\uFF08\u4F86\u56DE\u540C\u4E00\u500B\u5730\u5740\uFF09</label>
  <label style="font-weight:700"><input type="radio" name="pickup_needed" value="none" style="width:24px;height:24px"> \u4E0D\u9700\u8981\uFF0C\u81EA\u884C\u524D\u5F80</label>
  <div id="pickupAddressBox" style="display:none"><label>\u63A5\u9001\u5730\u5740\uFF08\u9078\u586B\uFF09</label>
  <input name="pickup_address" maxlength="300" placeholder="\u8ACB\u586B\u5B8C\u6574\u5730\u5740\uFF0C\u65B9\u4FBF\u53F8\u6A5F\u627E">
  <p class="muted">\u53EF\u4EE5\u5148\u586B\u5730\u5740\uFF0C\u6216\u4E4B\u5F8C\u5F9E<a href="/?page=pickup">\u6A5F\u5834\u63A5\u9001\u9801</a>\u88DC\u586B\uFF1B\u9818\u968A\u6392\u597D\u8ECA\u6703\u79C1\u8A0A\u7B2C\u5E7E\u8ECA\u3001\u6642\u9593\u8207\u53F8\u6A5F\u96FB\u8A71\u3002</p></div></div>

  <p class="muted">\u8CC7\u6599\u53EA\u4F9B\u9818\u968A\u806F\u7D61\u8207\u51FA\u5718\u5B89\u6392\uFF0C\u4E0D\u516C\u958B\u7D66\u5176\u4ED6\u5BA2\u4EBA\u3002\u7CFB\u7D71\u6703\u81EA\u52D5\u7D81\u5B9A\u4F60\u7684 LINE\uFF0C\u4E4B\u5F8C\u5718\u8CBB\u53EA\u79C1\u8A0A\u7D66\u4F60\u3002\u9001\u51FA\u5373\u8868\u793A\u4F60\u5DF2\u95B1\u8B80<a href="/?page=privacy">\u96B1\u79C1\u6B0A\u8AAA\u660E</a>\u8207<a href="/?page=terms">\u4F7F\u7528\u689D\u6B3E</a>\u3002</p>
  <div id="msg"></div><button class="btn" type="submit" id="regSubmit">\u9001\u51FA\u610F\u9858\u767B\u8A18</button></fieldset></form></div>
  ${liffScript(env)}<script>
  const HAS_OPEN_TOURS=${tours.length ? "true" : "false"};
  let formReady=false,summaryShown=false,submittedOnce=false,confirmed=false;
  function setRegEnabled(on){formReady=!!on;document.getElementById('regFieldset').disabled=!on||!HAS_OPEN_TOURS;}
  const DOC_OPTIONS=['\u6548\u671F\u6B63\u5E38','\u6548\u671F\u4E0D\u8DB3 6 \u500B\u6708','\u5DF2\u904E\u671F','\u5C1A\u672A\u8FA6\u8B49','\u4E0D\u78BA\u5B9A'];
  function peopleCount(){const el=regForm.querySelector('[name="people"]');
    const n=parseInt(el?el.value:'1',10);return Number.isFinite(n)?Math.min(20,Math.max(1,n)):1;}
  function collectCompanions(){
    return [...document.querySelectorAll('#companionsBox [data-companion]')].map(block=>{
      const get=sel=>block.querySelector(sel);
      const radio=name=>{const c=block.querySelector('input[name="'+name+'"]:checked');return c?c.value:'';};
      const i=block.dataset.companion;
      return {name:get('.comp-name').value.trim(),
        passport_status:radio('comp'+i+'_passport_status'),passport_expiry:get('.comp-passport-expiry').value,
        taiwan_permit_status:radio('comp'+i+'_taiwan_permit_status'),taiwan_permit_expiry:get('.comp-permit-expiry').value};
    });
  }
  function companionDocHtml(i,prefix,label,value,expiry){
    const radios=DOC_OPTIONS.map(o=>'<label style="font-weight:700"><input type="radio" name="comp'+i+'_'+prefix+'_status" value="'+o+'" style="width:24px;height:24px"'+(value===o?' checked':'')+'> '+o+'</label>').join('');
    return '<label>'+label+'\u72C0\u614B\uFF08\u9078\u586B\uFF09</label>'+radios
      +'<label>'+label+'\u6548\u671F\uFF08\u9078\u586B\uFF09</label><input type="date" class="comp-'+(prefix==='passport'?'passport':'permit')+'-expiry" value="'+wangEsc(expiry||'')+'">'
      +'<div class="comp-warn" data-doc="'+prefix+'" style="margin-top:10px"></div>';
  }
  function renderCompanions(values){
    const box=document.getElementById('companionsBox');if(!box)return;
    const current=values||collectCompanions();
    const need=peopleCount()-1;
    if(!need){box.innerHTML='';return;}
    let html='<div class="warnbox" style="margin-top:14px">\u53C3\u52A0 '+(need+1)+' \u4EBA\uFF08\u5305\u542B\u586B\u8868\u672C\u4EBA\uFF09\u3002\u4E0B\u9762\u5148\u586B\u540C\u884C\u8005\u8CC7\u6599\uFF1B\u4F60\u81EA\u5DF1\u7684\u8B49\u4EF6\u5728\u4E0B\u65B9\u300C\u586B\u8868\u672C\u4EBA\u8B49\u4EF6\u300D\u5340\uFF0C\u4E0D\u8981\u8DDF\u540C\u884C\u8005\u586B\u53CD\u3002\u8B49\u4EF6\u865F\u78BC\u4E0D\u7528\u5728\u9019\u88E1\u586B\uFF0C\u9818\u968A\u4E4B\u5F8C\u6703\u518D\u8DDF\u4F60\u78BA\u8A8D\u3002</div>';
    for(let i=0;i<need;i++){
      const c=current[i]||{};
      const travelerNo=['\u7B2C\u4E8C','\u7B2C\u4E09','\u7B2C\u56DB','\u7B2C\u4E94','\u7B2C\u516D','\u7B2C\u4E03','\u7B2C\u516B','\u7B2C\u4E5D','\u7B2C\u5341','\u7B2C\u5341\u4E00','\u7B2C\u5341\u4E8C','\u7B2C\u5341\u4E09','\u7B2C\u5341\u56DB','\u7B2C\u5341\u4E94','\u7B2C\u5341\u516D','\u7B2C\u5341\u4E03','\u7B2C\u5341\u516B','\u7B2C\u5341\u4E5D','\u7B2C\u4E8C\u5341'][i]||('\u7B2C'+(i+2));
      html+='<div class="card" data-companion="'+i+'" style="margin:12px 0"><div style="font-size:19px;font-weight:900">\u540C\u884C\u8005 '+(i+1)+'\uFF08'+travelerNo+'\u4F4D\u65C5\u5BA2\uFF09</div>'
        +'<label>\u540C\u884C\u8005 '+(i+1)+' \u59D3\u540D *</label><input class="comp-name" maxlength="80" value="'+wangEsc(c.name||'')+'" placeholder="\u8ACB\u586B\u540C\u884C\u8005\u672C\u540D">'
        +companionDocHtml(i,'passport','\u540C\u884C\u8005 '+(i+1)+' \u8B77\u7167',c.passport_status,c.passport_expiry)
        +companionDocHtml(i,'taiwan_permit','\u540C\u884C\u8005 '+(i+1)+' \u53F0\u80DE\u8B49',c.taiwan_permit_status,c.taiwan_permit_expiry)
        +'</div>';
    }
    box.innerHTML=html;
    updateCompanionDocs();
  }
  let roomTouched=false,autoRoommate='';
  function roomTypeVal(){const c=regForm.querySelector('input[name="room_type"]:checked');return c?c.value:'unspecified';}
  function setRoomType(v){regForm.querySelectorAll('input[name="room_type"]').forEach(x=>{x.checked=x.value===v;});}
  function updateRoomUI(){
    const box=document.getElementById('roommateBox');
    const mateEl=regForm.querySelector('[name="roommate_name"]');
    // 2+ people default to a double room shared with the companions,
    // until the guest picks a room type themselves.
    if(peopleCount()>=2&&!roomTouched){
      setRoomType('double');
      const names=collectCompanions().map(c=>c.name).filter(Boolean).join('\u3001');
      if(names&&(!mateEl.value||mateEl.value===autoRoommate)){mateEl.value=names;autoRoommate=names;}
    }
    if(box)box.style.display=roomTypeVal()==='double'?'':'none';
  }
  regForm.querySelectorAll('input[name="room_type"]').forEach(x=>{
    x.addEventListener('change',()=>{roomTouched=true;updateRoomUI();});
  });
  function updatePickupUI(){
    const c=regForm.querySelector('input[name="pickup_needed"]:checked');
    const box=document.getElementById('pickupAddressBox');
    if(box)box.style.display=c&&c.value==='need'?'':'none';
  }
  regForm.querySelectorAll('input[name="pickup_needed"]').forEach(x=>{
    x.addEventListener('change',updatePickupUI);x.addEventListener('input',updatePickupUI);
  });
  function updateCompanionDocs(){
    const parse=v=>{const m=String(v||'').match(/^(d{4})-(d{2})-(d{2})$/);return m?new Date(Date.UTC(+m[1],+m[2]-1,+m[3])):null;};
    const deps=[...regForm.querySelectorAll('input[name="tour_ids"]:checked')].map(c=>parse(c.dataset.departure)).filter(Boolean);
    const base=deps.length?new Date(Math.min(...deps)):parse(new Date().toISOString().slice(0,10));
    const limit=new Date(base);limit.setUTCMonth(limit.getUTCMonth()+6);
    document.querySelectorAll('#companionsBox [data-companion]').forEach(block=>{
      const i=block.dataset.companion;
      const name=(block.querySelector('.comp-name').value||'').trim()||('\u540C\u884C\u8005 '+(Number(i)+1));
      [['passport','\u540C\u884C\u8005 '+(Number(i)+1)+' \u8B77\u7167','.comp-passport-expiry'],['taiwan_permit','\u540C\u884C\u8005 '+(Number(i)+1)+' \u53F0\u80DE\u8B49','.comp-permit-expiry']].forEach(([prefix,label,sel])=>{
        const expiryEl=block.querySelector(sel);
        const warn=block.querySelector('.comp-warn[data-doc="'+prefix+'"]');
        const radios=[...block.querySelectorAll('input[name="comp'+i+'_'+prefix+'_status"]')];
        const getStatus=()=>{const c=radios.find(x=>x.checked);return c?c.value:'';};
        const expiry=parse(expiryEl.value);
        if(!expiry){
          const selected=getStatus();
          warn.innerHTML=selected==='\u5C1A\u672A\u8FA6\u8B49'
            ?'<div class="warnbox">'+wangEsc(name)+' '+label+'\u5C1A\u672A\u8FA6\u8B49\uFF1A\u8ACB\u76E1\u5FEB\u8FA6\u7406\uFF0C\u9818\u968A\u6703\u518D\u63D0\u9192\u3002</div>'
            :(selected?'<div class="warnbox">'+wangEsc(name)+' '+label+'\u672A\u586B\u6548\u671F\uFF08\u9078\u586B\uFF09\uFF0C\u5DF2\u4FDD\u7559\u4F60\u9078\u7684\u300C'+wangEsc(selected)+'\u300D\uFF0C\u9818\u968A\u6703\u518D\u78BA\u8A8D\u3002</div>':'');
          return;
        }
        let derived='\u6548\u671F\u6B63\u5E38',msg='';
        if(expiry<=base){derived='\u5DF2\u904E\u671F';msg=name+' '+label+'\u6548\u671F\u5DF2\u904E\u671F\u6216\u51FA\u767C\u524D\u5230\u671F\uFF0C\u9700\u63DB\u8B49\u3002';}
        else if(expiry<limit){derived='\u6548\u671F\u4E0D\u8DB3 6 \u500B\u6708';msg=name+' '+label+'\u6548\u671F\u8DDD\u51FA\u767C\u65E5\u4E0D\u8DB3 6 \u500B\u6708\uFF0C\u53EF\u80FD\u9700\u63DB\u8B49\uFF0C\u9818\u968A\u6703\u518D\u78BA\u8A8D\u3002';}
        const before=getStatus();
        radios.forEach(x=>{x.checked=x.value===derived;});
        if(before&&before!==derived)msg=(msg?msg+' ':'')+'\u4F60\u9078\u7684'+label+'\u72C0\u614B\u8207\u65E5\u671F\u4E0D\u4E00\u81F4\uFF0C\u5DF2\u81EA\u52D5\u6539\u70BA\u300C'+derived+'\u300D\u3002';
        warn.innerHTML=msg?'<div class="warnbox">'+wangEsc(msg)+'</div>':'<div class="okbox">'+wangEsc(name)+' '+label+'\u6548\u671F\u6B63\u5E38\uFF08\u8DDD\u51FA\u767C\u65E5 6 \u500B\u6708\u4EE5\u4E0A\uFF09\u3002</div>';
      });
    });
  }
  window.__wangCompanionUpdater=updateCompanionDocs;
  document.addEventListener('input',ev=>{
    if(ev.target&&ev.target.name==='people'){renderCompanions();updateRoomUI();}
    else if(ev.target&&ev.target.closest&&ev.target.closest('#companionsBox')){updateCompanionDocs();updateRoomUI();}
  });
  document.addEventListener('change',ev=>{
    if(ev.target&&ev.target.name==='people'){renderCompanions();updateRoomUI();}
    else if(ev.target&&ev.target.closest&&ev.target.closest('#companionsBox')){updateCompanionDocs();updateRoomUI();}
    else if(ev.target&&ev.target.name==='tour_ids')updateCompanionDocs();
  });
  function collectForm(){const fd=new FormData(regForm);const body={tour_ids:fd.getAll('tour_ids').map(Number)};
    for(const [k,v] of fd.entries()){if(k==='tour_ids')continue;if(body[k]===undefined)body[k]=v;else if(Array.isArray(body[k]))body[k].push(v);else body[k]=[body[k],v];}
    body.companions_detail=collectCompanions();
    body.companions=body.companions_detail.map(c=>c.name).filter(Boolean).join('\u3001');
    return body;}
  function applyForm(data){if(!data)return;
    for(const [k,v] of Object.entries(data)){
      if(k==='companions_detail'||k==='companions')continue;
      const els=[...regForm.querySelectorAll('[name="'+k+'"]')];if(!els.length)continue;
      const vals=(Array.isArray(v)?v:[v]).map(String);
      if(els[0].type==='checkbox'||els[0].type==='radio') els.forEach(el=>{el.checked=vals.includes(el.value);});
      else els[0].value=v??'';
    }
    if(data.room_type){roomTouched=true;autoRoommate=data.roommate_name||'';}
    if(Array.isArray(data.companions_detail))renderCompanions(data.companions_detail);
    else if(data.companions)renderCompanions(String(data.companions).split(/[\u3001,\uFF0C;\uFF1B\\n]+/).map(x=>x.trim()).filter(Boolean).map(name=>({name})));
    else renderCompanions([]);
    regForm.querySelectorAll('input[type="date"]').forEach(el=>el.dispatchEvent(new Event('change')));
    updateCompanionDocs();updateRoomUI();updatePickupUI();
  }
  let draftTimer=null;
  function saveDraft(){clearTimeout(draftTimer);draftTimer=setTimeout(()=>{try{if(window.WANG_ME)localStorage.setItem('wang-reg-draft',JSON.stringify({customerId:window.WANG_ME.id,at:Date.now(),data:collectForm()}));}catch(e){}},300);}
  regForm.addEventListener('input',()=>{if(formReady)saveDraft();});regForm.addEventListener('change',()=>{if(formReady)saveDraft();});
  function onRegEdited(){
    if(!formReady)return;
    confirmed=false;
    if(summaryShown){
      summaryShown=false;
      msg.innerHTML='<div class="warnbox">\u8CC7\u6599\u5DF2\u8B8A\u66F4\uFF0C\u525B\u624D\u7684\u78BA\u8A8D\u6458\u8981\u5DF2\u4F5C\u5EE2\uFF0C\u8ACB\u91CD\u65B0\u6309\u300C\u9001\u51FA\u610F\u9858\u767B\u8A18\u300D\u78BA\u8A8D\u5F8C\u518D\u9001\u51FA\u3002</div>';
      const b=document.getElementById('regSubmit');if(b)b.style.display='';
    }else if(submittedOnce){
      msg.innerHTML='<div class="warnbox">\u8CC7\u6599\u5DF2\u4FEE\u6539\uFF0C\u5C1A\u672A\u9001\u51FA\u3002\u78BA\u8A8D\u5F8C\u8ACB\u6309\u300C\u9001\u51FA\u610F\u9858\u767B\u8A18\u300D\u66F4\u65B0\u3002</div>';
    }
  }
  regForm.addEventListener('input',onRegEdited);regForm.addEventListener('change',onRegEdited);
  regForm.addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target.tagName!=='TEXTAREA')e.preventDefault();});
  renderCompanions([]);updateRoomUI();updatePickupUI();
  wangEnsureSession().then(async me=>{
    who.textContent=me?('\u5DF2\u7D81\u5B9A LINE\uFF1A'+me.displayName+'\u3002\u8ACB\u586B\u5831\u540D\u672C\u540D\uFF0C\u5169\u8005\u53EF\u4EE5\u4E0D\u540C\u3002'):'\u5C1A\u672A\u5B8C\u6210 LINE \u8EAB\u5206\u9A57\u8B49\uFF0C\u8ACB\u5F9E LINE \u5716\u6587\u9078\u55AE\u958B\u555F\u6B64\u9801\u3002';
    if(!me)return;
    if(!HAS_OPEN_TOURS){msg.innerHTML='<div class="warnbox">\u76EE\u524D\u6C92\u6709\u958B\u653E\u767B\u8A18\u7684\u65C5\u904A\u5718\uFF0C\u8ACB\u56DE LINE \u806F\u7D61\u9818\u968A\u3002</div>';return;}
    let draftWrap=null;try{draftWrap=JSON.parse(localStorage.getItem('wang-reg-draft')||'null');}catch(e){}
    const draft=draftWrap&&draftWrap.customerId===me.id&&Date.now()-(draftWrap.at||0)<7*864e5?draftWrap.data:null;
    if(draftWrap&&!draft){try{localStorage.removeItem('wang-reg-draft');}catch(e){}}
    if(draft&&(draft.real_name||draft.phone)){applyForm(draft);setRegEnabled(true);msg.innerHTML='<div class="okbox">\u5DF2\u5E36\u56DE\u4F60\u4E0A\u6B21\u672A\u9001\u51FA\u7684\u586B\u5BEB\u5167\u5BB9\uFF0C\u78BA\u8A8D\u5F8C\u518D\u6309\u9001\u51FA\u3002</div>';return;}
    try{const r=await wangApi('GET','/api/my/registration-profile');
      if(r.profile){const keepTour=[...regForm.querySelectorAll('input[name="tour_ids"]:checked')].map(c=>c.value);
        applyForm(r.profile);
        if(keepTour.length)regForm.querySelectorAll('input[name="tour_ids"]').forEach(c=>{c.checked=keepTour.includes(c.value);});
        msg.innerHTML='<div class="okbox">\u5DF2\u5E36\u5165\u4F60\u4E0A\u6B21\u767B\u8A18\u7684\u8CC7\u6599\uFF0C\u8981\u4FEE\u6539\u76F4\u63A5\u6539\uFF0C\u9001\u51FA\u5F8C\u66F4\u65B0\u540C\u4E00\u7B46\uFF0C\u4E0D\u6703\u91CD\u8907\u767B\u8A18\u3002</div>';}
    }catch(e){}
    setRegEnabled(true);
  }).catch(e=>{who.innerHTML='<span class="err">'+wangEsc(e.message)+'</span>';});

  (function(){
    const parse=v=>{const m=String(v||'').match(/^(d{4})-(d{2})-(d{2})$/);return m?new Date(Date.UTC(+m[1],+m[2]-1,+m[3])):null;};
    function bindDoc(statusName,expiryName,docName){
      const statusEls=[...regForm.querySelectorAll('[name="'+statusName+'"]')];
      const expiryEl=regForm.querySelector('[name="'+expiryName+'"]');
      if(!statusEls.length||!expiryEl) return;
      const getStatus=()=>{const c=statusEls.find(x=>x.checked);return c?c.value:'';};
      const setStatus=v=>statusEls.forEach(x=>{x.checked=x.value===v;});
      const warn=document.createElement('div');warn.style.marginTop='10px';expiryEl.after(warn);
      function update(){
        const expiry=parse(expiryEl.value);
        if(!expiry){
          // Expiry is optional: keep any self-selected status and only
          // remind that the leader will confirm it later.
          const selected=getStatus();
          warn.innerHTML=selected==='\u5C1A\u672A\u8FA6\u8B49'
            ?'<div class="warnbox">'+docName+'\u5C1A\u672A\u8FA6\u8B49\uFF1A\u8ACB\u76E1\u5FEB\u8FA6\u7406\uFF0C\u9818\u968A\u6703\u518D\u63D0\u9192\u3002</div>'
            :(selected?'<div class="warnbox">'+docName+'\u672A\u586B\u6548\u671F\uFF08\u9078\u586B\uFF09\uFF0C\u5DF2\u4FDD\u7559\u4F60\u9078\u7684\u300C'+selected+'\u300D\uFF0C\u9818\u968A\u6703\u518D\u78BA\u8A8D\u3002</div>':'');
          return;
        }
        const deps=[...regForm.querySelectorAll('input[name="tour_ids"]:checked')].map(c=>parse(c.dataset.departure)).filter(Boolean);
        const base=deps.length?new Date(Math.min(...deps)):parse(new Date().toISOString().slice(0,10));
        const limit=new Date(base);limit.setUTCMonth(limit.getUTCMonth()+6);
        let derived='\u6548\u671F\u6B63\u5E38',msg='';
        if(expiry<=base){derived='\u5DF2\u904E\u671F';msg=docName+'\u6548\u671F\u5DF2\u904E\u671F\u6216\u51FA\u767C\u524D\u5230\u671F\uFF0C\u9700\u63DB\u8B49\u3002';}
        else if(expiry<limit){derived='\u6548\u671F\u4E0D\u8DB3 6 \u500B\u6708';msg=docName+'\u6548\u671F\u8DDD\u51FA\u767C\u65E5\u4E0D\u8DB3 6 \u500B\u6708\uFF0C\u53EF\u80FD\u9700\u63DB\u8B49\uFF0C\u9818\u968A\u6703\u518D\u78BA\u8A8D\u3002';}
        const before=getStatus();
        setStatus(derived);
        if(before&&before!==derived) msg=(msg?msg+' ':'')+'\u4F60\u9078\u7684'+docName+'\u72C0\u614B\u8207\u65E5\u671F\u4E0D\u4E00\u81F4\uFF0C\u5DF2\u81EA\u52D5\u6539\u70BA\u300C'+derived+'\u300D\u3002';
        warn.innerHTML=msg?'<div class="warnbox">'+msg+'</div>':'<div class="okbox">'+docName+'\u6548\u671F\u6B63\u5E38\uFF08\u8DDD\u51FA\u767C\u65E5 6 \u500B\u6708\u4EE5\u4E0A\uFF09\u3002</div>';
      }
      statusEls.forEach(x=>{x.addEventListener('change',update);x.addEventListener('input',update);});
      expiryEl.addEventListener('change',update);expiryEl.addEventListener('input',update);
      regForm.querySelectorAll('input[name="tour_ids"]').forEach(c=>{c.addEventListener('change',update);c.addEventListener('input',update);});
      return update;
    }
    window.__wangDocUpdaters=[bindDoc('passport_status','passport_expiry','\u672C\u4EBA\u8B77\u7167'),bindDoc('taiwan_permit_status','taiwan_permit_expiry','\u672C\u4EBA\u53F0\u80DE\u8B49')];
  })();
  confirmed=false;
  async function doSubmit(body){
    const r=await wangApi('POST','/api/registrations',body);
    try{localStorage.removeItem('wang-reg-draft');}catch(e){}
    msg.innerHTML='<div class="okbox">\u767B\u8A18\u5B8C\u6210\uFF1A'+wangEsc(r.titles.join('\u3001'))+'\u3002\u9818\u968A\u4E4B\u5F8C\u6703\u79C1\u8A0A\u5718\u8CBB\u8207\u5F8C\u7E8C\u8CC7\u8A0A\u3002</div>'+((r.passportWarnings||[]).length?'<div class="warnbox">\u8B49\u4EF6\u63D0\u9192\uFF1A'+wangEsc(r.passportWarnings.join(' '))+'</div>':'');
    confirmed=false;summaryShown=false;submittedOnce=true;
  }
  regForm.onsubmit=async e=>{e.preventDefault();
    if(!window.WANG_ME){msg.innerHTML='<div class="err">\u8ACB\u5148\u5B8C\u6210 LINE \u8EAB\u5206\u9A57\u8B49\u3002</div>';return;}
    (window.__wangDocUpdaters||[]).forEach(u=>{if(u)u();});
    updateCompanionDocs();
    const body=collectForm();
    if(!body.tour_ids.length){msg.innerHTML='<div class="err">\u8ACB\u81F3\u5C11\u9078\u64C7\u4E00\u500B\u65C5\u904A\u5718\u3002</div>';return;}
    const badComp=body.companions_detail.findIndex(c=>!c.name);
    if(badComp>=0){msg.innerHTML='<div class="err">\u8ACB\u586B\u7B2C '+(badComp+1)+' \u4F4D\u540C\u884C\u8005\u59D3\u540D\uFF08\u53C3\u52A0\u4EBA\u6578 '+(body.companions_detail.length+1)+' \u4EBA\uFF0C\u6BCF\u4F4D\u540C\u884C\u8005\u90FD\u8981\u586B\uFF09\u3002</div>';
      const el=document.querySelector('#companionsBox [data-companion="'+badComp+'"] .comp-name');
      if(el){el.scrollIntoView({behavior:'smooth',block:'center'});el.focus();}
      return;}
    if(body.room_type==='double'&&!(body.roommate_name||'').trim()){
      msg.innerHTML='<div class="err">\u9078\u96D9\u4EBA\u623F\u8ACB\u586B\u8DDF\u54EA\u4F4D\u5BA2\u4EBA\u540C\u623F\uFF08\u5C0D\u65B9\u59D3\u540D\uFF09\u3002</div>';
      const el=regForm.querySelector('[name="roommate_name"]');
      if(el){el.scrollIntoView({behavior:'smooth',block:'center'});el.focus();}
      return;}
    if(!confirmed){
      const tours=[...regForm.querySelectorAll('input[name="tour_ids"]:checked')].map(c=>c.closest('label').textContent.trim());
      const dietaryText=Array.isArray(body.dietary)?body.dietary.join('\u3001'):(body.dietary||'');
      const travelerNos=['\u7B2C\u4E8C','\u7B2C\u4E09','\u7B2C\u56DB','\u7B2C\u4E94','\u7B2C\u516D','\u7B2C\u4E03','\u7B2C\u516B','\u7B2C\u4E5D','\u7B2C\u5341','\u7B2C\u5341\u4E00','\u7B2C\u5341\u4E8C','\u7B2C\u5341\u4E09','\u7B2C\u5341\u56DB','\u7B2C\u5341\u4E94','\u7B2C\u5341\u516D','\u7B2C\u5341\u4E03','\u7B2C\u5341\u516B','\u7B2C\u5341\u4E5D','\u7B2C\u4E8C\u5341'];
      const compLines=body.companions_detail.length?body.companions_detail.map((c,i)=>'\u540C\u884C\u8005 '+(i+1)+'\uFF08'+(travelerNos[i]||('\u7B2C'+(i+2)))+'\u4F4D\u65C5\u5BA2\uFF09\u59D3\u540D\uFF1A'+wangEsc(c.name)
        +'<br>\u540C\u884C\u8005 '+(i+1)+' \u8B77\u7167\uFF1A'+wangEsc(c.passport_status||'\u672A\u586B')+(c.passport_expiry?'\uFF08\u6548\u671F '+wangEsc(c.passport_expiry)+'\uFF09':'')
        +'<br>\u540C\u884C\u8005 '+(i+1)+' \u53F0\u80DE\u8B49\uFF1A'+wangEsc(c.taiwan_permit_status||'\u672A\u586B')+(c.taiwan_permit_expiry?'\uFF08\u6548\u671F '+wangEsc(c.taiwan_permit_expiry)+'\uFF09':'')).join('<br>'):'\u540C\u884C\u8005\uFF1A\u7121';
      msg.innerHTML='<div class="warnbox"><b>\u8ACB\u78BA\u8A8D\u5F8C\u518D\u9001\u51FA</b><br>\u65C5\u904A\u5718\uFF1A'+wangEsc(tours.join('\u3001'))+'<br>\u586B\u8868\u672C\u4EBA\uFF08\u4E3B\u5831\u540D\u8005\uFF09\u59D3\u540D\uFF1A'+wangEsc(body.real_name||'')+'<br>\u624B\u6A5F\uFF1A'+wangEsc(body.phone||'')+'<br>\u53C3\u52A0\u4EBA\u6578\uFF08\u5305\u542B\u586B\u8868\u672C\u4EBA\uFF09\uFF1A'+wangEsc(body.people||'1')+' \u4EBA<br>\u672C\u4EBA\u8B77\u7167\uFF1A'+wangEsc(body.passport_status||'\u672A\u586B')+(body.passport_expiry?'\uFF08\u6548\u671F '+wangEsc(body.passport_expiry)+'\uFF09':'')+'<br>\u672C\u4EBA\u53F0\u80DE\u8B49\uFF1A'+wangEsc(body.taiwan_permit_status||'\u672A\u586B')+(body.taiwan_permit_expiry?'\uFF08\u6548\u671F '+wangEsc(body.taiwan_permit_expiry)+'\uFF09':'')+'<br>'+compLines+'<br>\u4F4F\u5BBF\uFF1A'+wangEsc({single:'\u55AE\u4EBA\u623F',double:'\u96D9\u4EBA\u623F\uFF08\u540C\u623F\uFF1A'+(body.roommate_name||'')+'\uFF09',unspecified:'\u7531\u9818\u968A\u5B89\u6392'}[body.room_type]||'\u7531\u9818\u968A\u5B89\u6392')+'<br>\u6A5F\u5834\u63A5\u9001\uFF1A'+wangEsc(body.pickup_needed==='need'?('\u9700\u8981'+((body.pickup_address||'').trim()?'\uFF08\u5730\u5740\uFF1A'+body.pickup_address.trim()+'\uFF09':'\uFF08\u5730\u5740\u5F85\u88DC\uFF0C\u4E4B\u5F8C\u5230\u6A5F\u5834\u63A5\u9001\u9801\u88DC\u586B\uFF09')):(body.pickup_needed==='none'?'\u4E0D\u9700\u8981':'\u672A\u586B'))+'<br>\u98F2\u98DF\uFF1A'+wangEsc(dietaryText||'\u7121')+'<br>\u5099\u8A3B\uFF1A'+wangEsc(body.note||'\u7121')+'<br><button type="button" class="btn" id="confirmSend">\u78BA\u8A8D\u9001\u51FA\u767B\u8A18</button> <button type="button" class="btn alt" id="backEdit">\u8FD4\u56DE\u4FEE\u6539</button></div>';
      summaryShown=true;
      const regSubmit=document.getElementById('regSubmit');if(regSubmit)regSubmit.style.display='none';
      document.getElementById('confirmSend').onclick=async ev=>{ev.target.disabled=true;ev.target.textContent='\u9001\u51FA\u4E2D\u2026';const backBtn=document.getElementById('backEdit');if(backBtn)backBtn.disabled=true;confirmed=true;(window.__wangDocUpdaters||[]).forEach(u=>{if(u)u();});updateCompanionDocs();try{await doSubmit(collectForm());if(regSubmit)regSubmit.style.display='';}catch(err){summaryShown=false;msg.innerHTML='<div class="err">'+wangEsc(err.message)+'</div>';if(regSubmit)regSubmit.style.display='';}};
      document.getElementById('backEdit').onclick=()=>{summaryShown=false;msg.innerHTML='';if(regSubmit)regSubmit.style.display='';};
      msg.scrollIntoView({behavior:'smooth',block:'center'});
      return;
    }
    try{await doSubmit(body);}catch(err){msg.innerHTML='<div class="err">'+wangEsc(err.message)+'</div>';}};
  </script>`);
}
function pickupPage(env, target = {}) {
  const safeTarget = { registrationId: Number(target.registrationId) || null, tourId: Number(target.tourId) || null, leg: ["out", "back"].includes(target.leg) ? target.leg : null };
  return layout("\u6A5F\u5834\u63A5\u9001\u8CC7\u8A0A", customerNav() + devLoginBox(env) + `
  <div class="card"><div id="who" class="muted">\u78BA\u8A8D\u8EAB\u5206\u4E2D\uFF0C\u8ACB\u7A0D\u5019\u2026</div>
  <label>\u9078\u64C7\u5DF2\u767B\u8A18\u7684\u65C5\u904A\u5718</label><select id="tourSel" disabled></select>
  <div class="warnbox">\u9001\u6A5F\u8207\u63A5\u6A5F\u7D81\u5B9A\u540C\u4E00\u500B\u63A5\u9001\u5730\u5740\u3001\u540C\u4E00\u53F0\u8ECA\u3001\u540C\u4E00\u4F4D\u53F8\u6A5F\uFF0C\u4E0D\u80FD\u53EA\u9078\u55AE\u8D9F\u3002\u9001\u6A5F\u9818\u968A\u6703\u6392\u63A5\u9001\u9806\u5E8F\u8207\u6642\u9593\uFF1B\u63A5\u6A5F\u4E0D\u6392\u6642\u9593\u4E5F\u4E0D\u6392\u9806\u5E8F\uFF0C\u822A\u73ED\u62B5\u9054\u5F8C\u6A5F\u5834\u96C6\u5408\u4E0A\u8ECA\u3002</div>
  <div id="assignBox" style="margin-top:14px"></div>
  <form id="pickForm"><fieldset id="pickFieldset" disabled style="border:0;padding:0;margin:0;min-width:0">
    <label>\u9700\u8981\u6A5F\u5834\u63A5\u9001\u55CE\uFF1F</label><select id="needType"><option value="need">\u9700\u8981\u4F86\u56DE\u63A5\u9001</option><option value="none">\u4E0D\u9700\u8981\uFF0C\u81EA\u884C\u524D\u5F80</option></select>
    <label>\u63A5\u9001\u5730\u5740\uFF08\u51FA\u767C\u8207\u56DE\u7A0B\u540C\u4E00\u500B\u5730\u5740\uFF09</label><input id="address" maxlength="300" placeholder="\u8ACB\u586B\u5B8C\u6574\u5730\u5740\uFF0C\u65B9\u4FBF\u53F8\u6A5F\u627E">
    <div class="row"><div><label>\u51FA\u767C\u642D\u8ECA\u4EBA\u6578</label><input id="outPeople" type="number" min="1" max="30" value="1"></div>
    <div><label>\u51FA\u767C\u884C\u674E\u4EF6\u6578</label><input id="outLuggage" type="number" min="0" max="50" value="0"></div></div>
    <div class="row"><div><label>\u56DE\u7A0B\u642D\u8ECA\u4EBA\u6578</label><input id="backPeople" type="number" min="1" max="30" value="1"></div>
    <div><label>\u56DE\u7A0B\u884C\u674E\u4EF6\u6578</label><input id="backLuggage" type="number" min="0" max="50" value="0"></div></div>
    <label>\u7279\u6B8A\u9700\u6C42\uFF08\u53EF\u8907\u9078\uFF09</label>
    ${["\u5927\u578B\u884C\u674E", "\u8F2A\u6905", "\u5152\u7AE5\u5EA7\u6905", "\u884C\u52D5\u8F03\u6162\uFF0C\u9700\u5354\u52A9"].map((x) => `<label style="font-weight:700"><input type="checkbox" name="special" value="${x}" style="width:24px;height:24px"> ${x}</label>`).join("")}
    <label>\u5099\u8A3B</label><textarea id="note" maxlength="500" placeholder="\u4F8B\uFF1A\u793E\u5340\u9580\u53E3\u7B49\u5019"></textarea>
    <p class="muted">\u4F60\u53EA\u586B\u4E00\u500B\u5730\u5740\uFF0C\u4E0D\u7528\u9078\u6642\u9593\u3002\u9818\u968A\u6392\u597D\u5F8C\u6703\u79C1\u8A0A\u9001\u6A5F\u7684\u7B2C\u5E7E\u8ECA\u3001\u63A5\u9001\u9806\u5E8F\u8207\u6642\u9593\uFF1B\u63A5\u6A5F\u540C\u4E00\u53F0\u8ECA\u540C\u4E00\u4F4D\u53F8\u6A5F\uFF0C\u4E0D\u6392\u6642\u9593\u8207\u9806\u5E8F\u3002</p>
    <div id="msg"></div><button class="btn" type="submit" id="pickSubmit">\u5132\u5B58\u4F86\u56DE\u63A5\u9001\u8CC7\u6599</button>
  </fieldset></form></div>
  ${liffScript(env)}<script>
  const PICKUP_TARGET=${JSON.stringify(safeTarget)};
  let regs=[],pickups=[],targetNotice='';
  function currentReg(){return regs.find(r=>String(r.id)===tourSel.value);}
  function fmtAckTime(v){const d=new Date(v);if(isNaN(d))return '';
    return new Intl.DateTimeFormat('zh-TW',{timeZone:'Asia/Taipei',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(d);}
  function legCard(title,p,reg){
    if(p&&p.status==='assigned'&&p.vehicle){
      // Confirm button only after the leader has actually notified;
      // once confirmed it stays as a green done state (also on reopen).
      const isBack=p.leg==='back';
      const ackHtml=p.acknowledged_at
        ?'<div class="okbox" style="margin-top:10px;font-size:18px">\u5DF2\u78BA\u8A8D\u6536\u5230\uFF08'+wangEsc(fmtAckTime(p.acknowledged_at))+'\uFF09<br><span style="font-weight:700">\u9818\u968A\u5DF2\u77E5\u9053\u4F60\u6709\u770B\u5230\uFF0C'+(isBack?'\u56DE\u7A0B\u822A\u73ED\u62B5\u9054\u5F8C\u4F9D\u5F15\u5C0E\u96C6\u5408\u4E0A\u8ECA\u5373\u53EF\u3002':'\u51FA\u767C\u7576\u5929\u63D0\u524D 10 \u5206\u9418\u7B49\u5019\u5373\u53EF\u3002')+'</span></div>'
        :(p.notified_at&&reg
          ?'<button type="button" class="btn" style="width:100%;margin-top:10px;font-size:20px;padding:16px" onclick="ackPickup('+reg.id+',&quot;'+p.leg+'&quot;,this)">\u6211\u5DF2\u6536\u5230\uFF0C\u78BA\u8A8D\u63A5\u9001</button>'
           +'<p class="muted">\u6309\u4E0B\u53BB\u5C31\u5B8C\u6210\uFF0C\u4E0D\u7528\u6253\u5B57\u56DE\u8986\u3002</p>'
          :'<p class="muted">\u9818\u968A\u901A\u77E5\u914D\u8ECA\u79C1\u8A0A\u5F8C\uFF0C\u9019\u88E1\u6703\u51FA\u73FE\u300C\u6211\u5DF2\u6536\u5230\u300D\u78BA\u8A8D\u6309\u9215\u3002</p>');
      const flight=reg?([reg.back_airline,reg.back_flight_no].filter(Boolean).join(' ')):'';
      const head=isBack
        ?'<div style="font-size:24px;font-weight:900">\u822A\u73ED\u62B5\u9054\u5F8C\u6A5F\u5834\u96C6\u5408\u4E0A\u8ECA</div>'
          +(reg&&reg.return_date?'<p><b>\u56DE\u7A0B\u65E5\u671F\uFF1A'+wangEsc(reg.return_date)+'</b></p>':'')
          +(flight||(reg&&(reg.back_flight_time||reg.back_flight_arrive_time))?'<p><b>\u56DE\u7A0B\u822A\u73ED\uFF1A'+wangEsc(flight)+((reg.back_flight_time||reg.back_flight_arrive_time)?'\uFF08'+wangEsc([reg.back_flight_time,reg.back_flight_arrive_time].filter(Boolean).join('-').replace(/s*\u62B5\u9054$/,''))+'\uFF09':'')+'</b></p>':'')
          +(p.address?'<p><b>\u9001\u9054\u5730\u5740\uFF1A'+wangEsc(p.address)+'</b></p>':'')
        :'<div style="font-size:24px;font-weight:900">\u63A5\u9001\u6642\u9593 '+wangEsc(p.pickup_time||'')+'\uFF0824\u5C0F\u6642\u5236\uFF09</div>'
          +(p.sequence?'<p><b>\u63A5\u9001\u9806\u5E8F\uFF1A\u7B2C '+p.sequence+' \u4F4D</b></p>':'');
      return '<div class="assign"><div class="big">'+title+'\u30FB'+wangEsc(p.vehicle.vehicle_no)+'</div>'+head
      +(p.vehicle.vehicle_type?'<p><span class="badge">\u8ECA\u578B\uFF1A'+wangEsc(p.vehicle.vehicle_type)+'</span></p>':'')+'<p><span class="plate">'+wangEsc(p.vehicle.plate)+'</span></p>'
      +'<p><b>\u53F8\u6A5F\uFF1A'+wangEsc(p.vehicle.driver_name)+'<br>\u53F8\u6A5F\u96FB\u8A71\uFF1A'+wangEsc(p.vehicle.driver_phone)+'</b></p>'
      +'<a class="btn green" href="tel:'+p.vehicle.driver_phone.replace(/[^0-9+]/g,'')+'">\u64A5\u6253\u53F8\u6A5F\u96FB\u8A71</a>'
      +ackHtml
      +(isBack
        ?'<p class="muted">\u8ACB\u4FDD\u6301\u624B\u6A5F\u66A2\u901A\uFF0C\u4F9D\u9818\u968A\uFF0F\u53F8\u6A5F\u5F15\u5C0E\u5728\u6A5F\u5834\u96C6\u5408\uFF0C\u8A8D\u660E\u8ECA\u724C\u4E0A\u8ECA\u3002</p></div>'
        :'<p class="muted">\u8ACB\u63D0\u524D 10 \u5206\u9418\u5728\u63A5\u9001\u5730\u5740\u7B49\u5019\uFF0C\u8A8D\u660E\u8ECA\u724C\u4E0A\u8ECA\u3002</p></div>');
    }
    if(p&&p.status==='not_needed') return '<div class="okbox">'+title+'\uFF1A\u5DF2\u767B\u8A18\u4E0D\u9700\u63A5\u9001\u3002</div>';
    if(!p&&reg&&reg.pickup_needed===0) return '<div class="okbox">'+title+'\uFF1A\u767B\u8A18\u6642\u5DF2\u9078\u4E0D\u9700\u63A5\u9001\u3002\u5982\u9700\u63A5\u9001\uFF0C\u5728\u4E0B\u65B9\u6539\u9078\u300C\u9700\u8981\u4F86\u56DE\u63A5\u9001\u300D\u4E26\u586B\u5730\u5740\u5373\u53EF\u3002</div>';
    if(p&&p.need_type==='need'&&!(p.address||'').trim())
      return '<div class="warnbox">'+title+'\uFF1A\u4F60\u5DF2\u767B\u8A18\u9700\u8981\u63A5\u9001\uFF0C\u4F46<b>\u5730\u5740\u5F85\u88DC</b>\u3002\u8ACB\u5728\u4E0B\u65B9\u586B\u63A5\u9001\u5730\u5740\u4E26\u5132\u5B58\uFF0C\u9818\u968A\u624D\u80FD\u6392\u8ECA\u3002</div>';
    if(!p&&reg&&reg.pickup_needed===1)
      return '<div class="warnbox">'+title+'\uFF1A\u4F60\u5DF2\u767B\u8A18\u9700\u8981\u63A5\u9001\uFF0C\u4F46<b>\u5730\u5740\u5F85\u88DC</b>\u3002\u8ACB\u5728\u4E0B\u65B9\u586B\u63A5\u9001\u5730\u5740\u4E26\u5132\u5B58\uFF0C\u9818\u968A\u624D\u80FD\u6392\u8ECA\u3002</div>';
    return '<div class="warnbox">'+title+'\uFF1A\u9818\u968A\u6392\u8ECA\u4E2D\u3002\u6392\u597D\u5F8C\u6703\u79C1\u8A0A\u901A\u77E5\u3002</div>';
  }
  function renderPickup(){
    const reg=currentReg();
    if(!reg){assignBox.innerHTML=targetNotice||'<div class="warnbox">\u8ACB\u5148\u9078\u64C7\u5DF2\u767B\u8A18\u7684\u65C5\u904A\u5718\u3002</div>';return;}
    const pOut=pickups.find(x=>x.registration_id===reg?.id&&x.leg==='out');
    const pBack=pickups.find(x=>x.registration_id===reg?.id&&x.leg==='back');
    const p=pOut||pBack;
    needType.value=p?.need_type||(reg&&reg.pickup_needed===0?'none':'need');address.value=p?.address||'';
    outPeople.value=pOut?.people||reg?.people||1;outLuggage.value=pOut?.luggage||0;
    backPeople.value=pBack?.people||reg?.people||1;backLuggage.value=pBack?.luggage||0;
    note.value=p?.note||'';
    document.querySelectorAll('input[name=special]').forEach(c=>c.checked=(p?.special||[]).includes(c.value));
    const targetMatches=(!PICKUP_TARGET.registrationId||PICKUP_TARGET.registrationId===reg.id)
      &&(!PICKUP_TARGET.tourId||PICKUP_TARGET.tourId===reg.tour_id);
    const wrap=(leg,card)=>'<div id="pickup-leg-'+leg+'"'
      +(targetMatches&&PICKUP_TARGET.leg===leg?' style="outline:4px solid #8f1d22;outline-offset:3px;border-radius:18px"':'')
      +'>'+card+'</div>';
    assignBox.innerHTML=(targetNotice||'')+wrap('out',legCard('\u9001\u6A5F',pOut,reg))+wrap('back',legCard('\u63A5\u6A5F',pBack,reg));
  }
  wangEnsureSession().then(async me=>{
    if(!me){who.textContent='\u5C1A\u672A\u5B8C\u6210 LINE \u8EAB\u5206\u9A57\u8B49\uFF0C\u8ACB\u5F9E LINE \u5716\u6587\u9078\u55AE\u958B\u555F\u6B64\u9801\u3002';pickForm.style.display='none';return;}
    who.textContent='LINE\uFF1A'+me.displayName;
    const data=await wangApi('GET','/api/my/pickups');regs=data.registrations;pickups=data.pickups;
    if(!regs.length){who.innerHTML='<div class="err">\u5C1A\u672A\u627E\u5230\u4F60\u7684\u767B\u8A18\u8CC7\u6599\u3002\u8ACB\u5148\u5B8C\u6210\u610F\u9858\u767B\u8A18\uFF0C\u6216\u56DE LINE \u806F\u7D61\u9818\u968A\u3002</div>';pickForm.style.display='none';tourSel.style.display='none';return;}
    tourSel.innerHTML=regs.map(r=>'<option value="'+r.id+'">'+wangEsc(r.tour_title)+'\uFF08\u672C\u540D\uFF1A'+wangEsc(r.real_name)+'\uFF09</option>').join('');
    // Deep links (incl. old LIFF links) must open the exact registration/
    // tour/leg they named, never silently default to the first tour. A
    // target that is not this guest's own registration selects nothing
    // and says so instead of showing another tour's car as if it were it.
    let selected=null;
    if(PICKUP_TARGET.registrationId){
      selected=regs.find(r=>r.id===PICKUP_TARGET.registrationId
        &&(!PICKUP_TARGET.tourId||r.tour_id===PICKUP_TARGET.tourId))||null;
      if(!selected)targetNotice='<div class="err">\u9019\u500B\u9023\u7D50\u6307\u5B9A\u7684\u767B\u8A18\u627E\u4E0D\u5230\uFF0C\u6216\u4E0D\u662F\u4F60\u7684\u767B\u8A18\u8CC7\u6599\u3002\u8ACB\u5F9E\u4E0B\u65B9\u9078\u64C7\u4F60\u81EA\u5DF1\u7684\u65C5\u904A\u5718\uFF0C\u6216\u56DE LINE \u806F\u7D61\u9818\u968A\u3002</div>';
    }else if(PICKUP_TARGET.tourId){
      selected=regs.find(r=>r.tour_id===PICKUP_TARGET.tourId)||null;
      if(!selected)targetNotice='<div class="err">\u9019\u500B\u9023\u7D50\u6307\u5B9A\u7684\u65C5\u904A\u5718\u627E\u4E0D\u5230\u4F60\u7684\u767B\u8A18\u8CC7\u6599\u3002\u8ACB\u5F9E\u4E0B\u65B9\u9078\u64C7\u4F60\u81EA\u5DF1\u7684\u65C5\u904A\u5718\uFF0C\u6216\u56DE LINE \u806F\u7D61\u9818\u968A\u3002</div>';
    }
    if(selected)tourSel.value=String(selected.id);
    else if(PICKUP_TARGET.registrationId||PICKUP_TARGET.tourId)tourSel.value='';
    renderPickup();
    tourSel.disabled=false;
    document.getElementById('pickFieldset').disabled=!currentReg();
    if(selected&&PICKUP_TARGET.leg){
      const el=document.getElementById('pickup-leg-'+PICKUP_TARGET.leg);
      if(el)setTimeout(()=>el.scrollIntoView({behavior:'smooth',block:'center'}),50);
    }
  }).catch(e=>{who.innerHTML='<div class="err">'+wangEsc(e.message)+'</div>';});
  tourSel.onchange=()=>{targetNotice='';document.getElementById('pickFieldset').disabled=!currentReg();renderPickup();};
  window.ackPickup=async(regId,leg,btn)=>{
    if(btn.disabled)return;
    btn.disabled=true;btn.textContent='\u78BA\u8A8D\u4E2D\u2026';
    try{
      const r=await wangApi('POST','/api/my/pickups/'+regId+'/ack',{leg});
      const p=pickups.find(x=>x.registration_id===regId&&x.leg===leg);
      if(p)p.acknowledged_at=r.acknowledged_at;
      renderPickup();
      msg.innerHTML='<div class="okbox">\u5DF2\u78BA\u8A8D\u6536\u5230\uFF0C\u9818\u968A\u5F8C\u53F0\u5DF2\u986F\u793A\u4F60\u78BA\u8A8D\u5B8C\u6210\u3002</div>';
    }catch(err){
      btn.disabled=false;btn.textContent='\u6211\u5DF2\u6536\u5230\uFF0C\u78BA\u8A8D\u63A5\u9001';
      msg.innerHTML='<div class="err">'+wangEsc(err.message)+'</div>';
    }
  };
  pickForm.onsubmit=async e=>{e.preventDefault();msg.innerHTML='';const submitBtn=document.getElementById('pickSubmit');
    if(submitBtn.disabled)return;
    submitBtn.disabled=true;submitBtn.textContent='\u5132\u5B58\u4E2D\u2026';
    try{
    const reg=currentReg();
    if(!reg)throw new Error('\u767B\u8A18\u8CC7\u6599\u5C1A\u672A\u8F09\u5165\u5B8C\u6210\uFF0C\u8ACB\u7A0D\u5019\u518D\u8A66\uFF0C\u6216\u91CD\u65B0\u6574\u7406\u9801\u9762\u3002');
    const body={need_type:needType.value,address:address.value,
      out_people:Number(outPeople.value),out_luggage:Number(outLuggage.value),
      back_people:Number(backPeople.value),back_luggage:Number(backLuggage.value),
      special:[...document.querySelectorAll('input[name=special]:checked')].map(x=>x.value),note:note.value};
    const r=await wangApi('PUT','/api/my/pickups/'+reg.id+'/both',body);
      pickups=pickups.filter(x=>x.registration_id!==reg.id).concat(r.pickups);
      reg.pickup_needed=body.need_type==='need'?1:0;
      renderPickup();msg.innerHTML='<div class="okbox">\u5DF2\u5132\u5B58\u4F86\u56DE\u63A5\u9001\u8CC7\u6599\u3002\u5730\u5740\u6709\u66F4\u6539\u6642\uFF0C\u51FA\u767C\u8207\u56DE\u7A0B\u6703\u4E00\u8D77\u56DE\u5F85\u6392\u8ECA\uFF0C\u9818\u968A\u91CD\u65B0\u6392\u597D\u5F8C\u518D\u901A\u77E5\u3002</div>';}
    catch(err){msg.innerHTML='<div class="err">'+wangEsc(err.message)+'</div>';}
    finally{submitBtn.disabled=false;submitBtn.textContent='\u5132\u5B58\u4F86\u56DE\u63A5\u9001\u8CC7\u6599';}};
  </script>`);
}
function adminLoginPage(error = "") {
  return layout("\u7BA1\u7406\u5F8C\u53F0\u767B\u5165", `<div class="card"><h2>\u7236\u5B50\u5206\u958B\u5E33\u865F\u767B\u5165</h2>
  ${error ? `<div class="err">${esc(error)}</div>` : ""}
  <form method="post" action="/admin/login"><label>Email</label><input name="email" type="email" required autocomplete="username">
  <label>\u5BC6\u78BC</label><input name="password" type="password" required autocomplete="current-password">
  <button class="btn" type="submit">\u767B\u5165\u5F8C\u53F0</button></form>
  <p class="muted">\u7238\u7238\u8207\u4F7F\u7528\u8005\u4F7F\u7528\u4E0D\u540C\u5E33\u865F\uFF1B\u7CFB\u7D71\u91D1\u9470\u3001\u6B0A\u9650\u8207\u6C38\u4E45\u522A\u9664\u53EA\u7559\u4F7F\u7528\u8005\u3002</p></div>`);
}

// src/version.js
var APP_VERSION = "0.7.27";

// src/changelog.js
var CHANGELOG = [
  { version: "0.7.27", date: "2026-12-27", notes: [
    "\u8ECA\u8F1B\u4F9D\u8ECA\u6B21\u7DE8\u865F\u6578\u5B57\u6392\u5E8F\uFF1A\u7B2C 1\u30012\u30013\u30015\u30016 \u8ECA\u7167\u9806\u5E8F\u6392\uFF0C\u4E0D\u7167\u5EFA\u7ACB\u6642\u9593\uFF1B\u628A\u7B2C 4 \u8ECA\u6539\u6210\u7B2C 6 \u8ECA\u5F8C\u6703\u81EA\u52D5\u6392\u5230\u7B2C 5 \u8ECA\u5F8C\u9762\u3002",
    "\u6392\u8ECA\u5BA2\u4EBA\u5206\u7D44\u3001\u5206\u914D\u8ECA\u8F1B\u4E0B\u62C9\u3001\u914D\u8ECA\u8868\u8207\u901A\u77E5\u9810\u89BD\u7684\u8ECA\u6B21\u9806\u5E8F\u90FD\u4E00\u81F4\uFF1B\u975E\u6578\u5B57\u7DE8\u865F\u6392\u5728\u5F8C\u9762\u4F9D\u540D\u7A31\u3002"
  ] },
  { version: "0.7.26", date: "2026-12-27", notes: [
    "\u96FB\u8166\u7248\u6392\u8ECA\u5BA2\u4EBA\u5361\u5E95\u90E8\u4E0D\u518D\u5168\u64E0\u5DE6\u908A\uFF1A\u300C\u624B\u52D5\u88DC\u767C\u300D\u8207\u300C\u767C\u9001\u9001\u6A5F\u901A\u77E5\u300D\u300C\u767C\u9001\u63A5\u6A5F\u901A\u77E5\u300D\u79FB\u5230\u53F3\u908A\u7A7A\u767D\u5340\uFF0C\u5DE6\u908A\u7559\u5132\u5B58\u6392\u8ECA\u8207\u72C0\u614B\u6A19\u7C64\uFF0C\u7DE8\u8F2F\u63A5\u9001\uFF0F\u522A\u9664\u63A5\u9001\u5728\u5DE6\u4E0B\u3002",
    "\u624B\u6A5F\u7248\u7DAD\u6301\u4E0A\u4E0B\u5806\u758A\uFF0C\u6309\u9375\u5927\u5C0F\u4E0D\u8B8A\u3001\u4E0D\u88C1\u5207\u3002"
  ] },
  { version: "0.7.25", date: "2026-12-27", notes: [
    "\u6392\u8ECA\u6BCF\u4F4D\u5BA2\u4EBA\u5361\u65B0\u589E\u300C\u624B\u52D5\u88DC\u767C\u300D\u5C0F\u6A19\u8207\u300C\u767C\u9001\u9001\u6A5F\u901A\u77E5\u300D\u300C\u767C\u9001\u63A5\u6A5F\u901A\u77E5\u300D\u6309\u9375\uFF1A\u55AE\u4E00\u5BA2\u4EBA\u6C92\u6536\u5230\u6216\u8981\u6E2C\u8A66\u6642\u53EF\u55AE\u7368\u88DC\u767C\uFF0C\u4E0D\u7528\u6574\u5718\u91CD\u767C\u3002",
    "\u6309\u4E86\u5148\u78BA\u8A8D\u5BA2\u4EBA\u59D3\u540D\u3001\u6BB5\u5225\u8207\u6263 1 \u5247\u984D\u5EA6\uFF1B\u5DF2\u901A\u77E5\u904E\u518D\u767C\u6703\u63D0\u9192\u518D\u6263 1 \u5247\u3001\u5BA2\u4EBA\u8981\u91CD\u65B0\u6309\u300C\u6211\u5DF2\u6536\u5230\u300D\u3002\u672A\u6392\u8ECA\u3001\u5730\u5740\u5F85\u88DC\u3001\u624B\u52D5\u7121 LINE \u7684\u5BA2\u4EBA\u6309\u9375\u505C\u7528\u4E26\u5BEB\u660E\u539F\u56E0\u3002"
  ] },
  { version: "0.7.24", date: "2026-12-27", notes: [
    "LINE \u914D\u8ECA\u8A0A\u606F\u53F8\u6A5F\u96FB\u8A71\u90A3\u884C\u6539\u56DE\u4E00\u822C\u6587\u5B57\uFF1A\u62FF\u6389\u7DA0\u8272\u5E95\u7DDA\u8207\u300C\u9EDE\u96FB\u8A71\u53EF\u64A5\u6253\u300D\uFF0C\u4E0B\u65B9\u7DA0\u8272\u6309\u9215\u6539\u300C\u260E \u64A5\u6253\u53F8\u6A5F\u96FB\u8A71\u300D\uFF0C\u5BA2\u4EBA\u8981\u806F\u7D61\u53F8\u6A5F\u9EDE\u6309\u9215\u76F4\u63A5\u64A5\u865F\uFF1B\u9001\u6A5F\u8207\u63A5\u6A5F\u4E00\u6A23\u3002\u5F8C\u53F0\u96FB\u8A71\u53EF\u9EDE\u64A5\u6253\u4FDD\u7559\u3002"
  ] },
  { version: "0.7.23", date: "2026-12-27", notes: [
    "\u7CFB\u7D71\u5206\u9801\u300CGoogle \u8868\u55AE\u5F85\u78BA\u8A8D\u300D\u79FB\u5230\u6700\u5E95\u4E0B\uFF1A\u9806\u5E8F\u6539\u7CFB\u7D71\u66F4\u65B0\u3001\u7248\u672C\u65E5\u8A8C\u3001\u624B\u6A5F\u901A\u77E5\uFF0CGoogle \u8868\u55AE\u5F85\u78BA\u8A8D\u6700\u5F8C\uFF1B\u7238\u7238\u770B\u4E0D\u5230\u7CFB\u7D71\u66F4\u65B0\u5361\uFF0C\u5176\u9918\u9806\u5E8F\u4E00\u6A23\u3002"
  ] },
  { version: "0.7.22", date: "2026-12-27", notes: [
    "\u767B\u8A18\u540D\u55AE Excel \u6A94\u540D\u6539\u6210\u300C\u65FA\u65C5\u904A-\u65C5\u904A\u5718\u540D \u5718\u54E1\u540D\u55AE.xlsx\u300D\uFF0C\u4F8B\u5982\u300C\u65FA\u65C5\u904A-\u9752\u5CF68\u59297\u665A \u5718\u54E1\u540D\u55AE.xlsx\u300D\uFF0C\u4E0B\u8F09\u5F8C\u4E00\u773C\u770B\u5F97\u51FA\u662F\u54EA\u4E00\u5718\u3002",
    "\u4E00\u6B21\u52FE\u9078\u591A\u5718\u532F\u51FA\uFF0C\u6A94\u540D\u6539\u300C\u65FA\u65C5\u904A-\u5718\u54E1\u540D\u55AE-\u5718\u6578-\u65E5\u671F.xlsx\u300D\uFF1B\u914D\u8ECA\u8868\u6A94\u540D\u540C\u6B65\u6539\u300C\u65FA\u65C5\u904A-\u65C5\u904A\u5718\u540D \u914D\u8ECA\u8868.xlsx\u300D\u3002"
  ] },
  { version: "0.7.21", date: "2026-12-27", notes: [
    "\u96FB\u8166\u7248\u767B\u8A18\u540D\u55AE\u653E\u5BEC\uFF1A\u4E3B\u5340\u5229\u7528\u87A2\u5E55\u5BEC\u5EA6\u3001\u6B04\u5BEC\u91CD\u65B0\u5206\u914D\uFF0C\u4EBA\u6578\u540C\u884C\u8005\u3001\u98F2\u98DF\u5099\u8A3B\u3001\u4F4F\u5BBF\u3001\u6A5F\u5834\u63A5\u9001\u8207\u8B49\u4EF6\u6B04\u52A0\u5BEC\uFF0C\u63DB\u884C\u8B8A\u5C11\u3001\u5217\u9AD8\u964D\u4F4E\uFF0C1366 \u5BEC\u4E0D\u7528\u6A6B\u6372\u3002",
    "\u8B49\u4EF6\u6548\u671F\u65E5\u671F\u4E00\u884C\u986F\u793A\uFF0C\u6548\u671F\u8B66\u544A\u7E2E\u6210\u4E00\u884C\u7701\u7565\uFF0C\u6ED1\u9F20\u505C\u7559\u53EF\u770B\u5B8C\u6574\u8AAA\u660E\uFF1B\u624B\u6A5F\u7248\u6392\u7248\u4E0D\u8B8A\u3002",
    "\u5305\u542B v0.7.20 \u6392\u8ECA\u9801\u5BA2\u4EBA\u6E05\u55AE\u6D88\u5931\u7684\u7DCA\u6025\u4FEE\u6B63\u3002"
  ] },
  { version: "0.7.20", date: "2026-12-27", notes: [
    "\u7DCA\u6025\u4FEE\u6B63\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\u9801\u5BA2\u4EBA\u6E05\u55AE\u4E0D\u898B\uFF1A\u8ECA\u8F1B\u90FD\u5728\u3001\u5BA2\u4EBA\u5361\u5168\u90E8\u6D88\u5931\u7684\u554F\u984C\u5DF2\u4FEE\uFF0C\u5BA2\u4EBA\u5361\u7167\u8ECA\u6B21\u5206\u7D44\u3001\u4F9D\u9001\u6A5F\u6642\u9593\u6392\u5E8F\u5168\u90E8\u986F\u793A\u3002"
  ] },
  { version: "0.7.19", date: "2026-12-27", notes: [
    "\u63A5\u9001\u72C0\u614B\u6A19\u7C64\u6587\u5B57\u8B1B\u6E05\u695A\uFF1A\u9084\u6C92\u901A\u77E5\u662F\u9EC3\u6A19\u300C\u9001\u6A5F\u5F85\u901A\u77E5\uFF0F\u63A5\u6A5F\u5F85\u901A\u77E5\u300D\uFF0C\u901A\u77E5\u5F8C\u7DA0\u6A19\u300C\u9001\u6A5F\u5DF2\u901A\u77E5\uFF0F\u63A5\u6A5F\u5DF2\u901A\u77E5\u300D\u3002",
    "\u5BA2\u4EBA\u9084\u6C92\u6309\u300C\u6211\u5DF2\u6536\u5230\u300D\u6539\u9EC3\u6A19\u300C\u9001\u6A5F\u8A0A\u606F\u5BA2\u4EBA\u5C1A\u672A\u78BA\u8A8D\uFF0F\u63A5\u6A5F\u8A0A\u606F\u5BA2\u4EBA\u5C1A\u672A\u78BA\u8A8D\u300D\uFF0C\u6309\u4E86\u6539\u7DA0\u6A19\u300C\u9001\u6A5F\u8A0A\u606F\u5BA2\u4EBA\u5DF2\u78BA\u8A8D\uFF0F\u63A5\u6A5F\u8A0A\u606F\u5BA2\u4EBA\u5DF2\u78BA\u8A8D\u300D\u52A0\u6642\u9593\uFF1B\u6392\u8ECA\u5BA2\u4EBA\u5361\u8207\u767B\u8A18\u540D\u55AE\u6A5F\u5834\u63A5\u9001\u6B04\u4E00\u81F4\u3002"
  ] },
  { version: "0.7.18", date: "2026-12-27", notes: [
    "LINE \u914D\u8ECA\u8A0A\u606F\u7684\u53F8\u6A5F\u96FB\u8A71\u53EF\u4EE5\u76F4\u63A5\u9EDE\u64A5\u6253\uFF1A\u9001\u6A5F\u8207\u63A5\u6A5F\u8A0A\u606F\u88E1\u53F8\u6A5F\u96FB\u8A71\u90A3\u884C\u9EDE\u4E0B\u53BB\u5C31\u8DF3\u64A5\u865F\uFF0C\u78BA\u8A8D\u6309\u9215\u4E0B\u65B9\u4E5F\u591A\u4E00\u9846\u7DA0\u8272\u300C\u64A5\u6253\u53F8\u6A5F\u96FB\u8A71\u300D\u6309\u9215\uFF0C\u5BA2\u4EBA\u4E0D\u7528\u8907\u88FD\u865F\u78BC\u3002",
    "\u5F8C\u53F0\u96FB\u8A71\u4E5F\u90FD\u53EF\u4EE5\u76F4\u63A5\u9EDE\u64A5\u6253\uFF1A\u767B\u8A18\u540D\u55AE\u624B\u6A5F\u3001\u5BA2\u4EBA\u63A5\u9001\u5361\u8207\u8ECA\u8F1B\u5361\u7684\u53F8\u6A5F\u96FB\u8A71\u3001\u63A5\u9001\u901A\u77E5\u9810\u89BD\uFF08\u624B\u52D5\u7121 LINE \u6E05\u55AE\u8207\u53F8\u6A5F\u96FB\u8A71\uFF09\u3001\u914D\u8ECA\u8868\u8868\u982D\u8207\u5E38\u7528\u806F\u7D61\u96FB\u8A71\u3002",
    "\u96FB\u8A71\u986F\u793A\u4FDD\u7559\u539F\u683C\u5F0F\u65B9\u4FBF\u6838\u5C0D\u8907\u88FD\uFF0C\u624B\u6A5F\u4E0A\u5B57\u9AD4\u52A0\u5927\u3001\u597D\u9EDE\uFF1B\u865F\u78BC\u6709\u7A7A\u683C\u6216\u9023\u5B57\u865F\u4E5F\u7167\u5E38\u64A5\u5F97\u51FA\u53BB\u3002"
  ] },
  { version: "0.7.17", date: "2026-12-27", notes: [
    "\u767B\u8A18\u540D\u55AE\u300C\u6A5F\u5834\u63A5\u9001\u300D\u6B04\u6BD4\u7167\u4F4F\u5BBF\u914D\u5C0D\u6A19\u7C64\uFF0C\u986F\u793A\u901A\u77E5\u72C0\u614B\uFF1A\u9001\u6A5F\uFF0F\u63A5\u6A5F\u5404\u81EA\u6A19\u300C\u5DF2\u901A\u77E5\u300D\u7DA0\u6A19\uFF0C\u5BA2\u4EBA\u6309\u300C\u6211\u5DF2\u6536\u5230\u300D\u986F\u793A\u300C\u5DF2\u78BA\u8A8D\u300D\u52A0\u6642\u9593\uFF1B\u5DF2\u6392\u8ECA\u9084\u6C92\u901A\u77E5\u662F\u9EC3\u6A19\u300C\u5F85\u901A\u77E5\u300D\uFF0C\u9084\u6C92\u6392\u8ECA\u7070\u6A19\u300C\u5F85\u6392\u8ECA\u300D\uFF0C\u4E0D\u7528\u518D\u53BB\u6392\u8ECA\u9801\u627E\u3002",
    "\u5730\u5740\u5F85\u88DC\u7D05\u6A19\u3001\u81EA\u884C\u524D\u5F80\u8207\u672A\u586B\u7167\u820A\uFF1B\u96FB\u8166\u8868\u683C\u8207\u624B\u6A5F\u5361\u7247\u90FD\u770B\u5F97\u5230\u3002"
  ] },
  { version: "0.7.16", date: "2026-12-27", notes: [
    "\u540C\u4E00\u500B\u65C5\u904A\u5718\u8ECA\u6B21\u7DE8\u865F\u4E0D\u80FD\u91CD\u8907\uFF1A\u7B2C1\u8ECA\u3001\u7B2C 1 \u8ECA\u30011\u8ECA\u90FD\u7B97\u540C\u4E00\u865F\uFF0C\u5DF2\u6709\u7B2C1\u30012\u8ECA\u6642\u5EFA\u7ACB\u65B0\u8ECA\u81EA\u52D5\u5E36\u7B2C3\u8ECA\uFF1B\u624B\u52D5\u6539\u6210\u5DF2\u5B58\u5728\u7684\u7DE8\u865F\u6703\u64CB\u4E0B\u4E26\u544A\u8A34\u4F60\u90A3\u53F0\u8ECA\u7684\u8ECA\u724C\u3002\u8ECA\u6B21\u8DF3\u904E\u7B2C4\u8ECA\uFF08\u4E0D\u5409\u5229\uFF09\uFF1A\u81EA\u52D5\u7DE8\u865F 1\u30012\u30013\u30015\u30016\u2026\uFF0C\u624B\u52D5\u586B\u7B2C4\u8ECA\u6703\u64CB\u4E0B\uFF1B\u4EE5\u524D\u5DF2\u6709\u7684\u7B2C4\u8ECA\u4E0D\u6703\u81EA\u52D5\u522A\u9664\uFF0C\u6392\u8ECA\u9801\u6703\u63D0\u9192\u6539\u7DE8\u865F\u3002",
    "\u4EE5\u524D\u5DF2\u7D93\u91CD\u8907\u7684\u8ECA\u6B21\u4E0D\u6703\u81EA\u52D5\u522A\u9664\uFF0C\u6392\u8ECA\u9801\u6703\u7D05\u5B57\u63D0\u9192\u6709\u91CD\u8907\u8ECA\u6B21\u3001\u8ACB\u7DE8\u8F2F\u5176\u4E2D\u4E00\u53F0\u6539\u7DE8\u865F\uFF1B\u914D\u8ECA\u8868\u532F\u51FA\u7167\u7DE8\u865F\u5408\u4F75\u3001\u9806\u5E8F\u7167\u5E38\u9023\u7E8C\u3002",
    "\u9001\u6A5F\u9806\u5E8F\u6539\u4F9D\u63A5\u9001\u6642\u9593\u81EA\u52D5\u6392\uFF1A\u586B\u597D\u6642\u9593\uFF0C\u5BA2\u4EBA\u5361\u7247\u5C31\u5373\u6642\u79FB\u5230\u540C\u8ECA\u6B63\u78BA\u4F4D\u7F6E\uFF0C\u9806\u5E8F\u6578\u5B57\u540C\u6B65\u66F4\u65B0\uFF0C\u4E0D\u7528\u624B\u586B\u9806\u5E8F\u3001\u4E0D\u7528\u6309\u4E0A\u4E0B\u79FB\uFF1B\u8981\u6539\u5148\u5F8C\u5C31\u6539\u63A5\u9001\u6642\u9593\u3002",
    "\u5BA2\u4EBA\u6E05\u55AE\u4F9D\u8ECA\u6B21\u5206\u7D44\u3001\u7D44\u5167\u4F9D\u9001\u6A5F\u6642\u9593\u6392\u5E8F\uFF0C\u63DB\u8ECA\u4E5F\u6703\u79FB\u5230\u65B0\u8ECA\u7D44\u6B63\u78BA\u4F4D\u7F6E\uFF1B\u672A\u6392\u8ECA\u8207\u81EA\u884C\u524D\u5F80\u653E\u5F8C\u9762\u3002\u540C\u8ECA\u540C\u6642\u9593\u6703\u63D0\u793A\uFF0C\u9806\u5E8F\u5148\u5F8C\u4EE5\u539F\u9806\u5E8F\u6392\u3002"
  ] },
  { version: "0.7.15", date: "2026-12-27", notes: [
    "\u5F8C\u53F0\u65B0\u589E\u300C\u914D\u8ECA\u8868\u8868\u982D\u300D\u5206\u9801\uFF0C\u653E\u5728\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\u524D\u9762\uFF1A\u958B\u5718\u5831\u540D\u6642\u822A\u73ED\u9084\u6C92\u51FA\u4F86\u4E0D\u7528\u5148\u586B\uFF0C\u822A\u73ED\u78BA\u5B9A\u5F8C\u518D\u5230\u9019\u88E1\u88DC\u8A02\u8ECA\u4EBA\u3001\u822A\u7A7A\u516C\u53F8\u3001\u822A\u73ED\u3001\u6A5F\u5834/\u822A\u5EC8\u3001\u822A\u73ED\u51FA\u767C\u62B5\u9054\u6642\u9593\u8207\u5831\u5230\u6642\u9593\uFF0C\u4E0D\u5F71\u97FF\u5831\u540D\u3002",
    "\u65C5\u904A\u5718\u7DE8\u8F2F\u62FF\u6389\u914D\u8ECA\u8868\u8868\u982D\u8207\u822A\u73ED\u6B04\u4F4D\uFF0C\u53EA\u7559\u5718\u540D\u3001\u65E5\u671F\u3001\u884C\u7A0B\u8207\u767B\u8A18\u72C0\u614B\uFF1B\u65E2\u6709\u8868\u982D\u8CC7\u6599\u4FDD\u7559\u4E0D\u522A\uFF0C\u8868\u982D\u5206\u9801\u8B80\u540C\u4E00\u4EFD\uFF0C\u5132\u5B58\u65C5\u904A\u5718\u4E0D\u6703\u6E05\u7A7A\u8868\u982D\u3002",
    "\u8868\u982D\u5206\u9801\u9078\u7684\u65C5\u904A\u5718\u6703\u8A18\u4F4F\u3001\u8DDF\u6392\u8ECA\u9801\u540C\u4E00\u5718\uFF1B\u5132\u5B58\u5F8C\u914D\u8ECA\u8868 Excel\u3001\u6392\u8ECA\u9801\u822A\u73ED\u8CC7\u8A0A\u8207\u63A5\u9001\u901A\u77E5\u540C\u6B65\u66F4\u65B0\u3002"
  ] },
  { version: "0.7.14", date: "2026-12-27", notes: [
    "\u914D\u8ECA\u901A\u77E5\u6539\u5728 LINE \u88E1\u76F4\u63A5\u78BA\u8A8D\uFF1A\u5BA2\u4EBA\u9EDE\u300C\u6211\u5DF2\u6536\u5230\uFF0C\u78BA\u8A8D\u63A5\u9001\u300D\u4E0D\u7528\u8DF3\u7DB2\u9801\uFF0C\u5B98\u65B9\u5E33\u865F\u804A\u5929\u5BA4\u770B\u5F97\u5230\u5BA2\u4EBA\u78BA\u8A8D\u8A0A\u606F\uFF0C\u7CFB\u7D71\u56DE\u8986\u5DF2\u6536\u5230\uFF0C\u5F8C\u53F0\u986F\u793A\u78BA\u8A8D\u6642\u9593\u3002",
    "\u9001\u6A5F\u8207\u63A5\u6A5F\u5404\u81EA\u78BA\u8A8D\uFF1B\u91CD\u8907\u9EDE\u53EA\u4FDD\u7559\u7B2C\u4E00\u6B21\u78BA\u8A8D\u6642\u9593\u3002\u914D\u8ECA\u5DF2\u8B8A\u66F4\u3001\u5C1A\u672A\u901A\u77E5\u6216\u8EAB\u5206\u4E0D\u7B26\u6642\u4E0D\u6703\u8AA4\u8A18\uFF0C\u6703\u8ACB\u5BA2\u4EBA\u806F\u7D61\u9818\u968A\u3002",
    "\u63A5\u9001\u9801\u5099\u63F4\u9023\u7D50\u6703\u958B\u5230\u6307\u5B9A\u7684\u65C5\u904A\u5718\u8207\u9001\u6A5F\uFF0F\u63A5\u6A5F\u5361\u7247\uFF0C\u4E0D\u518D\u8DF3\u5230\u53E6\u4E00\u5718\uFF1B\u627E\u4E0D\u5230\u81EA\u5DF1\u7684\u767B\u8A18\u6703\u660E\u8AAA\uFF0C\u4E0D\u986F\u793A\u5225\u4EBA\u7684\u914D\u8ECA\u3002",
    "\u914D\u8ECA\u8868\u4E58\u5BA2\u59D3\u540D\u6B04\u52A0\u5BEC\u3001\u5217\u9AD8\u4F9D\u59D3\u540D\u8207\u5730\u5740\u81EA\u52D5\u52A0\u9AD8\uFF0C\u591A\u4F4D\u540C\u884C\u8005\u5B8C\u6574\u986F\u793A\u4E0D\u58D3\u7E2E\u4E0D\u88C1\u5207\uFF1B\u540C\u8ECA\u5BA2\u4EBA\u9023\u7E8C\u3001\u63DB\u8ECA\u7A7A\u5169\u689D\u4E0D\u8B8A\u3002",
    "\u540C\u8ECA\u63A5\u9001\u9806\u5E8F\u786C\u6027\u552F\u4E00\uFF1A\u4F9D\u63A5\u9001\u6642\u9593\u81EA\u52D5\u6574\u7406\u9023\u7E8C 1\u30012\u30013\u2026\uFF0C\u7B2C1\u8ECA\u7B2C2\u8ECA\u90FD\u4E0D\u6703\u518D\u91CD\u8907\u9806\u5E8F 1\uFF1B\u5F8C\u53F0\u3001\u901A\u77E5\u3001\u5BA2\u4EBA\u9801\u8207\u914D\u8ECA\u8868\u9806\u5E8F\u4E00\u81F4\u3002",
    "\u914D\u8ECA\u8868\u8868\u982D\u7167\u7BC4\u4F8B\u516D\u6B04\uFF1A\u9001\u6A5F\u65E5\u671F\uFF5C\u822A\u7A7A\u516C\u53F8\uFF5C\u822A\u73ED\uFF5C\u6A5F\u5834/\u822A\u5EC8\uFF5C\u822A\u73ED\u6642\u9593\uFF5C\u6A5F\u5834\u5831\u5230\u6642\u9593\uFF0C\u63A5\u6A5F\u540C\u6A23\u516D\u6B04\uFF1B\u503C\u7F6E\u4E2D\uFF082027/7/10\u3001\u4E2D\u83EF\u822A\u7A7A\u3001CI123\u3001\u6843\u5712\u6A5F\u5834 T2\u300108:30-11:30\uFF09\uFF0C\u5831\u5230\u6642\u9593\u7D05\u5B57\u9EC3\u5E95\uFF0C\u63A5\u6A5F\u5831\u5230\u7A7A\u767D\uFF0C\u6B04\u5BEC\u9810\u8A2D\u597D\u4E0D\u63DB\u884C\u3002",
    "\u822A\u73ED\u6642\u9593\u6539\u586B\u98DB\u6A5F\u51FA\u767C\u8207\u62B5\u9054\u5169\u6B04\uFF08\u6A19\u7C64\u5BEB\u660E\u98DB\u6A5F\u6642\u9593\u3001\u4E0D\u662F\u53F8\u6A5F\u63A5\u9001\u6642\u9593\uFF09\uFF0C\u532F\u51FA\u986F\u793A\u300C\u51FA\u767C-\u62B5\u9054\u300D\uFF1B\u820A\u8CC7\u6599\u53EA\u6709\u55AE\u4E00\u6642\u9593\u7167\u5E38\u986F\u793A\u3002",
    "Excel \u532F\u51FA\u6539\u7167\u539F\u751F Excel 2013 \u6A94\u6848\u7D50\u69CB\uFF08\u58D3\u7E2E\u5C01\u88DD\u3001\u5171\u7528\u5B57\u4E32\u3001\u5B8C\u6574 Office \u4E3B\u984C\u8207\u5B57\u578B\uFF09\uFF0C\u4FEE\u6B63 Excel 2013 \u958B\u555F\u6B63\u5E38\u4F46\u4E00\u9EDE\u7DE8\u8F2F\u5C31\u5361\u4F4F\u7684\u554F\u984C\uFF0C\u540C\u6642\u76F8\u5BB9\u65B0\u7248\uFF1B\u66F4\u65B0\u5F8C\u8ACB\u91CD\u65B0\u532F\u51FA\u9A57\u8B49\u3002"
  ] },
  { version: "0.7.13", date: "2026-12-26", notes: [
    "\u65C5\u904A\u5718\u52A0\u300C\u522A\u9664\u300D\u6309\u9215\uFF1A\u6309\u4E0B\u53BB\u5148\u8DF3\u78BA\u8A8D\u6846\uFF0C\u5BEB\u660E\u5718\u540D\u8207\u767B\u8A18\u7D44\u6578\uFF1B\u6709\u767B\u8A18\u5BA2\u4EBA\u6216\u5DF2\u7E73\u8A02\u91D1\u6703\u7D05\u5B57\u7279\u5225\u63D0\u9192\uFF0C\u53D6\u6D88\u6216\u9EDE\u5916\u9762\u4E0D\u6703\u522A\u3002",
    "\u78BA\u8A8D\u522A\u9664\u5F8C\uFF0C\u65C5\u904A\u5718\u3001\u767B\u8A18\u540D\u55AE\u3001\u63A5\u9001\u6392\u8ECA\u3001\u8ECA\u8F1B\u8207\u884C\u7A0B PDF \u4E00\u4F75\u522A\u9664\uFF0C\u7121\u6CD5\u5FA9\u539F\uFF1B\u53EA\u60F3\u5148\u85CF\u8D77\u4F86\u4ECD\u53EF\u7528\u5C01\u5B58\uFF0C\u8CC7\u6599\u4FDD\u7559\u53EF\u9084\u539F\u3002",
    "\u6309\u300C\u7ACB\u5373\u66F4\u65B0\u300D\u6210\u529F\u5F8C\u9801\u9762\u6703\u81EA\u52D5\u5237\u65B0\u986F\u793A\u65B0\u7248\uFF0C\u4E0D\u7528\u624B\u52D5\u91CD\u65B0\u6574\u7406\uFF1B\u66F4\u65B0\u5931\u6557\u4E0D\u5237\u65B0\uFF0C\u932F\u8AA4\u8A0A\u606F\u7559\u5728\u756B\u9762\u4E0A\u3002"
  ] },
  { version: "0.7.12", date: "2026-12-26", notes: [
    "\u65B0\u7248\u901A\u77E5\u66F4\u53EF\u9760\uFF1A\u958B\u5F8C\u53F0\u3001\u91CD\u65B0\u6574\u7406\u3001\u5207\u56DE App \u524D\u666F\u90FD\u6703\u81EA\u52D5\u6AA2\u67E5\u65B0\u7248\uFF0C\u6709\u65B0\u7248\u5C31\u8DF3\u7D05\u8272\u6A6B\u5E45\uFF0C\u4E0D\u7528\u81EA\u5DF1\u53BB\u7CFB\u7D71\u9801\u6309\u6AA2\u67E5\u3002",
    "\u6AA2\u67E5\u5931\u6557\u4E0D\u6703\u5C31\u6B64\u4E0D\u67E5\uFF1A\u4E0B\u6B21\u5207\u56DE\u524D\u666F\u6703\u81EA\u52D5\u91CD\u8A66\uFF1B\u6AA2\u67E5\u6210\u529F\u5F8C\u77ED\u6642\u9593\u5167\u4E0D\u91CD\u8907\u6253\u64FE\u3002",
    "\u624B\u6A5F\u65C5\u904A\u5718\u5361\u7247\u64CD\u4F5C\u6309\u9215\u6539\u5169\u6B04\u7B49\u5BEC\uFF0C\u300C\u8907\u88FD\u6A5F\u5834\u63A5\u9001\u8868\u55AE\u300D\u6587\u5B57\u5B8C\u6574\u986F\u793A\u4E0D\u88C1\u5207\uFF1B\u5404\u9801\u6309\u9215\u6587\u5B57\u592A\u9577\u6703\u63DB\u884C\u7F6E\u4E2D\u3002"
  ] },
  { version: "0.7.11", date: "2026-12-26", notes: [
    "\u624B\u6A5F\u5F8C\u53F0\u7248\u9762\u4FEE\u6B63\uFF1A\u5167\u5BB9\u5168\u5BEC\u8CBC\u9F4A\u87A2\u5E55\uFF0C\u4E0D\u518D\u53EA\u4F54\u5DE6\u534A\u908A\u3001\u53F3\u534A\u908A\u7A7A\u767D\uFF0C\u5B57\u4E5F\u4E0D\u518D\u88AB\u7E2E\u5C0F\u3002",
    "\u65C5\u904A\u5718\u3001\u767B\u8A18\u540D\u55AE\u3001\u767C\u5718\u8CBB\u3001\u6392\u8ECA\u3001\u8868\u55AE\u6B04\u4F4D\u3001\u532F\u51FA\u5099\u4EFD\u3001\u7CFB\u7D71\u8207\u7DE8\u8F2F\u5F48\u7A97\u9010\u9801\u6AA2\u67E5\uFF0C\u624B\u6A5F\u5BEC\u5EA6\u4E0D\u5DE6\u53F3\u6372\u3001\u4E0D\u88C1\u5207\u3001\u4E0D\u906E\u64CB\u3002"
  ] },
  { version: "0.7.10", date: "2026-12-26", notes: [
    "\u7528\u91CF\u63D0\u9192\u53EA\u7559 LINE \u7528\u91CF\uFF1A\u4E00\u884C\u986F\u793A\u5269\u7D04\u5E7E\u5247\uFF0C\u9EDE\u958B\u770B\u672C\u6708\u5DF2\u9001\u51FA\u8207\u514D\u8CBB\u984D\u5EA6\u4F30\u7B97\uFF0C\u5176\u4ED6\u7528\u91CF\u8AAA\u660E\u6574\u6BB5\u62FF\u6389\uFF0C\u4E0D\u518D\u4F54\u7248\u9762\u3002"
  ] },
  { version: "0.7.9", date: "2026-12-26", notes: [
    "\u624B\u6A5F\u9801\u9996\u58D3\u7E2E\uFF1A\u54C1\u724C\u5217\u5C0F\u5B57\u4E00\u884C\u3001\u7BA1\u7406\u5F8C\u53F0\u6A19\u984C\u8207\u7248\u672C\u767B\u51FA\u540C\u4E00\u5217\uFF0C\u7528\u91CF\u63D0\u9192\u6539\u4E00\u884C\u5C0F\u5B57\uFF0C\u9EDE\u958B\u624D\u770B LINE \u8A73\u60C5\uFF0C\u4E0D\u518D\u4F54\u534A\u500B\u87A2\u5E55\u3002",
    "\u65C5\u904A\u5718\u6E05\u55AE\u8207\u8868\u55AE\u6B04\u4F4D\u624B\u6A5F\u6539\u4E00\u9805\u4E00\u5F35\u5361\uFF0C\u4E0D\u7528\u5DE6\u53F3\u6372\u8868\u683C\uFF1B\u65C5\u904A\u5718\u6E05\u55AE\u6392\u5728\u65B0\u589E\u8868\u55AE\u524D\u9762\uFF0C\u5148\u770B\u5230\u5718\u518D\u5F80\u4E0B\u65B0\u589E\u3002",
    "\u5404\u5206\u9801\u624B\u6A5F\u5168\u9762\u6AA2\u67E5\uFF1A\u8868\u55AE\u6B04\u4F4D\u4E0A\u4E0B\u6392\u597D\u586B\u3001\u5C0F\u6309\u9215\u52A0\u5927\u597D\u6309\u3001\u9577\u6A19\u7C64\u53EF\u63DB\u884C\u4E0D\u6490\u7834\u3001\u9001\u6A5F\u63A5\u6A5F\u901A\u77E5\u4E0A\u4E0B\u6392\u3001\u522A\u9664\u78BA\u8A8D\u6846\u4E0D\u518D\u5168\u87A2\u5E55\u7A7A\u767D\u3002"
  ] },
  { version: "0.7.8", date: "2026-12-26", notes: [
    "\u624B\u6A5F\u5F8C\u53F0\u770B\u5F97\u5230\u66F4\u591A\u8CC7\u8A0A\uFF1A\u5206\u9801\u6539\u4E00\u5217\u5DE6\u53F3\u6ED1\u3001\u7BE9\u9078\u51CD\u7D50\u5340\u7E2E\u5C0F\uFF0C\u5F80\u4E0B\u6372\u540D\u55AE\u4E0D\u6703\u88AB\u64CB\u4F4F\u534A\u500B\u87A2\u5E55\u3002",
    "\u767B\u8A18\u540D\u55AE\u624B\u6A5F\u6539\u4E00\u7D44\u5BA2\u4EBA\u4E00\u5F35\u5361\uFF0C\u59D3\u540D\u3001\u624B\u6A5F\u3001\u4EBA\u6578\u3001\u4F4F\u5BBF\u3001\u63A5\u9001\u3001\u8B49\u4EF6\u3001\u8A02\u91D1\u4E00\u773C\u770B\u5B8C\uFF0C\u4E0D\u7528\u5DE6\u53F3\u6372\u8868\u683C\u627E\u7DE8\u8F2F\u522A\u9664\u3002",
    "\u7DE8\u8F2F\u767B\u8A18\u3001\u7DE8\u8F2F\u63A5\u9001\u3001\u7DE8\u8F2F\u65C5\u904A\u5718\u624B\u6A5F\u6539\u5168\u87A2\u5E55\uFF0C\u6B04\u4F4D\u4E0A\u4E0B\u6392\u597D\u586B\uFF0C\u5132\u5B58\u53D6\u6D88\u56FA\u5B9A\u5728\u6700\u4E0B\u9762\u5927\u6309\u9215\u3002"
  ] },
  { version: "0.7.7", date: "2026-12-26", notes: [
    "\u624B\u6A5F\u7248\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\u9801\u6392\u7248\u4FEE\u6B63\uFF1A\u65C5\u904A\u5718\u6A19\u7C64\u4E00\u884C\u3001\u4E0B\u62C9\u9078\u55AE\u5168\u5BEC\u4E00\u884C\u3001\u532F\u51FA\u914D\u8ECA\u8868 Excel \u6309\u9215\u5168\u5BEC\u4E00\u884C\uFF0C\u8DDF\u767B\u8A18\u540D\u55AE\u9801\u4E00\u6A23\u4E0A\u4E0B\u6392\uFF0C\u4E0D\u518D\u76F4\u6392\u6216\u84CB\u4F4F\u9078\u55AE\u3002"
  ] },
  { version: "0.7.6", date: "2026-12-26", notes: [
    "\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\u9801\u65C5\u904A\u5718\u9078\u64C7\u65C1\u52A0\u300C\u532F\u51FA\u914D\u8ECA\u8868 Excel\u300D\u6309\u9215\uFF0C\u8DDF\u767B\u8A18\u540D\u55AE\u4E00\u6A23\uFF1A\u9078\u54EA\u4E00\u5718\u5C31\u532F\u51FA\u54EA\u4E00\u5718\u914D\u8ECA\u8868\uFF0C\u4E0D\u7528\u5F80\u4E0B\u6372\u627E\u3002"
  ] },
  { version: "0.7.5", date: "2026-12-26", notes: [
    "\u5206\u623F\u8868\u55AE\u4EBA\u623F\u6539\u9EC3\u5E95\u85CD\u5B57\u7C97\u9AD4\uFF0C\u4E00\u773C\u5C31\u5206\u5F97\u51FA\u55AE\u4EBA\u623F\uFF1B\u96D9\u4EBA\u623F\u7248\u9762\u3001\u623F\u865F\u7A7A\u767D\u624B\u586B\u4E0D\u8B8A\uFF0C\u55AE\u4EBA\u623F\u96D9\u4EBA\u623F\u5206\u5217\u4E0D\u6DF7\u3002"
  ] },
  { version: "0.7.4", date: "2026-12-26", notes: [
    "\u5206\u623F\u8868\u7167\u50B3\u7D71\u683C\u5F0F\u91CD\u505A\uFF1A\u96D9\u4EBA\u623F\u5728\u5DE6\u908A\u4E3B\u5340\u3001\u55AE\u4EBA\u623F\u5728\u53F3\u908A\u5C0F\u5340\uFF0C\u4E2D\u9593\u7A7A\u4E00\u6B04\uFF1B\u6BCF\u5340\u7DE8\u865F\uFF0F\u59D3\u540D\uFF0F\u5206\u623F\uFF0F\u623F\u865F\uFF0C\u59D3\u540D\u6DFA\u7DA0\u5E95\u3001\u5206\u623F\u85CD\u5E95\u767D\u5B57\u3002",
    "\u96D9\u4EBA\u623F\u4E00\u9593\u8DE8\u5169\u5217\uFF0C\u5169\u4F4D\u65C5\u5BA2\u4E0A\u4E0B\u5217\uFF0C\u5206\u623F\u5BEB\u300C2\u5C0F\u5E8A\u300D\uFF0C\u623F\u865F\u7A7A\u767D\u624B\u586B\uFF1B\u55AE\u4EBA\u623F\u4E00\u9593\u4E00\u683C\uFF0C\u623F\u865F\u7A7A\u767D\u3002\u55AE\u4EBA\u623F\u53EA\u6709 2-3 \u9593\u6642\u53F3\u908A\u4E0D\u6703\u62C9\u5F88\u9577\u7A7A\u767D\uFF0C\u5217\u5370\u4E00\u9801\u770B\u5B8C\u3002",
    "\u7531\u9818\u968A\u5B89\u6392\u7684\u5BA2\u4EBA\u5217\u5728\u4E0B\u65B9\u5F85\u5B89\u6392\u5340\uFF0C\u4E0D\u6703\u907A\u6F0F\uFF1B\u591A\u5718\u4E00\u8D77\u532F\u51FA\u6642\u6BCF\u5718\u5206\u623F\u5206\u5340\u6A19\u5718\u540D\uFF0C\u4E0D\u6DF7\u5718\u3002"
  ] },
  { version: "0.7.3", date: "2026-12-26", notes: [
    "\u914D\u8ECA\u8868 Excel \u540C\u4E00\u8ECA\u5BA2\u4EBA\u5B8C\u5168\u9023\u7E8C\u6392\u5217\uFF0C\u4E2D\u9593\u96F6\u7A7A\u884C\uFF1B\u53EA\u6709\u63DB\u8ECA\u624D\u7A7A\u5169\u689D\u3002\u540C\u7DE8\u865F\u7684\u8ECA\u5BA2\u4EBA\u4F75\u5728\u4E00\u8D77\u9023\u7E8C\u5217\uFF0C\u4E0D\u88AB\u7A7A\u884C\u5207\u958B\u3002",
    "\u4E58\u5BA2\u59D3\u540D\u6B04\u52A0\u5BEC\u3001\u5BA2\u4EBA\u5217\u9AD8\u7D71\u4E00\uFF0C\u59D3\u540D\u4E0D\u518D\u63DB\u884C\u6490\u9AD8\u770B\u8D77\u4F86\u50CF\u7A7A\u683C\u3002",
    "\u767B\u8A18\u540D\u55AE Excel \u8B77\u7167\uFF0F\u53F0\u80DE\u8B49\u72C0\u614B\u7167\u5F8C\u53F0\u984F\u8272\uFF1A\u6548\u671F\u6B63\u5E38\u7DA0\u5E95\u3001\u4E0D\u8DB3 6 \u500B\u6708\u9EC3\u5E95\u3001\u5DF2\u904E\u671F\u7D05\u5E95\u3001\u672A\u586B\uFF0F\u4E0D\u78BA\u5B9A\uFF0F\u5C1A\u672A\u8FA6\u8B49\u7070\u5E95\uFF0C\u4E00\u773C\u5206\u5F97\u51FA\u4F86\u3002"
  ] },
  { version: "0.7.2", date: "2026-12-26", notes: [
    "\u767B\u8A18\u540D\u55AE\u9801\u7BE9\u9078\u65C5\u904A\u5718\u65C1\u52A0\u300C\u532F\u51FA Excel\u300D\u6309\u9215\uFF1A\u7BE9\u9078\u54EA\u4E00\u5718\u5C31\u532F\u51FA\u54EA\u4E00\u5718\u5B8C\u6574\u540D\u55AE\uFF0C\u9078\u5168\u90E8\u65C5\u904A\u5718\u5C31\u532F\u51FA\u5168\u90E8\uFF0C\u4E0D\u7528\u518D\u5207\u5230\u532F\u51FA\u5099\u4EFD\u9801\u52FE\u9078\u3002",
    "\u532F\u51FA\u5099\u4EFD\u9801\u539F\u4F86\u7684\u52FE\u9078\u532F\u51FA\u529F\u80FD\u4FDD\u7559\u4E0D\u8B8A\u3002"
  ] },
  { version: "0.7.1", date: "2026-12-26", notes: [
    "\u914D\u8ECA\u8868\u822A\u7DDA\uFF0F\u822A\u5EC8\uFF1A\u65C5\u904A\u5718\u6709\u586B\u822A\u7DDA\u5C31\u5E36\u5165\uFF1B\u53EA\u9078\u6A5F\u5834\u822A\u7AD9\u6C92\u586B\u822A\u7DDA\u6642\uFF0C\u81EA\u52D5\u986F\u793A\u6A5F\u5834\u8207\u76EE\u7684\u5730\uFF0C\u4E0D\u518D\u7A7A\u767D\u3002",
    "\u914D\u8ECA\u8868\u7167\u50B3\u7D71\u683C\u5F0F\u55AE\u5F35\u5448\u73FE\uFF1A\u9001\u6A5F\u63A5\u6A5F\u8868\u982D\u540C\u8868\u3001\u5BA2\u4EBA\u53EA\u5217\u4E00\u6B21\uFF0C\u6DF1\u85CD\u8868\u982D\u767D\u5B57\u3001\u8CC7\u6599\u85CD\u5B57\u7C97\u9AD4\u3001\u63A5\u9001\u9806\u5E8F\u8207\u6642\u9593\u7D05\u5B57\u3001\u5831\u5230\u6642\u9593\u7D05\u5B57\u9EC3\u5E95\u5927\u5B57\u3001\u6DFA\u85CD\u4EA4\u932F\u5217\u3001\u8ECA\u6B21\u9ED1\u5B57\u5927\u5B57\u3002"
  ] },
  { version: "0.7.0", date: "2026-12-26", notes: [
    "\u914D\u8ECA\u8868 Excel \u9001\u6A5F\u8868\u300C\u6A5F\u5834\u5831\u5230\u6642\u9593\u300D\u6539\u7D05\u5B57\u7C97\u9AD4\u52A0\u5927\uFF0C\u8868\u982D\u4E00\u773C\u5C31\u770B\u5230\u5831\u5230\u6642\u9593\uFF0C\u4E0D\u5BB9\u6613\u770B\u932F\u3002"
  ] },
  { version: "0.6.9", date: "2026-12-26", notes: [
    "\u914D\u8ECA\u8868 Excel \u63DB\u8ECA\u5206\u9694\u6539\u7A7A\u5169\u689D\uFF1A\u540C\u8ECA\u5BA2\u4EBA\u9023\u7E8C\u6392\u5217\u4E0D\u7A7A\u884C\uFF0C\u4E0D\u540C\u8ECA\u4E4B\u9593\u7A7A\u5169\u689D\uFF0C\u8ECA\u8207\u8ECA\u5206\u5F97\u66F4\u6E05\u695A\u3002",
    "\u8ECA\u8F1B\u8CC7\u8A0A\uFF08\u7B2C\u5E7E\u8ECA\uFF0F\u8ECA\u578B\uFF0F\u8ECA\u724C\uFF0F\u53F8\u6A5F\uFF0F\u96FB\u8A71\uFF09\u96C6\u4E2D\u79FB\u5230\u5BA2\u4EBA\u8868\u4E0B\u65B9\uFF0C\u5BA2\u4EBA\u8868\u7D50\u675F\u5F8C\u7A7A 5 \u5217\u518D\u5217\uFF0C\u4E0D\u63D2\u5728\u5BA2\u4EBA\u5217\u4E4B\u9593\u3002"
  ] },
  { version: "0.6.8", date: "2026-12-26", notes: [
    "\u914D\u8ECA\u8868 Excel \u6574\u7406\uFF1A\u540C\u8ECA\u5BA2\u4EBA\u9023\u7E8C\u6392\u5217\u3001\u4E2D\u9593\u4E0D\u7A7A\u884C\uFF0C\u53EA\u6709\u63DB\u8ECA\u6642\u624D\u7A7A\u4E00\u689D\u5206\u9694\uFF0C\u4E0D\u518D\u770B\u8D77\u4F86\u4E00\u683C\u4E00\u683C\u5F88\u4E82\u3002",
    "\u8ECA\u8F1B\u8CC7\u8A0A\u5217\u6539\u653E\u5728\u8A72\u8ECA\u5BA2\u4EBA\u6B63\u4E0A\u65B9\uFF0C\u8ECA\u724C\u53F8\u6A5F\u8DDF\u5BA2\u4EBA\u4E00\u773C\u5C0D\u5F97\u8D77\u4F86\u3002"
  ] },
  { version: "0.6.7", date: "2026-12-26", notes: [
    "\u958B\u5F8C\u53F0\u6703\u81EA\u52D5\u6AA2\u67E5\u6709\u6C92\u6709\u65B0\u7248\uFF1A\u6709\u65B0\u7248\u6642\u9801\u9996\u4E0B\u65B9\u8DF3\u7D05\u8272\u6A6B\u5E45\u300C\u6709\u65B0\u7248\uFF0C\u9EDE\u6211\u66F4\u65B0\u300D\uFF0C\u9EDE\u4E0B\u53BB\u76F4\u63A5\u8DF3\u7CFB\u7D71\u9801\u4E26\u5C55\u958B\u7CFB\u7D71\u66F4\u65B0\u5361\u3002",
    "\u5DF2\u662F\u6700\u65B0\u6216\u6AA2\u67E5\u5931\u6557\u90FD\u4E0D\u8DF3\u6A6B\u5E45\u3001\u4E0D\u6253\u64FE\uFF1B\u66F4\u65B0\u9084\u662F\u8981\u624B\u52D5\u6309\u7ACB\u5373\u66F4\u65B0\uFF0C\u4E0D\u6703\u81EA\u52D5\u66F4\u65B0\u3002\u7238\u7238\u5E33\u865F\u4E0D\u6AA2\u67E5\u3001\u4E0D\u8DF3\u6A6B\u5E45\u3002"
  ] },
  { version: "0.6.6", date: "2026-12-26", notes: [
    "\u7CFB\u7D71\u9801\u300C\u7CFB\u7D71\u66F4\u65B0\uFF08\u4E00\u9375\u7DDA\u4E0A\u66F4\u65B0\uFF09\u300D\u79FB\u5230\u6700\u4E0A\u9762\uFF0C\u9032\u7CFB\u7D71\u9801\u7B2C\u4E00\u5F35\u5C31\u770B\u5230\uFF0C\u4E0D\u7528\u5F80\u4E0B\u6372\u627E\u3002",
    "\u4E4B\u5F8C\u4F9D\u5E8F\u662F Google \u8868\u55AE\u5F85\u78BA\u8A8D\u3001\u7248\u672C\u65E5\u8A8C\u3001\u624B\u6A5F\u901A\u77E5\uFF1B\u7238\u7238\u5E33\u865F\u4ECD\u770B\u4E0D\u5230\u7CFB\u7D71\u66F4\u65B0\u5361\u3002",
    "\u5206\u9801\u5217\u62FF\u6389\u300C\u91CD\u65B0\u6574\u7406\u8CC7\u6599\u300D\u6309\u9215\uFF0C\u5206\u9801\u5217\u6BD4\u8F03\u4E7E\u6DE8\u3002"
  ] },
  { version: "0.6.5", date: "2026-12-26", notes: [
    "\u9001\u6A5F\uFF0F\u63A5\u6A5F\u901A\u77E5\u9810\u89BD\u6539\u5217\u5168\u90E8\u5F85\u901A\u77E5\u5BA2\u4EBA\uFF0C\u4F9D\u7B2C\u5E7E\u8ECA\u5206\u7D44\uFF1A\u7B2C 2 \u8ECA\u3001\u7B2C 3 \u8ECA\u7684\u5BA2\u4EBA\u4E5F\u770B\u5F97\u5230\uFF0C\u4E0D\u518D\u53EA\u6709\u7B2C 1 \u8ECA\u7BC4\u4F8B\u3002",
    "\u6BCF\u53F0\u8ECA\u986F\u793A\u8ECA\u578B\uFF08\u6709\u586B\u624D\u986F\u793A\uFF09\u3001\u8ECA\u724C\u3001\u53F8\u6A5F\u59D3\u540D\u96FB\u8A71\uFF0C\u5E95\u4E0B\u5217\u6BCF\u4F4D\u5BA2\u4EBA\u59D3\u540D\u3001\u9806\u5E8F\u3001\u9001\u6A5F\u6642\u9593\u8207\u5730\u5740\uFF1B\u63A5\u6A5F\u4E0D\u986F\u793A\u6642\u9593\u9806\u5E8F\u3002",
    "\u624B\u52D5\u767B\u8A18\u7121 LINE \u7684\u5BA2\u4EBA\u53E6\u5217\u4E00\u5340\u63D0\u9192\u6253\u96FB\u8A71\u901A\u77E5\uFF1B\u7BC4\u4F8B\u8A0A\u606F\u4FDD\u7559\u4E00\u5247\u3002"
  ] },
  { version: "0.6.4", date: "2026-12-26", notes: [
    "\u5EFA\u7ACB\u8ECA\u8F1B\u7684\u8ECA\u578B\u6539\u9078\u586B\uFF0C\u6B04\u4F4D\u6A19\u300C\u8ECA\u578B\uFF08\u9078\u586B\uFF09\u300D\uFF0C\u4E0D\u586B\u4E5F\u80FD\u5EFA\u7ACB\u8ECA\u8F1B\uFF1B\u6C92\u586B\u8ECA\u578B\u6642\u901A\u77E5\u8207\u914D\u8ECA\u8868\u4E0D\u986F\u793A\u7A7A\u767D\u8ECA\u578B\u3002",
    "\u7B2C\u5E7E\u8ECA\u3001\u8ECA\u724C\u3001\u53F8\u6A5F\u59D3\u540D\u3001\u53F8\u6A5F\u96FB\u8A71\u7B49\u5FC5\u586B\u6B04\u4F4D\u52A0\u661F\u865F\uFF0C\u4E00\u773C\u770B\u5F97\u51FA\u54EA\u4E9B\u4E00\u5B9A\u8981\u586B\u3002"
  ] },
  { version: "0.6.3", date: "2026-12-26", notes: [
    "\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\u62FF\u6389\u6BB5\u5225\u9078\u9805\uFF1A\u6D3E\u8ECA\u5C31\u662F\u9001\uFF0B\u63A5\u540C\u4E00\u53F0\u8ECA\u3001\u6C92\u6709\u55AE\u8D9F\uFF0C\u4E00\u500B\u756B\u9762\u4E00\u6B21\u6D3E\u597D\u3002",
    "\u51CD\u7D50\u5340\u53EA\u9078\u65C5\u904A\u5718\uFF0C\u9001\u6A5F\u8207\u63A5\u6A5F\u822A\u73ED\u8CC7\u8A0A\u5169\u884C\u4E00\u8D77\u986F\u793A\uFF1B\u5BA2\u4EBA\u5361\u586B\u9001\u6A5F\u6642\u9593\u8207\u9806\u5E8F\uFF0C\u63A5\u6A5F\u6A5F\u5834\u96C6\u5408\u4E0A\u8ECA\u4E0D\u7528\u586B\u3002",
    "\u901A\u77E5\u5206\u9001\u6A5F\u8207\u63A5\u6A5F\u5169\u7D44\u6309\u9215\uFF0C\u5404\u81EA\u9810\u89BD\u518D\u901A\u77E5\uFF1B\u914D\u8ECA\u8868 Excel \u7DAD\u6301\u9001\u6A5F\u8868\uFF0B\u63A5\u6A5F\u8868\u3002"
  ] },
  { version: "0.6.2", date: "2026-12-26", notes: [
    "\u9001\u6A5F\u8207\u63A5\u6A5F\u56FA\u5B9A\u540C\u4E00\u53F0\u8ECA\u3001\u540C\u4E00\u4F4D\u53F8\u6A5F\u3001\u7B2C\u5E7E\u8ECA\u76F8\u540C\uFF1A\u4EFB\u4E00\u6BB5\u6307\u6D3E\u6216\u53D6\u6D88\u8ECA\u8F1B\uFF0C\u53E6\u4E00\u6BB5\u81EA\u52D5\u540C\u6B65\uFF0C\u4E0D\u7528\u5169\u908A\u91CD\u6392\u3002",
    "\u6539\u8ECA\u8F1B\u8CC7\u8A0A\u5169\u6BB5\u540C\u6B65\uFF1B\u522A\u9664\u8ECA\u8F1B\u6642\u9001\u6A5F\u63A5\u6A5F\u5169\u6BB5\u5BA2\u4EBA\u4E00\u8D77\u56DE\u5F85\u6392\u8ECA\u3002\u820A\u8CC7\u6599\u5169\u6BB5\u4E0D\u4E00\u81F4\u6642\u5F8C\u53F0\u6703\u7D05\u5B57\u63D0\u9192\uFF0C\u5132\u5B58\u6392\u8ECA\u4EE5\u9001\u6A5F\u70BA\u6E96\u540C\u6B65\u63A5\u6A5F\u4E26\u91CD\u65B0\u901A\u77E5\u3002",
    "\u63A5\u6A5F\u4E0D\u6392\u6642\u9593\u4E5F\u4E0D\u6392\u9806\u5E8F\uFF1A\u5F8C\u53F0\u62FF\u6389\u63A5\u6A5F\u9806\u5E8F\u6B04\u8207\u4E0A\u4E0B\u79FB\uFF0C\u901A\u77E5\u8207\u63A5\u6A5F\u8868\u4E0D\u63D0\u9806\u5E8F\uFF0C\u5BA2\u4EBA\u4F9D\u9001\u6A5F\u9806\u5E8F\u6392\u5217\uFF1B\u9001\u6A5F\u7DAD\u6301\u6642\u9593\u8207\u9806\u5E8F\u3002",
    "\u767B\u8A18\u540D\u55AE\u300C\u7BE9\u9078\u65C5\u904A\u5718\u300D\u8207\u624B\u52D5\u65B0\u589E\u767B\u8A18\u6309\u9215\u51CD\u7D50\u7F6E\u9802\uFF1A\u5F80\u4E0B\u6372\u540D\u55AE\u4E00\u76F4\u770B\u5F97\u5230\u73FE\u5728\u7BE9\u9078\u54EA\u4E00\u5718\uFF0C\u624B\u6A5F\u96FB\u8166\u90FD\u9069\u7528\u3002"
  ] },
  { version: "0.6.1", date: "2026-12-26", notes: [
    "\u5F8C\u53F0\u6700\u5F8C\u52A0\u300C\u7CFB\u7D71\u300D\u5206\u9801\uFF1AGoogle \u8868\u55AE\u5F85\u78BA\u8A8D\u3001\u7248\u672C\u65E5\u8A8C\u3001\u624B\u6A5F\u901A\u77E5\u8207\u7CFB\u7D71\u66F4\u65B0\u90FD\u653E\u7CFB\u7D71\u9801\uFF0C\u65E5\u5E38\u64CD\u4F5C\u9801\u9762\u6BD4\u8F03\u4E7E\u6DE8\u3002",
    "\u6709 Google \u8868\u55AE\u5F85\u78BA\u8A8D\u6642\uFF0C\u300C\u7CFB\u7D71\u300D\u5206\u9801\u6703\u7D05\u5B57\u986F\u793A\u7B46\u6578\uFF0C\u4E0D\u6703\u85CF\u8D77\u4F86\u627E\u4E0D\u5230\u3002",
    "\u624B\u6A5F\u8207\u96FB\u8166\u90FD\u662F\u540C\u6A23\u7684\u5206\u9801\uFF0C\u4E3B\u756B\u9762\u7DAD\u6301\u55AE\u6B04\u5BEC\u7248\u3002",
    "\u51FA\u767C\u8207\u56DE\u7A0B\u822A\u7DDA\uFF0F\u822A\u5EC8\u6539\u9078\u55AE\u7D44\u5408\uFF1A\u6A5F\u5834\u8207\u822A\u5EC8\u76F4\u63A5\u9078\uFF0C\u76EE\u7684\u5730\u6A5F\u5834\u6253\u5B57\u5C31\u597D\uFF0C\u820A\u8CC7\u6599\u6703\u81EA\u52D5\u5E36\u5165\u3001\u89E3\u6790\u4E0D\u4E86\u4FDD\u7559\u539F\u6587\u3002"
  ] },
  { version: "0.5.9", date: "2026-12-26", notes: [
    "\u300CGoogle \u8868\u55AE\u5F85\u78BA\u8A8D\u300D\u5361\u7247\u79FB\u5230\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\u9801\u6700\u4E0B\u9762\uFF0C\u914D\u8ECA\u3001\u8ECA\u8F1B\u8207\u532F\u51FA\u7B49\u4E3B\u8981\u64CD\u4F5C\u5728\u524D\u9762\uFF0C\u756B\u9762\u6BD4\u8F03\u597D\u627E\u3002",
    "\u6709\u5F85\u78BA\u8A8D\u7684 Google \u8868\u55AE\u6642\uFF0C\u4E0A\u65B9\u300C\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\u300D\u5206\u9801\u6703\u986F\u793A\u5F85\u78BA\u8A8D\u7B46\u6578\uFF0C\u4E0D\u6703\u85CF\u8D77\u4F86\u627E\u4E0D\u5230\u3002",
    "\u300C\u7248\u672C\u65E5\u8A8C\u300D\u8207\u300C\u624B\u6A5F\u901A\u77E5\u300D\u5169\u5F35\u6536\u5408\u5361\u4E5F\u79FB\u5230\u5F8C\u53F0\u6700\u4E0B\u9762\uFF0C\u4E3B\u8981\u64CD\u4F5C\u5728\u524D\u9762\uFF0C\u9EDE\u958B\u65B9\u5F0F\u4E0D\u8B8A\u3002"
  ] },
  { version: "0.5.8", date: "2026-12-26", notes: [
    "\u63A5\u9001\u6642\u9593\u8F38\u5165\u4FEE\u597D\uFF1A\u6253\u5B57\u6642\u4E0D\u518D\u81EA\u52D5\u88DC\u5192\u865F\uFF0C\u4E0D\u6703\u518D\u51FA\u73FE 7:: \u6216\u6E38\u6A19\u4E82\u8DF3\uFF0C\u9000\u683C\u522A\u9664\u4E5F\u6B63\u5E38\u3002",
    "\u76F4\u63A5\u6253 0530 \u6216 1330\uFF0C\u96E2\u958B\u6B04\u4F4D\u624D\u8B8A 05:30\uFF0F13:30\uFF1B\u8CBC\u4E0A 7:30\u3001730 \u4E5F\u80FD\u7528\uFF0C\u683C\u5F0F\u4E0D\u5C0D\u6703\u7D05\u5B57\u63D0\u793A\u600E\u9EBC\u6253\u3002",
    "\u5DF2\u586B\u597D\u7684\u6642\u9593\u9EDE\u9032\u53BB\u6703\u5168\u9078\uFF0C\u76F4\u63A5\u6253\u65B0\u6642\u9593\u5C31\u80FD\u91CD\u586B\u3002"
  ] },
  { version: "0.5.7", date: "2026-12-26", notes: [
    "\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\u51CD\u7D50\u5340\u52A0\u822A\u73ED\u8CC7\u8A0A\uFF1A\u51FA\u767C\u6BB5\u986F\u793A\u51FA\u767C\u65E5\u671F\u3001\u822A\u7A7A\u516C\u53F8\u3001\u822A\u73ED\u865F\u3001\u822A\u7DDA\u822A\u5EC8\u3001\u822A\u73ED\u6642\u9593\u8207\u6A5F\u5834\u5831\u5230\u6642\u9593\uFF0C\u56DE\u7A0B\u6BB5\u986F\u793A\u56DE\u7A0B\u65E5\u671F\u8207\u822A\u73ED\u62B5\u9054\u6642\u9593\uFF0C\u586B\u63A5\u9001\u6642\u9593\u6642\u4E0D\u7528\u4F86\u56DE\u7FFB\u3002",
    "\u6C92\u586B\u7684\u6B04\u4F4D\u4E0D\u986F\u793A\uFF0C\u5168\u90E8\u6C92\u586B\u6703\u63D0\u793A\u5230\u65C5\u904A\u5718\u7DE8\u8F2F\u88DC\u4E0A\uFF1B\u5207\u63DB\u65C5\u904A\u5718\uFF0F\u6BB5\u5225\u5373\u6642\u66F4\u65B0\u3002",
    "\u6BB5\u5225\u540D\u7A31\u6539\u300C\u9001\u6A5F\uFF0F\u63A5\u6A5F\u300D\uFF1A\u6392\u8ECA\u4E0B\u62C9\u3001\u5F8C\u53F0\u6A19\u984C\u3001\u5BA2\u4EBA\u901A\u77E5\u8207\u532F\u51FA\u90FD\u7528\u9001\u6A5F\u63A5\u6A5F\uFF0C\u770B\u8D77\u4F86\u6BD4\u8F03\u9806\u3002"
  ] },
  { version: "0.5.6", date: "2026-12-26", notes: [
    "\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\u9801\u4E0A\u65B9\u65C5\u904A\u5718\u8207\u6BB5\u5225\u9078\u64C7\u5340\u51CD\u7D50\u7F6E\u9802\uFF1A\u5F80\u4E0B\u914D\u8ECA\u6642\u4E00\u76F4\u770B\u5F97\u5230\u73FE\u5728\u662F\u54EA\u4E00\u5718\u3001\u54EA\u4E00\u6BB5\uFF0C\u4E0D\u6703\u914D\u932F\u5718\u3002",
    "\u624B\u6A5F\u8207\u96FB\u8166\u90FD\u9069\u7528\uFF0C\u9078\u64C7\u5340\u56FA\u5B9A\u5728\u5206\u9801\u5217\u4E0B\u65B9\uFF0C\u5207\u63DB\u65C5\u904A\u5718\uFF0F\u6BB5\u5225\u7167\u5E38\u3002"
  ] },
  { version: "0.5.5", date: "2026-12-26", notes: [
    "\u51FA\u767C\u8207\u56DE\u7A0B\u822A\u7A7A\u516C\u53F8\u6539\u6210\u4E0B\u62C9\u9078\u55AE\uFF1A\u53F0\u7063\u98DB\u4E2D\u570B\u5E38\u7528\u7684\u822A\u7A7A\u516C\u53F8\u76F4\u63A5\u9078\uFF0C\u4E0D\u7528\u6BCF\u6B21\u6253\u5B57\u3002",
    "\u6E05\u55AE\u6C92\u6709\u7684\u822A\u7A7A\u516C\u53F8\u9078\u300C\u5176\u4ED6\uFF08\u624B\u52D5\u8F38\u5165\uFF09\u300D\u81EA\u5DF1\u586B\uFF0C\u4E5F\u53EF\u4EE5\u4E0D\u9078\u7559\u7A7A\u767D\u3002"
  ] },
  { version: "0.5.4", date: "2026-12-26", notes: [
    "\u5168\u7AD9\u540D\u7A31\u7D71\u4E00\u6539\u53EB\u300C\u65C5\u904A\u5718\u300D\uFF0C\u5F8C\u53F0\u3001\u5BA2\u4EBA\u767B\u8A18\u3001\u63A5\u9001\u3001\u901A\u77E5\u8207\u532F\u51FA\u90FD\u4E00\u6A23\uFF0C\u770B\u8D77\u4F86\u6BD4\u8F03\u81EA\u7136\u3002",
    "\u884C\u7A0B PDF \u6AA2\u8996\u6392\u7248\u6539\u5584\uFF1A\u9801\u78BC\u7368\u7ACB\u4E00\u6392\u7F6E\u4E2D\uFF0C\u4E0A\u4E00\u9801\u3001\u4E0B\u4E00\u9801\u3001\u7E2E\u5C0F\u3001\u653E\u5927\u56DB\u9846\u6309\u9215\u4E00\u6392\u4E0D\u63DB\u884C\uFF0C\u9801\u9762\u5BEC\u5EA6\u81EA\u52D5\u914D\u5408\u87A2\u5E55\u4E0D\u88C1\u5207\u3002"
  ] },
  { version: "0.5.3", date: "2026-12-26", notes: [
    "\u884C\u7A0B PDF \u6D6E\u6C34\u5370\u6539\u6210\u6BCF\u9801\u6B63\u4E2D\u9593\u4E00\u500B\uFF0C\u984F\u8272\u66F4\u6DE1\uFF0C\u4E0D\u5F71\u97FF\u95B1\u8B80\u3002"
  ] },
  { version: "0.5.2", date: "2026-12-26", notes: [
    "\u63A5\u9001\u6642\u9593\u6539 24 \u5C0F\u6642\u5236\uFF1A\u4F8B\u5982 05:30\u300113:30\uFF0C\u4E0D\u7528\u518D\u5206\u65E9\u665A\uFF0C\u4E0D\u5BB9\u6613\u641E\u6DF7\u3002",
    "\u6392\u8ECA\u6253\u6578\u5B57\u5C31\u597D\uFF0C0530 \u6703\u81EA\u52D5\u8B8A 05:30\uFF1B\u5BA2\u4EBA\u901A\u77E5\u8207\u914D\u8ECA\u8868\u4E5F\u90FD\u662F 24 \u5C0F\u6642\u5236\u3002"
  ] },
  { version: "0.5.1", date: "2026-12-26", notes: [
    "\u767B\u8A18\u540D\u55AE\u8207\u5BA2\u4EBA\u63A5\u9001\u90FD\u53EF\u4EE5\u522A\u9664\uFF1A\u90FD\u6709\u7D05\u8272\u522A\u9664\u6309\u9215\uFF0C\u9EDE\u4E86\u6703\u8DF3\u78BA\u8A8D\u8996\u7A97\uFF0C\u78BA\u8A8D\u5F8C\u624D\u522A\u9664\uFF0C\u4E0D\u6015\u8AA4\u6309\u3002",
    "\u63A5\u9001\u6E05\u55AE\u52A0\u300C\u7DE8\u8F2F\u63A5\u9001\u300D\uFF1A\u76F4\u63A5\u5728\u63A5\u9001\u5361\u6539\u5730\u5740\u3001\u4EBA\u6578\u884C\u674E\uFF0C\u6216\u6539\u6210\u81EA\u884C\u524D\u5F80\uFF0C\u5718\u54E1\u540D\u55AE\u540C\u6B65\u66F4\u65B0\uFF0C\u4E0D\u7528\u5169\u908A\u6539\u3002",
    "\u522A\u767B\u8A18\u6703\u4E00\u8D77\u79FB\u9664\u63A5\u9001\u8207\u8A02\u91D1\u7D00\u9304\u3001\u7121\u6CD5\u5FA9\u539F\uFF1B\u53EA\u522A\u63A5\u9001\u6642\u767B\u8A18\u4FDD\u7559\uFF0C\u5BA2\u4EBA\u53EF\u91CD\u65B0\u586B\u63A5\u9001\u3002"
  ] },
  { version: "0.5.0", date: "2026-12-26", notes: [
    "\u610F\u9858\u767B\u8A18\u8868\u55AE\u628A\u672C\u4EBA\u8207\u540C\u884C\u8005\u6A19\u6E05\u695A\uFF1A\u53C3\u52A0\u4EBA\u6578\u5305\u542B\u586B\u8868\u672C\u4EBA\uFF0C\u540C\u884C\u8005\u8B49\u4EF6\u8207\u672C\u4EBA\u8B49\u4EF6\u5206\u958B\u6A19\u793A\uFF0C\u4E0D\u5BB9\u6613\u586B\u53CD\u3002",
    "\u9001\u51FA\u524D\u78BA\u8A8D\u8207\u5F8C\u53F0\u7DE8\u8F2F\u4E5F\u5206\u672C\u4EBA\uFF0F\u540C\u884C\u8005\u9010\u4F4D\u986F\u793A\u8B49\u4EF6\uFF0C\u88DC\u8B49\u4EF6\u865F\u78BC\u6642\u4E0D\u5BB9\u6613\u586B\u932F\u4EBA\u3002"
  ] },
  { version: "0.4.9", date: "2026-12-26", notes: [
    "\u62FF\u6389\u5E38\u7528\u53F8\u6A5F\uFF1A\u53F8\u6A5F\u4E0D\u56FA\u5B9A\uFF0C\u6392\u8ECA\u6BCF\u4E00\u5718\u76F4\u63A5\u586B\u53F8\u6A5F\u59D3\u540D\u3001\u96FB\u8A71\u3001\u8ECA\u578B\u8207\u8ECA\u724C\u3002",
    "\u5DF2\u7D93\u6392\u597D\u7684\u8ECA\u8F1B\u4E0D\u53D7\u5F71\u97FF\u3002"
  ] },
  { version: "0.4.8", date: "2026-12-26", notes: [
    "\u767B\u8A18\u540D\u55AE\u6392\u7248\u6539\u5584\uFF1A\u96FB\u8A71\u5B8C\u6574\u4E00\u884C\u986F\u793A\uFF0C\u4F4F\u5BBF\u3001\u8A02\u91D1\u8207\u7DE8\u8F2F\u6309\u9215\u4E0D\u518D\u64E0\u6210\u76F4\u6392\u3002",
    "\u96FB\u8166\u7248\u540D\u55AE\u4E00\u5C4F\u770B\u5B8C\uFF1B\u624B\u6A5F\u7248\u53EF\u5DE6\u53F3\u6ED1\u52D5\u67E5\u770B\uFF0C\u4E0D\u6703\u58D3\u721B\u6B04\u4F4D\u3002"
  ] },
  { version: "0.4.7", date: "2026-12-26", notes: [
    "\u8907\u88FD\u6A5F\u5834\u63A5\u9001\u8868\u55AE\u6309\u9215\u540D\u7A31\u66F4\u65B0\uFF0C\u65C5\u904A\u5718\u5217\u8868\u8207\u63A5\u9001\u5340\u90FD\u4E00\u6A23\u3002"
  ] },
  { version: "0.4.6", date: "2026-12-26", notes: [
    "\u5F8C\u53F0\u65B0\u589E\u300C\u7248\u672C\u65E5\u8A8C\u300D\uFF0C\u9EDE\u958B\u5C31\u80FD\u770B\u6BCF\u4E00\u7248\u6539\u4E86\u4EC0\u9EBC\u3002",
    "\u914D\u8ECA\u8868\u5E38\u7528\u8CC7\u8A0A\u53EA\u7559\u8A02\u8ECA\u4EBA\u8207\u96FB\u8A71\uFF1B\u6A5F\u5834\u6539\u5728\u6BCF\u4E00\u5718\u88E1\u9762\u9078\u3002"
  ] },
  { version: "0.4.5", date: "2026-12-26", notes: [
    "\u4F4F\u5BBF\u52A0\u300C\u4E00\u9375\u914D\u5C0D\u300D\uFF1A\u540D\u55AE\u88E1\u9078\u540C\u5718\u5BA2\u4EBA\uFF0C\u78BA\u8A8D\u5F8C\u5169\u908A\u81EA\u52D5\u914D\u6210\u540C\u4E00\u9593\u3002",
    "\u624B\u52D5\u7DE8\u8F2F\u540C\u623F\u5BA2\u4EBA\u4E5F\u4FDD\u7559\uFF0C\u6307\u5B9A\u540C\u623F\u6B04\u4F4D\u4E0D\u6703\u518D\u6D88\u5931\u3002"
  ] },
  { version: "0.4.4", date: "2026-12-26", notes: [
    "\u914D\u8ECA\u8868\u5E38\u7528\u8CC7\u8A0A\u8A2D\u5B9A\u4E00\u6B21\u5C31\u597D\uFF1A\u8A02\u8ECA\u4EBA\u3001\u96FB\u8A71\u4E0D\u7528\u6BCF\u5718\u91CD\u586B\u3002",
    "\u6A5F\u5834\u5728\u65C5\u904A\u5718\u88E1\u7528\u9078\u7684\uFF08\u6843\u5712\uFF0F\u677E\u5C71\uFF0C\u4E5F\u53EF\u4EE5\u624B\u52D5\u8F38\u5165\u5176\u4ED6\u6A5F\u5834\uFF09\uFF0C\u50B3\u771F\u6B04\u4F4D\u62FF\u6389\u3002"
  ] },
  { version: "0.4.3", date: "2026-12-26", notes: [
    "\u914D\u8ECA\u8868\u6539\u6210\u50B3\u7D71\u9001\u6A5F\u8868\uFF0F\u63A5\u6A5F\u8868\u683C\u5F0F\uFF0C\u5370\u51FA\u4F86\u5C31\u8DDF\u4EE5\u524D\u7528\u7684\u4E00\u6A23\u3002",
    "\u56DE\u7A0B\u63A5\u6A5F\u4E0D\u7528\u6392\u6BCF\u4F4D\u5BA2\u4EBA\u6642\u9593\uFF0C\u6A5F\u5834\u96C6\u5408\u4E0A\u8ECA\u518D\u4F9D\u5E8F\u9001\u56DE\u5BB6\uFF1B\u63A5\u9001\u9806\u5E8F\u53EF\u4EE5\u81EA\u5DF1\u8ABF\u3002"
  ] },
  { version: "0.4.2", date: "2026-12-26", notes: [
    "\u5B8C\u6574\u884C\u7A0B\u4ECB\u7D39\u53EF\u4EE5\u76F4\u63A5\u4E0A\u50B3 PDF\uFF0C\u5BA2\u4EBA\u5728\u7DB2\u9801\u4E0A\u770B\uFF0C\u6C92\u6709\u4E0B\u8F09\u6309\u9215\u3002",
    "Google \u63A5\u9001\u8868\u55AE\u6BCF\u5718\u6709\u5C08\u5C6C\u9023\u7D50\uFF0C\u5BA2\u4EBA\u4E0D\u7528\u81EA\u5DF1\u6253\u5718\u540D\uFF0C\u4E0D\u6703\u4E32\u932F\u5718\u3002"
  ] },
  { version: "0.4.1", date: "2026-12-26", notes: [
    "\u5BA2\u4EBA\u586B Google \u63A5\u9001\u8868\u55AE\u6703\u81EA\u52D5\u9032\u5F8C\u53F0\uFF0C\u5C0D\u4E0D\u4E0A\u7684\u9032\u5F85\u78BA\u8A8D\u518D\u624B\u52D5\u6307\u5B9A\u3002",
    "\u63A5\u9001\u5340\u53EF\u4EE5\u624B\u52D5\u65B0\u589E\u5BA2\u4EBA\uFF0C\u4E0D\u6703\u586B\u8868\u55AE\u7684\u5BA2\u4EBA\u76F4\u63A5\u5728\u5F8C\u53F0\u52A0\u3002"
  ] },
  { version: "0.4.0", date: "2026-12-26", notes: [
    "\u914D\u8ECA\u8868\u53EF\u4EE5\u532F\u51FA Excel\uFF0C\u4F86\u56DE\u4E00\u8D77\u3001\u4F9D\u8ECA\u5206\u7D44\uFF0C\u9084\u9644\u5BA2\u4EBA\u901A\u77E5\u6587\u5B57\u53EF\u8907\u88FD\u50B3 LINE\u3002"
  ] },
  { version: "0.3.9", date: "2026-12-26", notes: [
    "\u767B\u8A18\u53EF\u4EE5\u586B\u540C\u884C\u8005\u5B8C\u6574\u8CC7\u6599\u8207\u4F4F\u5BBF\u9700\u6C42\uFF0C\u96D9\u4EBA\u623F\u53EF\u6307\u5B9A\u8DDF\u8AB0\u540C\u623F\u3002",
    "\u5F8C\u53F0\u53EF\u4EE5\u7DE8\u8F2F\u767B\u8A18\u3001\u88DC\u8B49\u4EF6\u865F\u78BC\uFF0C\u4E5F\u53EF\u4EE5\u624B\u52D5\u65B0\u589E\u767B\u8A18\u3002",
    "\u540D\u55AE\u532F\u51FA Excel \u53EF\u4EE5\u52FE\u9078\u65C5\u904A\u5718\uFF0C\u6BCF\u5718\u4E00\u5F35\u8868\u3002"
  ] },
  { version: "0.3.8", date: "2026-12-26", notes: [
    "\u914D\u8ECA\u901A\u77E5\u52A0\u300C\u6211\u5DF2\u6536\u5230\u300D\u78BA\u8A8D\uFF0C\u5F8C\u53F0\u770B\u5F97\u5230\u8AB0\u78BA\u8A8D\u4E86\u3001\u8AB0\u9084\u6C92\u3002",
    "\u5168\u9762\u9632\u5446\u6AA2\u67E5\uFF1A\u9632\u91CD\u8907\u767C\u9001\u3001\u9632\u8AA4\u6309\u3001\u65E5\u671F\u8207\u8B49\u4EF6\u5224\u65B7\u66F4\u6E96\u3002"
  ] },
  { version: "0.3.7", date: "2026-12-26", notes: [
    "\u4FEE\u597D\u5F8C\u53F0\u4E00\u9375\u7DDA\u4E0A\u66F4\u65B0\uFF0C\u4E4B\u5F8C\u65B0\u7248\u5728\u5F8C\u53F0\u6309\u66F4\u65B0\u5C31\u597D\uFF0C\u4E0D\u7528\u91CD\u88DD\u3002"
  ] },
  { version: "\u66F4\u65E9\u7248\u672C", date: "", notes: [
    "\u5B98\u65B9\u5E33\u865F\u767B\u8A18\u3001\u5718\u8CBB\u79C1\u8A0A\u3001\u63A5\u9001\u6392\u8ECA\u3001\u5F8C\u53F0\u901A\u77E5\u7B49\u57FA\u672C\u529F\u80FD\u3002"
  ] }
];

// src/admin-html.js
function changelogHtml() {
  const items = CHANGELOG.map((entry) => {
    const isCurrent = entry.version === APP_VERSION;
    const head = `<b>${/^\d/.test(entry.version) ? "v" : ""}${esc(entry.version)}</b>` + (entry.date ? ` <span class="muted">${esc(entry.date)}</span>` : "") + (isCurrent ? ' <span class="badge ok">\u76EE\u524D\u7248\u672C</span>' : "");
    const notes = entry.notes.map((n) => `<li>${esc(n)}</li>`).join("");
    return `<div style="margin:10px 0"><div>${head}</div><ul style="margin:4px 0 0;padding-left:22px">${notes}</ul></div>`;
  }).join("");
  return `<details class="card"><summary>\u7248\u672C\u65E5\u8A8C\u30FB\u76EE\u524D v${APP_VERSION}</summary>${items}</details>`;
}
function adminPage(session, opts = {}) {
  const updCfg = opts.updateConfigured || {};
  const updReady = !!(updCfg.apiToken && updCfg.accountId && updCfg.databaseId);
  const body = `
  <div class="card admin-head-card"><div class="row admin-head-row"><div><div class="big admin-head-title">\u7BA1\u7406\u5F8C\u53F0</div>
  <div class="muted admin-head-meta">${esc(session.display_name)}\uFF08${session.role === "owner" ? "\u4F7F\u7528\u8005 owner" : "\u7238\u7238"}\uFF09<span class="admin-head-desc">\u30FB\u624B\u6A5F\u5927\u5B57\u64CD\u4F5C\uFF0C\u96FB\u8166\u5BEC\u7248\u8868\u683C</span> <span class="badge">\u5F8C\u53F0\u7248\u672C v${APP_VERSION}</span></div></div>
  <form class="admin-logout" method="post" action="/admin/logout" style="flex:0 0 auto"><input type="hidden" name="_csrf" value="${esc(session.csrf_token)}"><button class="btn alt small">\u767B\u51FA</button></form></div>
  <div id="usage" class="warnbox" style="margin-top:12px">\u7528\u91CF\u8F09\u5165\u4E2D\u2026</div>
</div>
  ${session.role === "owner" ? '<button id="updateBanner" type="button" hidden style="display:none;width:100%;margin:12px 0 0;padding:16px;border:0;border-radius:14px;background:linear-gradient(90deg,#8f1d22,#c0392b);color:#fff3d6;font:inherit;font-size:20px;font-weight:900;cursor:pointer;box-shadow:0 4px 14px rgba(143,29,34,.35)"></button>' : ""}
  <nav class="nav" id="tabs">
    <button data-tab="tours">\u65C5\u904A\u5718</button><button data-tab="regs">\u767B\u8A18\u540D\u55AE</button><button data-tab="send">\u767C\u5718\u8CBB\uFF0F\u901A\u77E5</button>
    <button data-tab="sheetHeader">\u914D\u8ECA\u8868\u8868\u982D</button><button data-tab="pickup">\u6A5F\u5834\u63A5\u9001\u6392\u8ECA</button><button data-tab="fields">\u8868\u55AE\u6B04\u4F4D</button><button data-tab="export">\u532F\u51FA\u5099\u4EFD</button><button data-tab="system">\u7CFB\u7D71<span id="systemTabBadge"></span></button>
  </nav>
  <div id="msg"></div>
  <section id="panel">\u8F09\u5165\u4E2D\u2026</section>
  <section id="systemPanel" hidden>
        ${session.role === "owner" ? `<details class="card" id="systemUpdateCard"><summary>\u7CFB\u7D71\u66F4\u65B0\uFF08\u4E00\u9375\u7DDA\u4E0A\u66F4\u65B0\uFF09\u30FB\u76EE\u524D v${APP_VERSION}</summary>
  <div class="muted">\u76EE\u524D\u7248\u672C v${APP_VERSION}\u3002\u66F4\u65B0\u5305\u7D93\u904E\u7C3D\u7AE0\u9A57\u8B49\u624D\u6703\u5B89\u88DD\uFF1B\u66F4\u65B0\u4E2D\u5F8C\u53F0\u77ED\u66AB\u4E0D\u53EF\u7528\uFF0C\u5BA2\u4EBA\u540D\u55AE\u3001\u5BC6\u78BC\u8207\u8A2D\u5B9A\u90FD\u4E0D\u53D7\u5F71\u97FF\uFF0C\u5931\u6557\u6703\u4FDD\u7559\u820A\u7248\u3002</div>
  ${updReady ? "" : '<div class="warnbox" style="margin-top:10px">\u7DDA\u4E0A\u66F4\u65B0\u5C1A\u672A\u8A2D\u5B9A\u5B8C\u6210\uFF1A\u9700\u8981 CF_API_TOKEN\uFF08Cloudflare secret\uFF09\u8207 CF_ACCOUNT_ID\uFF0C\u8ACB\u4F9D README\u300C\u4E00\u9375\u7DDA\u4E0A\u66F4\u65B0\u300D\u4E00\u6B21\u6027\u8A2D\u5B9A\uFF0C\u8A2D\u5B9A\u524D\u6309\u6AA2\u67E5\u66F4\u65B0\u53EA\u6703\u986F\u793A\u7248\u672C\u3001\u4E0D\u6703\u771F\u7684\u66F4\u65B0\u3002</div>'}
  <div id="updateResult" class="muted" style="margin-top:10px">\u5C1A\u672A\u6AA2\u67E5\u66F4\u65B0\u3002</div>
  <button class="btn gold" id="updateCheck" type="button">\u6AA2\u67E5\u66F4\u65B0</button>
  <button class="btn green" id="updateApply" type="button" style="display:none">\u7ACB\u5373\u66F4\u65B0</button></details>` : ""}
      ${changelogHtml()}
      <details class="card"><summary>\u624B\u6A5F\u901A\u77E5\uFF08PWA \u63A8\u64AD\uFF0C\u4E0D\u6263 LINE \u984D\u5EA6\uFF09\u30FB<span id="pushSummary">\u6AA2\u67E5\u4E2D\u2026</span></summary>
  <div id="pushStatus" class="muted">\u6AA2\u67E5\u901A\u77E5\u72C0\u614B\u4E2D\u2026</div><div id="pushMsg"></div>
  <label style="font-weight:700"><input type="checkbox" class="pushEvent" value="registration" checked style="width:24px;height:24px"> \u65B0\u767B\u8A18</label>
  <label style="font-weight:700"><input type="checkbox" class="pushEvent" value="pickup" checked style="width:24px;height:24px"> \u63A5\u9001\u586B\u5BEB\uFF0F\u6539\u5730\u5740\uFF0F\u5BA2\u4EBA\u78BA\u8A8D\u914D\u8ECA</label>
  <label style="font-weight:700"><input type="checkbox" class="pushEvent" value="contact" checked style="width:24px;height:24px"> \u5BA2\u4EBA\u9EDE\u806F\u7D61\u9818\u968A</label>
  <button class="btn gold" id="pushEnable" type="button">\u958B\u555F\u9019\u53F0\u88DD\u7F6E\u901A\u77E5</button>
  <button class="btn alt" id="pushTest" type="button">\u50B3\u6E2C\u8A66\u901A\u77E5</button>
  <button class="btn alt" id="pushDisable" type="button">\u95DC\u9589\u9019\u53F0\u88DD\u7F6E\u901A\u77E5</button>
  <p class="muted">\u624B\u6A5F\u5148\u628A\u5F8C\u53F0\u52A0\u5165\u4E3B\u756B\u9762\uFF0C\u518D\u6309\u958B\u555F\u901A\u77E5\u3002\u901A\u77E5\u53EA\u986F\u793A\u59D3\u540D\u8207\u5718\u540D\uFF0C\u4E0D\u986F\u793A\u5BA2\u4EBA\u624B\u6A5F\u6216\u5730\u5740\u3002</p></details>
      <div id="googleImportsSlot"><div class="card"><h3>Google \u8868\u55AE\u5F85\u78BA\u8A8D</h3><p class="muted">\u8F09\u5165\u4E2D\u2026</p></div></div>
  </section>
  <div id="editModal" style="display:none;position:fixed;inset:0;z-index:90;background:rgba(30,10,10,.55);overflow-y:auto;padding:14px">
    <div style="max-width:760px;margin:0 auto">
      <button class="btn alt" id="editModalClose" type="button" style="margin-bottom:10px">\u2715 \u95DC\u9589\uFF08\u4E0D\u5132\u5B58\uFF09</button>
      <div id="editModalBody"></div>
    </div>
  </div>
  <div id="regDeleteModal" role="dialog" aria-modal="true" aria-labelledby="regDeleteTitle" style="display:none;position:fixed;inset:0;z-index:95;background:rgba(30,10,10,.55);overflow-y:auto;padding:14px">
    <div class="card" style="max-width:560px;margin:8vh auto 0">
      <h2 id="regDeleteTitle" style="margin-top:0;color:#a3242a">\u522A\u9664\u9019\u7B46\u767B\u8A18\uFF1F</h2>
      <div id="regDeleteBody" style="font-size:18px;line-height:1.7"></div>
      <div class="row modal-actions" style="margin-top:18px">
        <button class="btn alt" id="regDeleteCancel" type="button" style="min-height:56px;font-size:19px">\u53D6\u6D88\uFF0C\u4E0D\u522A\u9664</button>
        <button class="btn danger" id="regDeleteConfirm" type="button" style="min-height:56px;font-size:19px">\u78BA\u8A8D\u522A\u9664</button>
      </div>
    </div>
  </div>
  <div id="pickupDeleteModal" role="dialog" aria-modal="true" aria-labelledby="pickupDeleteTitle" style="display:none;position:fixed;inset:0;z-index:95;background:rgba(30,10,10,.55);overflow-y:auto;padding:14px">
    <div class="card" style="max-width:560px;margin:8vh auto 0">
      <h2 id="pickupDeleteTitle" style="margin-top:0;color:#a3242a">\u522A\u9664\u9019\u4F4D\u5BA2\u4EBA\u7684\u63A5\u9001\uFF1F</h2>
      <div id="pickupDeleteBody" style="font-size:18px;line-height:1.7"></div>
      <div class="row modal-actions" style="margin-top:18px">
        <button class="btn alt" id="pickupDeleteCancel" type="button" style="min-height:56px;font-size:19px">\u53D6\u6D88\uFF0C\u4E0D\u522A\u9664</button>
        <button class="btn danger" id="pickupDeleteConfirm" type="button" style="min-height:56px;font-size:19px">\u78BA\u8A8D\u522A\u9664\u63A5\u9001</button>
      </div>
    </div>
  </div>
  <div id="tourDeleteModal" role="dialog" aria-modal="true" aria-labelledby="tourDeleteTitle" style="display:none;position:fixed;inset:0;z-index:95;background:rgba(30,10,10,.55);overflow-y:auto;padding:14px">
    <div class="card" style="max-width:560px;margin:8vh auto 0">
      <h2 id="tourDeleteTitle" style="margin-top:0;color:#a3242a">\u522A\u9664\u9019\u500B\u65C5\u904A\u5718\uFF1F</h2>
      <div id="tourDeleteBody" style="font-size:18px;line-height:1.7"></div>
      <div class="row modal-actions" style="margin-top:18px">
        <button class="btn alt" id="tourDeleteCancel" type="button" style="min-height:56px;font-size:19px">\u53D6\u6D88\uFF0C\u4E0D\u522A\u9664</button>
        <button class="btn danger" id="tourDeleteConfirm" type="button" style="min-height:56px;font-size:19px">\u78BA\u8A8D\u522A\u9664\u65C5\u904A\u5718</button>
      </div>
    </div>
  </div>
  <div id="pickupEditModal" role="dialog" aria-modal="true" aria-labelledby="pickupEditTitle" style="display:none;position:fixed;inset:0;z-index:95;background:rgba(30,10,10,.55);overflow-y:auto;padding:14px">
    <div class="card" style="max-width:640px;margin:4vh auto 0">
      <h2 id="pickupEditTitle" style="margin-top:0">\u7DE8\u8F2F\u63A5\u9001</h2>
      <div id="pickupEditWho" class="muted" style="font-size:17px"></div>
      <label>\u662F\u5426\u9700\u8981\u63A5\u9001\uFF1F</label>
      <select id="peNeed"><option value="need">\u9700\u8981\u63A5\u9001</option><option value="none">\u81EA\u884C\u524D\u5F80</option></select>
      <label>\u63A5\u9001\u5730\u5740\uFF08\u4F86\u56DE\u5171\u7528\u540C\u4E00\u500B\u5730\u5740\uFF0C\u53EF\u5148\u7A7A\u767D\u5F85\u88DC\uFF09</label>
      <input id="peAddress" maxlength="300" placeholder="\u4F8B\uFF1A\u65B0\u7AF9\u5E02\u4E2D\u6B63\u8DEF 1 \u865F">
      <div class="row">
        <div><label>\u51FA\u767C\u642D\u8ECA\u4EBA\u6578</label><input id="peOutPeople" type="number" min="1" max="30" inputmode="numeric"></div>
        <div><label>\u51FA\u767C\u884C\u674E\u4EF6\u6578</label><input id="peOutLuggage" type="number" min="0" max="50" inputmode="numeric"></div>
      </div>
      <div class="row">
        <div><label>\u56DE\u7A0B\u642D\u8ECA\u4EBA\u6578</label><input id="peBackPeople" type="number" min="1" max="30" inputmode="numeric"></div>
        <div><label>\u56DE\u7A0B\u884C\u674E\u4EF6\u6578</label><input id="peBackLuggage" type="number" min="0" max="50" inputmode="numeric"></div>
      </div>
      <label>\u7279\u6B8A\u9700\u6C42\uFF08\u591A\u9805\u7528\u3001\u5206\u9694\uFF0C\u6C92\u6709\u53EF\u7559\u7A7A\uFF09</label>
      <input id="peSpecial" maxlength="300" placeholder="\u8F2A\u6905\u3001\u5152\u7AE5\u5EA7\u6905\u3001\u5927\u578B\u884C\u674E">
      <label>\u5099\u8A3B</label>
      <input id="peNote" maxlength="500" placeholder="\u5176\u4ED6\u8981\u63D0\u9192\u53F8\u6A5F\u7684\u4E8B\uFF0C\u6C92\u6709\u53EF\u7559\u7A7A">
      <p class="muted">\u6539\u5730\u5740\u6216\u6539\u6210\u81EA\u884C\u524D\u5F80\uFF0C\u4F86\u56DE\u5169\u6BB5\u6703\u56DE\u5F85\u6392\u8ECA\u3001\u901A\u77E5\u8207\u78BA\u8A8D\u6E05\u9664\uFF1B\u53EA\u6539\u4EBA\u6578\uFF0F\u884C\u674E\uFF0C\u6392\u597D\u7684\u8ECA\u4FDD\u7559\uFF0C\u4F46\u8981\u91CD\u65B0\u901A\u77E5\u5BA2\u4EBA\u3002\u5718\u54E1\u540D\u55AE\u7684\u6A5F\u5834\u63A5\u9001\u6B04\u6703\u540C\u6B65\u66F4\u65B0\u3002</p>
      <div class="row modal-actions" style="margin-top:14px">
        <button class="btn alt" id="pickupEditCancel" type="button" style="min-height:56px;font-size:19px">\u53D6\u6D88</button>
        <button class="btn green" id="pickupEditSave" type="button" style="min-height:56px;font-size:19px">\u5132\u5B58\u63A5\u9001</button>
      </div>
    </div>
  </div>
  <script>
  const CSRF=${JSON.stringify(session.csrf_token)}; const IS_OWNER=${session.role === "owner" ? "true" : "false"}; let D=null,pickupTourId='',tab=(location.hash||'').slice(1)||'tours'; if(!['tours','regs','send','sheetHeader','pickup','fields','export','system'].includes(tab))tab='tours';
  try{pickupTourId=localStorage.getItem('wang-pickup-tour-id')||'';}catch(_){}
  const $=id=>document.getElementById(id);
  const e=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  // \u96FB\u8A71\u4E00\u5F8B\u53EF\u9EDE\u64A5\u6253\uFF1A\u986F\u793A\u4FDD\u7559\u539F\u683C\u5F0F\uFF08\u65B9\u4FBF\u8907\u88FD\u6838\u5C0D\uFF09\uFF0Chref \u6B63\u898F\u5316
  // \u6210 tel:09xxxxxxxx \u6216 tel:+886\u2026\uFF08886/00886 \u958B\u982D\u88DC +\uFF09\u3002
  function telHref(v){let raw=String(v??'').trim().replace(/[\\s\\-().]/g,'');
    if(raw.startsWith('00886'))raw='+886'+raw.slice(5);
    else if(raw.startsWith('886')&&raw.length>=11)raw='+'+raw;
    else if(!raw.startsWith('+'))raw=raw.replace(/D/g,'');
    else raw='+'+raw.slice(1).replace(/D/g,'');
    return raw.replace(/D/g,'').length>=7?'tel:'+raw:'';}
  function phoneLink(v){const display=String(v??'').trim();if(!display)return '';
    const href=telHref(display);if(!href)return e(display);
    return '<a class="phone-link" href="'+e(href)+'" aria-label="\u64A5\u6253\u96FB\u8A71 '+e(display)+'">'+e(display)+'</a>';}
  async function api(method,url,body){const r=await fetch(url,{method,headers:{'content-type':'application/json','x-csrf-token':CSRF},body:body?JSON.stringify(body):undefined});
    const d=await r.json().catch(()=>({}));if(r.status===401){location.href='/admin/login';throw new Error('\u767B\u5165\u5DF2\u904E\u671F\uFF0C\u8ACB\u91CD\u65B0\u767B\u5165');}
    if(!r.ok){const err=new Error(d.message||('\u8ACB\u6C42\u5931\u6557 '+r.status));err.status=r.status;err.code=d.code||'';err.data=d;throw err;}return d;}
  function fmtTime(v){if(!v)return '';const d=new Date(v);if(isNaN(d))return String(v);
    const parts=new Intl.DateTimeFormat('zh-TW',{timeZone:'Asia/Taipei',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).formatToParts(d);
    const g=t=>(parts.find(x=>x.type===t)||{}).value||'';
    return g('year')+'/'+g('month')+'/'+g('day')+' '+g('hour')+':'+g('minute');}
  function fmtClock(v){if(!v)return '';const d=new Date(v);if(isNaN(d))return '';
    const parts=new Intl.DateTimeFormat('zh-TW',{timeZone:'Asia/Taipei',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).formatToParts(d);
    const g=t=>(parts.find(x=>x.type===t)||{}).value||'';
    return g('hour')+':'+g('minute');}
  function normalizePickupTime(v){const raw=String(v||'').trim().replace(/\uFF1A/g,':');
    if(/^\\d{3}$/.test(raw))return '0'+raw[0]+':'+raw.slice(1);
    if(/^\\d{4}$/.test(raw))return raw.slice(0,2)+':'+raw.slice(2);
    const m=raw.match(/^(\\d{1,2}):(\\d{2})$/);
    return m?m[1].padStart(2,'0')+':'+m[2]:raw;}
  function validPickupTime(v){return /^([01]\\d|2[0-3]):[0-5]\\d$/.test(normalizePickupTime(v));}
  // \u63A5\u9001\u6642\u9593\u8F38\u5165\uFF1A\u6253\u5B57\u7576\u4E0B\u4E0D\u5373\u6642\u88DC\u5192\u865F\uFF08\u907F\u514D\u5192\u865F\u5806\u758A\u6210 7::\u3001\u6E38\u6A19\u8DF3\u52D5\uFF09\uFF0C
  // \u53EA\u904E\u6FFE\u6389\u6578\u5B57\u8207\u5192\u865F\u4EE5\u5916\u7684\u5B57\u5143\u3001\u591A\u9918\u5192\u865F\u8207\u8D85\u904E 4 \u500B\u6578\u5B57\uFF1B
  // \u96E2\u958B\u6B04\u4F4D\uFF08blur\uFF09\u624D\u683C\u5F0F\u5316\u6210 HH:MM\u3002\u9000\u683C\u5C31\u662F\u4E00\u822C\u522A\u9664\uFF0C\u4E0D\u5361\u5192\u865F\u3002
  function sanitizePickupTimeValue(v){let out='',digits=0,colon=false;
    for(const ch of String(v||'').replace(/\uFF1A/g,':')){
      if(ch>='0'&&ch<='9'){if(digits<4){out+=ch;digits++;}}
      else if(ch===':'&&!colon){out+=ch;colon=true;}
    }
    return out;}
  function pickupTimeHintEl(el){return el&&el.id?document.getElementById('timeHint-'+el.id.slice(5)):null;}
  function setPickupTimeError(el,bad){const hint=pickupTimeHintEl(el);if(!el)return;
    el.setAttribute('aria-invalid',bad?'true':'false');
    el.style.borderColor=bad?'#c0392b':'';
    if(hint){hint.textContent=bad?'\u683C\u5F0F\u4E0D\u5C0D\uFF1A\u8ACB\u6253 0530 \u6216 05:30\uFF0824\u5C0F\u6642\u5236\uFF0C00:00\u201323:59\uFF09'
      :'\u76F4\u63A5\u6253\u6578\u5B57\u5C31\u597D\uFF0C\u4F8B\u5982 0530\uFF0C\u96E2\u958B\u6B04\u4F4D\u6703\u8B8A 05:30\uFF1B\u4E5F\u53EF\u4EE5\u6253 7:30\u3002';
      hint.style.color=bad?'#c0392b':'';hint.style.fontWeight=bad?'700':'';}}
  window.sanitizePickupTimeInput=el=>{const before=String(el.value||'');
    const after=sanitizePickupTimeValue(before);
    if(after!==before){const pos=el.selectionStart;
      const kept=pos==null?after.length:sanitizePickupTimeValue(before.slice(0,pos)).length;
      el.value=after;
      try{el.setSelectionRange(kept,kept);}catch(_){}}
    setPickupTimeError(el,false);};
  window.focusPickupTimeInput=el=>{if(validPickupTime(el.value)){
      requestAnimationFrame(()=>{try{el.select();}catch(_){}});}};
  window.blurPickupTimeInput=el=>{const raw=String(el.value||'').trim();
    if(!raw){el.value='';setPickupTimeError(el,false);return;}
    if(validPickupTime(raw)){el.value=normalizePickupTime(raw);setPickupTimeError(el,false);}
    else setPickupTimeError(el,true);};
  function busy(btn,label){if(!btn||btn.disabled)return null;const old=btn.textContent;btn.disabled=true;btn.textContent=label||'\u5132\u5B58\u4E2D\u2026';
    return ()=>{btn.disabled=false;btn.textContent=old;};}
  function newKey(){try{return crypto.randomUUID();}catch(_){return 'k-'+Date.now()+'-'+Math.random().toString(16).slice(2);}}
  window.sendOnePickup=async btn=>{
    const legZh=btn.dataset.leg==='out'?'\u9001\u6A5F':'\u63A5\u6A5F';
    const again=btn.dataset.notified==='1';
    if(!confirm('\u78BA\u5B9A\u767C\u9001'+legZh+'\u901A\u77E5\u7D66\u300C'+btn.dataset.name+'\u300D\u55CE\uFF1F\\n\\n\u6703\u6263 1 \u5247 LINE \u984D\u5EA6\u3002'
      +(again?'\\n\\n\u9019\u4F4D\u5BA2\u4EBA\u4E4B\u524D\u5DF2\u901A\u77E5\u904E\uFF0C\u518D\u767C\u6703\u518D\u6263 1 \u5247\uFF0C\u5BA2\u4EBA\u9700\u8981\u91CD\u65B0\u6309\u300C\u6211\u5DF2\u6536\u5230\u300D\u78BA\u8A8D\u3002':'')))return;
    const done=busy(btn,'\u767C\u9001\u4E2D\u2026');if(!done)return;
    try{
      const r=await api('POST','/api/admin/pickup/notify-one',
        {pickup_id:Number(btn.dataset.id),idempotency_key:newKey()});
      showMsg(r.duplicate?'\u9019\u5247\u901A\u77E5\u525B\u525B\u5DF2\u767C\u9001\uFF0C\u6C92\u6709\u91CD\u8907\u6263\u984D\u5EA6'
        :('\u5DF2\u767C\u9001'+legZh+'\u901A\u77E5\u7D66\u300C'+btn.dataset.name+'\u300D'));
      invalidatePickPreview();await load(true);
    }catch(err){showMsg(err.message,false);}finally{done();}
  };
  function deviceId(){try{let id=localStorage.getItem('wang-device-id');if(!id){id=newKey();localStorage.setItem('wang-device-id',id);}return id;}catch(_){return newKey();}}
  function initCounters(){document.querySelectorAll('[data-counter]').forEach(el=>{const t=document.getElementById(el.dataset.counter);
    if(t)el.textContent=(t.value||'').length+' / '+el.dataset.max+' \u5B57';});}
  document.addEventListener('input',ev=>{const id=ev.target&&ev.target.id;if(!id)return;
    document.querySelectorAll('[data-counter="'+id+'"]').forEach(el=>{el.textContent=(ev.target.value||'').length+' / '+el.dataset.max+' \u5B57';});});
  let msgTimer=null;function showMsg(t,ok=true){msg.innerHTML='<div style="position:fixed;left:50%;transform:translateX(-50%);bottom:22px;z-index:99;max-width:min(92vw,560px);box-shadow:0 8px 28px rgba(0,0,0,.28)" class="toast-msg '+(ok?'okbox':'err')+'">'+e(t)+'</div>';clearTimeout(msgTimer);msgTimer=setTimeout(()=>{msg.innerHTML='';},ok?4500:8000);}
  let modalHome=null,modalOnClose=null,editingVehicleId=null,regTourFilter='',sendPreviewKey='',sendPreviewWarnings=[],sendIdempotencyKey='',sendKeyFor='',pickPreviewKey='',modalSnapshot='';
  function modalState(card){return [...card.querySelectorAll('input,select,textarea')].map(el=>(el.type==='checkbox'||el.type==='radio')?(el.checked?'1':'0'):el.value).join('');}
  function openEditModal(card){const home=document.createElement('div');card.parentNode.insertBefore(home,card);modalHome={card,home};
    editModalBody.appendChild(card);editModal.style.display='block';editModal.scrollTop=0;document.body.style.overflow='hidden';
    modalSnapshot=modalState(card);initCounters();}
  function closeEditModal(runCallback=true,force=false){
    if(modalHome&&!force&&modalState(modalHome.card)!==modalSnapshot){
      if(!confirm('\u5C1A\u672A\u5132\u5B58\uFF0C\u78BA\u5B9A\u96E2\u958B\uFF1F\u672A\u5132\u5B58\u7684\u4FEE\u6539\u6703\u4E0D\u898B\u3002'))return false;
    }
    if(modalHome&&modalHome.home.parentNode)modalHome.home.parentNode.insertBefore(modalHome.card,modalHome.home);
    if(modalHome&&modalHome.home.parentNode)modalHome.home.remove();modalHome=null;modalSnapshot='';editModal.style.display='none';document.body.style.overflow='';
    const cb=modalOnClose;modalOnClose=null;if(runCallback&&cb)cb();return true;}
  async function load(keepScroll=false){const y=keepScroll?window.scrollY:null;
    try{D=await api('GET','/api/admin/bootstrap');}
    catch(err){
      document.querySelectorAll('#tabs button[data-tab]').forEach(b=>b.disabled=true);
      panel.hidden=false;document.getElementById('systemPanel').hidden=true;
      panel.innerHTML='<div class="err">\u5F8C\u53F0\u8CC7\u6599\u8F09\u5165\u5931\u6557\uFF1A'+e(err.message)+'</div><p><button class="btn gold" type="button" onclick="location.reload()">\u91CD\u65B0\u8F09\u5165\u5F8C\u53F0</button></p>';
      throw err;
    }
    document.querySelectorAll('#tabs button[data-tab]').forEach(b=>b.disabled=false);
    renderUsage();render();if(y!==null)requestAnimationFrame(()=>window.scrollTo(0,y));}
  function renderUsage(){const u=D.usage;
    usage.innerHTML='<details class="usage-details"><summary><b>\u7528\u91CF\u63D0\u9192</b>\uFF1ALINE \u5269\u7D04 '+u.lineRemainingEstimate+' \u5247\uFF08\u9EDE\u958B\u770B\u8A73\u60C5\uFF09</summary>'
    +'<div class="usage-full">LINE \u672C\u6708\u5DF2\u8A18\u9304\u9001\u51FA '+u.lineSentThisMonth+' \u5247\uFF0C\u514D\u8CBB\u984D\u5EA6\u4EE5 '+u.lineMonthlyFreeQuota+' \u5247\u4F30\u7B97\uFF0C\u5269\u7D04 '+u.lineRemainingEstimate+' \u5247\uFF08\u6B63\u5F0F\u984D\u5EA6\u4EE5 LINE \u5F8C\u53F0\u70BA\u6E96\uFF09\u3002</div></details>';}
  const TAB_KEYS=['tours','regs','send','sheetHeader','pickup','fields','export','system'];
  function syncAdminNavHeight(){const nav=document.getElementById('tabs');
    if(nav)document.documentElement.style.setProperty('--admin-nav-height',nav.offsetHeight+'px');}
  window.addEventListener('resize',syncAdminNavHeight);
  window.addEventListener('orientationchange',syncAdminNavHeight);
  function syncTabs(){document.querySelectorAll('#tabs button[data-tab]').forEach(b=>{b.classList.toggle('active',b.dataset.tab===tab);if(b.dataset.tab===tab&&window.innerWidth<=640)b.scrollIntoView({block:'nearest',inline:'center'});});
    const panelEl=document.getElementById('panel'),systemPanel=document.getElementById('systemPanel');
    if(panelEl)panelEl.hidden=tab==='system';
    if(systemPanel)systemPanel.hidden=tab!=='system';
    if(location.hash!=='#'+tab)history.replaceState(null,'','#'+tab);}
  function switchTab(next){if(!TAB_KEYS.includes(next)||next===tab){syncTabs();return;}
    if(modalHome&&!closeEditModal()){syncTabs();return;}
    tab=next;syncTabs();if(D)render();}
  document.querySelectorAll('#tabs button[data-tab]').forEach(b=>b.onclick=()=>switchTab(b.dataset.tab));
  window.addEventListener('hashchange',()=>{const h=(location.hash||'').slice(1);if(h&&h!==tab)switchTab(h);});
  document.addEventListener('visibilitychange',()=>{
    if(document.visibilityState!=='visible'||!D||modalHome)return;
    const ae=document.activeElement;
    if(ae&&['INPUT','TEXTAREA','SELECT'].includes(ae.tagName))return;
    if(tab==='regs')load(true).catch(()=>{});
  });
  editModalClose.onclick=()=>closeEditModal();
  editModal.addEventListener('click',ev=>{if(ev.target===editModal)closeEditModal();});
  const ZH_STATUS={draft:'\u8349\u7A3F',published:'\u5DF2\u767C\u5E03',closed:'\u5DF2\u95DC\u9589',archived:'\u5DF2\u5C01\u5B58',pending:'\u5F85\u6392\u8ECA',assigned:'\u5DF2\u6392\u8ECA',not_needed:'\u81EA\u884C\u524D\u5F80',completed:'\u5DF2\u5B8C\u6210',partial:'\u90E8\u5206\u5931\u6557',failed:'\u5931\u6557',sent:'\u5DF2\u9001\u51FA',sending:'\u767C\u9001\u4E2D',tour_notice:'\u5718\u8CBB\uFF0F\u65C5\u904A\u5718\u901A\u77E5',announcement:'\u65B0\u5718\u9810\u544A',pickup_notice:'\u63A5\u9001\u901A\u77E5'};
  const zh=v=>ZH_STATUS[v]||v;
  const AIRPORTS=['\u6843\u5712\u6A5F\u5834','\u677E\u5C71\u6A5F\u5834'];
  function airportOptions(blankLabel,current=''){
    const custom=!!current&&!AIRPORTS.includes(current);
    return '<option value="">'+e(blankLabel)+'</option>'
      +AIRPORTS.map(t=>'<option value="'+t+'"'+(t===current?' selected':'')+'>'+t+'</option>').join('')
      +'<option value="__other__"'+(custom?' selected':'')+'>\u5176\u4ED6\uFF08\u624B\u52D5\u8F38\u5165\uFF09</option>';
  }
  function syncAirportCustom(selId,inputId){
    const sel=document.getElementById(selId),input=document.getElementById(inputId);
    if(sel&&input)input.style.display=sel.value==='__other__'?'':'none';
  }
  window.syncAirportCustom=syncAirportCustom;
  function syncAirportCustomEl(sel){
    const input=sel.nextElementSibling;
    if(input)input.style.display=sel.value==='__other__'?'':'none';
  }
  window.syncAirportCustomEl=syncAirportCustomEl;
  function airportFieldValue(selId,inputId,label='\u6A5F\u5834'){
    const sel=document.getElementById(selId),input=document.getElementById(inputId);
    if(sel.value!=='__other__')return sel.value;
    const v=input.value.trim();
    if(!v)throw new Error('\u8ACB\u8F38\u5165'+label+'\u540D\u7A31\uFF08\u4F8B\uFF1A\u53F0\u4E2D\u6A5F\u5834\uFF09\uFF0C\u6216\u6539\u9078\u6843\u5712\u6A5F\u5834\uFF0F\u677E\u5C71\u6A5F\u5834');
    return v;
  }
  function airportCustomInput(id,current=''){
    const custom=!!current&&!AIRPORTS.includes(current);
    return '<input id="'+id+'" maxlength="80" placeholder="\u8F38\u5165\u6A5F\u5834\u540D\u7A31\uFF0C\u4F8B\uFF1A\u53F0\u4E2D\u6A5F\u5834" value="'+e(custom?current:'')+'" style="margin-top:8px'+(custom?'':';display:none')+'">';
  }
  const AIRLINES=['\u4E2D\u83EF\u822A\u7A7A','\u9577\u69AE\u822A\u7A7A','\u661F\u5B87\u822A\u7A7A','\u4E2D\u570B\u570B\u969B\u822A\u7A7A','\u4E2D\u570B\u6771\u65B9\u822A\u7A7A','\u4E2D\u570B\u5357\u65B9\u822A\u7A7A','\u5EC8\u9580\u822A\u7A7A','\u6DF1\u5733\u822A\u7A7A','\u6D77\u5357\u822A\u7A7A','\u56DB\u5DDD\u822A\u7A7A','\u5C71\u6771\u822A\u7A7A','\u5409\u7965\u822A\u7A7A','\u6625\u79CB\u822A\u7A7A','\u4E0A\u6D77\u822A\u7A7A','\u6FB3\u9580\u822A\u7A7A','\u9999\u6E2F\u822A\u7A7A','\u570B\u6CF0\u822A\u7A7A'];
  function airlineOptions(current=''){
    const custom=!!current&&!AIRLINES.includes(current);
    return '<option value="">\u672A\u9078</option>'
      +AIRLINES.map(t=>'<option value="'+t+'"'+(t===current?' selected':'')+'>'+t+'</option>').join('')
      +'<option value="__other__"'+(custom?' selected':'')+'>\u5176\u4ED6\uFF08\u624B\u52D5\u8F38\u5165\uFF09</option>';
  }
  function airlineCustomInput(id,current=''){
    const custom=!!current&&!AIRLINES.includes(current);
    return '<input id="'+id+'" maxlength="80" placeholder="\u8F38\u5165\u822A\u7A7A\u516C\u53F8\u540D\u7A31" value="'+e(custom?current:'')+'" style="margin-top:8px'+(custom?'':';display:none')+'">';
  }
  function airlineFieldValue(selId,inputId,label){
    const sel=document.getElementById(selId),input=document.getElementById(inputId);
    if(sel.value!=='__other__')return sel.value;
    const v=input.value.trim();
    if(!v)throw new Error('\u8ACB\u8F38\u5165'+label+'\u540D\u7A31\uFF0C\u6216\u6539\u9078\u6E05\u55AE\u4E2D\u7684\u822A\u7A7A\u516C\u53F8');
    return v;
  }

  const TERMINALS=[['T1','\u7B2C\u4E00\u822A\u5EC8 T1'],['T2','\u7B2C\u4E8C\u822A\u5EC8 T2'],['T3','\u7B2C\u4E09\u822A\u5EC8 T3']];
  function normalizeTerminal(v){
    const s=String(v||'').trim().toUpperCase().replace(/\\s+/g,'');
    const map={'\u7B2C\u4E00\u822A\u5EC8':'T1','\u7B2C\u4E8C\u822A\u5EC8':'T2','\u7B2C\u4E09\u822A\u5EC8':'T3','\u822A\u5EC8\u4E00':'T1','\u822A\u5EC8\u4E8C':'T2','\u822A\u5EC8\u4E09':'T3','\u822A\u5EC81':'T1','\u822A\u5EC82':'T2','\u822A\u5EC83':'T3'};
    return map[s]||String(v||'').trim();
  }
  function terminalOptions(current=''){
    const cur=normalizeTerminal(current);
    const custom=!!cur&&!TERMINALS.some(([v])=>v===cur);
    return '<option value="">\u672A\u9078</option>'
      +TERMINALS.map(([v,label])=>'<option value="'+v+'"'+(v===cur?' selected':'')+'>'+label+'</option>').join('')
      +'<option value="__other__"'+(custom?' selected':'')+'>\u5176\u4ED6\uFF08\u624B\u52D5\u8F38\u5165\uFF09</option>';
  }
  function terminalCustomInput(id,current=''){
    const cur=normalizeTerminal(current);
    const custom=!!cur&&!TERMINALS.some(([v])=>v===cur);
    return '<input id="'+id+'" maxlength="40" placeholder="\u8F38\u5165\u822A\u5EC8\uFF0C\u4F8B\uFF1AT2" value="'+e(custom?cur:'')+'" style="margin-top:8px'+(custom?'':';display:none')+'">';
  }
  function terminalFieldValue(selId,inputId,label){
    const sel=document.getElementById(selId),input=document.getElementById(inputId);
    if(sel.value!=='__other__')return sel.value;
    const v=input.value.trim();
    if(!v)throw new Error('\u8ACB\u8F38\u5165'+label+'\uFF0C\u6216\u6539\u9078\u7B2C\u4E00\uFF0F\u7B2C\u4E8C\uFF0F\u7B2C\u4E09\u822A\u5EC8');
    return v;
  }
  function parseRouteEndpoint(text){
    const raw=String(text||'').trim();
    if(!raw)return null;
    let m=raw.match(/^(.*?)[\\s\u30FB,\uFF0C]*(T[1-9]|\u7B2C[\u4E00\u4E8C\u4E09]\u822A\u5EC8|\u822A\u5EC8[\u4E00\u4E8C\u4E09123])$/i);
    if(m&&m[1].trim())return {airport:m[1].trim(),terminal:normalizeTerminal(m[2])};
    m=raw.match(/^(T[1-9]|\u7B2C[\u4E00\u4E8C\u4E09]\u822A\u5EC8|\u822A\u5EC8[\u4E00\u4E8C\u4E09123])[\\s\u30FB,\uFF0C]*(.+)$/i);
    if(m&&m[2].trim())return {airport:m[2].trim(),terminal:normalizeTerminal(m[1])};
    if(/^(T[1-9]|\u7B2C[\u4E00\u4E8C\u4E09]\u822A\u5EC8|\u822A\u5EC8[\u4E00\u4E8C\u4E09123])$/i.test(raw))return null;
    return {airport:raw,terminal:''};
  }
  // \u65E2\u6709 route \u5B57\u4E32\u89E3\u6790\uFF1A\u53F0\u7063\u6A5F\u5834\u5074\u653E airport/terminal\uFF0C\u570B\u5916\u5074\u653E otherAirport/otherTerminal\u3002
  // \u51FA\u767C\u9806\u5E8F\u662F\u53F0\u7063\u2192\u570B\u5916\u3001\u56DE\u7A0B\u9806\u5E8F\u662F\u570B\u5916\u2192\u53F0\u7063\uFF1B\u89E3\u6790\u4E0D\u4E86\u56DE original \u539F\u6587\u4FDD\u7559\u3002
  function parseRouteValue(value,leg){
    const raw=String(value||'').trim();
    const blank={airport:'',terminal:'',otherAirport:'',otherTerminal:'',original:''};
    if(!raw)return blank;
    const parts=raw.split(/\\s*(?:[-\uFF0D\u2014\u2013~\u2192>]|\\/)\\s*/).filter(Boolean);
    if(parts.length>2)return {...blank,original:raw};
    const ends=parts.map(parseRouteEndpoint);
    if(ends.some(x=>!x))return {...blank,original:raw};
    if(ends.length===2){
      const tw=leg==='back'?ends[1]:ends[0], other=leg==='back'?ends[0]:ends[1];
      return {airport:tw.airport,terminal:tw.terminal,otherAirport:other.airport,otherTerminal:other.terminal,original:''};
    }
    const one=ends[0];
    const isTaiwan=AIRPORTS.includes(one.airport)||/\u6843\u5712|\u677E\u5C71|\u53F0\u7063|\u53F0\u5317/.test(one.airport);
    return isTaiwan
      ? {airport:one.airport,terminal:one.terminal,otherAirport:'',otherTerminal:'',original:''}
      : {airport:'',terminal:'',otherAirport:one.airport,otherTerminal:one.terminal,original:''};
  }
  function routeEndpointText(airport,terminal){
    const a=String(airport||'').trim(),t=String(terminal||'').trim();
    return a&&t?a+t:(a||t);
  }
  function composeRouteValue(leg,airport,terminal,otherAirport,otherTerminal){
    const tw=routeEndpointText(airport,terminal),other=routeEndpointText(otherAirport,otherTerminal);
    const ordered=leg==='back'?[other,tw]:[tw,other];
    return ordered.filter(Boolean).join(' - ');
  }
  function routeBuilderHtml(prefix,leg){
    const out=leg!=='back';
    const taiwanFields='<div><label>'+(out?'\u51FA\u767C\u6A5F\u5834':'\u62B5\u9054\u6A5F\u5834')+'</label><select id="'+prefix+'Airport" onchange="syncAirportCustomEl(this)">'+airportOptions('\u672A\u9078')+'</select>'+airportCustomInput(prefix+'AirportCustom')+'</div>'
      +'<div><label>'+(out?'\u51FA\u767C\u822A\u5EC8':'\u62B5\u9054\u822A\u5EC8')+'</label><select id="'+prefix+'Terminal" onchange="syncAirportCustomEl(this)">'+terminalOptions()+'</select>'+terminalCustomInput(prefix+'TerminalCustom')+'</div>';
    const otherFields='<div><label>'+(out?'\u76EE\u7684\u5730\u6A5F\u5834':'\u51FA\u767C\u6A5F\u5834\uFF08\u570B\u5916\uFF09')+'</label><input id="'+prefix+'OtherAirport" maxlength="80" placeholder="\u4F8B\uFF1A\u4E0A\u6D77\u6D66\u6771"></div>'
      +'<div><label>'+(out?'\u76EE\u7684\u5730\u822A\u5EC8\uFF08\u9078\u586B\uFF09':'\u51FA\u767C\u822A\u5EC8\uFF08\u9078\u586B\uFF09')+'</label><input id="'+prefix+'OtherTerminal" maxlength="40" placeholder="\u4F8B\uFF1AT2"></div>';
    return '<h4 style="margin:18px 0 0">'+(out?'\u51FA\u767C\u822A\u7DDA\uFF0F\u822A\u5EC8':'\u56DE\u7A0B\u822A\u7DDA\uFF0F\u822A\u5EC8')+'</h4>'
      +(out?'<div class="row">'+taiwanFields+'</div><div class="row">'+otherFields+'</div>'
           :'<div class="row">'+otherFields+'</div><div class="row">'+taiwanFields+'</div>')
      +'<div id="'+prefix+'OriginalWrap" style="display:none"><label>\u65E2\u6709\u822A\u7DDA\u539F\u6587\uFF08\u89E3\u6790\u4E0D\u4E86\uFF0C\u5148\u4FDD\u7559\uFF09</label>'
      +'<input id="'+prefix+'Original" maxlength="160"><p class="muted">\u4E0D\u6539\u4E0A\u65B9\u9078\u55AE\u5C31\u4FDD\u7559\u9019\u884C\u539F\u6587\uFF1B\u586B\u4E86\u4E0A\u65B9\u6A5F\u5834\uFF0F\u822A\u5EC8\uFF0C\u5132\u5B58\u6703\u6539\u7528\u65B0\u7D44\u5408\u3002</p></div>';
  }
  function setRouteBuilder(prefix,leg,value){
    const parsed=parseRouteValue(value,leg);
    const airport=document.getElementById(prefix+'Airport'),airportCustom=document.getElementById(prefix+'AirportCustom');
    airport.innerHTML=airportOptions('\u672A\u9078',parsed.airport);
    airportCustom.value=AIRPORTS.includes(parsed.airport)?'':parsed.airport;
    syncAirportCustom(prefix+'Airport',prefix+'AirportCustom');
    const terminal=document.getElementById(prefix+'Terminal'),terminalCustom=document.getElementById(prefix+'TerminalCustom');
    terminal.innerHTML=terminalOptions(parsed.terminal);
    terminalCustom.value=TERMINALS.some(([v])=>v===normalizeTerminal(parsed.terminal))?'':parsed.terminal;
    syncAirportCustom(prefix+'Terminal',prefix+'TerminalCustom');
    document.getElementById(prefix+'OtherAirport').value=parsed.otherAirport;
    document.getElementById(prefix+'OtherTerminal').value=parsed.otherTerminal;
    document.getElementById(prefix+'Original').value=parsed.original;
    document.getElementById(prefix+'OriginalWrap').style.display=parsed.original?'':'none';
  }
  function routeFieldValue(prefix,leg,label){
    const airport=airportFieldValue(prefix+'Airport',prefix+'AirportCustom',label+'\u6A5F\u5834');
    const terminal=terminalFieldValue(prefix+'Terminal',prefix+'TerminalCustom',label+'\u822A\u5EC8');
    const otherAirport=document.getElementById(prefix+'OtherAirport').value.trim();
    const otherTerminal=document.getElementById(prefix+'OtherTerminal').value.trim();
    if(!airport&&!terminal&&!otherAirport&&!otherTerminal)
      return document.getElementById(prefix+'Original').value.trim();
    return composeRouteValue(leg,airport,terminal,otherAirport,otherTerminal);
  }
  function tourOptions(selected='',openOnly=false){return D.tours.filter(t=>!openOnly||t.registration_open).map(t=>'<option value="'+t.id+'" '+(String(selected)===String(t.id)?'selected':'')+'>'+e(t.title)+'\uFF08'+e(zh(t.status))+'\uFF09</option>').join('');}
  function syncSystemTabBadge(){const el=document.getElementById('systemTabBadge');if(!el)return;
    const n=D?((D.googleImports||[]).filter(g=>g.status==='pending').length):0;
    el.textContent=n?'\uFF08Google \u5F85\u78BA\u8A8D '+n+' \u7B46\uFF09':'';
    el.style.cssText=n?'color:#a3242a;font-weight:800':'';
    syncAdminNavHeight();}
  function render(){syncTabs();syncSystemTabBadge();
    if(!D){panel.innerHTML='<div class="card muted">\u8CC7\u6599\u8F09\u5165\u4E2D\u2026</div>';return;}
    if(tab==='system'){renderGoogleImports();initCounters();return;}
    ({tours:renderTours,regs:renderRegs,send:renderSend,sheetHeader:renderSheetHeader,pickup:renderPickup,fields:renderFields,export:renderExport}[tab]||renderTours)();
    initCounters();}

  function renderTours(){
    const sd=D.pickupSheetDefaults||{};
    const ph=(v,fallback)=>v?'\u5E38\u7528\uFF1A'+v+'\uFF08\u7559\u7A7A\u81EA\u52D5\u7528\u5E38\u7528\uFF09':fallback;
    panel.innerHTML='<div class="card" id="tourFormCard"><h2>\u65B0\u589E\uFF0F\u7DE8\u8F2F\u65C5\u904A\u5718</h2><input type="hidden" id="tourId">'
    +'<label>\u5718\u540D</label><input id="tourTitle" maxlength="120" placeholder="\u4F8B\uFF1A\u5357\u7586 12 \u65E5">'
    +'<div class="row"><div><label>\u76EE\u7684\u5730</label><input id="tourDest" maxlength="120"></div><div><label>\u72C0\u614B</label><select id="tourStatusSelect"><option value="draft">\u8349\u7A3F</option><option value="published">\u767C\u5E03</option><option value="closed">\u95DC\u9589</option><option value="archived">\u5C01\u5B58</option></select></div></div>'
    +'<div class="row"><div><label>\u51FA\u767C\u65E5\u671F</label><input id="tourDep" type="date"></div><div><label>\u56DE\u7A0B\u65E5\u671F</label><input id="tourRet" type="date"></div></div><p class="muted">\u767C\u5E03\u6216\u958B\u653E\u767B\u8A18\u5FC5\u9808\u586B\u51FA\u767C\u8207\u56DE\u7A0B\u65E5\u671F\uFF1B\u6C92\u586B\u65E5\u671F\u53EA\u80FD\u5B58\u8349\u7A3F\uFF0C\u5BA2\u4EBA\u770B\u4E0D\u5230\u3001\u4E5F\u4E0D\u80FD\u767B\u8A18\u3002</p>'
    +'<label>\u7C21\u4ECB\uFF08\u4E0D\u653E\u5718\u8CBB\uFF09</label><textarea id="tourSummary" maxlength="2000"></textarea><div class="muted" data-counter="tourSummary" data-max="2000"></div>'
    +'<label>\u884C\u7A0B\u8AAA\u660E</label><textarea id="tourItin" maxlength="8000"></textarea><div class="muted" data-counter="tourItin" data-max="8000"></div>'
    +'<label>\u5B8C\u6574\u884C\u7A0B\u4ECB\u7D39\u9023\u7D50\uFF08\u9078\u586B\uFF09</label><input id="tourItinUrl" type="url" inputmode="url" maxlength="2000" placeholder="\u8CBC Google Drive PDF\u3001\u884C\u7A0B\u7DB2\u9801\u7B49 https:// \u9023\u7D50"><p class="muted">\u5BA2\u4EBA\u6700\u65B0\u884C\u7A0B\u9801\u6703\u51FA\u73FE\u300C\u67E5\u770B\u5B8C\u6574\u884C\u7A0B\u4ECB\u7D39\u300D\u6309\u9215\u3002\u9023\u7D50\u88E1\u82E5\u6709\u5718\u8CBB\uFF0C\u5BA2\u4EBA\u9EDE\u958B\u5C31\u770B\u5F97\u5230\uFF0C\u8ACB\u7528\u4E0D\u542B\u50F9\u683C\u7684\u7248\u672C\u3002</p>'
    +'<label>\u6216\u76F4\u63A5\u4E0A\u50B3\u884C\u7A0B PDF\uFF08\u9078\u586B\uFF0C\u4E0A\u9650 15MB\uFF09</label><div id="tourPdfBox" class="warnbox">\u65B0\u589E\u65C5\u904A\u5718\u8ACB\u5148\u5132\u5B58\uFF0C\u518D\u7DE8\u8F2F\u6B64\u5718\u4E0A\u50B3 PDF\u3002</div>'
    +'<p class="muted">\u4E0A\u50B3 PDF \u5F8C\u5BA2\u4EBA\u53EA\u80FD\u5728\u7DB2\u9801\u9010\u9801\u700F\u89BD\uFF08\u6709\u6D6E\u6C34\u5370\u3001\u7121\u4E0B\u8F09\u6309\u9215\uFF09\uFF0C\u512A\u5148\u65BC\u4E0A\u65B9\u9023\u7D50\u3002PDF \u6240\u6709\u5B98\u65B9\u5E33\u865F\u597D\u53CB\u90FD\u770B\u5F97\u5230\uFF0C\u4E0D\u8981\u653E\u5718\u8CBB\uFF1B\u64CB\u4E00\u822C\u4E0B\u8F09\u8F49\u50B3\uFF0C\u622A\u5716\u7121\u6CD5\u5B8C\u5168\u9632\u6B62\u3002</p>'
    +'<label>\u6CE8\u610F\u4E8B\u9805</label><textarea id="tourNotes" maxlength="4000"></textarea><div class="muted" data-counter="tourNotes" data-max="4000"></div>'
    +'<label><input id="tourOpen" type="checkbox" style="width:24px;height:24px"> \u958B\u653E\u767B\u8A18</label>'
    +'<div class="modal-actions"><button class="btn alt" id="clearTour" type="button">\u6E05\u7A7A\u91CD\u586B</button><button class="btn" id="saveTour" type="button">\u5132\u5B58\u65C5\u904A\u5718</button></div></div>'
    +'<div class="tablewrap"><table class="tour-table"><thead><tr><th>\u65C5\u904A\u5718</th><th>\u65E5\u671F</th><th>\u72C0\u614B</th><th>\u767B\u8A18</th><th>\u64CD\u4F5C</th></tr></thead><tbody>'
    +D.tours.map(t=>'<tr><td><b>'+e(t.title)+'</b><div class="muted">'+e(t.destination)+'</div></td><td>'+e(t.departure_date||'')+'<br>'+e(t.return_date||'')+'</td>'
      +'<td><span class="badge '+(t.status==='published'?'ok':'')+'">'+e(zh(t.status))+'</span><div class="muted">'+(t.registration_open?'\u958B\u653E\u767B\u8A18':'\u672A\u958B\u653E')+'</div>'+((!t.departure_date||!t.return_date)?'<div class="badge red badge-wrap">\u65E5\u671F\u672A\u586B\uFF1A\u5BA2\u4EBA\u770B\u4E0D\u5230\u3001\u4E0D\u80FD\u767B\u8A18</div>':'')+'</td>'
      +'<td>'+t.registration_count+' \u7D44</td><td><button class="btn small alt" onclick="editTour('+t.id+')">\u7DE8\u8F2F</button> '
      +'<button class="btn small gold" onclick="copyTour('+t.id+',this)">\u8907\u88FD</button> '
      +(t.google_pickup_form_link?'<button class="btn small" onclick="copyText(\\''+e(t.google_pickup_form_link)+'\\',this)">\u8907\u88FD\u6A5F\u5834\u63A5\u9001\u8868\u55AE</button> ':'')
      +(t.status==='archived'?'<button class="btn small green" onclick="setTourStatus('+t.id+',\\'draft\\',this)">\u9084\u539F</button>':'<button class="btn small" onclick="setTourStatus('+t.id+',\\'archived\\',this)">\u5C01\u5B58</button>')
      +'<button class="btn small danger" type="button" onclick="openDeleteTour('+t.id+')">\u522A\u9664</button>'
      +'</td></tr>').join('')+'</tbody></table></div><p class="muted">\u5C01\u5B58\u4E0D\u662F\u522A\u9664\uFF0C\u540D\u55AE\u3001\u8A02\u91D1\u8207\u63A5\u9001\u8CC7\u6599\u4FDD\u7559\uFF0C\u53EF\u9084\u539F\uFF1B\u522A\u9664\u6703\u9023\u540C\u767B\u8A18\u3001\u63A5\u9001\u3001\u8ECA\u8F1B\u8207\u884C\u7A0B PDF \u4E00\u4F75\u79FB\u9664\uFF0C\u7121\u6CD5\u5FA9\u539F\u3002\u6539\u5718\u540D\u4E0D\u5F71\u97FF\u5DF2\u767B\u8A18\u5BA2\u4EBA\u3002</p>';
    saveTour.onclick=async()=>{const done=busy(saveTour);if(!done)return;
      try{const body={title:tourTitle.value,destination:tourDest.value,status:tourStatusSelect.value,departure_date:tourDep.value,return_date:tourRet.value,
      summary:tourSummary.value,itinerary:tourItin.value,itinerary_url:tourItinUrl.value.trim(),notes:tourNotes.value,registration_open:tourOpen.checked,
};
      if(tourId.value)await api('PUT','/api/admin/tours/'+tourId.value,body);else await api('POST','/api/admin/tours',body);
      closeEditModal(true,true);showMsg('\u65C5\u904A\u5718\u5DF2\u5132\u5B58');await load(true);}catch(err){showMsg(err.message,false);}finally{done();}};
    clearTour.onclick=()=>{if(modalHome){if(!closeEditModal())return;}renderTours();initCounters();};
  }
  window.editTour=id=>{const t=D.tours.find(x=>x.id===id);tourId.value=t.id;tourTitle.value=t.title;tourDest.value=t.destination;tourStatusSelect.value=t.status;
    tourDep.value=t.departure_date||'';tourRet.value=t.return_date||'';tourSummary.value=t.summary;tourItin.value=t.itinerary;tourItinUrl.value=t.itinerary_url||'';tourNotes.value=t.notes;
    tourOpen.checked=!!t.registration_open;renderTourPdf(t);openEditModal(tourFormCard);};
  window.copyTour=async(id,btn)=>{const done=busy(btn,'\u8907\u88FD\u4E2D\u2026');if(!done)return;
    try{await api('POST','/api/admin/tours/'+id+'/copy',{});showMsg('\u5DF2\u8907\u88FD\u70BA\u8349\u7A3F\uFF0C\u8ACB\u6539\u65E5\u671F\u5F8C\u518D\u767C\u5E03');await load(true);}catch(err){showMsg(err.message,false);}finally{done();}};
  window.setTourStatus=async(id,status,btn)=>{const t=D.tours.find(x=>x.id===id);
    if(status==='archived'&&!confirm('\u5C01\u5B58\u300C'+(t?t.title:'')+'\u300D\u5F8C\u5BA2\u4EBA\u770B\u4E0D\u5230\u6B64\u5718\uFF0C\u4F46\u8CC7\u6599\u4FDD\u7559\u53EF\u9084\u539F\u3002\u78BA\u5B9A\u5C01\u5B58\uFF1F'))return;
    const done=busy(btn,'\u8655\u7406\u4E2D\u2026');if(!done)return;
    try{await api('POST','/api/admin/tours/'+id+'/status',{status});showMsg('\u65C5\u904A\u5718\u72C0\u614B\u5DF2\u66F4\u65B0');await load(true);}catch(err){showMsg(err.message,false);}finally{done();}};
  // Delete a whole tour only through this in-page modal. Archive stays
  // available for the reversible path; delete is permanent.
  let deleteTourId=null,deletingTour=false;
  function closeDeleteTour(){
    if(deletingTour)return;
    deleteTourId=null;
    document.getElementById('tourDeleteModal').style.display='none';
    document.body.style.overflow='';
  }
  window.openDeleteTour=id=>{
    const t=D.tours.find(x=>x.id===id);if(!t||deletingTour)return;
    const regs=D.registrations.filter(r=>r.tour_id===id);
    const paid=regs.filter(r=>r.deposit_status==='paid').length;
    const pickups=D.pickups.filter(p=>p.tour_id===id).length;
    deleteTourId=id;
    document.getElementById('tourDeleteBody').innerHTML=
      '<p style="margin:0 0 10px">\u65C5\u904A\u5718\uFF1A<b>'+e(t.title)+'</b><br>'
      +'\u767B\u8A18\uFF1A<b>'+t.registration_count+' \u7D44</b>'
      +(regs.length?'\uFF08'+regs.reduce((sum,r)=>sum+(Number(r.people)||0),0)+' \u4EBA\uFF09':'')+'</p>'
      +(regs.length?'<div class="err" style="margin:10px 0">\u26A0 \u9019\u500B\u5718\u5DF2\u6709 '+regs.length+' \u7D44\u767B\u8A18\u5BA2\u4EBA\uFF0C\u522A\u9664\u5F8C\u767B\u8A18\u540D\u55AE\u6703\u4E00\u8D77\u6D88\u5931\u3002</div>':'')
      +(paid?'<div class="err" style="margin:10px 0">\u26A0 \u5176\u4E2D '+paid+' \u7D44\u5DF2\u7E73\u8A02\u91D1\uFF0C\u522A\u9664\u5F8C\u8A02\u91D1\u7D00\u9304\u4E5F\u6703\u4E00\u8D77\u6D88\u5931\u3002\u8ACB\u5148\u78BA\u8A8D\u8A02\u91D1\u5DF2\u9000\u6B3E\u6216\u5DF2\u53E6\u5916\u8A18\u5E33\uFF0C\u518D\u522A\u9664\u3002</div>':'')
      +'<p style="margin:0">\u522A\u9664\u5F8C\uFF0C\u9019\u500B\u65C5\u904A\u5718\u3001\u767B\u8A18\u540D\u55AE\u3001\u63A5\u9001\u6392\u8ECA'+(pickups?'\uFF08'+pickups+' \u7B46\u63A5\u9001\uFF09':'')
      +'\u3001\u8ECA\u8F1B\u8207\u884C\u7A0B PDF'+(t.itinerary_pdf?'\uFF08'+e(t.itinerary_pdf.filename)+'\uFF09':'')
      +'\u6703\u4E00\u4F75\u522A\u9664\uFF0C<b>\u7121\u6CD5\u5FA9\u539F</b>\u3002\u53EA\u60F3\u5148\u85CF\u8D77\u4F86\u8ACB\u7528\u5C01\u5B58\uFF0C\u8CC7\u6599\u4FDD\u7559\u53EF\u9084\u539F\u3002</p>';
    document.getElementById('tourDeleteModal').style.display='block';
    document.body.style.overflow='hidden';
    document.getElementById('tourDeleteCancel').focus();
  };
  document.getElementById('tourDeleteCancel').onclick=closeDeleteTour;
  document.getElementById('tourDeleteModal').addEventListener('click',ev=>{
    if(ev.target.id==='tourDeleteModal')closeDeleteTour();});
  document.addEventListener('keydown',ev=>{
    if(ev.key==='Escape'&&document.getElementById('tourDeleteModal').style.display==='block')
      closeDeleteTour();});
  document.getElementById('tourDeleteConfirm').onclick=async ev=>{
    if(!deleteTourId||deletingTour)return;
    const id=deleteTourId;
    const t=D.tours.find(x=>x.id===id);
    const done=busy(ev.target,'\u522A\u9664\u4E2D\u2026');if(!done)return;
    deletingTour=true;
    document.getElementById('tourDeleteCancel').disabled=true;
    try{
      await api('DELETE','/api/admin/tours/'+id);
      deletingTour=false;
      document.getElementById('tourDeleteCancel').disabled=false;
      closeDeleteTour();
      showMsg('\u5DF2\u522A\u9664\u65C5\u904A\u5718\u300C'+(t?t.title:'')+'\u300D');
      try{await load(true);}
      catch(_){showMsg('\u65C5\u904A\u5718\u5DF2\u522A\u9664\uFF0C\u4F46\u6E05\u55AE\u91CD\u65B0\u6574\u7406\u5931\u6557\uFF0C\u8ACB\u91CD\u65B0\u6574\u7406\u9801\u9762',false);}
    }catch(err){
      deletingTour=false;
      document.getElementById('tourDeleteCancel').disabled=false;
      showMsg(err.message,false);
    }finally{done();}
  };
  function fmtBytes(n){if(!n&&n!==0)return '';if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';return (n/1048576).toFixed(2)+' MB';}
  function renderTourPdf(t){
    const box=document.getElementById('tourPdfBox');if(!box)return;
    if(!t){box.innerHTML='\u65B0\u589E\u65C5\u904A\u5718\u8ACB\u5148\u5132\u5B58\uFF0C\u518D\u7DE8\u8F2F\u6B64\u5718\u4E0A\u50B3 PDF\u3002';return;}
    const pdf=t.itinerary_pdf;
    box.innerHTML=(pdf?'<div><b>\u5DF2\u4E0A\u50B3\uFF1A</b>'+e(pdf.filename)+'<br><span class="muted">'+fmtBytes(pdf.size)+'\u30FB\u4E0A\u50B3\u6642\u9593 '+e(fmtTime(pdf.uploaded_at))+'</span></div>'
      +'<p><a class="btn small gold" href="/?page=itinerary&tour='+t.id+'" target="_blank" rel="noopener">\u9810\u89BD\u6AA2\u8996\u9801</a> '
      +'<button class="btn small" id="tourPdfDelete" type="button">\u522A\u9664 PDF</button></p>'
      :'<div>\u5C1A\u672A\u4E0A\u50B3 PDF\u3002</div>')
      +'<label>'+(pdf?'\u66F4\u63DB PDF':'\u4E0A\u50B3 PDF')+'</label><input id="tourPdfFile" type="file" accept="application/pdf,.pdf">'
      +'<div id="tourPdfProgress" class="muted"></div>'
      +'<button class="btn small green" id="tourPdfUpload" type="button">'+(pdf?'\u4E0A\u50B3\u66F4\u63DB':'\u4E0A\u50B3 PDF')+'</button>';
    const up=document.getElementById('tourPdfUpload');
    up.onclick=()=>{
      const input=document.getElementById('tourPdfFile');
      const file=input.files&&input.files[0];
      if(!file){showMsg('\u8ACB\u5148\u9078\u64C7 PDF \u6A94',false);return;}
      if(file.size>15*1024*1024){showMsg('PDF \u592A\u5927\uFF0C\u4E0A\u9650 15MB\uFF0C\u8ACB\u58D3\u7E2E\u5F8C\u518D\u4E0A\u50B3',false);return;}
      const done=busy(up,'\u4E0A\u50B3\u4E2D\u2026');if(!done)return;
      const prog=document.getElementById('tourPdfProgress');
      const fd=new FormData();fd.append('file',file);
      const xhr=new XMLHttpRequest();
      xhr.open('POST','/api/admin/tours/'+t.id+'/itinerary-pdf');
      xhr.setRequestHeader('x-csrf-token',CSRF);
      xhr.upload.onprogress=ev=>{if(ev.lengthComputable)prog.textContent='\u4E0A\u50B3\u4E2D '+Math.round(ev.loaded/ev.total*100)+'%';};
      xhr.onload=()=>{
        let d={};try{d=JSON.parse(xhr.responseText||'{}');}catch(_){}
        done();
        if(xhr.status>=200&&xhr.status<300){
          t.itinerary_pdf=d.itinerary_pdf;renderTourPdf(t);
          if(modalHome)modalSnapshot=modalState(modalHome.card);
          showMsg('\u884C\u7A0B PDF \u5DF2\u4E0A\u50B3\uFF0C\u5BA2\u4EBA\u53EF\u5728\u6700\u65B0\u884C\u7A0B\u9801\u700F\u89BD');
        }else showMsg(d.message||('\u4E0A\u50B3\u5931\u6557 '+xhr.status),false);
      };
      xhr.onerror=()=>{done();showMsg('\u4E0A\u50B3\u5931\u6557\uFF0C\u8ACB\u6AA2\u67E5\u7DB2\u8DEF\u5F8C\u518D\u8A66',false);};
      xhr.send(fd);
    };
    const del=document.getElementById('tourPdfDelete');
    if(del)del.onclick=async()=>{
      if(!confirm('\u522A\u9664\u6B64\u5718\u7684\u884C\u7A0B PDF\uFF1F\u5BA2\u4EBA\u5C07\u6539\u770B\u9023\u7D50\u6B04\uFF08\u82E5\u6709\u586B\uFF09\u3002'))return;
      const done=busy(del,'\u522A\u9664\u4E2D\u2026');if(!done)return;
      try{await api('DELETE','/api/admin/tours/'+t.id+'/itinerary-pdf');
        t.itinerary_pdf=null;renderTourPdf(t);
        if(modalHome)modalSnapshot=modalState(modalHome.card);
        showMsg('\u884C\u7A0B PDF \u5DF2\u522A\u9664');}
      catch(err){showMsg(err.message,false);}finally{done();}
    };
  }

  function docBadge(name,a,status,expiry){a=a||{};const cls=a.level==='ok'?'badge ok':a.level==='bad'?'badge red':'badge';
    return '<div><b>'+name+'</b> <span class="'+cls+'">'+e(a.label||status||'\u672A\u586B')+'</span> <span class="muted doc-expiry">'+e(expiry?('\u6548\u671F '+expiry):'\u672A\u586B\u6548\u671F')+'</span></div>'+(a.warning?'<div class="muted doc-warning" title="'+e(a.warning)+'">'+e(a.warning)+'</div>':'');}
  function regDetails(r){
    const parts=[];
    let dietary=[];try{dietary=JSON.parse(r.dietary_json||'[]');}catch(_){}
    if(dietary.length)parts.push('\u98F2\u98DF\uFF1A'+dietary.join('\u3001'));
    if(r.note)parts.push('\u5099\u8A3B\uFF1A'+r.note);
    let custom={};try{custom=JSON.parse(r.custom_answers_json||'{}');}catch(_){}
    for(const [k,v] of Object.entries(custom)){
      const f=D.formFields.find(x=>x.field_key===k);
      parts.push((f?f.label:k)+'\uFF1A'+(Array.isArray(v)?v.join('\u3001'):v));
    }
    return parts.length?parts.map(x=>'<div>'+e(x)+'</div>').join(''):'<span class="muted">\u2014</span>';
  }
  const DOC_OPTS=['\u6548\u671F\u6B63\u5E38','\u6548\u671F\u4E0D\u8DB3 6 \u500B\u6708','\u5DF2\u904E\u671F','\u5C1A\u672A\u8FA6\u8B49','\u4E0D\u78BA\u5B9A'];
  function docSelect(id,value){
    return '<select id="'+id+'"><option value="">\u672A\u586B</option>'
      +DOC_OPTS.map(o=>'<option value="'+o+'"'+(value===o?' selected':'')+'>'+o+'</option>').join('')+'</select>';
  }
  function companionBadge(c){
    const cls=a=>a&&a.level==='ok'?'badge ok':a&&a.level==='bad'?'badge red':'badge';
    return '<div style="margin-top:6px"><b>'+e(c.name)+'</b>'
      +'<div class="muted companion-doc">\u8B77\u7167 <span class="'+cls(c.passport_assessment)+'">'+e(c.passport_assessment?c.passport_assessment.label:(c.passport_status||'\u672A\u586B'))+'</span> '
      +'<span class="doc-expiry">'+e(c.passport_expiry||'')+'</span>'+(c.passport_number?'\u30FB\u865F\u78BC\u5DF2\u586B':'\u30FB\u865F\u78BC\u672A\u586B')+'</div>'
      +'<div class="muted companion-doc">\u53F0\u80DE\u8B49 <span class="'+cls(c.taiwan_permit_assessment)+'">'+e(c.taiwan_permit_assessment?c.taiwan_permit_assessment.label:(c.taiwan_permit_status||'\u672A\u586B'))+'</span> '
      +'<span class="doc-expiry">'+e(c.taiwan_permit_expiry||'')+'</span>'+(c.taiwan_permit_number?'\u30FB\u865F\u78BC\u5DF2\u586B':'\u30FB\u865F\u78BC\u672A\u586B')+'</div></div>';
  }
  let regEditMode='edit',regEditId=null;
  function regCompanionHtml(i,c){
    c=c||{};
    const travelerNo=['\u7B2C\u4E8C','\u7B2C\u4E09','\u7B2C\u56DB','\u7B2C\u4E94','\u7B2C\u516D','\u7B2C\u4E03','\u7B2C\u516B','\u7B2C\u4E5D','\u7B2C\u5341','\u7B2C\u5341\u4E00','\u7B2C\u5341\u4E8C','\u7B2C\u5341\u4E09','\u7B2C\u5341\u56DB','\u7B2C\u5341\u4E94','\u7B2C\u5341\u516D','\u7B2C\u5341\u4E03','\u7B2C\u5341\u516B','\u7B2C\u5341\u4E5D','\u7B2C\u4E8C\u5341'][i]||('\u7B2C'+(i+2));
    return '<div class="card" data-reg-companion="'+i+'" style="margin:10px 0"><div style="font-size:18px;font-weight:900">\u540C\u884C\u8005 '+(i+1)+'\uFF08'+travelerNo+'\u4F4D\u65C5\u5BA2\uFF09</div>'
      +'<label>\u540C\u884C\u8005 '+(i+1)+' \u59D3\u540D *</label><input class="rc-name" maxlength="80" value="'+e(c.name||'')+'">'
      +'<div class="row"><div><label>\u540C\u884C\u8005 '+(i+1)+' \u8B77\u7167\u72C0\u614B\uFF08\u9078\u586B\uFF09</label>'+docSelect('rc-passport-status-'+i,c.passport_status)+'</div>'
      +'<div><label>\u540C\u884C\u8005 '+(i+1)+' \u8B77\u7167\u6548\u671F\uFF08\u9078\u586B\uFF09</label><input type="date" class="rc-passport-expiry" value="'+e(c.passport_expiry||'')+'"></div></div>'
      +'<label>\u540C\u884C\u8005 '+(i+1)+' \u8B77\u7167\u865F\u78BC</label><input class="rc-passport-number" maxlength="30" value="'+e(c.passport_number||'')+'" placeholder="\u82F1\u6578\u5B57\u6216\u9023\u5B57\u865F">'
      +'<div class="row"><div><label>\u540C\u884C\u8005 '+(i+1)+' \u53F0\u80DE\u8B49\u72C0\u614B\uFF08\u9078\u586B\uFF09</label>'+docSelect('rc-permit-status-'+i,c.taiwan_permit_status)+'</div>'
      +'<div><label>\u540C\u884C\u8005 '+(i+1)+' \u53F0\u80DE\u8B49\u6548\u671F\uFF08\u9078\u586B\uFF09</label><input type="date" class="rc-permit-expiry" value="'+e(c.taiwan_permit_expiry||'')+'"></div></div>'
      +'<label>\u540C\u884C\u8005 '+(i+1)+' \u53F0\u80DE\u8B49\u865F\u78BC</label><input class="rc-permit-number" maxlength="30" value="'+e(c.taiwan_permit_number||'')+'" placeholder="\u82F1\u6578\u5B57\u6216\u9023\u5B57\u865F">'
      +'</div>';
  }
  function collectRegCompanions(){
    return [...document.querySelectorAll('#regCompanionsBox [data-reg-companion]')].map(block=>{
      const i=block.dataset.regCompanion;
      return {name:block.querySelector('.rc-name').value.trim(),
        passport_status:document.getElementById('rc-passport-status-'+i).value,
        passport_expiry:block.querySelector('.rc-passport-expiry').value,
        passport_number:block.querySelector('.rc-passport-number').value.trim(),
        taiwan_permit_status:document.getElementById('rc-permit-status-'+i).value,
        taiwan_permit_expiry:block.querySelector('.rc-permit-expiry').value,
        taiwan_permit_number:block.querySelector('.rc-permit-number').value.trim()};
    });
  }
  function renderRegCompanions(values){
    const box=document.getElementById('regCompanionsBox');if(!box)return;
    const current=values||collectRegCompanions();
    const peopleEl=document.getElementById('regPeople');
    const n=Math.min(20,Math.max(1,parseInt(peopleEl?peopleEl.value:'1',10)||1));
    const need=n-1;
    box.innerHTML=need?'<div class="warnbox">\u53C3\u52A0 '+n+' \u4EBA\uFF08\u5305\u542B\u4E3B\u5831\u540D\u8005\uFF09\uFF0C\u8ACB\u586B '+need+' \u4F4D\u540C\u884C\u8005\u5B8C\u6574\u8CC7\u6599\uFF1B\u4E3B\u5831\u540D\u8005\u8B49\u4EF6\u5728\u4E0B\u65B9\uFF0C\u4E0D\u8981\u8DDF\u540C\u884C\u8005\u586B\u53CD\u3002</div>'
      +Array.from({length:need},(_,i)=>regCompanionHtml(i,current[i])).join(''):'';
  }
  function regEditCardHtml(){
    const dietaryField=D.formFields.find(f=>f.field_key==='dietary');
    let dietaryOpts=[];try{dietaryOpts=JSON.parse(dietaryField?dietaryField.options_json:'[]');}catch(_){}
    return '<div id="regEditWrap" style="display:none"><div class="card" id="regEditCard"><h2 id="regEditTitle">\u7DE8\u8F2F\u767B\u8A18</h2>'
    +'<div id="regTourBox"><label>\u65C5\u904A\u5718</label><select id="regTourSel">'+tourOptions()+'</select></div>'
    +'<div class="row"><div><label>\u5831\u540D\u672C\u540D *</label><input id="regRealName" maxlength="80"></div>'
    +'<div><label>\u624B\u6A5F *</label><input id="regPhone" maxlength="20" inputmode="tel" placeholder="09xxxxxxxx"></div></div>'
    +'<label>\u53C3\u52A0\u4EBA\u6578\uFF08\u5305\u542B\u4E3B\u5831\u540D\u8005\uFF09*</label><input id="regPeople" type="number" min="1" max="20" value="1">'
    +'<div id="regCompanionsBox"></div>'
    +'<h3>\u4E3B\u5831\u540D\u8005\u8B49\u4EF6</h3><p class="muted">\u9019\u4E00\u5340\u53EA\u586B\u4E3B\u5831\u540D\u8005\u7684\u8B49\u4EF6\u8207\u865F\u78BC\uFF0C\u540C\u884C\u8005\u8B49\u4EF6\u5728\u4E0A\u9762\u540C\u884C\u8005\u5340\u584A\uFF0C\u4E0D\u8981\u586B\u53CD\u3002</p>'
    +'<div class="row"><div><label>\u4E3B\u5831\u540D\u8005\u8B77\u7167\u72C0\u614B\uFF08\u9078\u586B\uFF09</label>'+docSelect('regPassportStatus','')+'</div>'
    +'<div><label>\u4E3B\u5831\u540D\u8005\u8B77\u7167\u6548\u671F\uFF08\u9078\u586B\uFF09</label><input type="date" id="regPassportExpiry"></div></div>'
    +'<label>\u4E3B\u5831\u540D\u8005\u8B77\u7167\u865F\u78BC</label><input id="regPassportNumber" maxlength="30" placeholder="\u82F1\u6578\u5B57\u6216\u9023\u5B57\u865F">'
    +'<div class="row"><div><label>\u4E3B\u5831\u540D\u8005\u53F0\u80DE\u8B49\u72C0\u614B\uFF08\u9078\u586B\uFF09</label>'+docSelect('regPermitStatus','')+'</div>'
    +'<div><label>\u4E3B\u5831\u540D\u8005\u53F0\u80DE\u8B49\u6548\u671F\uFF08\u9078\u586B\uFF09</label><input type="date" id="regPermitExpiry"></div></div>'
    +'<label>\u4E3B\u5831\u540D\u8005\u53F0\u80DE\u8B49\u865F\u78BC</label><input id="regPermitNumber" maxlength="30" placeholder="\u82F1\u6578\u5B57\u6216\u9023\u5B57\u865F">'
    +'<h3>\u4F4F\u5BBF\u9700\u6C42</h3><label>\u623F\u578B</label><select id="regRoomType" onchange="regRoomTypeChanged()" oninput="regRoomTypeChanged()"><option value="single">\u55AE\u4EBA\u623F</option><option value="double">\u96D9\u4EBA\u623F</option><option value="unspecified">\u7531\u9818\u968A\u5B89\u6392</option></select>'
    // The roommate field stays resident in the form (never display:none):
    // a leader once picked \u96D9\u4EBA\u623F and the field never appeared. Non-double
    // only disables it with a hint, so switching back always shows it.
    +'<div id="regRoommateBox"><label>\u6307\u5B9A\u540C\u623F\u5BA2\u4EBA\u59D3\u540D <span id="regRoommateReq">*</span></label><input id="regRoommateName" maxlength="80" placeholder="\u5C0D\u65B9\u81EA\u5DF1\u5831\u540D\u4E5F\u53EF\u4EE5\u586B\u5C0D\u65B9\u59D3\u540D"><div class="muted" id="regRoommateHint"></div></div>'
    +'<label>\u98F2\u98DF\u7981\u5FCC</label>'+dietaryOpts.map(o=>'<label style="font-weight:700"><input type="checkbox" class="regDietary" value="'+e(o)+'" style="width:24px;height:24px"> '+e(o)+'</label>').join('')
    +'<label>\u5099\u8A3B</label><textarea id="regNote" maxlength="1000"></textarea>'
    +'<label>\u8A02\u91D1\u72C0\u614B</label><select id="regDeposit"><option value="unpaid">\u5F85\u7E73\u8A02\u91D1</option><option value="paid">\u5DF2\u7E73\u8A02\u91D1</option><option value="refunded">\u5DF2\u9000\u6B3E</option></select>'
    +'<div id="regPickupBox"><h3>\u6A5F\u5834\u63A5\u9001\u9700\u6C42</h3>'
    +'<label>\u662F\u5426\u9700\u8981\u6A5F\u5834\u63A5\u9001\uFF1F</label><select id="regPickupNeed"><option value="">\u672A\u586B</option><option value="need">\u9700\u8981\u4F86\u56DE\u63A5\u9001</option><option value="none">\u4E0D\u9700\u8981\uFF0C\u81EA\u884C\u524D\u5F80</option></select>'
    +'<label>\u63A5\u9001\u5730\u5740\uFF08\u51FA\u767C\u8207\u56DE\u7A0B\u540C\u4E00\u500B\u5730\u5740\uFF0C\u9078\u9700\u8981\u6642\u53EF\u5148\u7A7A\u767D\u5F85\u88DC\uFF09</label><input id="regPickupAddress" maxlength="300">'
    +'<div id="regPickupDetailBox">'
    +'<div class="row"><div><label>\u51FA\u767C\u642D\u8ECA\u4EBA\u6578</label><input id="regPickupOutPeople" type="number" min="1" max="30" value="1"></div>'
    +'<div><label>\u51FA\u767C\u884C\u674E\u4EF6\u6578</label><input id="regPickupOutLuggage" type="number" min="0" max="50" value="0"></div></div>'
    +'<div class="row"><div><label>\u56DE\u7A0B\u642D\u8ECA\u4EBA\u6578</label><input id="regPickupBackPeople" type="number" min="1" max="30" value="1"></div>'
    +'<div><label>\u56DE\u7A0B\u884C\u674E\u4EF6\u6578</label><input id="regPickupBackLuggage" type="number" min="0" max="50" value="0"></div></div>'
    +'<label>\u63A5\u9001\u5099\u8A3B</label><input id="regPickupNote" maxlength="500"></div></div>'
    +'<div class="modal-actions"><button class="btn alt" type="button" onclick="closeEditModal()">\u53D6\u6D88</button><button class="btn" id="saveRegEdit" type="button">\u5132\u5B58\u767B\u8A18</button></div>'
    +'<p class="muted">\u8B49\u4EF6\u865F\u78BC\u53EA\u986F\u793A\u5728\u5F8C\u53F0\u7DE8\u8F2F\u8207\u532F\u51FA\u6A94\u6848\uFF0C\u5BA2\u4EBA\u9801\u770B\u4E0D\u5230\u3002</p>'
    +'</div></div>';
  }
  function openRegForm(mode,reg){
    regEditMode=mode;regEditId=reg?reg.id:null;
    document.getElementById('regEditTitle').textContent=mode==='manual'?'\u624B\u52D5\u65B0\u589E\u767B\u8A18\uFF08\u5BA2\u4EBA\u6C92\u52A0 LINE \u4E5F\u53EF\u767B\u8A18\uFF09':'\u7DE8\u8F2F\u767B\u8A18\uFF1A'+(reg?reg.real_name:'');
    document.getElementById('regTourBox').style.display=mode==='manual'?'':'none';
    document.getElementById('regPickupDetailBox').style.display=mode==='manual'?'':'none';
    if(mode==='manual'&&regTourFilter)document.getElementById('regTourSel').value=regTourFilter;
    document.getElementById('regRealName').value=reg?reg.real_name:'';
    document.getElementById('regPhone').value=reg?reg.phone:'';
    document.getElementById('regPeople').value=reg?reg.people:1;
    document.getElementById('regPassportStatus').value=reg?(reg.passport_status||''):'';
    document.getElementById('regPassportExpiry').value=reg?(reg.passport_expiry||''):'';
    document.getElementById('regPassportNumber').value=reg?(reg.passport_number||''):'';
    document.getElementById('regPermitStatus').value=reg?(reg.taiwan_permit_status||''):'';
    document.getElementById('regPermitExpiry').value=reg?(reg.taiwan_permit_expiry||''):'';
    document.getElementById('regPermitNumber').value=reg?(reg.taiwan_permit_number||''):'';
    let dietary=[];try{dietary=JSON.parse(reg?reg.dietary_json:'[]');}catch(_){}
    document.querySelectorAll('.regDietary').forEach(c=>c.checked=dietary.includes(c.value));
    document.getElementById('regRoomType').value=reg?(reg.room_type||'unspecified'):'unspecified';
    document.getElementById('regRoommateName').value=reg?(reg.roommate_name||''):'';
    regRoomTouched=!!reg;
    updateRegRoomUI();
    document.getElementById('regNote').value=reg?(reg.note||''):'';
    document.getElementById('regDeposit').value=reg?(reg.deposit_status||'unpaid'):'unpaid';
    const existingPickup=reg?(D.pickups.find(x=>x.registration_id===reg.id&&x.leg==='out')||null):null;
    document.getElementById('regPickupNeed').value=reg
      ?(reg.pickup_needed===1||reg.pickup_needed===0?(reg.pickup_needed?'need':'none')
        :(existingPickup?existingPickup.need_type:''))
      :'';
    document.getElementById('regPickupAddress').value=reg?(reg.pickup_address||existingPickup?.address||''):'';
    document.getElementById('regPickupOutPeople').value=reg?reg.people:1;
    document.getElementById('regPickupBackPeople').value=reg?reg.people:1;
    document.getElementById('regPickupOutLuggage').value=0;
    document.getElementById('regPickupBackLuggage').value=0;
    document.getElementById('regPickupNote').value='';
    renderRegCompanions(reg?(reg.companions_detail||[]):[]);
    document.getElementById('saveRegEdit').textContent=mode==='manual'?'\u5EFA\u7ACB\u624B\u52D5\u767B\u8A18':'\u5132\u5B58\u767B\u8A18\u4FEE\u6539';
    openEditModal(document.getElementById('regEditCard'));
    // Re-sync after the modal move so a double-room registration always
    // opens with the roommate field enabled and visible.
    updateRegRoomUI();
  }
  window.editReg=id=>{const r=D.registrations.find(x=>x.id===id);if(r)openRegForm('edit',r);};
  window.manualReg=()=>openRegForm('manual',null);
  async function saveRegForm(btn){
    const done=busy(btn,'\u5132\u5B58\u4E2D\u2026');if(!done)return;
    const companions=collectRegCompanions();
    const badIdx=companions.findIndex(c=>!c.name);
    if(badIdx>=0){done();showMsg('\u8ACB\u586B\u7B2C '+(badIdx+1)+' \u4F4D\u540C\u884C\u8005\u59D3\u540D',false);return;}
    if(document.getElementById('regRoomType').value==='double'
      &&!document.getElementById('regRoommateName').value.trim()){
      done();showMsg('\u9078\u96D9\u4EBA\u623F\u8ACB\u586B\u6307\u5B9A\u540C\u623F\u5BA2\u4EBA\u59D3\u540D',false);return;}
    const body={real_name:document.getElementById('regRealName').value,
      phone:document.getElementById('regPhone').value,
      people:Number(document.getElementById('regPeople').value),
      companions_detail:companions,
      passport_status:document.getElementById('regPassportStatus').value,
      passport_expiry:document.getElementById('regPassportExpiry').value,
      passport_number:document.getElementById('regPassportNumber').value.trim(),
      taiwan_permit_status:document.getElementById('regPermitStatus').value,
      taiwan_permit_expiry:document.getElementById('regPermitExpiry').value,
      taiwan_permit_number:document.getElementById('regPermitNumber').value.trim(),
      room_type:document.getElementById('regRoomType').value,
      roommate_name:document.getElementById('regRoommateName').value.trim(),
      dietary:[...document.querySelectorAll('.regDietary:checked')].map(x=>x.value),
      note:document.getElementById('regNote').value,
      pickup_needed:document.getElementById('regPickupNeed').value,
      pickup_address:document.getElementById('regPickupAddress').value,
      deposit_status:document.getElementById('regDeposit').value};
    try{
      let r;
      if(regEditMode==='manual'){
        body.tour_id=Number(document.getElementById('regTourSel').value);
        const need=document.getElementById('regPickupNeed').value;
        if(need){
          body.pickup_need_type=need;
          body.pickup_out_people=Number(document.getElementById('regPickupOutPeople').value);
          body.pickup_out_luggage=Number(document.getElementById('regPickupOutLuggage').value);
          body.pickup_back_people=Number(document.getElementById('regPickupBackPeople').value);
          body.pickup_back_luggage=Number(document.getElementById('regPickupBackLuggage').value);
          body.pickup_note=document.getElementById('regPickupNote').value;
        }
        try{r=await api('POST','/api/admin/registrations/manual',body);}
        catch(err){
          if(err.code==='duplicate_manual'&&confirm(err.message+'\\n\\n\u78BA\u5B9A\u4ECD\u8981\u65B0\u589E\u55CE\uFF1F'))
            r=await api('POST','/api/admin/registrations/manual',{...body,force:true});
          else throw err;
        }
      }else{
        r=await api('PUT','/api/admin/registrations/'+regEditId,body);
      }
      closeEditModal(true,true);
      showMsg((regEditMode==='manual'?'\u624B\u52D5\u767B\u8A18\u5DF2\u5EFA\u7ACB':'\u767B\u8A18\u5DF2\u66F4\u65B0')
        +((r.passportWarnings||[]).length?'\u3002\u8B49\u4EF6\u63D0\u9192\uFF1A'+r.passportWarnings.join(' '):''));
      tab='regs';await load(true);
    }catch(err){showMsg(err.message,false);}finally{done();}
  }
  let regRoomTouched=false;
  function updateRegRoomUI(){
    const sel=document.getElementById('regRoomType');
    const box=document.getElementById('regRoommateBox');
    const input=document.getElementById('regRoommateName');
    if(!sel||!box||!input)return;
    const isDouble=sel.value==='double';
    // Resident field: always visible, only disabled for non-double.
    box.style.display='';
    input.disabled=!isDouble;
    box.style.opacity=isDouble?'':'0.55';
    const req=document.getElementById('regRoommateReq');
    if(req)req.textContent=isDouble?'*':'\uFF08\u9078\u96D9\u4EBA\u623F\u6642\u586B\uFF09';
    const hint=document.getElementById('regRoommateHint');
    if(hint)hint.textContent=isDouble
      ?'\u5C0D\u65B9\u81EA\u5DF1\u5831\u540D\u4E5F\u53EF\u4EE5\u586B\u5C0D\u65B9\u59D3\u540D\uFF0C\u5169\u908A\u4E92\u76F8\u586B\u5BEB\u5C31\u6703\u986F\u793A\u5DF2\u914D\u5C0D\uFF1B\u4E5F\u53EF\u4EE5\u5728\u540D\u55AE\u6309\u300C\u4E00\u9375\u914D\u5C0D\u300D\u3002'
      :'\u9078\u300C\u96D9\u4EBA\u623F\u300D\u5F8C\uFF0C\u5728\u9019\u88E1\u586B\u6307\u5B9A\u540C\u623F\u5BA2\u4EBA\u59D3\u540D\u3002';
  }
  window.regRoomTypeChanged=()=>{regRoomTouched=true;updateRegRoomUI();};
  function roomStatusText(r){
    const p=r.room_pairing||{};
    const type=r.room_type||'unspecified';
    if(type==='single')return '\u55AE\u4EBA\u623F';
    if(type==='unspecified')return '\u7531\u9818\u968A\u5B89\u6392';
    return '\u96D9\u4EBA\u623F'+(r.roommate_name?'\uFF08\u540C\u623F\uFF1A'+r.roommate_name+'\uFF09':'')
      +'\u30FB'+(p.label||'\u672A\u914D\u5C0D');
  }
  function roomCell(r){
    const p=r.room_pairing||{};
    const type=r.room_type||'unspecified';
    const pairBtn='<div style="margin-top:6px"><button class="btn small gold" type="button" style="min-height:44px" onclick="openRoomPair('+r.id+')">\u4E00\u9375\u914D\u5C0D</button></div>';
    if(type==='single')return '<span class="badge">\u55AE\u4EBA\u623F</span>';
    if(type==='unspecified')return '<div><span class="badge">\u7531\u9818\u968A\u5B89\u6392</span>'+pairBtn+'</div>';
    const cls=p.status==='paired'?'badge ok':'badge';
    return '<div>\u96D9\u4EBA\u623F<div class="muted">\u540C\u623F\uFF1A'+e(r.roommate_name||'')+'</div>'
      +'<span class="'+cls+'">'+e(p.label||'')+'</span>'
      +(p.status==='paired'?'':pairBtn)+'</div>';
  }
  function roomPairCardHtml(){
    return '<div id="roomPairWrap" style="display:none"><div class="card" id="roomPairCard">'
    +'<h2 id="roomPairTitle">\u4E00\u9375\u914D\u5C0D\u540C\u623F</h2>'
    +'<p class="muted">\u9078\u4E00\u4F4D\u540C\u5718\u5BA2\u4EBA\uFF0C\u5169\u908A\u6703\u4E00\u8D77\u6539\u6210\u96D9\u4EBA\u623F\u4E26\u4E92\u76F8\u6307\u5B9A\uFF0C\u540D\u55AE\u986F\u793A\u5DF2\u914D\u5C0D\u3001\u5206\u623F\u8868\u540C\u4E00\u9593\u3002\u4E5F\u53EF\u4EE5\u4E0D\u7528\u4E00\u9375\u914D\u5C0D\uFF0C\u7DE8\u8F2F\u5169\u908A\u767B\u8A18\u624B\u52D5\u4E92\u586B\u3002</p>'
    +'<div id="roomPairCandidates"></div>'
    +'</div></div>';
  }
  window.openRoomPair=id=>{
    const src=D.registrations.find(x=>x.id===id);if(!src)return;
    document.getElementById('roomPairTitle').textContent='\u4E00\u9375\u914D\u5C0D\uFF1A'+src.real_name+' \u8DDF\u8AB0\u540C\u623F\uFF1F';
    const candidates=D.registrations.filter(x=>x.tour_id===src.tour_id&&x.id!==src.id);
    document.getElementById('roomPairCandidates').innerHTML=candidates.length
      ?candidates.map(x=>'<button class="btn alt" type="button" style="display:block;width:100%;min-height:52px;text-align:left;margin:8px 0" onclick="confirmRoomPair('+src.id+','+x.id+',this)">'
        +'<b>'+e(x.real_name)+'</b>\u30FB'+(x.people||1)+' \u4EBA'
        +((x.companions_detail||[]).length?'\uFF08\u540C\u884C\uFF1A'+e(x.companions_detail.map(c=>c.name).join('\u3001'))+'\uFF09':'')
        +'<br><span class="muted">\u76EE\u524D\u4F4F\u5BBF\uFF1A'+e(roomStatusText(x))+'</span></button>').join('')
      :'<div class="warnbox">\u9019\u4E00\u5718\u76EE\u524D\u6C92\u6709\u5176\u4ED6\u767B\u8A18\u5BA2\u4EBA\u53EF\u4EE5\u914D\u5C0D\u3002</div>';
    openEditModal(document.getElementById('roomPairCard'));
  };
  window.confirmRoomPair=async(srcId,partnerId,btn)=>{
    const src=D.registrations.find(x=>x.id===srcId);
    const partner=D.registrations.find(x=>x.id===partnerId);
    if(!src||!partner)return;
    // Client-side warning mirrors the server guard; the server still
    // re-checks and can 409 if data changed since the list loaded.
    const warnings=[];
    const describe=(r,other)=>{
      const type=r.room_type||'unspecified';
      if(type==='single')return '\u300C'+r.real_name+'\u300D\u76EE\u524D\u662F\u55AE\u4EBA\u623F';
      if(type==='double'&&String(r.roommate_name||'').replace(/\\s+/g,'')!==String(other.real_name||'').replace(/\\s+/g,''))
        return '\u300C'+r.real_name+'\u300D\u76EE\u524D\u5DF2\u6307\u5B9A\u540C\u623F\u300C'+(r.roommate_name||'')+'\u300D';
      return null;
    };
    const wp=describe(partner,src);if(wp)warnings.push(wp);
    const ws=describe(src,partner);if(ws)warnings.push(ws);
    const base='\u628A\u300C'+src.real_name+'\u300D\u548C\u300C'+partner.real_name+'\u300D\u914D\u6210\u540C\u623F\uFF08\u96D9\u4EBA\u623F\uFF0C\u5169\u908A\u4E92\u76F8\u6307\u5B9A\uFF09\uFF1F';
    if(!confirm(warnings.length
      ?warnings.join('\uFF1B')+'\u3002\\n\\n'+base+'\\n\u9019\u6703\u6539\u6389\u539F\u4F86\u7684\u4F4F\u5BBF\u5B89\u6392\uFF0C\u539F\u540C\u623F\u8005\u6703\u8B8A\u56DE\u672A\u914D\u5C0D\u3002'
      :base))return;
    const done=busy(btn,'\u914D\u5C0D\u4E2D\u2026');if(!done)return;
    try{
      try{
        await api('POST','/api/admin/registrations/'+srcId+'/room-pair',
          {partner_id:partnerId,confirm_overwrite:warnings.length>0});
      }catch(err){
        if(err.code==='room_pair_overwrite_confirm'&&confirm(err.message)){
          await api('POST','/api/admin/registrations/'+srcId+'/room-pair',
            {partner_id:partnerId,confirm_overwrite:true});
        }else throw err;
      }
      closeEditModal(true,true);
      showMsg('\u5DF2\u914D\u5C0D\uFF1A\u300C'+src.real_name+'\u300D\uFF0B\u300C'+partner.real_name+'\u300D\u540C\u623F');
      tab='regs';await load(true);
    }catch(err){showMsg(err.message,false);}finally{done();}
  };
  function pickupCell(r){
    const need=(r.pickup_needed===1||r.pickup_needed===0)?r.pickup_needed
      :(r.pickup_need_type==='need'?1:(r.pickup_need_type==='none'?0:null));
    if(need===null)return '<span class="badge">\u672A\u586B</span>';
    if(need===0)return '<span class="badge">\u81EA\u884C\u524D\u5F80</span>';
    if(!(r.pickup_address||'').trim())
      return '<span class="badge red">\u9700\u8981\u30FB\u5730\u5740\u5F85\u88DC</span>';
    // \u6BD4\u7167\u4F4F\u5BBF\u914D\u5C0D\u6A19\u7C64\uFF1A\u9001\u6A5F/\u63A5\u6A5F\u5404\u81EA\u986F\u793A\u901A\u77E5\u72C0\u614B badge\u3002
    const sum=r.pickup_summary||{};
    const legBadge=(label,leg)=>{
      const assigned=leg&&(leg.status==='assigned'||leg.vehicle_id);
      if(!assigned)return null;
      if(leg.notified_at)
        return '<span class="badge ok">'+label+'\u5DF2\u901A\u77E5</span>'
          +(leg.acknowledged_at
            ?'<span class="badge ok">'+label+'\u8A0A\u606F\u5BA2\u4EBA\u5DF2\u78BA\u8A8D '+e(fmtClock(leg.acknowledged_at))+'</span>'
            :'<span class="badge">'+label+'\u8A0A\u606F\u5BA2\u4EBA\u5C1A\u672A\u78BA\u8A8D</span>');
      return '<span class="badge">'+label+'\u5F85\u901A\u77E5</span>';
    };
    const out=legBadge('\u9001\u6A5F',sum.out),back=legBadge('\u63A5\u6A5F',sum.back);
    const badges=(!out&&!back)
      ?'<span class="badge gray">\u5F85\u6392\u8ECA</span>'
      :(out||'<span class="badge gray">\u9001\u6A5F\u5F85\u6392\u8ECA</span>')
       +(back||'<span class="badge gray">\u63A5\u6A5F\u5F85\u6392\u8ECA</span>');
    return '<div>\u9700\u8981\u63A5\u9001<div class="muted">'+e(r.pickup_address)+'</div>'
      +'<div class="pickup-badges">'+badges+'</div></div>';
  }
  function roomStatsHtml(tid){
    if(!tid)return '<div class="muted">\u9078\u4E00\u500B\u65C5\u904A\u5718\u5F8C\uFF0C\u9019\u88E1\u986F\u793A\u8A72\u5718\u4F4F\u5BBF\u7D71\u8A08\uFF08\u55AE\u4EBA\u623F\uFF0F\u96D9\u4EBA\u623F\u914D\u5C0D\uFF0F\u9810\u4F30\u623F\u9593\u6578\uFF09\u3002</div>';
    const regs=D.registrations.filter(r=>String(r.tour_id)===String(tid));
    const t=D.tours.find(x=>String(x.id)===String(tid));
    let single=0,unspecPeople=0,unmatchedPeople=0;
    const pairKeys=new Set();
    for(const r of regs){
      const p=r.room_pairing||{};
      if(r.room_type==='single')single++;
      else if(r.room_type==='double'){
        if(p.status==='paired')pairKeys.add([r.id,p.partnerId||r.id].sort((a,b)=>a-b).join('-'));
        else unmatchedPeople+=r.people||1;
      }else unspecPeople+=r.people||1;
    }
    const pairedRooms=pairKeys.size;
    const estimate=single+pairedRooms+Math.ceil(unmatchedPeople/2);
    return '<div class="warnbox"><b>\u4F4F\u5BBF\u7D71\u8A08\uFF1A'+e(t?t.title:'')+'</b><br>'
      +'\u55AE\u4EBA\u623F '+single+' \u9593\u30FB\u96D9\u4EBA\u623F\u5DF2\u914D\u5C0D '+pairedRooms+' \u9593\u30FB\u96D9\u4EBA\u623F\u672A\u914D\u5C0D '+unmatchedPeople+' \u4EBA\u30FB\u7531\u9818\u968A\u5B89\u6392 '+unspecPeople+' \u4EBA<br>'
      +'\u9810\u4F30\u7E3D\u623F\u9593\u6578\u7D04 <b>'+estimate+' \u9593</b>\uFF08\u55AE\u4EBA\u623F\uFF0B\u5DF2\u914D\u5C0D\u96D9\u4EBA\u623F\uFF0B\u672A\u914D\u5C0D\u96D9\u4EBA\u4EE5\u6BCF 2 \u4EBA 1 \u9593\u4F30\u7B97\uFF1B\u4E0D\u542B\u7531\u9818\u968A\u5B89\u6392\uFF0C\u50C5\u4F9B\u4F30\u7B97\uFF09</div>';
  }
  // Export the full roster Excel straight from the registrations tab:
  // a filtered tour exports just that tour, "\u5168\u90E8\u65C5\u904A\u5718" exports every
  // tour (same export.xlsx API + tour_ids as the export page).
  window.exportRegsExcel=()=>{
    const sel=document.getElementById('regTour');
    const tid=sel?sel.value:regTourFilter;
    const ids=tid?[tid]:(D&&D.tours?D.tours.map(t=>t.id):[]);
    if(!ids.length){showMsg('\u76EE\u524D\u6C92\u6709\u65C5\u904A\u5718\u53EF\u532F\u51FA',false);return;}
    location.href='/api/admin/export.xlsx?tour_ids='+encodeURIComponent(ids.join(','));
  };
  function renderRegs(){
    panel.innerHTML='<div class="regs-sticky"><h2>\u767B\u8A18\u540D\u55AE</h2><div class="regs-filter-row"><div class="regs-filter-field"><label>\u7BE9\u9078\u65C5\u904A\u5718</label><select id="regTour" aria-label="\u7BE9\u9078\u65C5\u904A\u5718"><option value="">\u5168\u90E8\u65C5\u904A\u5718</option>'+tourOptions(regTourFilter)+'</select></div>'
    +'<button class="btn gold" type="button" onclick="manualReg()">\uFF0B \u624B\u52D5\u65B0\u589E\u767B\u8A18</button>'
    +'<button class="btn green" type="button" onclick="exportRegsExcel()">\u532F\u51FA Excel</button></div></div>'
    +'<div class="card"><p class="muted" style="margin-top:0">\u624B\u52D5\u767B\u8A18\u4E0D\u7528\u5BA2\u4EBA\u52A0 LINE\uFF1B\u624B\u52D5\u767B\u8A18\u8005\u6536\u4E0D\u5230 LINE \u79C1\u8A0A\uFF0C\u5718\u8CBB\u8207\u914D\u8ECA\u8981\u6253\u96FB\u8A71\u901A\u77E5\u3002</p>'
    +'<div id="roomStats" style="margin-top:10px"></div></div>'
    +regEditCardHtml()+roomPairCardHtml()
    +'<div class="tablewrap"><table class="reg-table"><colgroup><col class="reg-col-tour"><col class="reg-col-name"><col class="reg-col-phone"><col class="reg-col-people"><col class="reg-col-details"><col class="reg-col-room"><col class="reg-col-pickup"><col class="reg-col-docs"><col class="reg-col-deposit"><col class="reg-col-action"></colgroup><thead><tr><th>\u65C5\u904A\u5718</th><th>\u5831\u540D\u672C\u540D\uFF0FLINE</th><th>\u624B\u6A5F</th><th>\u4EBA\u6578\uFF0F\u540C\u884C\u8005</th><th>\u98F2\u98DF\uFF0F\u5099\u8A3B\uFF0F\u81EA\u8A02\u6B04\u4F4D</th><th>\u4F4F\u5BBF</th><th>\u6A5F\u5834\u63A5\u9001</th><th>\u8B49\u4EF6</th><th>\u8A02\u91D1</th><th>\u64CD\u4F5C</th></tr></thead><tbody id="regRows"></tbody></table></div>';
    const onRegPeople=()=>{renderRegCompanions();
      const people=parseInt(document.getElementById('regPeople').value,10)||1;
      if(people>=2&&!regRoomTouched){
        document.getElementById('regRoomType').value='double';
        const names=collectRegCompanions().map(c=>c.name).filter(Boolean).join('\u3001');
        const mate=document.getElementById('regRoommateName');
        if(names&&!mate.value)mate.value=names;
      }
      updateRegRoomUI();};
    document.getElementById('regPeople').addEventListener('input',onRegPeople);
    document.getElementById('regPeople').addEventListener('change',onRegPeople);
    document.getElementById('regRoomType').addEventListener('change',()=>{regRoomTouched=true;updateRegRoomUI();});
    document.getElementById('regRoomType').addEventListener('input',()=>{regRoomTouched=true;updateRegRoomUI();});
    updateRegRoomUI();
    document.getElementById('regCompanionsBox').addEventListener('input',()=>{
      if(!regRoomTouched&&document.getElementById('regRoomType').value==='double'){
        const names=collectRegCompanions().map(c=>c.name).filter(Boolean).join('\u3001');
        if(names)document.getElementById('regRoommateName').value=names;
      }});
    document.getElementById('saveRegEdit').onclick=ev=>saveRegForm(ev.target);
    const draw=()=>{const tid=regTour.value;const rows=D.registrations.filter(r=>!tid||String(r.tour_id)===tid);
      regRows.innerHTML=rows.map(r=>'<tr><td class="reg-tour"><b>'+e(r.tour_title)+'</b></td><td class="reg-name"><b>'+e(r.real_name)+'</b>'
      +(r.is_manual?'<div><span class="badge red">\u624B\u52D5\u767B\u8A18\u30FB\u7121 LINE</span></div>':'<div class="muted">LINE\uFF1A'+e(r.line_display_name)+'</div>')+'</td>'
      +'<td class="reg-phone">'+phoneLink(r.phone)+'</td><td class="reg-people">'+r.people+' \u4EBA'
      +((r.companions_detail||[]).length?(r.companions_detail||[]).map(companionBadge).join('')
        :(r.companions?'<div class="muted">'+e(r.companions)+'</div>':''))
      +'</td>'
      +'<td class="reg-details">'+regDetails(r)+'</td>'
      +'<td class="reg-room">'+roomCell(r)+'</td>'
      +'<td class="reg-pickup">'+pickupCell(r)+'</td>'
      +'<td class="reg-docs">'+docBadge('\u8B77\u7167',r.passport_assessment,r.passport_status,r.passport_expiry)
      +'<div class="muted">\u8B77\u7167\u865F\u78BC\uFF1A'+(r.passport_number?'\u5DF2\u586B':'\u672A\u586B')+'</div>'
      +docBadge('\u53F0\u80DE\u8B49',r.taiwan_permit_assessment,r.taiwan_permit_status,r.taiwan_permit_expiry)
      +'<div class="muted">\u53F0\u80DE\u8B49\u865F\u78BC\uFF1A'+(r.taiwan_permit_number?'\u5DF2\u586B':'\u672A\u586B')+'</div>'
      +(r.tour_departure_date?'<div class="muted">\u51FA\u767C '+e(r.tour_departure_date)+'</div>':'')+'</td>'
      +'<td class="reg-deposit">'+(r.deposit_needs_review?'<div class="badge red">\u8A02\u91D1\u5F85\u78BA\u8A8D\uFF08\u4EBA\u6578\u6709\u8B8A\u52D5\uFF09</div>':'')+'<select class="deposit-select" onchange="setDeposit('+r.id+',this)"><option value="unpaid" '+(r.deposit_status==='unpaid'?'selected':'')+'>\u5F85\u7E73\u8A02\u91D1</option><option value="paid" '+(r.deposit_status==='paid'?'selected':'')+'>\u5DF2\u7E73\u8A02\u91D1</option><option value="refunded" '+(r.deposit_status==='refunded'?'selected':'')+'>\u5DF2\u9000\u6B3E</option></select></td>'
      +'<td class="reg-action"><button class="btn small alt" type="button" onclick="editReg('+r.id+')">\u7DE8\u8F2F</button><button class="btn small danger" type="button" onclick="openDeleteReg('+r.id+')">\u522A\u9664</button></td></tr>').join('')
      ||'<tr><td colspan="10">\u5C1A\u7121\u767B\u8A18\u8CC7\u6599</td></tr>';
      document.getElementById('roomStats').innerHTML=roomStatsHtml(tid);};
    regTour.onchange=()=>{regTourFilter=regTour.value;draw();};draw();
  }
  window.setDeposit=async(id,sel)=>{const deposit_status=sel.value;const r=D.registrations.find(x=>x.id===id);
    const label={unpaid:'\u5F85\u7E73\u8A02\u91D1',paid:'\u5DF2\u7E73\u8A02\u91D1',refunded:'\u5DF2\u9000\u6B3E'}[deposit_status]||deposit_status;
    if(r&&r.deposit_status===deposit_status)return;
    if(!confirm('\u628A\u300C'+(r?r.real_name:'')+'\u300D\uFF08'+(r?r.tour_title:'')+'\uFF09\u7684\u8A02\u91D1\u6539\u6210\u300C'+label+'\u300D\uFF1F')){sel.value=r?r.deposit_status:'unpaid';return;}
    sel.disabled=true;
    try{await api('PUT','/api/admin/registrations/'+id+'/deposit',{deposit_status});
      if(r){r.deposit_status=deposit_status;r.deposit_needs_review=false;}
      showMsg('\u8A02\u91D1\u72C0\u614B\u5DF2\u66F4\u65B0');renderRegs();}
    catch(err){showMsg(err.message,false);renderRegs();}};
  // Delete a registration: always through this in-page modal (never a
  // bare button), so a stray tap cannot wipe a guest. Cancel and
  // tapping the backdrop close without deleting.
  let deleteRegId=null,deletingReg=false;
  function closeDeleteReg(){
    if(deletingReg)return;
    deleteRegId=null;
    document.getElementById('regDeleteModal').style.display='none';
    document.body.style.overflow='';
  }
  window.openDeleteReg=id=>{
    const r=D.registrations.find(x=>x.id===id);if(!r||deletingReg)return;
    deleteRegId=id;
    document.getElementById('regDeleteBody').innerHTML=
      '<p style="margin:0 0 10px">\u65C5\u904A\u5718\uFF1A<b>'+e(r.tour_title)+'</b><br>'
      +'\u59D3\u540D\uFF1A<b>'+e(r.real_name)+'</b>\uFF08'+r.people+' \u4EBA\uFF09</p>'
      +(r.deposit_status==='paid'
        ?'<div class="err" style="margin:10px 0">\u26A0 \u9019\u7B46\u5DF2\u7E73\u8A02\u91D1\uFF0C\u522A\u9664\u5F8C\u8A02\u91D1\u7D00\u9304\u4E5F\u6703\u4E00\u8D77\u6D88\u5931\u3002\u8ACB\u5148\u78BA\u8A8D\u8A02\u91D1\u5DF2\u9000\u6B3E\u6216\u5DF2\u53E6\u5916\u8A18\u5E33\uFF0C\u518D\u522A\u9664\u3002</div>':'')
      +'<p style="margin:0">\u522A\u9664\u5F8C\uFF0C\u9019\u7B46\u767B\u8A18\u3001\u63A5\u9001\u6392\u8ECA\u8207\u8A02\u91D1\u7D00\u9304\u6703\u4E00\u8D77\u79FB\u9664\uFF0C<b>\u7121\u6CD5\u5FA9\u539F</b>\u3002\u5BA2\u4EBA\u4E4B\u5F8C\u91CD\u65B0\u586B\u8868\u53EF\u4EE5\u91CD\u65B0\u767B\u8A18\u3002</p>';
    document.getElementById('regDeleteModal').style.display='block';
    document.body.style.overflow='hidden';
    document.getElementById('regDeleteCancel').focus();
  };
  document.getElementById('regDeleteCancel').onclick=closeDeleteReg;
  document.getElementById('regDeleteModal').addEventListener('click',ev=>{
    if(ev.target.id==='regDeleteModal')closeDeleteReg();});
  document.addEventListener('keydown',ev=>{
    if(ev.key==='Escape'&&document.getElementById('regDeleteModal').style.display==='block')
      closeDeleteReg();});
  document.getElementById('regDeleteConfirm').onclick=async ev=>{
    if(!deleteRegId||deletingReg)return;
    const id=deleteRegId;
    const r=D.registrations.find(x=>x.id===id);
    const done=busy(ev.target,'\u522A\u9664\u4E2D\u2026');if(!done)return;
    deletingReg=true;
    document.getElementById('regDeleteCancel').disabled=true;
    try{
      await api('DELETE','/api/admin/registrations/'+id);
      deletingReg=false;
      document.getElementById('regDeleteCancel').disabled=false;
      closeDeleteReg();
      showMsg('\u5DF2\u522A\u9664\u300C'+(r?r.real_name:'')+'\u300D\u7684\u767B\u8A18');
      try{await load(true);}
      catch(_){showMsg('\u767B\u8A18\u5DF2\u522A\u9664\uFF0C\u4F46\u540D\u55AE\u91CD\u65B0\u6574\u7406\u5931\u6557\uFF0C\u8ACB\u91CD\u65B0\u6574\u7406\u9801\u9762',false);}
    }catch(err){
      deletingReg=false;
      document.getElementById('regDeleteCancel').disabled=false;
      showMsg(err.message,false);
    }finally{done();}
  };
  // Delete one guest's pickup (both legs) through its own modal.
  // The registration stays; only pickup rows/assignment are removed.
  let deletePickupRegId=null,deletingPickup=false;
  function closeDeletePickup(){
    if(deletingPickup)return;
    deletePickupRegId=null;
    document.getElementById('pickupDeleteModal').style.display='none';
    document.body.style.overflow='';
  }
  window.openDeletePickup=regId=>{
    const rows=D.pickups.filter(p=>p.registration_id===regId);
    if(!rows.length||deletingPickup)return;
    const p=rows[0];
    const assigned=rows.filter(x=>x.status==='assigned'&&x.vehicle_id).length;
    deletePickupRegId=regId;
    document.getElementById('pickupDeleteBody').innerHTML=
      '<p style="margin:0 0 10px">\u65C5\u904A\u5718\uFF1A<b>'+e(p.tour_title)+'</b><br>'
      +'\u59D3\u540D\uFF1A<b>'+e(p.real_name)+'</b></p>'
      +'<p style="margin:0">\u51FA\u767C\u8207\u56DE\u7A0B\u63A5\u9001\u6703<b>\u4F86\u56DE\u4E00\u8D77\u522A\u9664</b>'
      +(assigned?'\uFF0C\u5DF2\u6392\u8ECA\u8F1B\u6703\u91CB\u653E\u5EA7\u4F4D':'')
      +'\u3002\u767B\u8A18\u540D\u55AE\u4FDD\u7559\u4E0D\u522A\uFF0C\u5BA2\u4EBA\u4E4B\u5F8C\u53EF\u4EE5\u91CD\u65B0\u586B\u63A5\u9001\u3002</p>';
    document.getElementById('pickupDeleteModal').style.display='block';
    document.body.style.overflow='hidden';
    document.getElementById('pickupDeleteCancel').focus();
  };
  document.getElementById('pickupDeleteCancel').onclick=closeDeletePickup;
  document.getElementById('pickupDeleteModal').addEventListener('click',ev=>{
    if(ev.target.id==='pickupDeleteModal')closeDeletePickup();});
  document.addEventListener('keydown',ev=>{
    if(ev.key==='Escape'&&document.getElementById('pickupDeleteModal').style.display==='block')
      closeDeletePickup();});
  document.getElementById('pickupDeleteConfirm').onclick=async ev=>{
    if(!deletePickupRegId||deletingPickup)return;
    const id=deletePickupRegId;
    const row=D.pickups.find(p=>p.registration_id===id);
    const done=busy(ev.target,'\u522A\u9664\u4E2D\u2026');if(!done)return;
    deletingPickup=true;
    document.getElementById('pickupDeleteCancel').disabled=true;
    try{
      await api('DELETE','/api/admin/registrations/'+id+'/pickup');
      deletingPickup=false;
      document.getElementById('pickupDeleteCancel').disabled=false;
      closeDeletePickup();
      showMsg('\u5DF2\u522A\u9664\u300C'+(row?row.real_name:'')+'\u300D\u7684\u4F86\u56DE\u63A5\u9001\uFF0C\u767B\u8A18\u540D\u55AE\u4FDD\u7559');
      try{await load(true);}
      catch(_){showMsg('\u63A5\u9001\u5DF2\u522A\u9664\uFF0C\u4F46\u6E05\u55AE\u91CD\u65B0\u6574\u7406\u5931\u6557\uFF0C\u8ACB\u91CD\u65B0\u6574\u7406\u9801\u9762',false);}
    }catch(err){
      deletingPickup=false;
      document.getElementById('pickupDeleteCancel').disabled=false;
      showMsg(err.message,false);
    }finally{done();}
  };
  // Edit one guest's pickup right on the pickup card (including
  // filling in a missing address for manual guests) instead of
  // sending the leader back to the registration list.
  let editPickupRegId=null,savingPickup=false;
  function closeEditPickup(){
    if(savingPickup)return;
    editPickupRegId=null;
    document.getElementById('pickupEditModal').style.display='none';
    document.body.style.overflow='';
  }
  window.openEditPickup=regId=>{
    const rows=D.pickups.filter(p=>p.registration_id===regId);
    if(!rows.length||savingPickup)return;
    const out=rows.find(p=>p.leg==='out')||rows[0];
    const back=rows.find(p=>p.leg==='back')||out;
    editPickupRegId=regId;
    document.getElementById('pickupEditWho').textContent=out.tour_title+'\u30FB'+out.real_name;
    document.getElementById('peNeed').value=out.need_type==='none'?'none':'need';
    document.getElementById('peAddress').value=out.address||'';
    document.getElementById('peOutPeople').value=out.people||1;
    document.getElementById('peOutLuggage').value=out.luggage||0;
    document.getElementById('peBackPeople').value=back.people||1;
    document.getElementById('peBackLuggage').value=back.luggage||0;
    document.getElementById('peSpecial').value=(out.special||[]).join('\u3001');
    document.getElementById('peNote').value=out.note||back.note||'';
    document.getElementById('pickupEditModal').style.display='block';
    document.body.style.overflow='hidden';
    document.getElementById('peNeed').focus();
  };
  document.getElementById('pickupEditCancel').onclick=closeEditPickup;
  document.getElementById('pickupEditModal').addEventListener('click',ev=>{
    if(ev.target.id==='pickupEditModal')closeEditPickup();});
  document.addEventListener('keydown',ev=>{
    if(ev.key==='Escape'&&document.getElementById('pickupEditModal').style.display==='block')
      closeEditPickup();});
  document.getElementById('pickupEditSave').onclick=async ev=>{
    if(!editPickupRegId||savingPickup)return;
    const id=editPickupRegId;
    const row=D.pickups.find(p=>p.registration_id===id);
    const body={
      need_type:document.getElementById('peNeed').value,
      address:document.getElementById('peAddress').value.trim(),
      out_people:Number(document.getElementById('peOutPeople').value)||1,
      out_luggage:Number(document.getElementById('peOutLuggage').value)||0,
      back_people:Number(document.getElementById('peBackPeople').value)||1,
      back_luggage:Number(document.getElementById('peBackLuggage').value)||0,
      special:document.getElementById('peSpecial').value.split(/[\u3001,\uFF0C]/).map(x=>x.trim()).filter(Boolean),
      note:document.getElementById('peNote').value.trim()};
    const done=busy(ev.target,'\u5132\u5B58\u4E2D\u2026');if(!done)return;
    savingPickup=true;
    document.getElementById('pickupEditCancel').disabled=true;
    try{
      await api('PUT','/api/admin/registrations/'+id+'/pickup',body);
      savingPickup=false;
      document.getElementById('pickupEditCancel').disabled=false;
      D.pickups.filter(p=>p.registration_id===id).forEach(p=>delete assignDrafts[p.id]);
      closeEditPickup();
      showMsg(body.need_type==='none'
        ?'\u5DF2\u6539\u6210\u81EA\u884C\u524D\u5F80\uFF1A\u300C'+(row?row.real_name:'')+'\u300D\u5718\u54E1\u540D\u55AE\u540C\u6B65\u66F4\u65B0'
        :'\u5DF2\u5132\u5B58\u300C'+(row?row.real_name:'')+'\u300D\u7684\u63A5\u9001\uFF0C\u5718\u54E1\u540D\u55AE\u540C\u6B65\u66F4\u65B0');
      try{await load(true);}
      catch(_){showMsg('\u63A5\u9001\u5DF2\u5132\u5B58\uFF0C\u4F46\u6E05\u55AE\u91CD\u65B0\u6574\u7406\u5931\u6557\uFF0C\u8ACB\u91CD\u65B0\u6574\u7406\u9801\u9762',false);}
    }catch(err){
      savingPickup=false;
      document.getElementById('pickupEditCancel').disabled=false;
      showMsg(err.message,false);
    }finally{done();}
  };

  function renderSend(){
    panel.innerHTML='<div class="card"><h2>\u767C\u5718\u8CBB\uFF0F\u901A\u77E5</h2>'
    +'<label>\u767C\u9001\u7A2E\u985E</label><select id="sendKind"><option value="tour_notice">\u5718\u8CBB\uFF0F\u65C5\u904A\u5718\u901A\u77E5\uFF08\u53EA\u7D66\u5DF2\u767B\u8A18\u8005\uFF09</option><option value="announcement">\u65B0\u5718\u9810\u544A\uFF08\u5DF2\u77E5\u597D\u53CB\uFF0C\u4E0D\u653E\u50F9\u683C\uFF09</option></select>'
    +'<div id="sendTourBox"><label>\u52FE\u9078\u65C5\u904A\u5718\uFF08\u53EF\u591A\u5718\uFF0C\u81EA\u52D5\u53BB\u91CD\uFF09</label>'+D.tours.map(t=>'<label style="font-weight:700"><input type="checkbox" class="sendTour" value="'+t.id+'" style="width:24px;height:24px"> '+e(t.title)+'</label>').join('')+'</div>'
    +'<div id="sendAnnounceNote" class="warnbox" style="display:none">\u65B0\u5718\u9810\u544A\u5C07\u767C\u7D66\u5168\u90E8\u5DF2\u77E5\u597D\u53CB\uFF0C\u52FE\u9078\u65C5\u904A\u5718\u4E0D\u5F71\u97FF\u6536\u4EF6\u4EBA\uFF0C\u6240\u4EE5\u4E0D\u7528\u52FE\u65C5\u904A\u5718\u3002\u9810\u544A\u4E0D\u8981\u653E\u50F9\u683C\u3002</div>'
    +'<label>\u6A19\u984C</label><input id="sendTitle" maxlength="120" placeholder="\u4F8B\uFF1A\u5357\u7586\u5718\u8CBB\u901A\u77E5"><div class="muted" data-counter="sendTitle" data-max="120"></div>'
    +'<label>\u8A0A\u606F\u5167\u5BB9</label><textarea id="sendBody" maxlength="4500" style="min-height:150px"></textarea><div class="muted" data-counter="sendBody" data-max="4500"></div>'
    +'<div id="sendPreview" class="warnbox">\u5148\u6309\u9810\u89BD\uFF0C\u78BA\u8A8D\u53BB\u91CD\u5F8C\u4EBA\u6578\u8207\u984D\u5EA6\uFF0C\u518D\u9001\u51FA\u3002</div>'
    +'<button class="btn gold" id="previewSend">\u9810\u89BD\u4EBA\u6578\u8207\u984D\u5EA6</button> <button class="btn green" id="doSend">\u78BA\u8A8D\u5F8C\u79C1\u8A0A\u9001\u51FA</button>'
    +'<p class="muted">\u6C92\u767B\u8A18\u7684\u5E7D\u9748\u597D\u53CB\u6536\u4E0D\u5230\u5718\u8CBB\u3002Messaging API token \u672A\u8A2D\u5B9A\u6642\u6703\u660E\u78BA\u5831\u932F\uFF0C\u4E0D\u6703\u5047\u88DD\u9001\u51FA\u3002</p></div>'
    +'<div class="card"><h3>\u6700\u8FD1\u767C\u9001\u7D00\u9304</h3>'+(D.campaigns.map(c=>'<p><b>'+e(c.title||zh(c.kind))+'</b>\u30FB'+e(zh(c.kind))+'\u30FB'+e(zh(c.status))+'\u30FB\u9810\u8A08 '+c.recipient_count+' \u4EBA\u30FB\u6210\u529F '+(c.sent_count||0)+'\u30FB\u5931\u6557 '+(c.failed_count||0)+'\u30FB\u5C01\u9396 '+(c.blocked_count||0)+'<div class="muted">'+e(fmtTime(c.created_at))+'</div></p>').join('')||'<p class="muted">\u5C1A\u7121\u7D00\u9304</p>')+'</div>';
    let previewData=null;
    const payload=()=>({kind:sendKind.value,
      tour_ids:sendKind.value==='announcement'?[]:[...document.querySelectorAll('.sendTour:checked')].map(x=>Number(x.value)),
      title:sendTitle.value,body:sendBody.value});
    const invalidate=()=>{
      if(previewData||sendPreviewKey){
        previewData=null;sendPreviewKey='';sendPreviewWarnings=[];
        sendPreview.innerHTML='<b>\u5167\u5BB9\u5DF2\u8B8A\u66F4\uFF0C\u8ACB\u91CD\u65B0\u9810\u89BD</b>\u4EBA\u6578\u8207\u984D\u5EA6\u5F8C\u518D\u9001\u51FA\u3002';
      }
    };
    const toggleKind=()=>{
      const ann=sendKind.value==='announcement';
      document.getElementById('sendTourBox').style.display=ann?'none':'';
      document.getElementById('sendAnnounceNote').style.display=ann?'':'none';
      invalidate();
    };
    sendKind.onchange=toggleKind;
    [sendTitle,sendBody].forEach(el=>el.addEventListener('input',invalidate));
    document.querySelectorAll('.sendTour').forEach(el=>el.addEventListener('change',invalidate));
    previewSend.onclick=async()=>{const done=busy(previewSend,'\u9810\u89BD\u4E2D\u2026');if(!done)return;
      try{const body=payload();const r=await api('POST','/api/admin/send/preview',body);
      previewData=r;sendPreviewKey=JSON.stringify(body);sendPreviewWarnings=r.warnings||[];
      const over=r.recipientCount>r.lineRemainingEstimate||r.enoughQuotaEstimate===false;
      sendPreview.innerHTML=(body.kind==='announcement'
          ?'\u65B0\u5718\u9810\u544A\u5C07\u767C\u7D66<b>\u5168\u90E8\u5DF2\u77E5\u597D\u53CB\u5171 '+r.recipientCount+' \u4EBA</b>\uFF0C\u52FE\u9078\u65C5\u904A\u5718\u4E0D\u5F71\u97FF\u6536\u4EF6\u4EBA\u3002'
          :'\u53BB\u91CD\u5F8C\u5BE6\u969B\u6536\u4EF6\uFF1A<b>'+r.recipientCount+' \u4EBA</b>\u3002')
      +'<br>\u672C\u6B21\u6263 LINE \u984D\u5EA6 '+r.recipientCount+' \u5247\uFF1B\u672C\u6708\u4F30\u7B97\u5269\u9918 '+r.lineRemainingEstimate+' \u5247\u3002'
      +(r.blockedExcluded?'<br>\u53E6\u6709 '+r.blockedExcluded+' \u4EBA\u56E0\u5C01\u9396\u5B98\u65B9\u5E33\u865F\u88AB\u6392\u9664\uFF0C\u6536\u4E0D\u5230\u9019\u5247\u8A0A\u606F\u3002':'')+(r.manualExcluded?'<br>\u53E6\u6709 '+r.manualExcluded+' \u4EBA\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u6536\u4E0D\u5230\u9019\u5247\u8A0A\u606F\uFF0C\u9700\u96FB\u8A71\u901A\u77E5\u3002':'')
      +(over?'<br><b style="color:#a3242a">\u6CE8\u610F\uFF1A\u6536\u4EF6\u4EBA\u6578\u8D85\u904E\u672C\u6708\u514D\u8CBB\u984D\u5EA6\u4F30\u7B97\u5269\u9918\uFF0C\u9001\u51FA\u53EF\u80FD\u7522\u751F\u8CBB\u7528\uFF0C\u9001\u51FA\u6642\u6703\u518D\u8DF3\u78BA\u8A8D\u3002</b>':'')
      +((r.warnings||[]).length?'<br>'+r.warnings.map(e).join('<br>'):'');
      }catch(err){showMsg(err.message,false);}finally{done();}};
    doSend.onclick=async()=>{
      const body=payload();
      if(!previewData||sendPreviewKey!==JSON.stringify(body)){showMsg('\u5167\u5BB9\u6216\u52FE\u9078\u65C5\u904A\u5718\u5DF2\u8B8A\u66F4\uFF0C\u8ACB\u5148\u91CD\u65B0\u9810\u89BD\u4EBA\u6578\u8207\u984D\u5EA6',false);return;}
      if(sendPreviewWarnings.length&&!confirm(sendPreviewWarnings.join('\\n')+'\\n\\n\u4ECD\u8981\u9001\u51FA\u55CE\uFF1F'))return;
      if(sendPreviewWarnings.length)body.confirm_price_warning=true;
      const tourNames=body.kind==='announcement'?'\u5168\u90E8\u5DF2\u77E5\u597D\u53CB'
        :D.tours.filter(t=>body.tour_ids.includes(t.id)).map(t=>t.title).join('\u3001');
      const confirmText='\u78BA\u5B9A\u79C1\u8A0A\u9001\u51FA\uFF1F\\n\u7A2E\u985E\uFF1A'+(body.kind==='announcement'?'\u65B0\u5718\u9810\u544A':'\u5718\u8CBB\uFF0F\u65C5\u904A\u5718\u901A\u77E5')
        +'\\n\u6536\u4EF6\u5C0D\u8C61\uFF1A'+tourNames+'\uFF0C\u5171 '+previewData.recipientCount+' \u4EBA'
        +(previewData.blockedExcluded?'\\n\u53E6\u6709 '+previewData.blockedExcluded+' \u4EBA\u56E0\u5C01\u9396\u5B98\u65B9\u5E33\u865F\u88AB\u6392\u9664':'')+(previewData.manualExcluded?'\\n\u53E6\u6709 '+previewData.manualExcluded+' \u4EBA\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u9700\u96FB\u8A71\u901A\u77E5':'')
        +'\\n\u6263 LINE \u984D\u5EA6 '+previewData.recipientCount+' \u5247\uFF0C\u672C\u6708\u4F30\u7B97\u5269\u9918 '+previewData.lineRemainingEstimate+' \u5247';
      if(!confirm(confirmText))return;
      const sig=JSON.stringify(body);
      if(!sendIdempotencyKey||sendKeyFor!==sig){sendIdempotencyKey=newKey();sendKeyFor=sig;}
      body.idempotency_key=sendIdempotencyKey;
      const done=busy(doSend,'\u9001\u51FA\u4E2D\u2026');if(!done)return;
      const finish=async r=>{
        sendIdempotencyKey='';sendKeyFor='';sendPreviewKey='';sendPreviewWarnings=[];previewData=null;
        showMsg(r.idempotent?'\u9019\u5247\u8A0A\u606F\u5148\u524D\u5DF2\u6210\u529F\u9001\u51FA\uFF0C\u6C92\u6709\u91CD\u8907\u767C\u9001\uFF0C\u4E5F\u6C92\u6709\u91CD\u8907\u6263\u984D\u5EA6\u3002'
          :'\u767C\u9001\u5B8C\u6210\uFF1A\u6210\u529F '+r.sent+'\u3001\u5931\u6557 '+r.failed+'\u3001\u5C01\u9396/\u7121\u6CD5\u63A8\u64AD '+r.blocked
            +(r.blockedExcluded?'\u3001\u53E6\u6709 '+r.blockedExcluded+' \u4EBA\u56E0\u5C01\u9396\u88AB\u6392\u9664':'')+(r.manualExcluded?'\u3001\u53E6\u6709 '+r.manualExcluded+' \u4EBA\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u8ACB\u6253\u96FB\u8A71\u901A\u77E5':''));
        await load(true);
      };
      try{await finish(await api('POST','/api/admin/send',body));}
      catch(err){
        if(err.code==='over_quota'&&err.data){
          const d=err.data;
          if(confirm('\u6536\u4EF6\u4EBA '+d.recipientCount+' \u4EBA\uFF0C\u8D85\u904E\u672C\u6708\u514D\u8CBB\u984D\u5EA6\u4F30\u7B97\u5269\u9918 '+d.lineRemainingEstimate+' \u5247\uFF0C\u9001\u51FA\u53EF\u80FD\u7522\u751F\u8CBB\u7528\u3002'
            +(d.blockedExcluded?'\\n\u53E6\u6709 '+d.blockedExcluded+' \u4EBA\u56E0\u5C01\u9396\u5B98\u65B9\u5E33\u865F\u88AB\u6392\u9664\u3002':'')+(d.manualExcluded?'\\n\u53E6\u6709 '+d.manualExcluded+' \u4EBA\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u9700\u96FB\u8A71\u901A\u77E5\u3002':'')
            +'\\n\\n\u78BA\u5B9A\u4ECD\u8981\u9001\u51FA\u55CE\uFF1F')){
            try{await finish(await api('POST','/api/admin/send',{...body,confirm_over_quota:true}));}
            catch(err2){showMsg(err2.message,false);}
          }else showMsg('\u5DF2\u53D6\u6D88\u9001\u51FA\uFF0C\u6C92\u6709\u6263\u984D\u5EA6',false);
        }else showMsg(err.message,false);
      }finally{done();}
    };
  }


  window.copyText=async(text,btn)=>{
    const done=busy(btn,'\u8907\u88FD\u4E2D\u2026');if(!done)return;
    try{await navigator.clipboard.writeText(text);showMsg('\u5DF2\u8907\u88FD\uFF0C\u8CBC\u5230 LINE \u50B3\u7D66\u9019\u4E00\u5718\u5BA2\u4EBA');}
    catch(_){const ta=document.createElement('textarea');ta.value=text;document.body.appendChild(ta);ta.select();
      try{document.execCommand('copy');showMsg('\u5DF2\u8907\u88FD\uFF0C\u8CBC\u5230 LINE \u50B3\u7D66\u9019\u4E00\u5718\u5BA2\u4EBA');}
      catch(e2){showMsg('\u8907\u88FD\u5931\u6557\uFF0C\u8ACB\u9577\u6309\u9023\u7D50\u624B\u52D5\u8907\u88FD',false);}ta.remove();}
    finally{done();}
  };
  window.saveGoogleFormSettings=async(btn)=>{
    const done=busy(btn,'\u5132\u5B58\u4E2D\u2026');if(!done)return;
    try{await api('POST','/api/admin/google-form-settings',
      {form_url:document.getElementById('gFormUrl').value.trim(),entry_id:document.getElementById('gEntryId').value.trim()});
      showMsg('\u5DF2\u5132\u5B58\uFF0C\u6BCF\u4E00\u5718\u7684\u5C08\u5C6C\u63A5\u9001\u8868\u55AE\u9023\u7D50\u5DF2\u7522\u751F');tab='pickup';await load(true);
    }catch(err){showMsg(err.message,false);}finally{done();}
  };
  function googleTourLinkHtml(t){
    if(!t)return '';
    if(t.google_pickup_form_link){
      return '<div class="warnbox"><b>\u300C'+e(t.title)+'\u300D\u5C08\u5C6C\u63A5\u9001\u8868\u55AE\u9023\u7D50</b>\uFF08\u65C5\u904A\u5718\u81EA\u52D5\u5E36\u597D\uFF0C\u5BA2\u4EBA\u4E0D\u7528\u6253\u5718\u540D\uFF09'
        +'<input readonly value="'+e(t.google_pickup_form_link)+'" onclick="this.select()" style="margin:8px 0">'
        +'<button class="btn small gold" type="button" onclick="copyText(\\''+e(t.google_pickup_form_link)+'\\',this)">\u8907\u88FD\u6A5F\u5834\u63A5\u9001\u8868\u55AE</button></div>';
    }
    return '<div class="warnbox">\u5C1A\u672A\u8A2D\u5B9A Google \u63A5\u9001\u8868\u55AE\u9023\u7D50\u8207\u65C5\u904A\u5718\u4EE3\u78BC entry ID\uFF0C\u8A2D\u5B9A\u5F8C\u6BCF\u4E00\u5718\u6703\u81EA\u52D5\u7522\u751F\u5C08\u5C6C\u9023\u7D50\uFF0C\u5BA2\u4EBA\u4E0D\u7528\u624B\u6253\u5718\u540D\u3002\u8A2D\u5B9A\u6B04\u5728\u6700\u5F8C\u300C\u7CFB\u7D71\u300D\u5206\u9801\u7684\u300CGoogle \u8868\u55AE\u5F85\u78BA\u8A8D\u300D\u5361\u7247\u3002</div>';
  }
  window.savePickupDefaults=async(btn)=>{
    const done=busy(btn,'\u5132\u5B58\u4E2D\u2026');if(!done)return;
    try{await api('POST','/api/admin/pickup-sheet-defaults',{
      pickup_contact_name:document.getElementById('sdContact').value,
      pickup_contact_phone:document.getElementById('sdContactPhone').value});
      showMsg('\u914D\u8ECA\u8868\u5E38\u7528\u8CC7\u8A0A\u5DF2\u5132\u5B58\uFF0C\u4E4B\u5F8C\u6BCF\u5718\u8A02\u8ECA\u4EBA\u3001\u96FB\u8A71\u7559\u7A7A\u5C31\u81EA\u52D5\u5E36\u5165\uFF0C\u4E0D\u7528\u6BCF\u6B21\u586B');
      tab='pickup';await load(true);
    }catch(err){showMsg(err.message,false);}finally{done();}
  };
  function pickupDefaultsHtml(){
    const sd=D.pickupSheetDefaults||{};
    return '<div class="card"><h3>\u914D\u8ECA\u8868\u5E38\u7528\u8CC7\u8A0A\uFF08\u8A2D\u5B9A\u4E00\u6B21\uFF0C\u6BCF\u5718\u81EA\u52D5\u5E36\u5165\uFF09</h3>'
      +'<p class="muted">\u8A02\u8ECA\u4EBA\u3001\u96FB\u8A71\u9019\u4E9B\u6BCF\u5718\u90FD\u4E00\u6A23\u7684\u8CC7\u8A0A\u5728\u9019\u88E1\u586B\u4E00\u6B21\u5C31\u597D\u3002\u4E4B\u5F8C\u532F\u51FA\u9001\u6A5F\u8868\uFF0F\u63A5\u6A5F\u8868\u6642\uFF0C\u8A72\u5718\u8A02\u8ECA\u4EBA\u3001\u96FB\u8A71\u7559\u7A7A\u6703\u81EA\u52D5\u7528\u9019\u88E1\u7684\u5E38\u7528\u503C\uFF1B\u67D0\u4E00\u5718\u4E0D\u4E00\u6A23\uFF0C\u5728\u300C\u914D\u8ECA\u8868\u8868\u982D\u300D\u5206\u9801\u586B\u4E86\u5C31\u4EE5\u8A72\u5718\u70BA\u6E96\u3002\u6A5F\u5834\u3001\u8ECA\u7A2E\u8207\u822A\u73ED\u8CC7\u8A0A\u4E5F\u5728\u300C\u914D\u8ECA\u8868\u8868\u982D\u300D\u5206\u9801\u9010\u5718\u586B\u3002</p>'
      +'<div class="row"><div><label>\u8A02\u8ECA\u4EBA\uFF0F\u806F\u7D61\u4EBA</label><input id="sdContact" maxlength="80" value="'+e(sd.pickup_contact_name||'')+'"></div>'
      +'<div><label>\u806F\u7D61\u96FB\u8A71</label><input id="sdContactPhone" maxlength="40" inputmode="tel" value="'+e(sd.pickup_contact_phone||'')+'"></div></div>'
      +(sd.pickup_contact_phone?'<p class="muted">\u5E38\u7528\u806F\u7D61\u96FB\u8A71\uFF1A'+phoneLink(sd.pickup_contact_phone)+'\uFF08\u9EDE\u865F\u78BC\u53EF\u76F4\u63A5\u64A5\u6253\uFF09</p>':'')
      +'<button class="btn" type="button" onclick="savePickupDefaults(this)">\u5132\u5B58\u5E38\u7528\u8CC7\u8A0A</button></div>';
  }
  function googleImportsHtml(){
    const imports=D.googleImports||[];
    const pending=imports.filter(g=>g.status==='pending');
    const matched=imports.filter(g=>g.status==='matched').slice(0,10);
    const tours=D.tours.filter(t=>t.status!=='archived');
    let h='<div class="card" id="googleImportsCard"><h3>Google \u8868\u55AE\u5F85\u78BA\u8A8D'+(pending.length?'\uFF08'+pending.length+' \u7B46\uFF09':'')+'</h3>'
      +'<p class="muted">\u4E32\u63A5\u72C0\u614B\uFF1A'+(D.googleImportConfigured?'<span class="badge ok">\u5DF2\u8A2D\u5B9A</span>':'<span class="badge red">\u672A\u8A2D\u5B9A</span> \u8ACB\u5148\u5728 Cloudflare \u8A2D\u5B9A secret GOOGLE_IMPORT_SECRET\uFF0C\u4E26\u5728 Google \u8868\u55AE Apps Script \u5C6C\u6027\u586B\u540C\u4E00\u4E32\uFF08\u6B65\u9A5F\u898B README\uFF09\uFF0C\u8A2D\u5B9A\u524D\u8868\u55AE\u9001\u51FA\u6703\u88AB\u5F8C\u53F0\u64CB\u4E0B\u3002')
      +'<br>\u5BA2\u4EBA\u586B Google \u63A5\u9001\u8868\u55AE\u5F8C\u81EA\u52D5\u50B3\u9032\u4F86\uFF1A\u7528\u6BCF\u5718\u5C08\u5C6C\u9023\u7D50\u586B\u7684\uFF0C\u65C5\u904A\u5718\u81EA\u52D5\u9396\u5B9A\u8A72\u5718\u3001\u518D\u7528\u624B\u6A5F\u5C0D\u767B\u8A18\u5BA2\u4EBA\uFF1B\u5C0D\u4E0D\u4E0A\u653E\u9019\u88E1\u7531\u4F60\u6307\u5B9A\uFF0C\u4E0D\u6703\u4E82\u914D\u3001\u4E5F\u4E0D\u6703\u4E32\u5230\u5225\u5718\u3002\u914D\u8ECA\u5F8C\u532F\u51FA\u4F86\u56DE\u914D\u8ECA\u8868 Excel \u81EA\u5DF1\u767C\u5BA2\u4EBA\uFF0C\u8F38\u51FA\u4E0D\u7D93 Google \u8A66\u7B97\u8868\u3002</p>'
      +'<h4>\u6BCF\u5718\u5C08\u5C6C\u8868\u55AE\u9023\u7D50\u8A2D\u5B9A</h4>'
      +'<p class="muted">\u8868\u55AE\u5148\u52A0\u4E00\u500B\u77ED\u7B54\u6B04\u4F4D\uFF0C\u6A19\u984C\u300C\u65C5\u904A\u5718\u4EE3\u78BC\u300D\uFF08\u5DF2\u7D93\u8A2D\u5B9A\u597D\u7684\u8868\u55AE\u4E0D\u7528\u6539\u6A19\u984C\uFF09\u3002\u518D\u5230\u8868\u55AE\u53F3\u4E0A\u300C\u22EE\u300D\u2192\u300C\u53D6\u5F97\u9810\u5148\u586B\u5165\u7684\u9023\u7D50\u300D\uFF0C\u5728\u300C\u65C5\u904A\u5718\u4EE3\u78BC\u300D\u96A8\u4FBF\u586B\u4E00\u500B\u5B57\u7522\u751F\u9023\u7D50\uFF0C\u9023\u7D50\u88E1 entry. \u5F8C\u9762\u7684\u6578\u5B57\u5C31\u662F entry ID\uFF0C\u586B\u5230\u4E0B\u9762\u3002\u4E4B\u5F8C\u6BCF\u4E00\u5718\u81EA\u52D5\u7522\u751F\u5C08\u5C6C\u9023\u7D50\uFF0C\u8907\u88FD\u8CBC LINE \u7D66\u8A72\u5718\u5BA2\u4EBA\u5373\u53EF\u3002</p>'
      +'<label>Google \u63A5\u9001\u8868\u55AE\u9023\u7D50\uFF08\u4F60\u8207\u7238\u7238\u5171\u7528\u5E33\u865F\u90A3\u4EFD\uFF09</label><input id="gFormUrl" type="url" inputmode="url" maxlength="2000" placeholder="https://docs.google.com/forms/d/e/\u2026/viewform" value="'+e((D.googleFormSettings||{}).formUrl||'')+'">'
      +'<label>\u65C5\u904A\u5718\u4EE3\u78BC\u6B04\u4F4D entry ID\uFF08\u6578\u5B57\uFF0C\u6216\u76F4\u63A5\u8CBC\u9810\u5148\u586B\u5165\u7684\u9023\u7D50\uFF09</label><input id="gEntryId" maxlength="2000" placeholder="\u4F8B\uFF1A123456789 \u6216 entry.123456789" value="'+e((D.googleFormSettings||{}).entryId||'')+'">'
      +'<button class="btn" type="button" onclick="saveGoogleFormSettings(this)">\u5132\u5B58\u8868\u55AE\u9023\u7D50\u8A2D\u5B9A</button>'
      +((D.googleFormSettings||{}).formUrl?'':'<p class="muted"><span class="badge red">\u5C1A\u672A\u8A2D\u5B9A</span> \u8A2D\u5B9A\u524D\u6C92\u6709\u6BCF\u5718\u5C08\u5C6C\u9023\u7D50\uFF0C\u5BA2\u4EBA\u624B\u6253\u5718\u540D\u5BB9\u6613\u5C0D\u4E0D\u8D77\u4F86\u3002</p>');
    if(!pending.length) h+='<p class="muted">\u76EE\u524D\u6C92\u6709\u5F85\u78BA\u8A8D\u7684 Google \u8868\u55AE\u3002</p>';
    for(const g of pending){
      h+='<div class="card"><b>'+e(g.name)+'</b> <span class="muted">'+phoneLink(g.phone)+'</span> '
        +'<span class="badge '+(g.need_pickup?'':'ok')+'">'+(g.need_pickup?'\u9700\u8981\u63A5\u9001':'\u4E0D\u9700\u8981\u63A5\u9001')+'</span>'
        +'<div class="muted">'+(g.tour_code?'<span class="badge ok badge-wrap">\u5C08\u5C6C\u9023\u7D50\u30FB'+e(g.target_tour_title||('\u65C5\u904A\u5718\u4EE3\u78BC '+g.tour_code))+'</span> ':'')
        +'\u8868\u55AE\u65C5\u904A\u5718\uFF1A'+e(g.tour_hint||'\uFF08\u672A\u586B\uFF09')+(g.depart_hint?'\u30FB\u51FA\u767C\u65E5\u671F\uFF1A'+e(g.depart_hint):'')
        +'<br>'+g.people+' \u4EBA\u30FB\u884C\u674E '+g.luggage+' \u4EF6'+(g.address?'<br>\u5730\u5740\uFF1A'+e(g.address):(g.need_pickup?'<br>\u5730\u5740\u672A\u586B\uFF08\u5730\u5740\u5F85\u88DC\uFF09':''))
        +(g.note?'<br>\u7279\u6B8A\u9700\u6C42\uFF1A'+e(g.note):'')+'<br>'+e(fmtTime(g.created_at))+'</div>'
        +'<div class="row"><div><label>\u9078\u65C5\u904A\u5718</label><select id="gTour-'+g.id+'" onchange="googleTourChange('+g.id+')"><option value="">\u8ACB\u9078\u65C5\u904A\u5718</option>'
        +tours.map(t=>'<option value="'+t.id+'"'+(g.target_tour_id&&Number(g.target_tour_id)===t.id?' selected':'')+'>'+e(t.title)+'\uFF08'+e(zh(t.status))+'\uFF09</option>').join('')+'</select></div>'
        +'<div><label>\u767B\u8A18\u5BA2\u4EBA</label><select id="gReg-'+g.id+'"><option value="">\u5148\u9078\u65C5\u904A\u5718</option></select></div></div>'
        +'<button class="btn small green" onclick="googleAssign('+g.id+',this)">\u6307\u5B9A\u9019\u4F4D\u5BA2\u4EBA\u4E26\u5957\u7528\u63A5\u9001</button> '
        +'<button class="btn small alt" onclick="googleIgnore('+g.id+',this)">\u5FFD\u7565\u9019\u7B46</button></div>';
    }
    if(matched.length){
      h+='<h4>\u6700\u8FD1\u5DF2\u81EA\u52D5\u914D\u5C0D</h4>'+matched.map(g=>'<p><b>'+e(g.name)+'</b>\u30FB'+e(g.matched_tour_title||'')+'\u30FB'
        +(g.need_pickup?'\u9700\u8981\u63A5\u9001':'\u4E0D\u9700\u8981\u63A5\u9001')+' <span class="muted">'+e(fmtTime(g.updated_at))+'</span></p>').join('');
    }
    return h+'</div>';
  }
  // Google \u5361\u653E\u5728\u6700\u5F8C\u300C\u7CFB\u7D71\u300D\u5206\u9801\uFF1B\u6709\u5F85\u78BA\u8A8D\u6642\u300C\u7CFB\u7D71\u300D\u5206\u9801\u6309\u9215\u7D05\u5B57\u986F\u793A\u7B46\u6578\u3002
  // \u91CD\u7E6A\u524D\u4FDD\u7559\u672A\u5132\u5B58\u7684\u8A2D\u5B9A\u6B04\u8207\u5F85\u78BA\u8A8D\u9078\u64C7\uFF0C\u5207\u5206\u9801\u4E0D\u6703\u6D17\u6389\u6253\u5230\u4E00\u534A\u7684\u5167\u5BB9\u3002
  function renderGoogleImports(){
    const slot=document.getElementById('googleImportsSlot');if(!slot||!D)return;
    const keep={};
    slot.querySelectorAll('input,select').forEach(el=>{if(el.id)keep[el.id]=el.value;});
    slot.innerHTML=googleImportsHtml();
    for(const [id,value] of Object.entries(keep)){
      const el=document.getElementById(id);if(!el)continue;
      if(el.tagName==='SELECT'&&id.startsWith('gTour-')&&value){
        el.value=value;googleTourChange(id.slice(6));
        const reg=document.getElementById('gReg-'+id.slice(6));
        if(reg&&keep[reg.id])reg.value=keep[reg.id];
      }else if(el.tagName==='INPUT'){
        // \u8A2D\u5B9A\u6B04\u53EA\u5728\u4F7F\u7528\u8005\u6539\u904E\uFF08\u8207\u5DF2\u5B58\u503C\u4E0D\u540C\uFF09\u6642\u4FDD\u7559\uFF0C\u907F\u514D\u84CB\u6389\u525B\u5132\u5B58\u7684\u65B0\u503C
        const saved=id==='gFormUrl'?((D.googleFormSettings||{}).formUrl||'')
          :id==='gEntryId'?((D.googleFormSettings||{}).entryId||''):null;
        if(saved===null||value!==saved)el.value=value;
      }
    }
    slot.querySelectorAll('select[id^="gTour-"]').forEach(sel=>{
      const id=sel.id.slice(6),reg=document.getElementById('gReg-'+id);
      if(sel.value&&reg&&reg.options.length<=1){
        googleTourChange(id);
        if(keep[reg.id])reg.value=keep[reg.id];
      }
    });
  }
  window.googleTourChange=id=>{
    const tid=document.getElementById('gTour-'+id).value;
    const sel=document.getElementById('gReg-'+id);
    const regs=D.registrations.filter(r=>String(r.tour_id)===tid);
    sel.innerHTML=regs.length?regs.map(r=>'<option value="'+r.id+'">'+e(r.real_name)+'\u30FB'+e(r.phone)+'\u30FB'+r.people+' \u4EBA</option>').join('')
      :'<option value="">\u9019\u4E00\u5718\u5C1A\u7121\u767B\u8A18\u5BA2\u4EBA</option>';
  };
  window.googleAssign=async(id,btn)=>{
    const regId=document.getElementById('gReg-'+id).value;
    if(!regId){showMsg('\u8ACB\u5148\u9078\u65C5\u904A\u5718\u548C\u767B\u8A18\u5BA2\u4EBA',false);return;}
    const done=busy(btn,'\u5957\u7528\u4E2D\u2026');if(!done)return;
    try{const r=await api('POST','/api/admin/google-imports/'+id+'/assign',{registration_id:Number(regId)});
      showMsg('\u5DF2\u6307\u5B9A\u5BA2\u4EBA\u4E26\u5957\u7528\u4F86\u56DE\u63A5\u9001\uFF08'+r.tourTitle+'\uFF09\uFF0C\u5230\u63A5\u9001\u6E05\u55AE\u6392\u8ECA');
      tab='pickup';await load(true);
    }catch(err){showMsg(err.message,false);}finally{done();}
  };
  window.googleIgnore=async(id,btn)=>{
    if(!confirm('\u5FFD\u7565\u9019\u7B46 Google \u8868\u55AE\uFF1F\u5BA2\u4EBA\u63A5\u9001\u4E0D\u6703\u88AB\u5EFA\u7ACB\uFF0C\u4E4B\u5F8C\u91CD\u586B\u8868\u55AE\u6703\u518D\u9032\u4F86\u3002'))return;
    const done=busy(btn,'\u8655\u7406\u4E2D\u2026');if(!done)return;
    try{await api('POST','/api/admin/google-imports/'+id+'/ignore',{});
      showMsg('\u5DF2\u5FFD\u7565\u9019\u7B46');tab='pickup';await load(true);
    }catch(err){showMsg(err.message,false);}finally{done();}
  };

  let assignDrafts={},pickPreviewData=null;
  function invalidatePickPreview(){
    if(pickPreviewData||pickPreviewKey){
      pickPreviewData=null;pickPreviewKey='';
      const m=document.getElementById('pickMsg');
      if(m)m.innerHTML='<b>\u6392\u8ECA\u6216\u9078\u64C7\u5DF2\u8B8A\u66F4\uFF0C\u8ACB\u91CD\u65B0\u9810\u89BD</b>\u5F85\u901A\u77E5\u4EBA\u6578\u8207\u984D\u5EA6\u5F8C\u518D\u901A\u77E5\u3002';
    }
  }
  function flightTimeRangeText(depart,arrive){
    let d=String(depart||'').trim(),a=String(arrive||'').trim();
    const m=d.match(/^(d{1,2}:d{2})s*[-~\uFF0D]s*(d{1,2}:d{2})$/);
    if(m&&!a){d=m[1];a=m[2];}
    d=d.replace(/s*\u51FA\u767C$/,'');a=a.replace(/s*\u62B5\u9054$/,'');
    if(d.endsWith('\u62B5\u9054')&&!a){a=d.replace(/s*\u62B5\u9054$/,'');d='';}
    return d&&a?d+'-'+a:(d||a||'');
  }
  function pickupFlightInfoHtml(t,leg){
    if(!t)return '<span class="muted">\u5C1A\u672A\u586B\u822A\u73ED\u8CC7\u8A0A\uFF0C\u53EF\u5230\u300C\u914D\u8ECA\u8868\u8868\u982D\u300D\u5206\u9801\u88DC\u4E0A</span>';
    const out=leg==='out';
    const parts=[];
    const date=out?t.departure_date:t.return_date;
    const airline=out?t.out_airline:t.back_airline;
    const flightNo=out?t.out_flight_no:t.back_flight_no;
    const route=out?t.out_route:t.back_route;
    const flightTime=flightTimeRangeText(out?t.out_flight_time:t.back_flight_time,out?t.out_flight_arrive_time:t.back_flight_arrive_time);
    if(date)parts.push((out?'\u51FA\u767C\u65E5\u671F ':'\u56DE\u7A0B\u65E5\u671F ')+'<b>'+e(date)+'</b>');
    if(airline)parts.push(e(airline));
    if(flightNo)parts.push('\u822A\u73ED <b>'+e(flightNo)+'</b>');
    if(route)parts.push(e(route));
    if(flightTime)parts.push('\u822A\u73ED\u6642\u9593 <b>'+e(flightTime)+'</b>');
    if(out&&t.airport_report_time)parts.push('\u6A5F\u5834\u5831\u5230\u6642\u9593 <b>'+e(t.airport_report_time)+'</b>');
    const hasFlight=airline||flightNo||route||flightTime||(out&&t.airport_report_time);
    if(!parts.length)return '<span class="muted">\u5C1A\u672A\u586B\u822A\u73ED\u8CC7\u8A0A\uFF0C\u53EF\u5230\u300C\u914D\u8ECA\u8868\u8868\u982D\u300D\u5206\u9801\u88DC\u4E0A</span>';
    return '\u2708 <b>'+(out?'\u9001\u6A5F':'\u63A5\u6A5F')+'</b> '+parts.join('\u30FB')+(hasFlight?'':' <span class="muted">\u5C1A\u672A\u586B\u822A\u73ED\u8CC7\u8A0A\uFF0C\u53EF\u5230\u300C\u914D\u8ECA\u8868\u8868\u982D\u300D\u5206\u9801\u88DC\u4E0A</span>');
  }
  function pickupFlightsHtml(t){
    return '<div>'+pickupFlightInfoHtml(t,'out')+'</div><div>'+pickupFlightInfoHtml(t,'back')+'</div>';
  }

  function renderSheetHeader(){
    const sd=D.pickupSheetDefaults||{};
    const ph=(v,fallback)=>v?'\u5E38\u7528\uFF1A'+v+'\uFF08\u7559\u7A7A\u81EA\u52D5\u7528\u5E38\u7528\uFF09':fallback;
    panel.innerHTML='<div class="card" id="sheetHeaderCard"><h2>\u914D\u8ECA\u8868\u8868\u982D</h2>'
    +'<p class="muted">\u958B\u65C5\u904A\u5718\u5831\u540D\u6642\u822A\u73ED\u53EF\u80FD\u9084\u6C92\u51FA\u4F86\uFF0C\u5148\u4E0D\u7528\u586B\uFF1B\u822A\u73ED\u78BA\u5B9A\u5F8C\u518D\u5230\u9019\u88E1\u88DC\uFF0C\u4E0D\u5F71\u97FF\u5831\u540D\u3002\u8868\u982D\u53EA\u5728\u9019\u88E1\u586B\uFF0C\u5132\u5B58\u5F8C\u914D\u8ECA\u8868 Excel\u3001\u6392\u8ECA\u9801\u822A\u73ED\u8CC7\u8A0A\u8207\u63A5\u9001\u901A\u77E5\u90FD\u6703\u540C\u6B65\u3002</p>'
    +'<label>\u65C5\u904A\u5718</label><select id="hdrTour" aria-label="\u65C5\u904A\u5718">'+tourOptions(pickupTourId)+'</select>'
    +'<div id="hdrFlightHint" style="margin-top:10px"></div>'
    +'<h3>\u8A02\u8ECA\u8CC7\u8A0A</h3>'
    +'<div class="row"><div><label>\u8A02\u8ECA\u4EBA\uFF0F\u806F\u7D61\u4EBA</label><input id="hdrContact" maxlength="80" placeholder="'+e(ph(sd.pickup_contact_name,''))+'"></div><div><label>\u806F\u7D61\u96FB\u8A71</label><input id="hdrContactPhone" maxlength="40" inputmode="tel" placeholder="'+e(ph(sd.pickup_contact_phone,''))+'"></div></div>'
    +'<p class="muted" id="hdrContactPhoneLink"></p>'
    +'<div class="row"><div><label>\u6A5F\u5834\u822A\u7AD9</label><select id="hdrAirport" onchange="syncAirportCustomEl(this)">'+airportOptions('\u672A\u9078')+'</select>'+airportCustomInput('hdrAirportCustom')+'</div><div><label>\u6240\u9700\u8ECA\u7A2E\uFF08\u9078\u586B\uFF0C\u6BCF\u5718\u586B\uFF09</label><input id="hdrVehicleType" maxlength="80" placeholder="\u4F8B\uFF1A\u4E5D\u4EBA\u5EA7"></div></div>'
    +'<h3>\u9001\u6A5F\u822A\u73ED</h3>'
    +'<div class="row"><div><label>\u9001\u6A5F\u65E5\u671F\uFF08\u51FA\u767C\u65E5\u671F\uFF09</label><input id="hdrDepDate" type="date"></div><div><label>\u6A5F\u5834\u5831\u5230\u6642\u9593</label><input id="hdrReportTime" maxlength="40" inputmode="numeric" placeholder="\u4F8B\uFF1A06:30"></div></div>'
    +'<div class="row"><div><label>\u9001\u6A5F\u822A\u7A7A\u516C\u53F8</label><select id="hdrOutAirline" onchange="syncAirportCustomEl(this)">'+airlineOptions()+'</select>'+airlineCustomInput('hdrOutAirlineCustom')+'</div><div><label>\u9001\u6A5F\u822A\u73ED\u865F</label><input id="hdrOutFlightNo" maxlength="40"></div></div>'
    +routeBuilderHtml('hdrOutRoute','out')
    +'<div class="row"><div><label>\u822A\u73ED\u51FA\u767C\u6642\u9593\uFF08\u9001\u6A5F\u30FB\u98DB\u6A5F\uFF0C24\u5C0F\u6642\u5236\uFF09</label><input id="hdrOutFlightTime" maxlength="40" inputmode="numeric" placeholder="\u4F8B\uFF1A08:30"></div><div><label>\u822A\u73ED\u62B5\u9054\u6642\u9593\uFF08\u9001\u6A5F\u30FB\u98DB\u6A5F\uFF0C24\u5C0F\u6642\u5236\uFF09</label><input id="hdrOutFlightArriveTime" maxlength="40" inputmode="numeric" placeholder="\u4F8B\uFF1A11:30"></div></div>'
    +'<h3>\u63A5\u6A5F\u822A\u73ED</h3>'
    +'<div class="row"><div><label>\u63A5\u6A5F\u65E5\u671F\uFF08\u56DE\u7A0B\u65E5\u671F\uFF09</label><input id="hdrRetDate" type="date"></div></div>'
    +'<div class="row"><div><label>\u63A5\u6A5F\u822A\u7A7A\u516C\u53F8</label><select id="hdrBackAirline" onchange="syncAirportCustomEl(this)">'+airlineOptions()+'</select>'+airlineCustomInput('hdrBackAirlineCustom')+'</div><div><label>\u63A5\u6A5F\u822A\u73ED\u865F</label><input id="hdrBackFlightNo" maxlength="40"></div></div>'
    +routeBuilderHtml('hdrBackRoute','back')
    +'<div class="row"><div><label>\u822A\u73ED\u51FA\u767C\u6642\u9593\uFF08\u63A5\u6A5F\u30FB\u98DB\u6A5F\uFF0C24\u5C0F\u6642\u5236\uFF09</label><input id="hdrBackFlightTime" maxlength="40" inputmode="numeric" placeholder="\u4F8B\uFF1A15:30"></div><div><label>\u822A\u73ED\u62B5\u9054\u6642\u9593\uFF08\u63A5\u6A5F\u30FB\u98DB\u6A5F\uFF0C24\u5C0F\u6642\u5236\uFF09</label><input id="hdrBackFlightArriveTime" maxlength="40" inputmode="numeric" placeholder="\u4F8B\uFF1A18:30"></div></div>'
    +'<label>\u81EA\u884C\u524D\u5F80\u96C6\u5408\u8CC7\u8A0A\uFF08\u9078\u586B\uFF0C\u7559\u7A7A\u4F9D\u6A5F\u5834\u81EA\u52D5\u7522\u751F\uFF09</label><textarea id="hdrSelfArrive" maxlength="500" placeholder="\u7559\u7A7A\u81EA\u52D5\u7522\u751F\u300C\u81EA\u884C\u524D\u5F80\u25CB\u25CB\u6A5F\u5834\u96C6\u5408\u5831\u5230\u300D\uFF1B\u6709\u7279\u5225\u96C6\u5408\u65B9\u5F0F\u518D\u586B\u9019\u88E1\u8986\u84CB"></textarea>'
    +'<p class="muted">\u8A02\u8ECA\u4EBA\u3001\u806F\u7D61\u96FB\u8A71\u7559\u7A7A\u6642\u532F\u51FA\u81EA\u52D5\u7528\u5E38\u7528\u8CC7\u8A0A\uFF1B\u9019\u4E00\u5718\u586B\u4E86\u4EE5\u9019\u4E00\u5718\u70BA\u6E96\u3002\u822A\u73ED\u51FA\u767C\uFF0F\u62B5\u9054\u6642\u9593\u662F\u98DB\u6A5F\u6642\u9593\uFF0C\u4E0D\u662F\u53F8\u6A5F\u63A5\u9001\u6642\u9593\uFF0C\u532F\u51FA\u986F\u793A\u300C\u51FA\u767C-\u62B5\u9054\u300D\u3002\u806F\u7D61\u96FB\u8A71\u53EA\u51FA\u73FE\u5728\u532F\u51FA\u7684\u914D\u8ECA\u8868\uFF0C\u4E0D\u6703\u986F\u793A\u7D66\u5BA2\u4EBA\u3002</p>'
    +'<button class="btn green" id="saveSheetHeader" type="button" style="width:100%;min-height:56px;font-size:19px">\u5132\u5B58\u914D\u8ECA\u8868\u8868\u982D</button></div>';
    const card=document.getElementById('sheetHeaderCard');
    const updateHdrPhoneLink=()=>{const effective=(hdrContactPhone.value||'').trim()||(sd.pickup_contact_phone||'');
      const source=(hdrContactPhone.value||'').trim()?'\u672C\u5718\u806F\u7D61\u96FB\u8A71':'\u5E38\u7528\u806F\u7D61\u96FB\u8A71\uFF08\u672C\u5718\u7559\u7A7A\u81EA\u52D5\u5E36\u5165\uFF09';
      hdrContactPhoneLink.innerHTML=effective?source+'\uFF1A'+phoneLink(effective)+'\uFF08\u9EDE\u865F\u78BC\u53EF\u76F4\u63A5\u64A5\u6253\uFF09':'\u5C1A\u672A\u586B\u806F\u7D61\u96FB\u8A71\u3002';};
    hdrContactPhone.addEventListener('input',updateHdrPhoneLink);
    let snapshot='';
    const fill=()=>{
      const t=D.tours.find(x=>String(x.id)===hdrTour.value);
      if(!t){hdrFlightHint.innerHTML='<div class="warnbox">\u5C1A\u7121\u65C5\u904A\u5718\uFF0C\u8ACB\u5148\u5230\u300C\u65C5\u904A\u5718\u300D\u5206\u9801\u65B0\u589E\u3002</div>';saveSheetHeader.disabled=true;snapshot='';return;}
      saveSheetHeader.disabled=false;
      pickupTourId=hdrTour.value;try{localStorage.setItem('wang-pickup-tour-id',pickupTourId);}catch(_){}
      const hasFlight=!!(t.out_airline||t.out_flight_no||t.out_route||t.out_flight_time||t.back_airline||t.back_flight_no||t.back_route||t.back_flight_time);
      hdrFlightHint.innerHTML=hasFlight
        ?'<div class="okbox">\u300C'+e(t.title)+'\u300D\u822A\u73ED\u8CC7\u8A0A\u5DF2\u586B\uFF0C\u53EF\u5728\u9019\u88E1\u4FEE\u6539\u3002</div>'
        :'<div class="warnbox">\u300C'+e(t.title)+'\u300D\u5C1A\u672A\u586B\u822A\u73ED\u8CC7\u8A0A\u3002\u6C92\u95DC\u4FC2\uFF0C\u5831\u540D\u7167\u5E38\u958B\u653E\uFF0C\u822A\u73ED\u78BA\u5B9A\u5F8C\u518D\u56DE\u4F86\u586B\u5C31\u597D\u3002</div>';
      hdrDepDate.value=t.departure_date||'';hdrRetDate.value=t.return_date||'';
      hdrContact.value=t.pickup_contact_name||'';hdrContactPhone.value=t.pickup_contact_phone||'';
      updateHdrPhoneLink();
      hdrAirport.innerHTML=airportOptions('\u672A\u9078',t.pickup_airport||'');hdrAirportCustom.value=AIRPORTS.includes(t.pickup_airport)?'':(t.pickup_airport||'');syncAirportCustom('hdrAirport','hdrAirportCustom');
      hdrVehicleType.value=t.pickup_vehicle_type||'';
      hdrOutAirline.innerHTML=airlineOptions(t.out_airline||'');hdrOutAirlineCustom.value=AIRLINES.includes(t.out_airline)?'':(t.out_airline||'');syncAirportCustom('hdrOutAirline','hdrOutAirlineCustom');
      hdrOutFlightNo.value=t.out_flight_no||'';setRouteBuilder('hdrOutRoute','out',t.out_route||'');
      hdrOutFlightTime.value=t.out_flight_time||'';hdrOutFlightArriveTime.value=t.out_flight_arrive_time||'';hdrReportTime.value=t.airport_report_time||'';
      hdrBackAirline.innerHTML=airlineOptions(t.back_airline||'');hdrBackAirlineCustom.value=AIRLINES.includes(t.back_airline)?'':(t.back_airline||'');syncAirportCustom('hdrBackAirline','hdrBackAirlineCustom');
      hdrBackFlightNo.value=t.back_flight_no||'';setRouteBuilder('hdrBackRoute','back',t.back_route||'');
      hdrBackFlightTime.value=(t.back_flight_time||'').replace(/s*\u62B5\u9054$/,'');
      hdrBackFlightArriveTime.value=t.back_flight_arrive_time||(/\u62B5\u9054$/.test(t.back_flight_time||'')?(t.back_flight_time||'').replace(/s*\u62B5\u9054$/,''):'');
      if(/\u62B5\u9054$/.test(t.back_flight_time||'')&&!t.back_flight_arrive_time)hdrBackFlightTime.value='';
      hdrSelfArrive.value=t.self_arrive_info||'';
      snapshot=modalState(card);
    };
    if(pickupTourId&&[...hdrTour.options].some(o=>o.value===pickupTourId))hdrTour.value=pickupTourId;
    fill();
    hdrTour.onchange=()=>{
      if(snapshot&&modalState(card)!==snapshot&&!confirm('\u8868\u982D\u5C1A\u672A\u5132\u5B58\uFF0C\u63DB\u65C5\u904A\u5718\u6703\u907A\u5931\u4FEE\u6539\u3002\u78BA\u5B9A\u63DB\u5718\uFF1F')){
        hdrTour.value=pickupTourId;return;
      }
      fill();
    };
    saveSheetHeader.onclick=async()=>{const done=busy(saveSheetHeader,'\u5132\u5B58\u4E2D\u2026');if(!done)return;
      try{const body={departure_date:hdrDepDate.value,return_date:hdrRetDate.value,
        pickup_contact_name:hdrContact.value,pickup_contact_phone:hdrContactPhone.value,
        pickup_airport:airportFieldValue('hdrAirport','hdrAirportCustom'),pickup_vehicle_type:hdrVehicleType.value,
        out_airline:airlineFieldValue('hdrOutAirline','hdrOutAirlineCustom','\u9001\u6A5F\u822A\u7A7A\u516C\u53F8'),out_flight_no:hdrOutFlightNo.value,
        out_route:routeFieldValue('hdrOutRoute','out','\u9001\u6A5F'),out_flight_time:hdrOutFlightTime.value,out_flight_arrive_time:hdrOutFlightArriveTime.value,
        airport_report_time:hdrReportTime.value,
        back_airline:airlineFieldValue('hdrBackAirline','hdrBackAirlineCustom','\u63A5\u6A5F\u822A\u7A7A\u516C\u53F8'),back_flight_no:hdrBackFlightNo.value,
        back_route:routeFieldValue('hdrBackRoute','back','\u63A5\u6A5F'),back_flight_time:hdrBackFlightTime.value,back_flight_arrive_time:hdrBackFlightArriveTime.value,
        self_arrive_info:hdrSelfArrive.value};
        await api('PUT','/api/admin/tours/'+hdrTour.value+'/pickup-sheet-header',body);
        showMsg('\u914D\u8ECA\u8868\u8868\u982D\u5DF2\u5132\u5B58\uFF0C\u914D\u8ECA\u8868\u3001\u6392\u8ECA\u8207\u901A\u77E5\u6703\u540C\u6B65');
        await load(true);
      }catch(err){showMsg(err.message,false);}finally{done();}};
  }
  function renderPickup(){
    panel.innerHTML='<div class="pickup-sticky"><h2>\u6A5F\u5834\u63A5\u9001\u6392\u8ECA\uFF08\u9001\uFF0B\u63A5\u540C\u4E00\u53F0\u8ECA\uFF09</h2><div class="pickup-filter-row"><div class="pickup-tour-field"><label>\u65C5\u904A\u5718</label><select id="pTour" aria-label="\u65C5\u904A\u5718">'+tourOptions()+'</select></div><button class="btn green pickup-export-btn" type="button" id="pickupExportBtn">\u532F\u51FA\u914D\u8ECA\u8868 Excel</button></div><div class="pickup-flight" id="pickupFlightInfo"></div></div>'
    +'<div class="card"><p class="muted">\u6BCF\u4E00\u5718\u9001\u6A5F\u8207\u63A5\u6A5F\u7D81\u5B9A\u540C\u4E00\u500B\u5730\u5740\u3001\u540C\u4E00\u53F0\u8ECA\u3001\u540C\u4E00\u4F4D\u53F8\u6A5F\uFF0C\u4E0D\u80FD\u55AE\u8D9F\uFF1B\u4EFB\u4E00\u6BB5\u6307\u6D3E\u6216\u53D6\u6D88\u8ECA\u8F1B\uFF0C\u53E6\u4E00\u6BB5\u81EA\u52D5\u540C\u6B65\u3002\u9001\u6A5F\u9010\u4F4D\u6392\u63A5\u9001\u9806\u5E8F\u8207\u6642\u9593\uFF1B\u63A5\u6A5F\u4E0D\u6392\u6642\u9593\u4E5F\u4E0D\u6392\u9806\u5E8F\uFF0C\u5BA2\u4EBA\u6A5F\u5834\u96C6\u5408\u4E0A\u8ECA\u3002\u4E0D\u540C\u5718\u4E0D\u5171\u7528\u3002</p>'
    +'<div id="googleTourLinkBox"></div>'
    +'<p class="muted">\u914D\u8ECA\u5B8C\u6210\u5F8C\u6309\u4E0A\u65B9\u300C\u532F\u51FA\u914D\u8ECA\u8868 Excel\u300D\uFF0C\u9078\u54EA\u4E00\u5718\u5C31\u532F\u51FA\u54EA\u4E00\u5718\u3002\u914D\u8ECA\u5C31\u662F\u4F86\u56DE\u3001\u6C92\u6709\u55AE\u8D9F\uFF0C\u532F\u51FA\u55AE\u5F35\u50B3\u7D71\u683C\u5F0F\u914D\u8ECA\u8868\uFF08\u9001\u6A5F\u63A5\u6A5F\u8868\u982D\u540C\u8868\u3001\u5BA2\u4EBA\u53EA\u5217\u4E00\u6B21\u3001\u4F9D\u8ECA\u6B21\u5206\u7D44\uFF09\uFF0C\u672A\u6392\u8ECA\uFF0F\u5730\u5740\u5F85\u88DC\uFF0F\u672A\u586B\u9700\u6C42\uFF0F\u4E0D\u9700\u8981\u63A5\u9001\u5728\u300C\u672A\u6392\u8ECA\u6E05\u55AE\u300D\uFF0C\u53E6\u6709\u300C\u5BA2\u4EBA\u901A\u77E5\u6587\u5B57\u300D\u8868\u53EF\u8907\u88FD\u8CBC LINE \u55AE\u7368\u767C\u7D66\u5BA2\u4EBA\u3002</p>'
    +'<p><button class="btn gold" type="button" id="manualPickupBtn">\uFF0B \u624B\u52D5\u65B0\u589E\u63A5\u9001\u5BA2\u4EBA\uFF08\u4E0D\u6703\u586B\u8868\u55AE\u7684\u5BA2\u4EBA\uFF09</button></p>'
    +'<p class="muted">\u5BA2\u4EBA\u4E0D\u6703\u586B\u8868\u55AE\u3001\u53E3\u982D\u544A\u8A34\u4F60\u63A5\u9001\u8CC7\u6599\u6642\uFF0C\u5728\u9019\u88E1\u76F4\u63A5\u65B0\u589E\u5230\u76EE\u524D\u9078\u7684\u5718\uFF0C\u99AC\u4E0A\u51FA\u73FE\u5728\u4E0B\u9762\u63A5\u9001\u6E05\u55AE\u53EF\u6392\u8ECA\uFF0C\u4E5F\u6703\u9032\u914D\u8ECA\u8868 Excel\u3002\u624B\u52D5\u5BA2\u4EBA\u6C92\u6709 LINE\uFF0C\u914D\u8ECA\u5F8C\u8981\u6253\u96FB\u8A71\u901A\u77E5\u3002</p></div>'
    +'<div id="manualPickupWrap" style="display:none"><div class="card" id="manualPickupCard"><h3 id="manualPickupTitle">\u624B\u52D5\u65B0\u589E\u63A5\u9001\u5BA2\u4EBA</h3>'
    +'<div class="row"><div><label>\u5BA2\u4EBA\u59D3\u540D *</label><input id="mpName" maxlength="80"></div>'
    +'<div><label>\u624B\u6A5F *</label><input id="mpPhone" maxlength="20" inputmode="tel" placeholder="09xxxxxxxx"></div></div>'
    +'<label>\u662F\u5426\u9700\u8981\u6A5F\u5834\u63A5\u9001\uFF1F</label><select id="mpNeed"><option value="need">\u9700\u8981\u4F86\u56DE\u63A5\u9001</option><option value="none">\u4E0D\u9700\u8981\uFF0C\u81EA\u884C\u524D\u5F80</option></select>'
    +'<div class="row"><div><label>\u642D\u8ECA\u4EBA\u6578</label><input id="mpPeople" type="number" min="1" max="30" value="1"></div>'
    +'<div><label>\u884C\u674E\u4EF6\u6578</label><input id="mpLuggage" type="number" min="0" max="50" value="0"></div></div>'
    +'<label>\u63A5\u9001\u5730\u5740\uFF08\u51FA\u767C\u8207\u56DE\u7A0B\u540C\u4E00\u500B\u5730\u5740\uFF0C\u53EF\u5148\u7A7A\u767D\u5F85\u88DC\uFF09</label><input id="mpAddress" maxlength="300">'
    +'<label>\u7279\u6B8A\u9700\u6C42\uFF0F\u5099\u8A3B</label><input id="mpNote" maxlength="500" placeholder="\u8F2A\u6905\u3001\u5152\u7AE5\u5EA7\u6905\u7B49\uFF0C\u6C92\u6709\u53EF\u7559\u7A7A">'
    +'<button class="btn" id="saveManualPickup" type="button">\u65B0\u589E\u5230\u63A5\u9001\u6E05\u55AE</button>'
    +'<p class="muted">\u5730\u5740\u5148\u7A7A\u767D\u4E5F\u53EF\u4EE5\u65B0\u589E\uFF0C\u6703\u6A19\u300C\u5730\u5740\u5F85\u88DC\u300D\u4E0D\u80FD\u6392\u8ECA\uFF0C\u88DC\u4E0A\u5730\u5740\u5F8C\u518D\u6392\u3002\u540C\u5718\u540C\u624B\u6A5F\u5DF2\u6709\u767B\u8A18\u6703\u8DF3\u63D0\u9192\uFF0C\u53EF\u6539\u7DE8\u8F2F\u65E2\u6709\u5BA2\u4EBA\u6216\u5F37\u5236\u65B0\u589E\u3002</p>'
    +'</div></div>'
    +pickupDefaultsHtml()
    +'<div class="card" id="vehicleFormCard"><h3 id="vehicleFormTitle">\u5EFA\u7ACB\u8ECA\u8F1B\uFF08\u9001\u6A5F\uFF0F\u63A5\u6A5F\u5171\u7528\uFF09</h3><p class="muted">\u53F8\u6A5F\u4E0D\u56FA\u5B9A\uFF0C\u6BCF\u4E00\u5718\u6BCF\u4E00\u53F0\u8ECA\u76F4\u63A5\u586B\u53F8\u6A5F\u59D3\u540D\u3001\u96FB\u8A71\u8207\u8ECA\u724C\u5C31\u597D\uFF0C\u8ECA\u578B\u53EF\u7559\u7A7A\u3002\u5EFA\u7ACB\u5F8C\u9001\u6A5F\u8207\u63A5\u6A5F\u5171\u7528\u540C\u4E00\u53F0\u8ECA\u3001\u540C\u4E00\u4F4D\u53F8\u6A5F\uFF0C\u4E0D\u7528\u5169\u908A\u5404\u5EFA\u4E00\u6B21\u3002</p>'
    +'<div class="row"><div><label>\u7B2C\u5E7E\u8ECA *\uFF08\u6BCF\u5718\u91CD\u65B0\u7DE8\u865F\uFF0C\u9001\u6A5F\u63A5\u6A5F\u540C\u4E00\u865F\uFF09</label><input id="vNo" maxlength="40" placeholder="\u7B2C 1 \u8ECA"></div><div><label>\u8ECA\u578B\uFF08\u9078\u586B\uFF09</label><input id="vType" maxlength="80" placeholder="\u4E5D\u4EBA\u5EA7"></div></div>'
    +'<div class="row"><div><label>\u8ECA\u724C *</label><input id="vPlate" maxlength="30"></div><div><label>\u5EA7\u4F4D\u6578\uFF08\u9078\u586B\uFF09</label><input id="vSeats" type="number" min="1" max="100"></div></div>'
    +'<div class="row"><div><label>\u53F8\u6A5F\u59D3\u540D *</label><input id="vDriver" maxlength="80"></div><div><label>\u53F8\u6A5F\u96FB\u8A71 *</label><input id="vPhone" maxlength="40"></div></div>'
    +'<button class="btn" id="saveVehicle">\u5EFA\u7ACB\u9019\u53F0\u8ECA</button></div>'
    +'<div id="vehicleBox"></div><div class="card"><h3>\u5BA2\u4EBA\u63A5\u9001\u6E05\u55AE</h3><div id="ackSummary"></div><div id="pickRows"></div>'
    +'<div class="row notify-row"><div><label>\u9001\u6A5F\u901A\u77E5</label><button class="btn gold" id="pickPreviewOut" style="width:100%">\u9810\u89BD\u9001\u6A5F\u5F85\u901A\u77E5</button> <button class="btn green" id="pickNotifyOut" style="width:100%;margin-top:8px">\u901A\u77E5\u9001\u6A5F\u5DF2\u6392\u8ECA\u5BA2\u4EBA</button></div>'
    +'<div><label>\u63A5\u6A5F\u901A\u77E5</label><button class="btn gold" id="pickPreviewBack" style="width:100%">\u9810\u89BD\u63A5\u6A5F\u5F85\u901A\u77E5</button> <button class="btn green" id="pickNotifyBack" style="width:100%;margin-top:8px">\u901A\u77E5\u63A5\u6A5F\u5DF2\u6392\u8ECA\u5BA2\u4EBA</button></div></div>'
    +'<div id="pickMsg" class="warnbox" style="margin-top:10px">\u6D3E\u8ECA\u5C31\u662F\u9001\uFF0B\u63A5\u540C\u4E00\u53F0\u3001\u6C92\u6709\u55AE\u8D9F\u3002\u6392\u597D\u8ECA\u8F1B\u8207\u9001\u6A5F\u6642\u9593\u9806\u5E8F\u5F8C\uFF0C\u9001\u6A5F\u8207\u63A5\u6A5F\u901A\u77E5\u5206\u958B\u9810\u89BD\u3001\u5206\u958B\u901A\u77E5\uFF08\u5404\u6263\u4E00\u5247\u984D\u5EA6\uFF09\u3002\u6539\u8ECA\u8F1B\u6703\u8B93\u5169\u6BB5\u56DE\u5230\u5F85\u901A\u77E5\uFF1B\u6539\u9001\u6A5F\u6642\u9593\u6216\u9806\u5E8F\u53EA\u5F71\u97FF\u9001\u6A5F\u901A\u77E5\u3002</div></div>';
    syncAdminNavHeight();requestAnimationFrame(syncAdminNavHeight);
    if(pickupTourId&&[...pTour.options].some(o=>o.value===pickupTourId))pTour.value=pickupTourId;
    let vNoManual=false,vehicleBaseline='';
    const vehicleSnapshot=()=>[vNo.value,vType.value,vPlate.value,vSeats.value,vDriver.value,vPhone.value].join('\\u0001');
    const tourName=()=>{const t=D.tours.find(x=>String(x.id)===pTour.value);return t?t.title:'';};
    const legName=leg=>leg==='out'?'\u9001\u6A5F':'\u63A5\u6A5F';
    vNo.addEventListener('input',()=>{vNoManual=true;});
    const draw=()=>{
      const tid=Number(pTour.value),leg='out';pickupTourId=pTour.value;try{localStorage.setItem('wang-pickup-tour-id',pickupTourId);}catch(_){}
      const glb=document.getElementById('googleTourLinkBox');
      if(glb)glb.innerHTML=googleTourLinkHtml(D.tours.find(x=>x.id===tid));
      const pfi=document.getElementById('pickupFlightInfo');
      if(pfi)pfi.innerHTML=pickupFlightsHtml(D.tours.find(x=>x.id===tid));
      vehicleFormTitle.textContent=(editingVehicleId?'\u7DE8\u8F2F\u8ECA\u8F1B':'\u5EFA\u7ACB\u8ECA\u8F1B')+'\uFF1A'+tourName()+'\uFF08\u9001\u6A5F\uFF0F\u63A5\u6A5F\u5171\u7528\u540C\u4E00\u53F0\u8ECA\uFF09';
      const vehCmp=(a,b)=>{const num=v=>{const m=String(v.vehicle_no||'').replace(/[\uFF10-\uFF19]/g,ch=>String(ch.charCodeAt(0)-0xff10)).replace(/s+/g,'').match(/^(?:\u7B2C)?(d+)(?:\u8ECA)?$/);return m?Number(m[1]):null;};
        const an=num(a),bn=num(b);
        if(an!==null&&bn!==null)return an-bn;
        if(an!==null)return -1;if(bn!==null)return 1;
        return String(a.vehicle_no||'').localeCompare(String(b.vehicle_no||''),'zh-Hant');};
      const vs=D.vehicles.filter(v=>v.tour_id===tid&&v.leg===leg).sort(vehCmp);
      const vehNoKey=value=>{const n=String(value||'').replace(/[\uFF10-\uFF19]/g,ch=>String(ch.charCodeAt(0)-0xff10)).replace(/s+/g,'');
        const m=n.match(/^(?:\u7B2C)?(d+)(?:\u8ECA)?$/);return m?'no:'+Number(m[1]):'label:'+n;};
      const usedVehNos=new Set(D.vehicles.filter(v=>v.tour_id===tid).map(v=>vehNoKey(v.vehicle_no)));
      if(!editingVehicleId&&!vNoManual){let n=1;while(n===4||usedVehNos.has('no:'+n))n++;vNo.value='\u7B2C '+n+' \u8ECA';}
      const dupVehNos=[...new Set(vs.map(v=>vehNoKey(v.vehicle_no))
        .filter((k,i,arr)=>arr.indexOf(k)!==i))];
      const hasUnluckyVeh=vs.some(v=>vehNoKey(v.vehicle_no)==='no:4');
      const dupVehWarn=(dupVehNos.length||hasUnluckyVeh)
        ?'<div class="card" style="border:2px solid #a3242a;color:#a3242a;font-weight:700">\u26A0\uFE0F '
          +(dupVehNos.length?'\u9019\u4E00\u5718\u6709\u91CD\u8907\u7684\u8ECA\u6B21\u7DE8\u865F\uFF08'
            +e(dupVehNos.map(k=>{const v=vs.find(x=>vehNoKey(x.vehicle_no)===k);return v?v.vehicle_no:k;}).join('\u3001'))
            +' \u5404\u6709\u5169\u53F0\u4EE5\u4E0A\uFF09\uFF0C\u8ACB\u7DE8\u8F2F\u5176\u4E2D\u4E00\u53F0\u6539\u6210\u5176\u4ED6\u7DE8\u865F\u3002':'')
          +(hasUnluckyVeh?'\u9019\u4E00\u5718\u6709\u7B2C4\u8ECA\uFF0C\u4E0D\u5409\u5229\uFF0C\u8ACB\u7DE8\u8F2F\u6539\u6210\u5176\u4ED6\u7DE8\u865F\uFF08\u81EA\u52D5\u7DE8\u865F\u6703\u8DF3\u904E4\uFF09\u3002':'')
          +'\u820A\u8CC7\u6599\u4E0D\u6703\u81EA\u52D5\u522A\u9664\uFF0C\u914D\u8ECA\u8868\u532F\u51FA\u6703\u5148\u7167\u7DE8\u865F\u5408\u4F75\u3002</div>':'';
      const dupVehKeys=new Set(dupVehNos);
      vehicleBox.innerHTML=dupVehWarn+(vs.map(v=>{const list=D.pickups.filter(p=>p.vehicle_id===v.id&&p.status==='assigned');const people=list.reduce((a,p)=>a+p.people,0);const bags=list.reduce((a,p)=>a+p.luggage,0);
        return '<div class="card vehicle-card"><b style="font-size:22px">'+e(v.vehicle_no)+'</b> '+(v.vehicle_type?'<span class="badge">'+e(v.vehicle_type)+'</span> ':'')+'<span class="badge">'+e(v.plate)+'</span>'
        +'<div class="muted">\u53F8\u6A5F '+e(v.driver_name)+'\u30FB'+phoneLink(v.driver_phone)+(v.seats?'\u30FB'+v.seats+' \u5EA7':'')+'<br>\u9001\uFF0B\u63A5\u5DF2\u6392 '+list.length+' \u7D44\u30FB'+people+' \u4EBA\u30FB\u884C\u674E '+bags+' \u4EF6\uFF08\u9001\u6A5F\u63A5\u6A5F\u540C\u4E00\u53F0\u8ECA\uFF09</div>'
        +(dupVehKeys.has(vehNoKey(v.vehicle_no))?'<div class="err">\u8ECA\u6B21\u7DE8\u865F\u91CD\u8907\uFF0C\u8ACB\u6539\u7DE8\u865F</div>':'')
        +(vehNoKey(v.vehicle_no)==='no:4'?'<div class="err">\u7B2C4\u8ECA\u4E0D\u5409\u5229\uFF0C\u8ACB\u6539\u7DE8\u865F</div>':'')
        +(v.seats&&people>v.seats?'<div class="err">\u4EBA\u6578\u8D85\u904E\u5EA7\u4F4D\u6578\uFF0C\u8ACB\u5206\u8ECA\u6216\u63DB\u8ECA\u3002</div>':'')+'<button class="btn small alt" onclick="editVehicle('+v.id+')">\u7DE8\u8F2F\u9019\u53F0\u8ECA</button> <button class="btn small" onclick="deleteVehicle('+v.id+','+list.length+',this)">\u522A\u9664\u9019\u53F0\u8ECA</button></div>';}).join('')||'<div class="card muted">\u9019\u4E00\u5718\u5C1A\u672A\u5EFA\u7ACB\u8ECA\u8F1B\u3002</div>');
      const vehOrder=new Map();{const seen=new Map();for(const v of vs){const k=vehNoKey(v.vehicle_no);if(!seen.has(k))seen.set(k,seen.size);vehOrder.set(v.id,seen.get(k));}}
      const outByReg=new Map(D.pickups.filter(x=>x.tour_id===tid&&x.leg==='out')
        .map(x=>[x.registration_id,x]));
      const backByReg=new Map(D.pickups.filter(x=>x.tour_id===tid&&x.leg==='back')
        .map(x=>[x.registration_id,x]));
      // Same hard rule as server/export: outbound order is pickup-time
      // order, stored sort_order only breaks equal-time ties, and guests
      // on duplicate vehicle records sharing one \u8ECA\u6B21 label share one
      // continuous 1..N sequence (never two \u9806\u5E8F1 on the same car).
      const guestCmp=(a,b)=>{
        const oa=leg==='back'?outByReg.get(a.registration_id):a;
        const ob=leg==='back'?outByReg.get(b.registration_id):b;
        return String(oa?.pickup_time||'99:99').localeCompare(String(ob?.pickup_time||'99:99'))
          ||((oa?.sort_order??9999)-(ob?.sort_order??9999))
          ||String(a.real_name||'').localeCompare(String(b.real_name||''),'zh-Hant')
          ||(a.registration_id-b.registration_id)||(a.id-b.id);};
      // \u9806\u5E8F\u4F9D\u9001\u6A5F\u6642\u9593\u81EA\u52D5\u7B97\uFF08\u65E9\u5230\u665A\uFF09\uFF0C\u542B\u672A\u5132\u5B58\u7684\u8349\u7A3F\u8ECA\u8F1B/\u6642\u9593\uFF0C
      // \u8F38\u5165\u6642\u9593\u6216\u63DB\u8ECA\u5F8C\u5373\u6642\u91CD\u7B97\uFF1B\u540C\u6642\u9593\u4EE5\u539F\u9806\u5E8F/\u59D3\u540D\u7A69\u5B9A\u6392\u5E8F\u3002
      const effVeh=p=>{if(!p)return '';const d=assignDrafts[p.id];return d&&d.vehicle_id!==undefined?d.vehicle_id:(p.vehicle_id||'');};
      const effTime=p=>{if(!p)return '';const d=assignDrafts[p.id];return d&&d.pickup_time!==undefined?d.pickup_time:(p.pickup_time||'');};
      const seqMap=new Map();const seqSameTime=new Set();
      const seqGroups=new Map();
      for(const p of D.pickups.filter(x=>x.tour_id===tid&&x.leg==='out'&&effVeh(x))){
        const veh=D.vehicles.find(v=>String(v.id)===String(effVeh(p)));
        const key=veh?String(veh.vehicle_no).replace(/[\uFF10-\uFF19]/g,ch=>String(ch.charCodeAt(0)-0xff10)).replace(/s+/g,''):('id:'+effVeh(p));
        if(!seqGroups.has(key))seqGroups.set(key,[]);
        seqGroups.get(key).push(p);
      }
      for(const list of seqGroups.values()){
        const sorted=[...list].sort((a,b)=>String(effTime(a)||'99:99').localeCompare(String(effTime(b)||'99:99'))
          ||((a.sort_order??9999)-(b.sort_order??9999))
          ||String(a.real_name||'').localeCompare(String(b.real_name||''),'zh-Hant')
          ||(a.registration_id-b.registration_id)||(a.id-b.id));
        sorted.forEach((p,i)=>{seqMap.set(p.id,i+1);
          if(effTime(p)&&((sorted[i-1]&&effTime(sorted[i-1])===effTime(p))||(sorted[i+1]&&effTime(sorted[i+1])===effTime(p))))seqSameTime.add(p.id);});
      }
      const rows=D.pickups.filter(p=>p.tour_id===tid&&p.leg===leg).sort((a,b)=>{
        const rank=p=>effVeh(p)?0:(p.need_type==='none'||p.status==='not_needed'?2:1);
        return rank(a)-rank(b)||((vehOrder.get(Number(effVeh(a)))??9999)-(vehOrder.get(Number(effVeh(b)))??9999))
          ||String(effTime(a)||'99:99').localeCompare(String(effTime(b)||'99:99'))||guestCmp(a,b);});
      const ackLine=lg=>{const nr=D.pickups.filter(p=>p.tour_id===tid&&p.leg===lg&&p.status==='assigned'&&p.notified_at);
        const un=nr.filter(p=>!p.acknowledged_at);
        return nr.length?legName(lg)+'\u5DF2\u901A\u77E5 '+nr.length+' \u7D44\u3001\u5DF2\u78BA\u8A8D '+(nr.length-un.length)+' \u7D44'
          +(un.length?'\uFF0C<b>'+legName(lg)+'\u8A0A\u606F\u5BA2\u4EBA\u5C1A\u672A\u78BA\u8A8D '+un.length+' \u7D44</b>\uFF08'+e(un.map(p=>p.real_name).join('\u3001'))+'\uFF09':'') :'';};
      const ackLines=['out','back'].map(ackLine).filter(Boolean);
      ackSummary.innerHTML=ackLines.length
        ?'<div class="warnbox" style="margin-bottom:10px">\u914D\u8ECA\u78BA\u8A8D\uFF1A'+ackLines.join('\uFF1B')+'\u3002\u8A0A\u606F\u5BA2\u4EBA\u5C1A\u672A\u78BA\u8A8D\u8005\u51FA\u767C\u524D\u8ACB\u9010\u4E00\u6253\u96FB\u8A71\u78BA\u8A8D\u3002</div>':'';
      let lastGroupKey=null;
      const groupHead=p=>{const vehId=effVeh(p);
        const veh=vehId?D.vehicles.find(v=>String(v.id)===String(vehId)):null;
        const key=veh?('veh:'+String(veh.vehicle_no).replace(/s+/g,''))
          :(p.need_type==='none'||p.status==='not_needed'?'none':'pending');
        if(key===lastGroupKey)return '';lastGroupKey=key;
        const label=veh?veh.vehicle_no:(key==='none'?'\u81EA\u884C\u524D\u5F80':'\u5F85\u6392\u8ECA');
        return '<div class="pickup-group-head" style="font-weight:800;font-size:18px;margin:14px 2px 6px">'+e(label)+'</div>';};
      const sendOneBtn=(row,lg,name)=>{
        const legZh=lg==='out'?'\u9001\u6A5F':'\u63A5\u6A5F';
        let reason='';
        if(!row||row.need_type==='none'||row.status==='not_needed')reason='\u81EA\u884C\u524D\u5F80\uFF0C\u4E0D\u7528\u901A\u77E5';
        else if(row.status!=='assigned'||!row.vehicle_id)reason='\u5C1A\u672A\u6392\u8ECA';
        else if(!(row.address||'').trim())reason='\u5730\u5740\u5F85\u88DC';
        else if(row.is_manual)reason='\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u8ACB\u6253\u96FB\u8A71';
        else if(row.follow_status==='blocked')reason='\u5DF2\u5C01\u9396\u5B98\u65B9\u5E33\u865F\uFF0C\u8ACB\u6253\u96FB\u8A71';
        const label='\u767C\u9001'+legZh+'\u901A\u77E5';
        return reason
          ?'<button class="btn small alt" type="button" style="min-height:44px" disabled title="'+e(reason)+'">'+label+'</button> '
            +'<span class="muted">'+e(legZh+'\uFF1A'+reason)+'</span> '
          :'<button class="btn small" type="button" style="min-height:44px" data-id="'+row.id+'" data-leg="'+lg
            +'" data-name="'+e(name)+'" data-notified="'+(row.notified_at?'1':'0')
            +'" onclick="sendOnePickup(this)">'+label+'</button> ';
      };
      pickRows.innerHTML=rows.length?rows.map(p=>{const head=groupHead(p);
        if(p.need_type==='none'||p.status==='not_needed'){
          return head+'<div class="card pickup-guest-card" data-pickup-card="'+p.id+'" style="opacity:.55;background:#f3efe8"><b>'+e(p.real_name)+'</b> <span class="muted">LINE\uFF1A'+e(p.line_display_name)+'</span> '
          +'<span class="badge">\u81EA\u884C\u524D\u5F80</span><div class="muted">'+p.people+' \u4EBA\u30FB\u884C\u674E '+p.luggage+' \u4EF6\uFF08\u5BA2\u4EBA\u81EA\u884C\u524D\u5F80\uFF0C\u4E0D\u7528\u6392\u8ECA\uFF09</div>'
          +'<div class="pickup-card-foot"><div class="pickup-card-main"><div class="pickup-card-edit">'
          +'<button class="btn small alt" type="button" style="min-height:44px" onclick="openEditPickup('+p.registration_id+')">\u7DE8\u8F2F\u63A5\u9001</button> '
          +'<button class="btn small danger" type="button" style="min-height:44px" onclick="openDeletePickup('+p.registration_id+')">\u522A\u9664\u63A5\u9001</button></div></div>'
          +'<div class="pickup-resend"><div class="muted pickup-resend-label">\u624B\u52D5\u88DC\u767C</div>'+sendOneBtn(p,'out',p.real_name)+sendOneBtn(backByReg.get(p.registration_id),'back',p.real_name)+'</div></div></div>';
        }
        const draft=assignDrafts[p.id]||{};
        const vehVal=draft.vehicle_id!==undefined?draft.vehicle_id:(p.vehicle_id||'');
        const timeVal=draft.pickup_time!==undefined?draft.pickup_time:(p.pickup_time||'');
        const sortVal=seqMap.get(p.id)??'';
        const dirty=draft.vehicle_id!==undefined||draft.pickup_time!==undefined;
        return head+'<div class="card pickup-guest-card" data-pickup-card="'+p.id+'"><b>'+e(p.real_name)+'</b> <span class="muted">LINE\uFF1A'+e(p.line_display_name)+'</span> '
        +'<span class="badge '+(p.status==='assigned'?'ok':'')+'">'+e(zh(p.status))+'</span>'
        +'<span class="badge ok" id="seqBadge-'+p.id+'"'+(seqMap.get(p.id)?'':' style="display:none"')+'>\u9001\u6A5F\u9806\u5E8F\u7B2C '+(seqMap.get(p.id)||'')+' \u4F4D</span>'
        +(p.vehicle_mismatch?'<span class="badge red badge-wrap">\u9001\u6A5F\uFF0F\u63A5\u6A5F\u8ECA\u8F1B\u4E0D\u4E00\u81F4\uFF0C\u5132\u5B58\u6392\u8ECA\u6703\u4EE5\u9001\u6A5F\u70BA\u6E96\u540C\u6B65</span>':'')
        +(dirty?'<span class="badge red">\u672A\u5132\u5B58\u4FEE\u6539</span>':'')
        +((p.address||'').trim()?'<div>'+e(p.address)+'</div>'
          :'<div><span class="badge red">\u9700\u8981\u63A5\u9001\u30FB\u5730\u5740\u5F85\u88DC</span><div class="muted">\u5730\u5740\u5F85\u88DC\uFF0C\u4E0D\u80FD\u6392\u8ECA\u901A\u77E5\uFF1B\u8ACB\u5BA2\u4EBA\u88DC\u5730\u5740\u6216\u5728\u767B\u8A18\u540D\u55AE\u7DE8\u8F2F\u88DC\u4E0A\u3002</div></div>')
        +'<div class="muted">'+p.people+' \u4EBA\u30FB\u884C\u674E '+p.luggage+' \u4EF6\u30FB'+e((Array.isArray(p.special)?p.special:[p.special].filter(Boolean)).join('\u3001'))+'</div>'
        +(()=>{const veh=vehVal?vs.find(v=>String(v.id)===String(vehVal)):null;
          return veh?'<div class="muted">\u53F8\u6A5F '+e(veh.driver_name)+'\u30FB'+phoneLink(veh.driver_phone)+'</div>':'';})()
        +'<div class="row"><div><label>\u5206\u914D\u8ECA\u8F1B\uFF08\u9001\u6A5F\u63A5\u6A5F\u540C\u4E00\u53F0\uFF09</label><select id="veh-'+p.id+'" onchange="draftAssign('+p.id+')"><option value="">\u5F85\u6392\u8ECA</option>'
        +vs.map(v=>'<option value="'+v.id+'" '+(String(vehVal)===String(v.id)?'selected':'')+'>'+e(v.vehicle_no)+(v.vehicle_type?'\u30FB'+e(v.vehicle_type):'')+'\u30FB'+e(v.plate)+'</option>').join('')+'</select></div>'
        +'<div><label>\u9001\u6A5F\u63A5\u9001\u6642\u9593\uFF0824\u5C0F\u6642\u5236\uFF09</label><input id="time-'+p.id+'" type="text" inputmode="numeric" autocomplete="off" placeholder="05:30" value="'+e(timeVal)+'" onchange="draftAssign('+p.id+')" oninput="sanitizePickupTimeInput(this);draftAssign('+p.id+')" onfocus="focusPickupTimeInput(this)" onblur="blurPickupTimeInput(this);draftAssign('+p.id+')"><div class="muted" id="timeHint-'+p.id+'">\u76F4\u63A5\u6253\u6578\u5B57\u5C31\u597D\uFF0C\u4F8B\u5982 0530\uFF0C\u96E2\u958B\u6B04\u4F4D\u6703\u8B8A 05:30\uFF1B\u4E5F\u53EF\u4EE5\u6253 7:30\u3002</div></div>'
        +'</div>'
        +'<div class="row"><div><label>\u9001\u6A5F\u9806\u5E8F\uFF08\u4F9D\u6642\u9593\u81EA\u52D5\uFF09</label>'
        +'<input id="sort-'+p.id+'" type="text" readonly value="'+e(sortVal)+'" placeholder="\u9078\u8ECA\u586B\u6642\u9593\u5F8C\u81EA\u52D5" style="background:#f3efe8;font-weight:700"></div>'
        +'<div><label>\u8ABF\u6574\u9806\u5E8F</label><div class="muted" id="seqHint-'+p.id+'">'
        +(seqSameTime.has(p.id)?'\u540C\u8ECA\u6709\u4EBA\u540C\u6642\u9593\uFF0C\u9806\u5E8F\u5148\u5F8C\u4EE5\u539F\u9806\u5E8F\u6392\uFF1B\u8981\u6539\u5148\u5F8C\u8ACB\u6539\u63A5\u9001\u6642\u9593\u3002':'\u9806\u5E8F\u7167\u9001\u6A5F\u6642\u9593\u65E9\u5230\u665A\u81EA\u52D5\u6392\uFF0C\u8981\u6539\u5148\u5F8C\u8ACB\u6539\u63A5\u9001\u6642\u9593\uFF0C\u4E0D\u7528\u624B\u586B\u9806\u5E8F\u3002')
        +'</div></div></div>'
        +'<div class="muted">\u63A5\u6A5F\uFF1A\u4E0D\u6392\u6642\u9593\u4E5F\u4E0D\u6392\u9806\u5E8F\uFF0C\u822A\u73ED\u62B5\u9054\u5F8C\u6A5F\u5834\u96C6\u5408\u4E0A\u540C\u4E00\u53F0\u8ECA\uFF0C\u53F8\u6A5F\u81EA\u5DF1\u770B\u822A\u73ED\u843D\u5730\u6642\u9593\u5230\u6A5F\u5834\u3002</div>'
        +'<div class="pickup-card-foot"><div class="pickup-card-main"><div class="pickup-card-save">'
        +'<button class="btn small" onclick="assignPickup('+p.id+',this)">\u5132\u5B58\u6392\u8ECA\uFF08\u9001\uFF0B\u63A5\uFF09</button> '
        +(()=>{const bk=backByReg.get(p.registration_id);
          const st=(label,row)=>(row&&row.notified_at
            ?'<span class="badge ok">'+label+'\u5DF2\u901A\u77E5</span> '
              +(row.acknowledged_at?'<span class="badge ok">'+label+'\u8A0A\u606F\u5BA2\u4EBA\u5DF2\u78BA\u8A8D '+e(fmtTime(row.acknowledged_at))+'</span>':'<span class="badge">'+label+'\u8A0A\u606F\u5BA2\u4EBA\u5C1A\u672A\u78BA\u8A8D</span>')
            :'<span class="badge">'+label+'\u5F85\u901A\u77E5</span>');
          return st('\u9001\u6A5F',p)+' '+st('\u63A5\u6A5F',bk);})()+'</div>'
        +'<div class="pickup-card-edit"><button class="btn small alt" type="button" style="min-height:44px" onclick="openEditPickup('+p.registration_id+')">\u7DE8\u8F2F\u63A5\u9001</button>'
        +' <button class="btn small danger" type="button" style="min-height:44px" onclick="openDeletePickup('+p.registration_id+')">\u522A\u9664\u63A5\u9001</button></div></div>'
        +'<div class="pickup-resend"><div class="muted pickup-resend-label">\u624B\u52D5\u88DC\u767C</div>'+sendOneBtn(p,'out',p.real_name)
        +sendOneBtn(backByReg.get(p.registration_id),'back',p.real_name)+'</div></div>'
        +'</div>';
      }).join('')
        :'<p class="muted">\u5C1A\u7121\u5BA2\u4EBA\u586B\u5BEB\u9019\u4E00\u5718\u63A5\u9001\u8CC7\u6599\u3002</p>';
    };
    window.__redrawPickup=draw;
    const switchGuard=(sel,prev)=>{
      if(!editingVehicleId&&vehicleBaseline&&vehicleSnapshot()!==vehicleBaseline){
        if(!confirm('\u8ECA\u8F1B\u8868\u55AE\u6709\u5C1A\u672A\u5132\u5B58\u7684\u5167\u5BB9\uFF0C\u5207\u63DB\u65C5\u904A\u5718\u6703\u6E05\u7A7A\uFF0C\u78BA\u5B9A\u5207\u63DB\u55CE\uFF1F')){sel.value=prev;return false;}
        vType.value='';vPlate.value='';vSeats.value='';vDriver.value='';vPhone.value='';vNoManual=false;
      }
      invalidatePickPreview();draw();vehicleBaseline=vehicleSnapshot();return true;
    };
    pTour.onchange=()=>switchGuard(pTour,pickupTourId);
    draw();vehicleBaseline=vehicleSnapshot();
    pickupExportBtn.onclick=()=>{
      if(!pTour.value){showMsg('\u8ACB\u5148\u9078\u64C7\u65C5\u904A\u5718\u518D\u532F\u51FA\u914D\u8ECA\u8868',false);return;}
      location.href='/api/admin/export/pickup-xlsx?tour_id='+encodeURIComponent(pTour.value);
    };
    manualPickupBtn.onclick=()=>{
      if(!pTour.value){showMsg('\u8ACB\u5148\u9078\u64C7\u65C5\u904A\u5718\u518D\u65B0\u589E\u63A5\u9001\u5BA2\u4EBA',false);return;}
      document.getElementById('manualPickupTitle').textContent='\u624B\u52D5\u65B0\u589E\u63A5\u9001\u5BA2\u4EBA\uFF1A'+tourName();
      mpName.value='';mpPhone.value='';mpNeed.value='need';mpPeople.value=1;mpLuggage.value=0;mpAddress.value='';mpNote.value='';
      openEditModal(document.getElementById('manualPickupCard'));
    };
    saveManualPickup.onclick=async()=>{
      const people=Number(mpPeople.value)||1;
      const body={tour_id:Number(pTour.value),pickup_only:true,
        real_name:mpName.value.trim(),phone:mpPhone.value.trim(),people,
        pickup_need_type:mpNeed.value,pickup_address:mpAddress.value.trim(),
        pickup_out_people:people,pickup_out_luggage:Number(mpLuggage.value)||0,
        pickup_back_people:people,pickup_back_luggage:Number(mpLuggage.value)||0,
        pickup_note:mpNote.value.trim(),note:mpNote.value.trim()};
      if(!body.real_name){showMsg('\u8ACB\u586B\u5BA2\u4EBA\u59D3\u540D',false);return;}
      if(!body.phone){showMsg('\u8ACB\u586B\u5BA2\u4EBA\u624B\u6A5F',false);return;}
      const done=busy(saveManualPickup,'\u65B0\u589E\u4E2D\u2026');if(!done)return;
      try{
        try{await api('POST','/api/admin/registrations/manual',body);}
        catch(err){
          if(err.code==='duplicate_manual'&&confirm(err.message+'\\n\\n\u78BA\u5B9A\u4ECD\u8981\u5F37\u5236\u65B0\u589E\u55CE\uFF1F'))
            await api('POST','/api/admin/registrations/manual',{...body,force:true});
          else throw err;
        }
        closeEditModal(true,true);
        showMsg('\u5DF2\u65B0\u589E\u63A5\u9001\u5BA2\u4EBA\u300C'+body.real_name+'\u300D\u5230\u300C'+tourName()+'\u300D\uFF0C\u5728\u4E0B\u9762\u63A5\u9001\u6E05\u55AE\u6392\u8ECA\uFF1B\u624B\u52D5\u5BA2\u4EBA\u7121 LINE\uFF0C\u914D\u8ECA\u5F8C\u8ACB\u6253\u96FB\u8A71\u901A\u77E5');
        invalidatePickPreview();tab='pickup';await load(true);
      }catch(err){showMsg(err.message,false);}finally{done();}
    };
    saveVehicle.onclick=async()=>{
      const vehNoKey2=value=>{const n=String(value||'').replace(/[\uFF10-\uFF19]/g,ch=>String(ch.charCodeAt(0)-0xff10)).replace(/s+/g,'');
        const m=n.match(/^(?:\u7B2C)?(d+)(?:\u8ECA)?$/);return m?'no:'+Number(m[1]):'label:'+n;};
      const editingVeh=editingVehicleId?D.vehicles.find(x=>x.id===editingVehicleId):null;
      const pairIds2=editingVeh?D.vehicles.filter(x=>x.tour_id===editingVeh.tour_id
        &&vehNoKey2(x.vehicle_no)===vehNoKey2(editingVeh.vehicle_no)
        &&String(x.plate).toUpperCase()===String(editingVeh.plate).toUpperCase()).map(x=>x.id):[];
      if(vehNoKey2(vNo.value)==='no:4'){showMsg('\u7B2C4\u8ECA\u4E0D\u5409\u5229\uFF0C\u8ACB\u6539\u7528\u5176\u4ED6\u7DE8\u865F',false);return;}
      if(!editingVeh||vehNoKey2(vNo.value)!==vehNoKey2(editingVeh.vehicle_no)){
        const dupVeh=D.vehicles.find(x=>x.tour_id===Number(pTour.value)
          &&!pairIds2.includes(x.id)&&vehNoKey2(x.vehicle_no)===vehNoKey2(vNo.value));
        if(dupVeh){showMsg('\u6B64\u5718\u5DF2\u6709'+dupVeh.vehicle_no+'\uFF08\u8ECA\u724C '+dupVeh.plate+'\uFF09\uFF0C\u8ECA\u6B21\u7DE8\u865F\u4E0D\u80FD\u91CD\u8907\uFF0C\u8ACB\u6539\u7528\u5176\u4ED6\u7DE8\u865F',false);return;}
      }
      const done=busy(saveVehicle,editingVehicleId?'\u5132\u5B58\u4E2D\u2026':'\u5EFA\u7ACB\u4E2D\u2026');if(!done)return;
      try{
        const vehicleBody={vehicle_no:vNo.value,vehicle_type:vType.value,plate:vPlate.value,
          seats:vSeats.value?Number(vSeats.value):null,driver_name:vDriver.value,driver_phone:vPhone.value};
        const send=force=>{
          const b=force?{...vehicleBody,force:true}:vehicleBody;
          return editingVehicleId
            ?api('PUT','/api/admin/vehicles/'+editingVehicleId,b)
            :api('POST','/api/admin/vehicles',{tour_id:Number(pTour.value),leg:'out',...b});
        };
        try{await send(false);}
        catch(err){
          if(err.status===409&&(err.code==='duplicate_plate'||err.code==='seats_below_assigned')){
            if(!confirm(err.message+'\\n\\n\u78BA\u5B9A\u4ECD\u8981\u5F37\u5236\u5132\u5B58\u55CE\uFF1F'))return;
            await send(true);
          }else throw err;
        }
        if(editingVehicleId){
          editingVehicleId=null;closeEditModal(false,true);showMsg('\u8ECA\u8F1B\u5DF2\u66F4\u65B0\uFF0C\u9001\u6A5F\u63A5\u6A5F\u540C\u6B65\uFF1B\u8ECA\u865F\u3001\u8ECA\u578B\u3001\u8ECA\u724C\u6216\u53F8\u6A5F\u6709\u6539\u6642\uFF0C\u5169\u6BB5\u5DF2\u6392\u5BA2\u4EBA\u6703\u56DE\u5230\u5F85\u901A\u77E5');
        }else{
          showMsg('\u8ECA\u8F1B\u5DF2\u5EFA\u7ACB\uFF0C\u9001\u6A5F\u63A5\u6A5F\u5171\u7528\u540C\u4E00\u53F0\u8ECA');
        }
        invalidatePickPreview();tab='pickup';await load(true);
      }catch(err){showMsg(err.message,false);}finally{done();}};
    const previewKeyNow=leg=>pTour.value+'|'+leg+'|'+D.pickups
      .filter(p=>p.tour_id===Number(pTour.value)&&p.leg===leg&&p.status==='assigned'&&!p.notified_at)
      .map(p=>p.id+':'+p.vehicle_id+':'+(p.leg==='back'?'':p.pickup_time)+':'+(p.sort_order??'')).join(',');
    // v0.6.5: preview lists every pending guest grouped by vehicle,
    // so car 2+ guests are visible before sending (not just a sample).
    const pickPreviewGroupsHtml=(r,leg)=>{
      const guestLine=g=>'<div style="margin-left:14px">'
        +(leg==='out'&&g.sequence?e(g.sequence)+'. ':'')+e(g.name)
        +(leg==='out'&&g.pickup_time?'\u30FB'+e(g.pickup_time)+' \u63A5\u9001':'')
        +(g.address?'\u30FB'+e(g.address):'')+'</div>';
      let h='';
      if(r.groups&&r.groups.length){
        h+='<br><br><b>\u5F85\u901A\u77E5\u5BA2\u4EBA\uFF08\u4F9D\u8ECA\u6B21\uFF0C\u5171 '+r.recipientCount+' \u4EBA\uFF09</b>';
        for(const g of r.groups){
          h+='<div style="margin-top:8px"><b>'+e(g.vehicle_no)+'</b>'
            +(g.vehicle_type?'\u30FB'+e(g.vehicle_type):'')
            +'\u30FB\u8ECA\u724C '+e(g.plate)+'\u30FB\u53F8\u6A5F '+e(g.driver_name)+'\uFF08'+phoneLink(g.driver_phone)+'\uFF09</div>'
            +g.guests.map(guestLine).join('');
        }
      }
      if(r.manualGuests&&r.manualGuests.length){
        h+='<br><br><b style="color:#a3242a">\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u8ACB\u6253\u96FB\u8A71\u901A\u77E5\uFF08'+r.manualGuests.length+' \u4EBA\uFF09</b>';
        for(const g of r.manualGuests)
          h+='<div style="margin-left:14px">'+(g.vehicle_no?e(g.vehicle_no)+'\u30FB':'')
            +(leg==='out'&&g.sequence?e(g.sequence)+'. ':'')+e(g.name)
            +(g.phone?'\u30FB'+phoneLink(g.phone):'')
            +(leg==='out'&&g.pickup_time?'\u30FB'+e(g.pickup_time)+' \u63A5\u9001':'')
            +(g.address?'\u30FB'+e(g.address):'')+'</div>';
      }
      return h;
    };
    const doPreview=async(leg,btn)=>{const done=busy(btn,'\u9810\u89BD\u4E2D\u2026');if(!done)return;
      try{const r=await api('POST','/api/admin/pickup/notify/preview',{tour_id:Number(pTour.value),leg});
      pickPreviewData={leg,data:r};pickPreviewKey=previewKeyNow(leg);
      pickMsg.innerHTML='\u300C'+e(tourName())+'\u300D'+legName(leg)+'\uFF1A\u5F85\u901A\u77E5 <b>'+r.recipientCount+' \u4EBA</b>\uFF0C\u6263 LINE \u984D\u5EA6 '+r.recipientCount+' \u5247\uFF0C\u672C\u6708\u4F30\u7B97\u5269\u9918 '+r.lineRemainingEstimate+' \u5247\u3002'
      +(r.blockedExcluded?'<br>\u53E6\u6709 '+r.blockedExcluded+' \u4EBA\u56E0\u5C01\u9396\u5B98\u65B9\u5E33\u865F\u88AB\u6392\u9664\uFF0C\u7121\u6CD5\u79C1\u8A0A\uFF0C\u8ACB\u6539\u6253\u767B\u8A18\u624B\u6A5F\u901A\u77E5\u3002':'')+(r.manualExcluded?'<br>\u53E6\u6709 '+r.manualExcluded+' \u4EBA\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u7121\u6CD5\u79C1\u8A0A\uFF0C\u8ACB\u6539\u6253\u767B\u8A18\u624B\u6A5F\u901A\u77E5\u3002':'')+(r.addressMissingExcluded?'<br>\u53E6\u6709 '+r.addressMissingExcluded+' \u4EBA\u9700\u8981\u63A5\u9001\u4F46\u5730\u5740\u5F85\u88DC\uFF0C\u4E0D\u6703\u901A\u77E5\uFF0C\u8ACB\u5148\u88DC\u5730\u5740\u3002':'')
      +(r.enoughQuotaEstimate===false?'<br><b style="color:#a3242a">\u6CE8\u610F\uFF1A\u5F85\u901A\u77E5\u4EBA\u6578\u8D85\u904E\u672C\u6708\u514D\u8CBB\u984D\u5EA6\u4F30\u7B97\u5269\u9918\uFF0C\u901A\u77E5\u53EF\u80FD\u7522\u751F\u8CBB\u7528\uFF0C\u9001\u51FA\u6642\u6703\u518D\u8DF3\u78BA\u8A8D\u3002</b>':'')
      +pickPreviewGroupsHtml(r,leg)
      +(r.sample?'<br><br>\u7BC4\u4F8B\u8A0A\u606F\uFF08\u7B2C\u4E00\u4F4D\u5BA2\u4EBA\uFF09\uFF1A<br>'+e(r.sample).replaceAll('\\n','<br>'):'');
      }catch(err){showMsg(err.message,false);}finally{done();}};
    const doNotify=async(leg,btn)=>{
      if(!pickPreviewData||pickPreviewData.leg!==leg||pickPreviewKey!==previewKeyNow(leg)){
        showMsg('\u5C1A\u672A\u9810\u89BD'+legName(leg)+'\uFF0C\u6216\u6392\u8ECA\u5DF2\u8B8A\u66F4\uFF0C\u8ACB\u5148\u6309\u300C\u9810\u89BD'+legName(leg)+'\u5F85\u901A\u77E5\u300D\u78BA\u8A8D\u4EBA\u6578\u8207\u984D\u5EA6',false);return;
      }
      const r0=pickPreviewData.data;
      if(!confirm('\u78BA\u5B9A\u901A\u77E5\u300C'+tourName()+'\u300D'+legName(leg)+'\u5DF2\u6392\u8ECA\u4E14\u5F85\u901A\u77E5\u7684\u5BA2\u4EBA\uFF1F'
        +'\\n\u5F85\u901A\u77E5 '+r0.recipientCount+' \u4EBA\uFF0C\u6263 LINE \u984D\u5EA6 '+r0.recipientCount+' \u5247\uFF0C\u672C\u6708\u4F30\u7B97\u5269\u9918 '+r0.lineRemainingEstimate+' \u5247\u3002'
        +(r0.blockedExcluded?'\\n\u53E6\u6709 '+r0.blockedExcluded+' \u4EBA\u56E0\u5C01\u9396\u5B98\u65B9\u5E33\u865F\u88AB\u6392\u9664\uFF0C\u4E0D\u6703\u6536\u5230\u79C1\u8A0A\u3002':'')+(r0.manualExcluded?'\\n\u53E6\u6709 '+r0.manualExcluded+' \u4EBA\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u4E0D\u6703\u6536\u5230\u79C1\u8A0A\uFF0C\u9700\u96FB\u8A71\u901A\u77E5\u3002':'')))return;
      const done=busy(btn,'\u901A\u77E5\u50B3\u9001\u4E2D\u2026');if(!done)return;
      const sendNotify=extra=>api('POST','/api/admin/pickup/notify',{tour_id:Number(pTour.value),leg,...extra});
      const finish=async r=>{
        pickPreviewData=null;pickPreviewKey='';
        showMsg(legName(leg)+'\u63A5\u9001\u901A\u77E5\u5B8C\u6210\uFF1A\u6210\u529F '+r.sent+'\u3001\u5931\u6557 '+r.failed+'\u3001\u5C01\u9396 '+r.blocked
          +(r.skipped?'\u3001\u7565\u904E\uFF08\u5DF2\u901A\u77E5\uFF09'+r.skipped:'')
          +(r.blockedExcluded?'\u3001\u53E6\u6709 '+r.blockedExcluded+' \u4EBA\u56E0\u5C01\u9396\u88AB\u6392\u9664':'')+(r.manualExcluded?'\u3001\u53E6\u6709 '+r.manualExcluded+' \u4EBA\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u8ACB\u6253\u96FB\u8A71\u901A\u77E5':''));
        tab='pickup';await load(true);
      };
      try{await finish(await sendNotify({}));}
      catch(err){
        if(err.code==='over_quota'&&err.data){
          const d=err.data;
          if(confirm('\u5F85\u901A\u77E5 '+d.recipientCount+' \u4EBA\uFF0C\u8D85\u904E\u672C\u6708\u514D\u8CBB\u984D\u5EA6\u4F30\u7B97\u5269\u9918 '+d.lineRemainingEstimate+' \u5247\uFF0C\u901A\u77E5\u53EF\u80FD\u7522\u751F\u8CBB\u7528\u3002'
            +(d.blockedExcluded?'\\n\u53E6\u6709 '+d.blockedExcluded+' \u4EBA\u56E0\u5C01\u9396\u5B98\u65B9\u5E33\u865F\u88AB\u6392\u9664\u3002':'')+(d.manualExcluded?'\\n\u53E6\u6709 '+d.manualExcluded+' \u4EBA\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u9700\u96FB\u8A71\u901A\u77E5\u3002':'')
            +'\\n\\n\u78BA\u5B9A\u4ECD\u8981\u901A\u77E5\u55CE\uFF1F')){
            try{await finish(await sendNotify({confirm_over_quota:true}));}
            catch(err2){showMsg(err2.message,false);}
          }else showMsg('\u5DF2\u53D6\u6D88\u901A\u77E5\uFF0C\u6C92\u6709\u6263\u984D\u5EA6',false);
        }else showMsg(err.message,false);
      }finally{done();}
    };
    pickPreviewOut.onclick=()=>doPreview('out',pickPreviewOut);
    pickPreviewBack.onclick=()=>doPreview('back',pickPreviewBack);
    pickNotifyOut.onclick=()=>doNotify('out',pickNotifyOut);
    pickNotifyBack.onclick=()=>doNotify('back',pickNotifyBack);
  }
  // \u5373\u6642\u91CD\u7B97\u540C\u5718\u6240\u6709\u5BA2\u4EBA\u9806\u5E8F\uFF1A\u8B80\u756B\u9762\u4E0A\u6BCF\u5F35\u5361\u76EE\u524D\u9078\u7684\u8ECA\u8207\u6642\u9593\uFF0C
  // \u540C\u8ECA\u4F9D\u6642\u9593\u65E9\u5230\u665A\u7DE8\u865F\uFF0C\u540C\u6B65\u66F4\u65B0\u9806\u5E8F\u6B04\u3001\u6A19\u7C64\u8207\u540C\u6642\u9593\u63D0\u793A\u3002
  window.refreshPickupSequences=(tourId,reorder)=>{
    const rows=D.pickups.filter(x=>x.tour_id===tourId&&x.leg==='out');
    const eff=id=>{const veh=document.getElementById('veh-'+id),time=document.getElementById('time-'+id);
      const p=D.pickups.find(x=>x.id===id);
      return {veh:veh?veh.value:(p&&p.vehicle_id||''),
        time:time?normalizePickupTime(time.value):(p&&p.pickup_time||'')};}
    const groups=new Map();
    for(const p of rows){const {veh}=eff(p.id);if(!veh)continue;
      const v=D.vehicles.find(x=>String(x.id)===String(veh));
      const key=v?String(v.vehicle_no).replace(/[\uFF10-\uFF19]/g,ch=>String(ch.charCodeAt(0)-0xff10)).replace(/s+/g,''):('id:'+veh);
      if(!groups.has(key))groups.set(key,[]);groups.get(key).push(p);}
    const seq=new Map(),same=new Set();
    for(const list of groups.values()){
      const sorted=[...list].sort((a,b)=>String(eff(a.id).time||'99:99').localeCompare(String(eff(b.id).time||'99:99'))
        ||((a.sort_order??9999)-(b.sort_order??9999))
        ||String(a.real_name||'').localeCompare(String(b.real_name||''),'zh-Hant')
        ||(a.registration_id-b.registration_id)||(a.id-b.id));
      sorted.forEach((p,i)=>{seq.set(p.id,i+1);const t=eff(p.id).time;
        if(t&&(eff(sorted[i-1]?.id).time===t||eff(sorted[i+1]?.id).time===t))same.add(p.id);});
    }
    for(const p of rows){
      const sortEl=document.getElementById('sort-'+p.id);
      const badge=document.getElementById('seqBadge-'+p.id);
      const hint=document.getElementById('seqHint-'+p.id);
      const n=seq.get(p.id);
      if(sortEl)sortEl.value=n||'';
      if(badge){badge.style.display=n?'':'none';badge.textContent=n?'\u9001\u6A5F\u9806\u5E8F\u7B2C '+n+' \u4F4D':'';}
      if(hint)hint.textContent=same.has(p.id)
        ?'\u540C\u8ECA\u6709\u4EBA\u540C\u6642\u9593\uFF0C\u9806\u5E8F\u5148\u5F8C\u4EE5\u539F\u9806\u5E8F\u6392\uFF1B\u8981\u6539\u5148\u5F8C\u8ACB\u6539\u63A5\u9001\u6642\u9593\u3002'
        :'\u9806\u5E8F\u7167\u9001\u6A5F\u6642\u9593\u65E9\u5230\u665A\u81EA\u52D5\u6392\uFF0C\u8981\u6539\u5148\u5F8C\u8ACB\u6539\u63A5\u9001\u6642\u9593\uFF0C\u4E0D\u7528\u624B\u586B\u9806\u5E8F\u3002';
    }
    if(!reorder)return;
    // \u5361\u7247\u672C\u8EAB\u5373\u6642\u79FB\u52D5\uFF1A\u4F9D\u8ECA\u6B21\u5206\u7D44\u3001\u7D44\u5167\u4F9D\u9001\u6A5F\u6642\u9593\u6392\u5E8F\uFF1B
    // \u672A\u6392\u8ECA\u3001\u81EA\u884C\u524D\u5F80\u653E\u5F8C\u9762\u3002\u79FB\u52D5 DOM \u7BC0\u9EDE\u4E0D\u91CD\u5EFA\u5361\u7247\uFF0C
    // \u5176\u4ED6\u5361\u672A\u5132\u5B58\u5167\u5BB9\u4FDD\u7559\uFF0C\u7126\u9EDE\u8207\u6E38\u6A19\u4F4D\u7F6E\u9084\u539F\u3002
    const container=document.getElementById('pickRows');if(!container)return;
    const vehOf=p=>{const {veh}=eff(p.id);
      return veh?D.vehicles.find(x=>String(x.id)===String(veh)):null;};
    const vehNum=p=>{const v=vehOf(p);
      return v?(parseInt(String(v.vehicle_no).replace(/[^0-9]/g,''),10)||9999):9999;};
    const rank=p=>eff(p.id).veh?0:(p.need_type==='none'||p.status==='not_needed'?2:1);
    const ordered=[...rows].sort((a,b)=>rank(a)-rank(b)||vehNum(a)-vehNum(b)
      ||String(eff(a.id).time||'99:99').localeCompare(String(eff(b.id).time||'99:99'))
      ||((a.sort_order??9999)-(b.sort_order??9999))
      ||String(a.real_name||'').localeCompare(String(b.real_name||''),'zh-Hant')
      ||(a.registration_id-b.registration_id)||(a.id-b.id));
    const active=document.activeElement;
    const activeId=active&&active.id,selStart=active&&active.selectionStart,selEnd=active&&active.selectionEnd;
    container.querySelectorAll('.pickup-group-head').forEach(el=>el.remove());
    let lastKey=null;
    for(const p of ordered){
      const card=container.querySelector('[data-pickup-card="'+p.id+'"]');
      if(!card)continue;
      const v=vehOf(p);
      const key=v?('veh:'+String(v.vehicle_no).replace(/s+/g,''))
        :(rank(p)===2?'none':'pending');
      if(key!==lastKey){lastKey=key;
        const head=document.createElement('div');
        head.className='pickup-group-head';
        head.style.cssText='font-weight:800;font-size:18px;margin:14px 2px 6px';
        head.textContent=v?v.vehicle_no:(key==='none'?'\u81EA\u884C\u524D\u5F80':'\u5F85\u6392\u8ECA');
        container.appendChild(head);}
      container.appendChild(card);
    }
    if(activeId&&document.activeElement!==active){
      const el=document.getElementById(activeId);
      if(el){el.focus();try{el.setSelectionRange(selStart,selEnd);}catch(_){}}
    }
  };
  window.draftAssign=id=>{
    const veh=document.getElementById('veh-'+id),time=document.getElementById('time-'+id);
    if(!veh)return;
    const p=D.pickups.find(x=>x.id===id);
    const timeVal=time?normalizePickupTime(time.value):'';
    if(p&&String(p.vehicle_id||'')===String(veh.value||'')
      &&(p.leg==='back'||(p.pickup_time||'')===timeVal))delete assignDrafts[id];
    else assignDrafts[id]={vehicle_id:veh.value,pickup_time:timeVal};
    invalidatePickPreview();
    if(p){
      const rawTime=time?String(time.value||'').trim():'';
      const completeTime=validPickupTime(rawTime)&&(/^(d{4}|d{1,2}:d{2})$/.test(rawTime.replace(/\uFF1A/g,':')));
      const vehChanged=document.activeElement===veh;
      refreshPickupSequences(p.tour_id,completeTime||vehChanged);
    }
  };
  window.editVehicle=id=>{const v=D.vehicles.find(x=>x.id===id);if(!v)return;
    editingVehicleId=id;
    const t=D.tours.find(x=>x.id===v.tour_id);
    vehicleFormTitle.textContent='\u7DE8\u8F2F\u8ECA\u8F1B\uFF1A'+(t?t.title:'')+'\uFF08\u9001\u6A5F\uFF0F\u63A5\u6A5F\u5171\u7528\uFF0C\u6539\u4E86\u5169\u6BB5\u540C\u6B65\uFF09';
    vNo.value=v.vehicle_no;vType.value=v.vehicle_type;vPlate.value=v.plate;vSeats.value=v.seats||'';
    vDriver.value=v.driver_name;vPhone.value=v.driver_phone;
    saveVehicle.textContent='\u5132\u5B58\u8ECA\u8F1B\u4FEE\u6539';
    modalOnClose=()=>{editingVehicleId=null;const y=window.scrollY;renderPickup();initCounters();requestAnimationFrame(()=>window.scrollTo(0,y));};
    openEditModal(vehicleFormCard);};
  window.deleteVehicle=async(id,assignedCount,btn)=>{
    const v=D.vehicles.find(x=>x.id===id);
    const pairIds=v?D.vehicles.filter(x=>x.tour_id===v.tour_id&&x.vehicle_no===v.vehicle_no
      &&String(x.plate).toUpperCase()===String(v.plate).toUpperCase()).map(x=>x.id):[id];
    const totalAssigned=D.pickups.filter(p=>pairIds.includes(p.vehicle_id)&&p.status==='assigned').length;
    const warn=totalAssigned?('\u9019\u53F0\u8ECA\uFF08'+(v?v.vehicle_no+'\u30FB'+v.plate:'')+'\uFF09\u9001\u6A5F\u63A5\u6A5F\u5171\u5DF2\u6392 '+totalAssigned+' \u6BB5\u5BA2\u4EBA\uFF0C\u522A\u9664\u5F8C\u5169\u6BB5\u90FD\u6703\u56DE\u5230\u5F85\u6392\u8ECA\uFF0C\u9700\u8981\u91CD\u65B0\u6392\u8ECA\u4E26\u91CD\u65B0\u901A\u77E5\u3002\u78BA\u5B9A\u522A\u9664\uFF1F'):'\u78BA\u5B9A\u522A\u9664\u9019\u53F0\u8ECA'+(v?'\uFF08'+v.vehicle_no+'\u30FB'+v.plate+'\uFF09':'')+'\uFF1F\u9001\u6A5F\u8207\u63A5\u6A5F\u7684\u9019\u53F0\u8ECA\u6703\u4E00\u8D77\u522A\u9664\u3002';
    if(!confirm(warn))return;
    const done=busy(btn,'\u522A\u9664\u4E2D\u2026');if(!done)return;
    try{const r=await api('DELETE','/api/admin/vehicles/'+id);
      const deleteIds=[id,...(r.counterpart_id?[r.counterpart_id]:[]),...pairIds];
      D.pickups.forEach(p=>{if(deleteIds.includes(p.vehicle_id)){p.vehicle_id=null;p.status='pending';p.pickup_time=null;p.sort_order=null;p.sequence=null;p.notified_at=null;p.acknowledged_at=null;delete assignDrafts[p.id];}});
      D.vehicles=D.vehicles.filter(x=>!deleteIds.includes(x.id));
      invalidatePickPreview();
      showMsg('\u8ECA\u8F1B\u5DF2\u522A\u9664\uFF0C\u9001\u6A5F\u63A5\u6A5F\u540C\u6B65'+(r.unassigned?'\uFF0C'+r.unassigned+' \u6BB5\u5BA2\u4EBA\u56DE\u5230\u5F85\u6392\u8ECA':''));
      tab='pickup';await load(true);}
    catch(err){showMsg(err.message,false);}finally{done();}};
  window.assignPickup=async(id,btn)=>{
    const vehEl=document.getElementById('veh-'+id),timeEl=document.getElementById('time-'+id),sortEl=document.getElementById('sort-'+id);
    if(!vehEl)return;
    const vehicle_id=vehEl.value;
    let pickup_time=timeEl?normalizePickupTime(timeEl.value):'';
    const p0=D.pickups.find(x=>x.id===id);
    if(vehicle_id&&p0&&p0.leg==='out'){
      if(!validPickupTime(pickup_time)){showMsg('\u63A5\u9001\u6642\u9593\u683C\u5F0F\u4E0D\u5C0D\uFF1A\u8ACB\u6253 0530 \u6216 05:30\uFF0824\u5C0F\u6642\u5236\uFF0C00:00\u201323:59\uFF09',false);
        if(timeEl){setPickupTimeError(timeEl,true);timeEl.focus();requestAnimationFrame(()=>{try{timeEl.select();}catch(_){}});}return;}
      pickup_time=normalizePickupTime(pickup_time);if(timeEl)timeEl.value=pickup_time;
    }
    const sort_order=null; // \u9806\u5E8F\u4F9D\u6642\u9593\u81EA\u52D5\uFF0C\u4F3A\u670D\u5668\u6B63\u898F\u5316
    const p=D.pickups.find(x=>x.id===id);
    if(p&&p.status==='assigned'&&!vehicle_id){
      if(!confirm('\u628A\u300C'+p.real_name+'\u300D\u6539\u56DE\u5F85\u6392\u8ECA\uFF1F\u9001\u6A5F\u8207\u63A5\u6A5F\u7684\u8ECA\u8F1B\u6703\u4E00\u8D77\u53D6\u6D88\uFF0C\u4E4B\u5F8C\u8981\u91CD\u65B0\u6392\u8ECA\u4E26\u91CD\u65B0\u901A\u77E5\u5BA2\u4EBA\u3002\u78BA\u5B9A\u55CE\uFF1F'))return;
    }
    const done=busy(btn,'\u5132\u5B58\u4E2D\u2026');if(!done)return;
    const applyLocal=(r={})=>{
      const pair=p?D.pickups.filter(x=>x.registration_id===p.registration_id):[];
      for(const row of pair){
        if(row.need_type==='none')continue;
        const targetId=r.vehicle_ids?r.vehicle_ids[row.leg]:(vehicle_id?Number(vehicle_id):null);
        const changed=String(row.vehicle_id||'')!==String(targetId||'')
          ||(row.leg==='out'&&p&&p.leg==='out'&&(row.pickup_time||'')!==pickup_time)
          ||(row.leg==='out'&&String(row.sort_order??'')!==String((r.sort_orders?r.sort_orders.out:sort_order)??''));
        row.vehicle_id=targetId||null;
        if(row.leg==='back'){row.pickup_time=null;row.sort_order=null;row.sequence=null;}
        else{
          if(p&&p.leg==='out')row.pickup_time=pickup_time||null;
          row.sort_order=targetId?(r.sort_orders?r.sort_orders.out:sort_order):null;
        }
        row.status=targetId?'assigned':'pending';
        row.vehicle_mismatch=false;
        if(changed||r.vehicle_changed||r.corrected){row.notified_at=null;row.acknowledged_at=null;}
        delete assignDrafts[row.id];
      }
      invalidatePickPreview();
      if(window.__redrawPickup)window.__redrawPickup();
    };
    try{const r=await api('PUT','/api/admin/pickups/'+id+'/assign',{vehicle_id:vehicle_id?Number(vehicle_id):null,pickup_time,sort_order});
      applyLocal(r);
      showMsg(r.warning||(r.corrected?'\u5DF2\u4EE5\u9001\u6A5F\u8ECA\u8F1B\u70BA\u6E96\u540C\u6B65\u63A5\u6A5F\uFF0C\u5169\u6BB5\u5217\u5165\u5F85\u901A\u77E5':'\u6392\u8ECA\u5DF2\u5132\u5B58\uFF0C\u9001\u6A5F\u63A5\u6A5F\u540C\u4E00\u53F0\u8ECA\u540C\u6B65\uFF08\u5176\u4ED6\u5217\u672A\u5132\u5B58\u7684\u4FEE\u6539\u9084\u5728\uFF09'));}
    catch(err){
      if(err.message.includes('\u8D85\u904E\u5EA7\u4F4D')&&confirm(err.message+'\\n\u4ECD\u8981\u9019\u6A23\u6392\u55CE\uFF1F')){
        try{const r=await api('PUT','/api/admin/pickups/'+id+'/assign',{vehicle_id:Number(vehicle_id),pickup_time,sort_order,confirm_over_capacity:true});
          applyLocal(r);
          showMsg('\u5DF2\u78BA\u8A8D\u8D85\u8F09\u6392\u8ECA\uFF0C\u8ACB\u52D9\u5FC5\u518D\u78BA\u8A8D\u884C\u674E\u7A7A\u9593');}
        catch(err2){showMsg(err2.message,false);}
      }else showMsg(err.message,false);
    }finally{done();}};

  function renderFields(){
    const SYSTEM_KEYS=['tour_ids','real_name','phone','people','passport_status','passport_expiry','taiwan_permit_status','taiwan_permit_expiry'];
    panel.innerHTML='<div class="card"><h2>\u767B\u8A18\u8868\u55AE\u6B04\u4F4D</h2><p class="muted">\u7CFB\u7D71\u6B04\u4F4D\uFF08\u65C5\u904A\u5718\u3001\u59D3\u540D\u3001\u624B\u6A5F\u3001\u4EBA\u6578\u3001\u8B77\u7167\uFF0F\u53F0\u80DE\u8B49\uFF09\u53EA\u80FD\u6539\u986F\u793A\u540D\u7A31\uFF0C\u6392\u5E8F\u3001\u5FC5\u586B\u3001\u986F\u793A\u3001\u985E\u578B\u8207\u9078\u9805\u5DF2\u9396\u5B9A\uFF0C\u907F\u514D\u6539\u58DE\u767B\u8A18\u8207\u8B49\u4EF6\u5224\u65B7\u3002\u5176\u4ED6\u6B04\u4F4D\u53EF\u65B0\u589E\u3001\u6539\u540D\u3001\u5FC5\u586B\u3001\u6392\u5E8F\u3001\u9078\u9805\u3001\u986F\u793A/\u96B1\u85CF\u3002\u96B1\u85CF\u4E0D\u522A\u820A\u8CC7\u6599\u3002</p>'
    +'<div class="row"><div><label>\u65B0\u6B04\u4F4D\u4EE3\u865F\uFF08\u82F1\u6587\u5C0F\u5BEB\uFF09</label><input id="newKey" maxlength="60" placeholder="meal_note"></div><div><label>\u986F\u793A\u540D\u7A31</label><input id="newLabel" maxlength="100" placeholder="\u9910\u98DF\u5099\u8A3B"></div></div>'
    +'<div class="row"><div><label>\u985E\u578B</label><select id="newType"><option value="text">\u77ED\u6587\u5B57</option><option value="textarea">\u9577\u6587\u5B57</option><option value="select">\u55AE\u9078</option><option value="multiselect">\u8907\u9078</option><option value="number">\u6578\u5B57</option><option value="date">\u65E5\u671F</option></select></div>'
    +'<div><label>\u9078\u9805\uFF08\u9017\u865F\u5206\u9694\uFF09</label><input id="newOptions" maxlength="1000"></div></div>'
    +'<label><input id="newRequired" type="checkbox" style="width:24px;height:24px"> \u5FC5\u586B</label><button class="btn" id="addField">\u65B0\u589E\u6B04\u4F4D</button> '
    +'<button class="btn gold" id="snapshot">\u5132\u5B58\u76EE\u524D\u7248\u672C</button></div>'
    +'<div class="tablewrap"><table class="fields-table"><thead><tr><th>\u6392\u5E8F</th><th>\u6B04\u4F4D</th><th>\u985E\u578B</th><th>\u5FC5\u586B</th><th>\u986F\u793A</th><th>\u64CD\u4F5C</th></tr></thead><tbody>'
    +D.formFields.map(f=>{const sys=SYSTEM_KEYS.includes(f.field_key)||f.is_core;
      return '<tr><td><input id="sort-'+f.id+'" type="number" value="'+f.sort_order+'" style="width:80px" '+(sys?'disabled title="\u7CFB\u7D71\u6B04\u4F4D\u6392\u5E8F\u5DF2\u9396\u5B9A"':'')+'></td>'
      +'<td><input id="label-'+f.id+'" maxlength="100" value="'+e(f.label)+'"><div class="muted">'+e(f.field_key)+(sys?'\u30FB<span class="badge red badge-wrap">\u7CFB\u7D71\u6B04\u4F4D\uFF08\u53EA\u80FD\u6539\u986F\u793A\u540D\u7A31\uFF09</span>':'')+'</div>'
      +((f.type==='select'||f.type==='multiselect')?'<label>\u9078\u9805\uFF08\u9017\u865F\u5206\u9694\uFF09</label><input id="options-'+f.id+'" maxlength="1000" value="'+e((JSON.parse(f.options_json||'[]')).join(','))+'" '+(sys?'disabled title="\u7CFB\u7D71\u6B04\u4F4D\u9078\u9805\u4E0D\u53EF\u4FEE\u6539"':'')+'>':'')+'</td><td>'+e(f.type)+(sys?'<div class="muted">\u985E\u578B\u5DF2\u9396\u5B9A</div>':'')+'</td>'
      +'<td><input id="req-'+f.id+'" type="checkbox" '+(f.required?'checked':'')+' '+(sys?'disabled title="\u7CFB\u7D71\u6B04\u4F4D\u5FC5\u586B\u5DF2\u9396\u5B9A"':'')+' style="width:24px;height:24px"></td>'
      +'<td><input id="vis-'+f.id+'" type="checkbox" '+(f.visible?'checked':'')+' '+(sys?'disabled title="\u7CFB\u7D71\u6B04\u4F4D\u4E0D\u53EF\u96B1\u85CF"':'')+' style="width:24px;height:24px"></td>'
      +'<td><button class="btn small" onclick="saveField('+f.id+',this)">\u5132\u5B58</button> '+(sys?'':'<button class="btn small alt" onclick="hideField('+f.id+',this)">\u96B1\u85CF</button>')+'</td></tr>';}).join('')
    +'</tbody></table></div><div class="card"><h3>\u8868\u55AE\u7248\u672C</h3>'
    +(D.formVersions.map(v=>'<p>\u7248\u672C '+v.version_no+'\u30FB'+e(fmtTime(v.created_at))+' '+e(v.note)+' <button class="btn small alt" onclick="restoreVersion('+v.id+',this)">\u9084\u539F\u6B64\u7248</button></p>').join('')||'<p class="muted">\u5C1A\u7121\u7248\u672C\u5FEB\u7167</p>')+'</div>';
    addField.onclick=async()=>{const done=busy(addField,'\u65B0\u589E\u4E2D\u2026');if(!done)return;
      try{await api('POST','/api/admin/form-fields',{field_key:newKey.value,label:newLabel.value,type:newType.value,
      required:newRequired.checked,options:newOptions.value.split(',').map(s=>s.trim()).filter(Boolean)});showMsg('\u6B04\u4F4D\u5DF2\u65B0\u589E');tab='fields';await load(true);}catch(err){showMsg(err.message,false);}finally{done();}};
    snapshot.onclick=async()=>{const done=busy(snapshot,'\u5132\u5B58\u4E2D\u2026');if(!done)return;
      try{await api('POST','/api/admin/form-versions',{note:'\u5F8C\u53F0\u624B\u52D5\u5FEB\u7167'});showMsg('\u8868\u55AE\u7248\u672C\u5DF2\u5132\u5B58');tab='fields';await load(true);}catch(err){showMsg(err.message,false);}finally{done();}};
  }
  window.saveField=async(id,btn)=>{
    const SYSTEM_KEYS=['tour_ids','real_name','phone','people','passport_status','passport_expiry','taiwan_permit_status','taiwan_permit_expiry'];
    const f=D.formFields.find(x=>x.id===id);
    const sys=f&&(SYSTEM_KEYS.includes(f.field_key)||f.is_core);
    const optEl=document.getElementById('options-'+id);
    const body=sys
      ?{label:document.getElementById('label-'+id).value}
      :{label:document.getElementById('label-'+id).value,
        sort_order:Number(document.getElementById('sort-'+id).value),required:document.getElementById('req-'+id).checked,
        visible:document.getElementById('vis-'+id).checked};
    if(!sys&&optEl)body.options=optEl.value.split(',').map(x=>x.trim()).filter(Boolean);
    const done=busy(btn);if(!done)return;
    // Capture other rows' unsaved edits so re-sorting does not wipe them.
    const stash={};
    D.formFields.forEach(x=>{
      const g=k=>document.getElementById(k+'-'+x.id);
      stash[x.id]={label:g('label')?g('label').value:undefined,sort:g('sort')?g('sort').value:undefined,
        req:g('req')?g('req').checked:undefined,vis:g('vis')?g('vis').checked:undefined,
        options:g('options')?g('options').value:undefined};
    });
    try{await api('PUT','/api/admin/form-fields/'+id,body);
      if(f){f.label=body.label;if(!sys)f.sort_order=body.sort_order;
        if(!sys){f.required=body.required?1:0;f.visible=body.visible?1:0;if(body.options)f.options_json=JSON.stringify(body.options);}}
      D.formFields.sort((x,y)=>(x.sort_order-y.sort_order)||(x.id-y.id));
      const y=window.scrollY;renderFields();initCounters();
      D.formFields.forEach(x=>{const st=stash[x.id];if(!st)return;
        const set=(k,v,chk)=>{const el=document.getElementById(k+'-'+x.id);if(!el||v===undefined)return;if(chk)el.checked=v;else el.value=v;};
        set('label',st.label);set('sort',st.sort);set('req',st.req,true);set('vis',st.vis,true);set('options',st.options);
      });
      requestAnimationFrame(()=>window.scrollTo(0,y));
      showMsg('\u6B04\u4F4D\u5DF2\u66F4\u65B0\uFF0C\u5217\u8868\u5DF2\u4F9D\u65B0\u6392\u5E8F\u6392\u5217\uFF08\u5176\u4ED6\u5217\u672A\u5132\u5B58\u7684\u4FEE\u6539\u9084\u5728\uFF09');
    }catch(err){showMsg(err.message,false);}finally{done();}};
  window.hideField=async(id,btn)=>{
    const f=D.formFields.find(x=>x.id===id);
    if(!confirm('\u96B1\u85CF\u6B04\u4F4D\u300C'+(f?f.label:'')+'\u300D\uFF1F\u5BA2\u4EBA\u767B\u8A18\u8868\u55AE\u5C07\u4E0D\u518D\u986F\u793A\u9019\u4E00\u6B04\uFF0C\u820A\u767B\u8A18\u8CC7\u6599\u4FDD\u7559\uFF0C\u4E4B\u5F8C\u53EF\u518D\u52FE\u9078\u986F\u793A\u3002'))return;
    const done=busy(btn,'\u96B1\u85CF\u4E2D\u2026');if(!done)return;
    try{await api('DELETE','/api/admin/form-fields/'+id);
      if(f)f.visible=0;
      const y=window.scrollY;renderFields();initCounters();requestAnimationFrame(()=>window.scrollTo(0,y));
      showMsg('\u6B04\u4F4D\u5DF2\u96B1\u85CF\uFF0C\u820A\u8CC7\u6599\u4FDD\u7559');}
    catch(err){showMsg(err.message,false);}finally{done();}};
  window.restoreVersion=async(id,btn)=>{if(!confirm('\u9084\u539F\u8868\u55AE\u6B04\u4F4D\u5230\u6B64\u7248\u672C\uFF1F\u5DF2\u767B\u8A18\u7684\u820A\u8CC7\u6599\u4E0D\u6703\u522A\u9664\u3002'))return;
    const done=busy(btn,'\u9084\u539F\u4E2D\u2026');if(!done)return;
    try{await api('POST','/api/admin/form-versions/'+id+'/restore',{});showMsg('\u8868\u55AE\u5DF2\u9084\u539F');tab='fields';await load(true);}
    catch(err){showMsg(err.message,false);}finally{done();}};

  function renderExport(){
    panel.innerHTML='<div class="card"><h2>\u532F\u51FA\u8207\u5099\u4EFD</h2>'
    +'<h3>\u532F\u51FA Excel\uFF08\u5B8C\u6574\u540D\u55AE\uFF09</h3><p class="muted">\u52FE\u9078\u8981\u532F\u51FA\u7684\u65C5\u904A\u5718\uFF08\u53EF\u53EA\u52FE\u4E00\u5718\uFF0C\u4E5F\u53EF\u591A\u9078\uFF09\uFF0C\u6BCF\u5718\u4E00\u5F35\u5DE5\u4F5C\u8868\uFF08\u8868\u540D=\u5718\u540D\uFF09\uFF0C\u6700\u5F8C\u52A0\u4E00\u5F35\u300C\u63A5\u9001\u7E3D\u8868\u300D\uFF08\u53EA\u542B\u52FE\u9078\u65C5\u904A\u5718\uFF09\u3002\u4E00\u4F4D\u65C5\u5BA2\u4E00\u5217\uFF0C\u542B\u540C\u884C\u8005\u3001\u8B77\u7167\uFF0F\u53F0\u80DE\u8B49\u865F\u78BC\u8207\u624B\u52D5\u767B\u8A18\u6A19\u793A\uFF0C\u6A19\u984C\u5728\u7B2C\u4E00\u5217\u53EF\u76F4\u63A5\u7BE9\u9078\u6392\u5E8F\uFF0C\u624B\u6A5F\u8207\u8B49\u4EF6\u865F\u78BC\u70BA\u6587\u5B57\u683C\u5F0F\u3002\u6A94\u6848\u542B\u8B49\u4EF6\u865F\u78BC\uFF0C\u5C6C\u65BC\u654F\u611F\u8CC7\u6599\uFF0C\u4E0D\u8981\u96A8\u4FBF\u8F49\u50B3\u3002</p>'
    +'<p><button class="btn alt small" type="button" id="excelSelectAll">\u5168\u9078</button> <button class="btn alt small" type="button" id="excelSelectNone">\u53D6\u6D88\u5168\u9078</button></p>'
    +D.tours.map(t=>{const regs=D.registrations.filter(r=>r.tour_id===t.id);
        const people=regs.reduce((a,r)=>a+(r.people||0),0);
        return '<label style="font-weight:700"><input type="checkbox" class="excelTourCheck" value="'+t.id+'" style="width:26px;height:26px"> '
          +e(t.title)+(t.departure_date?'\uFF08'+e(t.departure_date)+' \u51FA\u767C\uFF09':'\uFF08\u672A\u5B9A\u65E5\u671F\uFF09')
          +'\u30FB\u767B\u8A18 '+regs.length+' \u7D44\uFF0F'+people+' \u4EBA</label>';}).join('')
    +'<p><button class="btn gold" type="button" id="excelDownload">\u532F\u51FA Excel\uFF08\u52FE\u9078\u65C5\u904A\u5718\uFF09</button></p>'
    +'<p><a class="btn" href="/api/admin/export.csv?type=registrations">\u532F\u51FA\u767B\u8A18\u540D\u55AE CSV</a></p>'
    +'<p><a class="btn gold" href="/api/admin/export.csv?type=pickups">\u532F\u51FA\u63A5\u9001\u6E05\u55AE CSV</a></p>'
    +(D.user.role==='owner'?'<p><a class="btn alt" href="/api/admin/export.json">\u532F\u51FA\u5B8C\u6574 JSON\uFF08\u53EA\u9650 owner\uFF09</a></p>':'<p class="muted">\u5B8C\u6574 JSON \u532F\u51FA\u53EA\u9650\u4F7F\u7528\u8005 owner\u3002</p>')
    +'<div class="warnbox">D1 Time Travel \u9700\u90E8\u7F72\u5F8C\u5728 Cloudflare \u78BA\u8A8D\uFF1B\u6BCF\u65E5\u52A0\u5BC6\u532F\u51FA\u5230 Google Drive \u5C1A\u672A\u4E32\u63A5\uFF0C\u4E0D\u8981\u628A\u76EE\u524D\u532F\u51FA\u7576\u6210\u81EA\u52D5\u5099\u4EFD\u5DF2\u5B8C\u6210\u3002</div></div>';
    document.getElementById('excelSelectAll').onclick=()=>document.querySelectorAll('.excelTourCheck').forEach(c=>c.checked=true);
    document.getElementById('excelSelectNone').onclick=()=>document.querySelectorAll('.excelTourCheck').forEach(c=>c.checked=false);
    document.getElementById('excelDownload').onclick=()=>{
      const ids=[...document.querySelectorAll('.excelTourCheck:checked')].map(c=>c.value);
      if(!ids.length){showMsg('\u8ACB\u5148\u52FE\u9078\u8981\u532F\u51FA\u7684\u65C5\u904A\u5718\uFF08\u4F8B\u5982\u53EA\u52FE A \u5718\uFF0C\u5C31\u53EA\u8F38\u51FA A \u5718\u540D\u55AE\uFF09',false);return;}
      location.href='/api/admin/export.xlsx?tour_ids='+encodeURIComponent(ids.join(','));
    };
  }

  function b64ToBytes(s){const pad='='.repeat((4-s.length%4)%4);const bin=atob((s+pad).replace(/-/g,'+').replace(/_/g,'/'));return Uint8Array.from(bin,c=>c.charCodeAt(0));}
  async function pushRegistration(){
    if(!('serviceWorker' in navigator)||!('PushManager' in window)||!('Notification' in window)) return null;
    return await navigator.serviceWorker.register('/sw.js',{scope:'/'});
  }
  function setPushSummary(t){const el=document.getElementById('pushSummary');if(el)el.textContent=t;}
  async function refreshPushStatus(){
    const el=document.getElementById('pushStatus'); if(!el) return;
    try{
      const cfg=await api('GET','/api/admin/push/config');
      if(!cfg.configured){el.textContent='\u63A8\u64AD\u91D1\u9470\u5C1A\u672A\u8A2D\u5B9A\uFF0C\u8ACB\u5148\u5728\u96FB\u8166\u57F7\u884C setup-vapid \u8173\u672C\u5F8C\u518D\u958B\u555F\u3002';setPushSummary('\u5C1A\u672A\u8A2D\u5B9A');return;}
      const reg=await pushRegistration();
      if(!reg){el.textContent='\u9019\u53F0\u88DD\u7F6E\u7684\u700F\u89BD\u5668\u4E0D\u652F\u63F4 PWA \u63A8\u64AD\uFF0C\u8ACB\u7528 Chrome \u958B\u5F8C\u53F0\u3002';setPushSummary('\u4E0D\u652F\u63F4');return;}
      const sub=await reg.pushManager.getSubscription();
      if(sub){try{const st=await api('POST','/api/admin/push/status',{endpoint:sub.endpoint});
        if(st.subscribed&&Array.isArray(st.events))document.querySelectorAll('.pushEvent').forEach(x=>x.checked=st.events.includes(x.value));}catch(_){}}
      document.getElementById('pushEnable').textContent=sub?'\u901A\u77E5\u5DF2\u958B\u555F\uFF08\u91CD\u65B0\u8A02\u95B1\uFF09':'\u958B\u555F\u9019\u53F0\u88DD\u7F6E\u901A\u77E5';
      el.textContent=sub?('\u9019\u53F0\u88DD\u7F6E\u5DF2\u958B\u555F\u901A\u77E5\uFF08\u4F60\u7684\u5E33\u865F\u5171 '+cfg.subscriptions+' \u53F0\u88DD\u7F6E\u8A02\u95B1\uFF09\u3002')
        :(Notification.permission==='denied'?'\u901A\u77E5\u6B0A\u9650\u5DF2\u88AB\u5C01\u9396\uFF0C\u8ACB\u5230\u700F\u89BD\u5668\u7DB2\u7AD9\u8A2D\u5B9A\u5141\u8A31\u901A\u77E5\u5F8C\u518D\u6309\u958B\u555F\u3002':'\u9019\u53F0\u88DD\u7F6E\u5C1A\u672A\u958B\u555F\u901A\u77E5\u3002');
      setPushSummary(sub?'\u9019\u53F0\u88DD\u7F6E\u5DF2\u958B\u555F':'\u9019\u53F0\u88DD\u7F6E\u672A\u958B\u555F');
    }catch(err){el.textContent='\u901A\u77E5\u72C0\u614B\u6AA2\u67E5\u5931\u6557\uFF1A'+err.message;setPushSummary('\u6AA2\u67E5\u5931\u6557');}
  }
  async function enablePush(){
    try{
      const cfg=await api('GET','/api/admin/push/config');
      if(!cfg.configured) throw new Error('\u63A8\u64AD\u91D1\u9470\u5C1A\u672A\u8A2D\u5B9A\uFF0C\u8ACB\u5148\u57F7\u884C setup-vapid \u8173\u672C');
      const reg=await pushRegistration();
      if(!reg) throw new Error('\u9019\u53F0\u88DD\u7F6E\u7684\u700F\u89BD\u5668\u4E0D\u652F\u63F4 PWA \u63A8\u64AD\uFF0C\u8ACB\u7528 Chrome');
      const permission=await Notification.requestPermission();
      if(permission!=='granted') throw new Error('\u901A\u77E5\u6B0A\u9650\u672A\u5141\u8A31\uFF0C\u8ACB\u5728\u700F\u89BD\u5668\u8A2D\u5B9A\u5141\u8A31\u5F8C\u518D\u8A66');
      let sub=await reg.pushManager.getSubscription();
      if(!sub) sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:b64ToBytes(cfg.vapidPublicKey)});
      const events=[...document.querySelectorAll('.pushEvent:checked')].map(x=>x.value);
      await api('POST','/api/admin/push/subscribe',{subscription:sub.toJSON(),events,device_id:deviceId()});
      document.getElementById('pushMsg').innerHTML='<div class="okbox">\u9019\u53F0\u88DD\u7F6E\u901A\u77E5\u5DF2\u958B\u555F</div>'; await refreshPushStatus();
    }catch(err){document.getElementById('pushMsg').innerHTML='<div class="err">'+e(err.message)+'</div>';}
  }
  let pushEventTimer=null;
  document.querySelectorAll('.pushEvent').forEach(x=>x.addEventListener('change',()=>{
    clearTimeout(pushEventTimer);
    pushEventTimer=setTimeout(async()=>{
      const msgEl=document.getElementById('pushMsg');
      try{
        const reg=await pushRegistration();
        const sub=reg&&await reg.pushManager.getSubscription();
        if(!sub){msgEl.innerHTML='<div class="warnbox">\u9019\u53F0\u88DD\u7F6E\u5C1A\u672A\u958B\u555F\u901A\u77E5\uFF0C\u52FE\u9078\u6703\u5728\u6309\u300C\u958B\u555F\u9019\u53F0\u88DD\u7F6E\u901A\u77E5\u300D\u6642\u4E00\u8D77\u5957\u7528\u3002</div>';return;}
        const events=[...document.querySelectorAll('.pushEvent:checked')].map(v=>v.value);
        await api('POST','/api/admin/push/subscribe',{subscription:sub.toJSON(),events,device_id:deviceId()});
        msgEl.innerHTML='<div class="okbox">\u901A\u77E5\u4E8B\u4EF6\u8A2D\u5B9A\u5DF2\u5132\u5B58</div>';
      }catch(err){
        msgEl.innerHTML='<div class="err">\u901A\u77E5\u4E8B\u4EF6\u5132\u5B58\u5931\u6557\uFF1A'+e(err.message)+'\uFF08\u5DF2\u91CD\u65B0\u8F09\u5165\u76EE\u524D\u8A2D\u5B9A\uFF09</div>';
        refreshPushStatus();
      }
    },400);
  }));
  document.addEventListener('click',async e=>{
    if(e.target.id==='pushEnable'){e.target.disabled=true;document.getElementById('pushMsg').innerHTML='<div class="okbox">\u958B\u555F\u901A\u77E5\u4E2D\u2026</div>';enablePush().finally(()=>{e.target.disabled=false;});}
    if(e.target.id==='pushTest'){
      e.target.disabled=true;document.getElementById('pushMsg').innerHTML='<div class="okbox">\u6E2C\u8A66\u901A\u77E5\u50B3\u9001\u4E2D\u2026</div>';try{const r=await api('POST','/api/admin/push/test',{});document.getElementById('pushMsg').innerHTML='<div class="okbox">\u6E2C\u8A66\u901A\u77E5\u5DF2\u9001\u51FA '+r.sent+' \u53F0'+(r.failed?'\uFF0C\u5931\u6557 '+r.failed+' \u53F0':'')+'</div>';}
      catch(err){document.getElementById('pushMsg').innerHTML='<div class="err">'+e(err.message)+'</div>';}finally{e.target.disabled=false;}
    }
    if(e.target.id==='pushDisable'){
      const done=busy(e.target,'\u95DC\u9589\u4E2D\u2026');if(!done)return;
      try{
        const reg=await pushRegistration(); const sub=reg&&await reg.pushManager.getSubscription();
        if(sub){await api('POST','/api/admin/push/unsubscribe',{endpoint:sub.endpoint});await sub.unsubscribe();}
        document.getElementById('pushMsg').innerHTML='<div class="okbox">\u9019\u53F0\u88DD\u7F6E\u901A\u77E5\u5DF2\u95DC\u9589</div>'; await refreshPushStatus();
      }catch(err){showMsg(err.message,false);}finally{done();}
    }
  });

  let pendingUpdateVersion=null;
  let lastAutoUpdateCheckAt=0;
  let autoUpdateCheckInFlight=null;
  function showUpdateBanner(version){const b=document.getElementById('updateBanner');if(!b)return;
    b.textContent='\u{1F514} \u6709\u65B0\u7248 v'+version+'\uFF0C\u9EDE\u6211\u66F4\u65B0';b.hidden=false;b.style.display='block';}
  function hideUpdateBanner(){const b=document.getElementById('updateBanner');if(!b)return;
    b.hidden=true;b.style.display='none';b.textContent='';}
  // \u6BCF\u6B21\u8F09\u5165\u3001\u5207\u56DE\u524D\u666F\uFF08visibilitychange/pageshow/focus\uFF09\u90FD\u6AA2\u67E5\u65B0\u7248\uFF1B
  // \u6210\u529F\u5F8C\u7BC0\u6D41 30 \u79D2\u907F\u514D\u72C2\u6253\uFF0C\u5931\u6557\u4E0D\u8A18\u6642\u9593\uFF0C\u4E0B\u6B21\u5207\u56DE\u524D\u666F\u7ACB\u523B\u91CD\u8A66\u3002
  async function autoCheckUpdate(){
    if(!IS_OWNER)return;
    if(autoUpdateCheckInFlight)return autoUpdateCheckInFlight;
    if(Date.now()-lastAutoUpdateCheckAt<30000)return;
    autoUpdateCheckInFlight=(async()=>{
      const ok=await checkUpdate(true).catch(()=>false);
      if(ok)lastAutoUpdateCheckAt=Date.now();
    })().finally(()=>{autoUpdateCheckInFlight=null;});
    return autoUpdateCheckInFlight;
  }
  async function checkUpdate(silent=false){
    const box=document.getElementById('updateResult'); if(!box) return false;
    const applyBtn=document.getElementById('updateApply');
    if(!silent)box.textContent='\u6AA2\u67E5\u66F4\u65B0\u4E2D\u2026'; applyBtn.style.display='none'; pendingUpdateVersion=null;
    try{
      const r=await api('GET','/api/admin/update/check?_='+Date.now());
      if(r.updateAvailable){
        pendingUpdateVersion=r.latestVersion;
        box.innerHTML='\u6709\u65B0\u7248 <b>v'+e(r.latestVersion)+'</b>\uFF08\u76EE\u524D v'+e(r.currentVersion)+'\uFF09'
          +(r.releasedAt?'<br>\u767C\u5E03\u6642\u9593\uFF1A'+e(r.releasedAt):'')
          +'<br>\u66F4\u65B0\u5167\u5BB9\uFF1A'+e(r.changelog||'\uFF08\u7121\u8AAA\u660E\uFF09').replaceAll('\\n','<br>')
          +((r.configured.apiToken&&r.configured.accountId&&r.configured.databaseId)?''
            :'<br><b>\u5C1A\u672A\u5B8C\u6210\u4E00\u6B21\u6027\u8A2D\u5B9A\uFF08CF_API_TOKEN\uFF0FCF_ACCOUNT_ID\uFF09\uFF0C\u8A2D\u5B9A\u5F8C\u624D\u80FD\u6309\u7ACB\u5373\u66F4\u65B0\u3002</b>');
        applyBtn.textContent='\u7ACB\u5373\u66F4\u65B0\u5230 v'+r.latestVersion;
        applyBtn.style.display='';
        showUpdateBanner(r.latestVersion);
      }else{
        box.textContent='\u5DF2\u662F\u6700\u65B0\u7248\u672C v'+r.currentVersion+'\uFF0C\u4E0D\u9700\u66F4\u65B0\u3002';
        hideUpdateBanner();
      }
      return true;
    }catch(err){
      if(silent)return false;
      box.innerHTML='<span class="err">'+e(err.message)+'</span>';
      return false;
    }
  }
  async function applyUpdate(){
    if(!pendingUpdateVersion) return;
    if(!confirm('\u78BA\u5B9A\u7ACB\u5373\u66F4\u65B0\u5230 v'+pendingUpdateVersion+'\uFF1F\\n\u66F4\u65B0\u4E2D\u5F8C\u53F0\u77ED\u66AB\u4E0D\u53EF\u7528\uFF08\u7D04\u6578\u5341\u79D2\uFF09\uFF0C\u5BA2\u4EBA\u540D\u55AE\u3001\u767B\u8A18\u3001\u63A5\u9001\u3001\u5BC6\u78BC\u8207\u8A2D\u5B9A\u90FD\u4E0D\u53D7\u5F71\u97FF\u3002\\n\u82E5\u66F4\u65B0\u5931\u6557\u6703\u4FDD\u7559\u820A\u7248\uFF0C\u4E0D\u6703\u5F04\u58DE\u73FE\u6709\u7CFB\u7D71\u3002')) return;
    const box=document.getElementById('updateResult');
    const applyBtn=document.getElementById('updateApply');
    applyBtn.disabled=true; box.textContent='\u66F4\u65B0\u4E2D\uFF0C\u8ACB\u4E0D\u8981\u95DC\u9589\u9801\u9762\u2026';
    try{
      const r=await api('POST','/api/admin/update/apply',{version:pendingUpdateVersion});
      box.innerHTML='\u5DF2\u66F4\u65B0\u5230 <b>v'+e(r.toVersion)+'</b>\uFF0C\u9801\u9762\u81EA\u52D5\u5237\u65B0\u986F\u793A\u65B0\u7248\u2026';
      showMsg('\u7DDA\u4E0A\u66F4\u65B0\u5B8C\u6210\uFF1Av'+r.fromVersion+' \u2192 v'+r.toVersion+'\uFF0C\u81EA\u52D5\u5237\u65B0\u4E2D\u2026');
      pendingUpdateVersion=null; applyBtn.style.display='none'; hideUpdateBanner();
      setTimeout(()=>location.reload(),800);
    }catch(err){
      box.innerHTML='<span class="err">'+e(err.message)+'</span>';
      showMsg(err.message,false);
    }finally{applyBtn.disabled=false;}
  }
  document.addEventListener('click',async e=>{
    if(e.target.id==='updateBanner'){
      switchTab('system');
      const card=document.getElementById('systemUpdateCard');
      if(card){card.open=true;card.scrollIntoView({behavior:'smooth',block:'start'});}
    }
    if(e.target.id==='updateCheck'){const done=busy(e.target,'\u6AA2\u67E5\u4E2D\u2026');if(!done)return;try{await checkUpdate();}finally{done();}}
    if(e.target.id==='updateApply') applyUpdate();
  });
  refreshPushStatus();
  syncTabs();syncAdminNavHeight();requestAnimationFrame(syncAdminNavHeight);
  load().catch(()=>{});
  autoCheckUpdate();
  document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')autoCheckUpdate();});
  window.addEventListener('pageshow',()=>autoCheckUpdate());
  window.addEventListener('focus',()=>autoCheckUpdate());
  </script>`;
  return layout("\u7BA1\u7406\u5F8C\u53F0", body, { wide: true, head: '<link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#8f1d22"><link rel="apple-touch-icon" href="/icon-192.png"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-capable" content="yes">' });
}

// src/push.js
var enc2 = new TextEncoder();
function b64urlToBytes(value) {
  const s = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = s + "=".repeat((4 - s.length % 4) % 4);
  const bin = atob(padded);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function bytesToB64url(bytes) {
  let bin = "";
  for (const b of new Uint8Array(bytes)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
async function hkdf(salt, ikm, info, length) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info },
    key,
    length * 8
  );
  return new Uint8Array(bits);
}
async function encryptPushPayload(subscription, payloadText) {
  const uaPublic = b64urlToBytes(subscription.keys.p256dh);
  const authSecret = b64urlToBytes(subscription.keys.auth);
  if (uaPublic.length !== 65 || authSecret.length < 16) throw new Error("\u63A8\u64AD\u8A02\u95B1\u91D1\u9470\u683C\u5F0F\u4E0D\u6B63\u78BA");
  const ephemeral = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const uaKey = await crypto.subtle.importKey(
    "raw",
    uaPublic,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const shared = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "ECDH", public: uaKey },
    ephemeral.privateKey,
    256
  ));
  const keyInfo = concat(enc2.encode("WebPush: info\0"), uaPublic, asPublic);
  const prk = await hkdf(authSecret, shared, keyInfo, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, prk, enc2.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, prk, enc2.encode("Content-Encoding: nonce\0"), 12);
  const aesKey = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const plaintext = concat(enc2.encode(payloadText), new Uint8Array([2]));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, tagLength: 128 },
    aesKey,
    plaintext
  ));
  const header = new Uint8Array(16 + 4 + 1 + asPublic.length);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, 4096);
  header[20] = asPublic.length;
  header.set(asPublic, 21);
  return concat(header, ciphertext);
}
async function vapidAuthorization(env, endpoint) {
  const publicKey = env.VAPID_PUBLIC_KEY;
  const privateKey = env.VAPID_PRIVATE_KEY;
  if (!publicKey || !privateKey) throw new Error("PWA \u63A8\u64AD\u91D1\u9470\u5C1A\u672A\u8A2D\u5B9A");
  const pub = b64urlToBytes(publicKey);
  if (pub.length !== 65 || pub[0] !== 4) throw new Error("VAPID \u516C\u9470\u683C\u5F0F\u4E0D\u6B63\u78BA");
  const jwk = {
    kty: "EC",
    crv: "P-256",
    x: bytesToB64url(pub.slice(1, 33)),
    y: bytesToB64url(pub.slice(33, 65)),
    d: privateKey
  };
  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const aud = new URL(endpoint).origin;
  const header = bytesToB64url(enc2.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = bytesToB64url(enc2.encode(JSON.stringify({
    aud,
    exp: Math.floor(Date.now() / 1e3) + 12 * 60 * 60,
    sub: env.VAPID_SUBJECT || "https://wang-travel.jctdr0501.workers.dev/"
  })));
  const unsigned = `${header}.${claims}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    enc2.encode(unsigned)
  );
  return `vapid t=${unsigned}.${bytesToB64url(signature)}, k=${publicKey}`;
}
async function sendWebPush(env, subscription, payload, fetchImpl = fetch, timeoutMs = 8e3) {
  const body = await encryptPushPayload(subscription, JSON.stringify(payload));
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("\u63A8\u64AD\u670D\u52D9\u903E\u6642")), timeoutMs);
  let res;
  try {
    res = await fetchImpl(subscription.endpoint, {
      method: "POST",
      headers: {
        Authorization: await vapidAuthorization(env, subscription.endpoint),
        TTL: "86400",
        Urgency: "high",
        "Content-Encoding": "aes128gcm",
        "Content-Type": "application/octet-stream"
      },
      body,
      signal: controller.signal
    });
  } finally {
    clearTimeout(timer);
  }
  return res;
}
var EVENT_TYPES = ["registration", "pickup", "contact"];
function normalizePushEvents(value) {
  if (!Array.isArray(value)) return [...EVENT_TYPES];
  return [...new Set(value.filter((v) => EVENT_TYPES.includes(v)))];
}
async function notifyAdmins(db, env, event) {
  try {
    if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY) return { sent: 0, skipped: "no_vapid_keys" };
    let rows;
    try {
      rows = await db.all("SELECT * FROM push_subscriptions");
    } catch {
      return { sent: 0, skipped: "no_table" };
    }
    const targets = rows.filter((r) => (!event.adminId || r.admin_id === event.adminId) && (event.type === "test" || (() => {
      try {
        return JSON.parse(r.events_json || "[]").includes(event.type);
      } catch {
        return false;
      }
    })()));
    let sent = 0, failed = 0;
    for (const row of targets) {
      const subscription = { endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } };
      try {
        const res = await sendWebPush(env, subscription, {
          title: String(event.title || "\u65FA\u65C5\u904A\u5F8C\u53F0").slice(0, 80),
          body: String(event.body || "").slice(0, 240),
          url: event.url || "/admin",
          tag: event.tag || event.type
        });
        if (res.status === 404 || res.status === 410) {
          await db.run("DELETE FROM push_subscriptions WHERE id=?", row.id);
          failed++;
        } else if (res.ok || res.status === 201) {
          sent++;
          await db.run(
            "UPDATE push_subscriptions SET last_success_at=?,last_error=NULL WHERE id=?",
            (/* @__PURE__ */ new Date()).toISOString(),
            row.id
          );
        } else {
          failed++;
          await db.run(
            "UPDATE push_subscriptions SET last_error=? WHERE id=?",
            `HTTP ${res.status}`,
            row.id
          );
        }
      } catch (err) {
        failed++;
        try {
          await db.run(
            "UPDATE push_subscriptions SET last_error=? WHERE id=?",
            String(err.message || err).slice(0, 300),
            row.id
          );
        } catch {
        }
      }
    }
    return { sent, failed };
  } catch {
    return { sent: 0, failed: 1 };
  }
}

// src/pwa-icons.js
var ICON_192_B64 = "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";
var ICON_512_B64 = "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";

// src/update-public-key.js
var UPDATE_PUBLIC_KEY_B64 = "UTudxFQ40qkDGAF3Y97SPMCQ/O1VywZ1svmu2p/0zrA=";

// src/update.js
var DEFAULT_UPDATE_MANIFEST_URL = "https://jctdr0501-bot.github.io/wang-travel-updates/manifest.json";
var WORKER_SCRIPT_NAME = "wang-travel";
var COMPATIBILITY_DATE = "2026-12-25";
var BASELINE_MIGRATIONS = [
  { id: "0001_init", probeTable: "admin_users" },
  { id: "0002_push_subscriptions", probeTable: "push_subscriptions" }
];
var enc3 = new TextEncoder();
function parseSemver(v) {
  const m = String(v || "").trim().match(/^(\d+)\.(\d+)\.(\d+)$/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}
function compareSemver(a, b) {
  const pa = parseSemver(a), pb = parseSemver(b);
  if (!pa || !pb) throw new HttpError(400, `\u7248\u672C\u865F\u683C\u5F0F\u4E0D\u6B63\u78BA\uFF1A${!pa ? a : b}`, "bad_version");
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  return 0;
}
function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}
function manifestSigningPayload(manifest) {
  const { signature, ...rest } = manifest;
  return enc3.encode(canonicalJson(rest));
}
function b64ToBytes(s) {
  const bin = atob(String(s).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
async function sha256HexBytes(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function resolvePublicKeyB64(env) {
  if (env.ENVIRONMENT !== "production" && env.UPDATE_PUBLIC_KEY_B64) return env.UPDATE_PUBLIC_KEY_B64;
  return UPDATE_PUBLIC_KEY_B64;
}
async function verifyManifestSignature(manifest, publicKeyB64) {
  if (!manifest || typeof manifest !== "object" || typeof manifest.signature !== "string" || !manifest.signature)
    throw new HttpError(400, "\u66F4\u65B0\u8CC7\u8A0A\u7F3A\u5C11\u7C3D\u7AE0\uFF0C\u5DF2\u62D2\u7D55\u66F4\u65B0", "update_bad_signature");
  let ok = false;
  try {
    const key = await crypto.subtle.importKey("raw", b64ToBytes(publicKeyB64), { name: "Ed25519" }, false, ["verify"]);
    ok = await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      b64ToBytes(manifest.signature),
      manifestSigningPayload(manifest)
    );
  } catch {
    ok = false;
  }
  if (!ok) throw new HttpError(400, "\u66F4\u65B0\u8CC7\u8A0A\u7C3D\u7AE0\u9A57\u8B49\u5931\u6557\uFF0C\u5DF2\u62D2\u7D55\u66F4\u65B0\uFF08\u53EF\u80FD\u88AB\u7AC4\u6539\uFF09", "update_bad_signature");
  return true;
}
function validateManifest(manifest, manifestUrl) {
  const bad2 = (msg) => {
    throw new HttpError(400, `\u66F4\u65B0\u8CC7\u8A0A\u4E0D\u6B63\u78BA\uFF1A${msg}\uFF0C\u5DF2\u62D2\u7D55\u66F4\u65B0`, "update_bad_manifest");
  };
  if (!manifest || typeof manifest !== "object") bad2("\u4E0D\u662F\u7269\u4EF6");
  if (!parseSemver(manifest.version)) bad2("version \u4E0D\u662F x.y.z");
  if (manifest.min_version !== void 0 && manifest.min_version !== null && !parseSemver(manifest.min_version))
    bad2("min_version \u4E0D\u662F x.y.z");
  if (typeof manifest.changelog !== "string") bad2("\u7F3A\u5C11 changelog");
  if (typeof manifest.bundle_url !== "string") bad2("\u7F3A\u5C11 bundle_url");
  let bundleUrl;
  try {
    bundleUrl = new URL(manifest.bundle_url);
  } catch {
    bad2("bundle_url \u4E0D\u662F\u6709\u6548\u7DB2\u5740");
  }
  if (bundleUrl.protocol !== "https:") bad2("bundle_url \u5FC5\u9808\u662F https");
  if (bundleUrl.origin !== new URL(manifestUrl).origin) bad2("bundle_url \u8207 manifest \u4E0D\u540C\u4F86\u6E90");
  if (!/^[0-9a-f]{64}$/i.test(String(manifest.bundle_sha256 || ""))) bad2("bundle_sha256 \u683C\u5F0F\u4E0D\u6B63\u78BA");
  if (!Array.isArray(manifest.migrations)) bad2("migrations \u5FC5\u9808\u662F\u9663\u5217");
  for (const m of manifest.migrations) {
    if (!m || typeof m.id !== "string" || !m.id || typeof m.sql !== "string")
      bad2("migrations \u6BCF\u7B46\u9700\u6709 id \u8207 sql");
    if (m.statements !== void 0 && (!Array.isArray(m.statements) || m.statements.some((x) => typeof x !== "string" || !x.trim())))
      bad2("migrations statements \u5FC5\u9808\u662F\u975E\u7A7A\u5B57\u4E32\u9663\u5217");
  }
  return manifest;
}
function updateConfigured(env) {
  return {
    apiToken: !!cleanText(env.CF_API_TOKEN, 500),
    accountId: !!cleanText(env.CF_ACCOUNT_ID, 200),
    databaseId: !!cleanText(env.D1_DATABASE_ID, 200)
  };
}
async function fetchWithTimeout2(fetchImpl, url, options = {}, timeoutMs = 2e4) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("\u66F4\u65B0\u4F86\u6E90\u9023\u7DDA\u903E\u6642")), timeoutMs);
  try {
    return await fetchImpl(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}
function cacheBust(url) {
  const u = new URL(url);
  u.searchParams.set("_wang_update", String(Date.now()));
  return u.toString();
}
async function fetchManifest(env) {
  const manifestUrl = cleanText(env.UPDATE_MANIFEST_URL, 1e3) || DEFAULT_UPDATE_MANIFEST_URL;
  const fetchImpl = env.UPDATE_FETCH || fetch;
  let res;
  try {
    res = await fetchWithTimeout2(fetchImpl, cacheBust(manifestUrl), { cache: "no-store", headers: { "cache-control": "no-cache" } });
  } catch {
    throw new HttpError(502, "\u7121\u6CD5\u9023\u7DDA\u5230\u66F4\u65B0\u4F86\u6E90\uFF0C\u8ACB\u7A0D\u5F8C\u518D\u8A66", "update_fetch_failed");
  }
  if (!res.ok) throw new HttpError(502, `\u66F4\u65B0\u4F86\u6E90\u56DE\u61C9\u932F\u8AA4\uFF08HTTP ${res.status}\uFF09\uFF0C\u8ACB\u7A0D\u5F8C\u518D\u8A66`, "update_fetch_failed");
  const manifest = await res.json().catch(() => null);
  validateManifest(manifest, manifestUrl);
  await verifyManifestSignature(manifest, resolvePublicKeyB64(env));
  return { manifest, manifestUrl };
}
async function checkForUpdate(env) {
  const { manifest } = await fetchManifest(env);
  const cmp = compareSemver(manifest.version, APP_VERSION);
  return {
    ok: true,
    currentVersion: APP_VERSION,
    latestVersion: manifest.version,
    updateAvailable: cmp > 0,
    changelog: manifest.changelog,
    releasedAt: typeof manifest.released_at === "string" ? manifest.released_at : null,
    configured: updateConfigured(env)
  };
}
async function getSetting(db, key) {
  const row = await db.one("SELECT value FROM settings WHERE key=?", key).catch(() => null);
  return row ? row.value : null;
}
async function setSetting(db, key, value) {
  await db.run(`INSERT INTO settings(key,value) VALUES(?,?)
    ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value);
}
async function tableExists(db, name) {
  const row = await db.one(
    "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
    name
  ).catch(() => null);
  return !!row;
}
function splitSqlStatements(sql) {
  const out = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (quote) {
      cur += ch;
      if (ch === quote) {
        if (sql[i + 1] === quote) {
          cur += sql[++i];
        } else quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === "-" && sql[i + 1] === "-") {
      while (i < sql.length && sql[i] !== "\n") i++;
      cur += " ";
      continue;
    }
    if (ch === ";") {
      if (cur.trim()) out.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}
async function applyMigrations(db, migrations) {
  await db.exec("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
  const applied = new Set(parseJson(await getSetting(db, "applied_migrations"), []));
  let bootstrapped = false;
  for (const base of BASELINE_MIGRATIONS) {
    if (!applied.has(base.id) && await tableExists(db, base.probeTable)) {
      applied.add(base.id);
      bootstrapped = true;
    }
  }
  if (bootstrapped) await setSetting(db, "applied_migrations", JSON.stringify([...applied]));
  const doneNow = [];
  for (const m of migrations) {
    if (applied.has(m.id)) continue;
    try {
      const statements = Array.isArray(m.statements) && m.statements.length ? m.statements : splitSqlStatements(m.sql);
      for (const stmt of statements) {
        try {
          await db.run(stmt);
        } catch (stmtErr) {
          if (/duplicate column|already exists/i.test(String(stmtErr.message || stmtErr))) continue;
          throw stmtErr;
        }
      }
    } catch (err) {
      throw new HttpError(
        500,
        `\u8CC7\u6599\u5EAB\u66F4\u65B0\uFF08${m.id}\uFF09\u5931\u6557\uFF0C\u5DF2\u4E2D\u6B62\u66F4\u65B0\uFF0C\u820A\u7248\u672A\u66F4\u52D5\u3002\u932F\u8AA4\uFF1A${String(err.message || err).slice(0, 300)}`,
        "update_migration_failed"
      );
    }
    applied.add(m.id);
    doneNow.push(m.id);
    await setSetting(db, "applied_migrations", JSON.stringify([...applied]));
  }
  return doneNow;
}
function plainTextBindings(env) {
  const vars = {
    // Always production with dev auth off after an online update,
    // regardless of how the current deployment was configured.
    ENVIRONMENT: "production",
    ALLOW_DEV_AUTH: "0",
    LINE_MONTHLY_FREE_QUOTA: cleanText(env.LINE_MONTHLY_FREE_QUOTA, 20) || "200",
    LIFF_ID: cleanText(env.LIFF_ID, 200),
    LINE_LOGIN_CHANNEL_ID: cleanText(env.LINE_LOGIN_CHANNEL_ID, 200),
    CF_ACCOUNT_ID: cleanText(env.CF_ACCOUNT_ID, 200),
    D1_DATABASE_ID: cleanText(env.D1_DATABASE_ID, 200),
    UPDATE_MANIFEST_URL: cleanText(env.UPDATE_MANIFEST_URL, 1e3) || DEFAULT_UPDATE_MANIFEST_URL,
    VAPID_SUBJECT: cleanText(env.VAPID_SUBJECT, 500)
  };
  return Object.entries(vars).filter(([, v]) => v !== "").map(([name, text]) => ({ type: "plain_text", name, text }));
}
async function applyUpdate({ db, env, adminId, expectedVersion }) {
  const configured = updateConfigured(env);
  if (!configured.apiToken || !configured.accountId || !configured.databaseId) {
    throw new HttpError(
      503,
      "\u7DDA\u4E0A\u66F4\u65B0\u5C1A\u672A\u8A2D\u5B9A\u5B8C\u6210\uFF1A\u9700\u8981 CF_API_TOKEN\uFF08secret\uFF09\u3001CF_ACCOUNT_ID \u8207 D1_DATABASE_ID\uFF0C\u8ACB\u4F9D README \u4E00\u6B21\u6027\u8A2D\u5B9A\u5F8C\u518D\u8A66",
      "update_not_configured"
    );
  }
  const { manifest } = await fetchManifest(env);
  if (manifest.version !== expectedVersion)
    throw new HttpError(409, `\u66F4\u65B0\u7248\u672C\u5DF2\u8B8A\u66F4\uFF08\u6AA2\u67E5\u6642 ${expectedVersion}\uFF0C\u73FE\u5728 ${manifest.version}\uFF09\uFF0C\u8ACB\u91CD\u65B0\u6AA2\u67E5\u66F4\u65B0`, "update_version_changed");
  if (compareSemver(manifest.version, APP_VERSION) <= 0)
    throw new HttpError(400, `\u76EE\u524D\u5DF2\u662F\u6700\u65B0\u7248\u672C v${APP_VERSION}\uFF0C\u4E0D\u9700\u66F4\u65B0`, "update_not_newer");
  if (manifest.min_version && compareSemver(APP_VERSION, manifest.min_version) < 0)
    throw new HttpError(400, `\u6B64\u66F4\u65B0\u9700\u8981\u5148\u5347\u5230 v${manifest.min_version} \u4EE5\u4E0A\uFF0C\u8ACB\u5148\u624B\u52D5\u90E8\u7F72\u4E2D\u9593\u7248\u672C`, "update_min_version");
  const fetchImpl = env.UPDATE_FETCH || fetch;
  let bundleRes;
  try {
    bundleRes = await fetchWithTimeout2(fetchImpl, cacheBust(manifest.bundle_url), { cache: "no-store", headers: { "cache-control": "no-cache" } });
  } catch {
    throw new HttpError(502, "\u7121\u6CD5\u4E0B\u8F09\u66F4\u65B0\u5305\uFF0C\u8ACB\u7A0D\u5F8C\u518D\u8A66\uFF0C\u820A\u7248\u672A\u66F4\u52D5", "update_fetch_failed");
  }
  if (!bundleRes.ok)
    throw new HttpError(502, `\u66F4\u65B0\u5305\u4E0B\u8F09\u5931\u6557\uFF08HTTP ${bundleRes.status}\uFF09\uFF0C\u820A\u7248\u672A\u66F4\u52D5`, "update_fetch_failed");
  const bundleBytes = new Uint8Array(await bundleRes.arrayBuffer());
  const digest = await sha256HexBytes(bundleBytes);
  if (digest.toLowerCase() !== String(manifest.bundle_sha256).toLowerCase())
    throw new HttpError(400, "\u66F4\u65B0\u5305\u5167\u5BB9\u8207\u7C3D\u7AE0\u6E05\u55AE\u4E0D\u7B26\uFF08sha256 \u4E0D\u540C\uFF09\uFF0C\u5DF2\u62D2\u7D55\u66F4\u65B0", "update_bad_bundle");
  const migrationsApplied = await applyMigrations(db, manifest.migrations);
  const metadata = {
    main_module: "bundle.js",
    compatibility_date: COMPATIBILITY_DATE,
    bindings: [
      { type: "d1", name: "DB", id: cleanText(env.D1_DATABASE_ID, 200) },
      ...plainTextBindings(env)
    ],
    keep_bindings: ["secret_text"]
  };
  const form = new FormData();
  form.append("metadata", new Blob([JSON.stringify(metadata)], { type: "application/json" }));
  form.append("bundle.js", new Blob([bundleBytes], { type: "application/javascript+module" }), "bundle.js");
  const accountId = encodeURIComponent(cleanText(env.CF_ACCOUNT_ID, 200));
  const dbState = migrationsApplied.length ? `\u8CC7\u6599\u5EAB\u5DF2\u66F4\u65B0\uFF08${migrationsApplied.join("\u3001")}\uFF09\u3001\u7A0B\u5F0F\u672A\u66F4\u65B0\uFF0C\u820A\u7248\u7A0B\u5F0F\u4ECD\u5728\u904B\u884C\uFF0C\u53EF\u7A0D\u5F8C\u91CD\u6309\u66F4\u65B0` : "\u820A\u7248\u4FDD\u7559\u672A\u66F4\u52D5";
  let cfRes;
  try {
    cfRes = await fetchWithTimeout2(
      fetchImpl,
      `https://api.cloudflare.com/client/v4/accounts/${accountId}/workers/scripts/${WORKER_SCRIPT_NAME}`,
      { method: "PUT", headers: { authorization: `Bearer ${env.CF_API_TOKEN}` }, body: form }
    );
  } catch {
    throw new HttpError(502, `\u7121\u6CD5\u9023\u7DDA Cloudflare \u90E8\u7F72\u65B0\u7248\uFF0C${dbState}`, "update_deploy_failed");
  }
  const cfData = await cfRes.json().catch(() => ({}));
  if (!cfRes.ok || cfData.success === false) {
    const detail = (cfData.errors || []).map((e) => e.message).filter(Boolean).join("\uFF1B").slice(0, 400);
    throw new HttpError(
      502,
      `Cloudflare \u90E8\u7F72\u5931\u6557\uFF0C${dbState}${detail ? "\uFF1A" + detail : `\uFF08HTTP ${cfRes.status}\uFF09`}`,
      "update_deploy_failed"
    );
  }
  const record = { from: APP_VERSION, to: manifest.version, at: nowIso() };
  try {
    await setSetting(db, "last_update", JSON.stringify(record));
  } catch {
  }
  await auditSafe(
    db,
    "admin",
    adminId,
    "online_update",
    "worker",
    null,
    { ...record, migrationsApplied }
  );
  return { ok: true, fromVersion: APP_VERSION, toVersion: manifest.version, migrationsApplied };
}

// src/xlsx.js
var CRC_TABLE = (() => {
  const t = [];
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 3988292384 ^ c >>> 1 : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(bytes) {
  let c = 4294967295;
  for (const b of bytes) c = CRC_TABLE[(c ^ b) & 255] ^ c >>> 8;
  return (c ^ 4294967295) >>> 0;
}
var encoder = new TextEncoder();
async function deflateRaw(data) {
  if (typeof CompressionStream === "undefined") return null;
  try {
    const stream = new CompressionStream("deflate-raw");
    const writer = stream.writable.getWriter();
    writer.write(data);
    writer.close();
    const chunks = [];
    const reader = stream.readable.getReader();
    for (; ; ) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
    }
    const out = new Uint8Array(chunks.reduce((a, c) => a + c.length, 0));
    let pos = 0;
    for (const c of chunks) {
      out.set(c, pos);
      pos += c.length;
    }
    return out.length < data.length ? out : null;
  } catch {
    return null;
  }
}
async function zipBuild(files) {
  const chunks = [];
  const central = [];
  let offset = 0;
  const u16 = (v) => [v & 255, v >> 8 & 255];
  const u32 = (v) => [v & 255, v >> 8 & 255, v >>> 16 & 255, v >>> 24 & 255];
  for (const f of files) {
    const nameBytes = encoder.encode(f.name);
    const crc = crc32(f.data);
    const packed = await deflateRaw(f.data);
    const method = packed ? 8 : 0;
    const body = packed || f.data;
    const flag = packed ? 6 : 2048;
    const local = new Uint8Array([
      80,
      75,
      3,
      4,
      ...u16(20),
      ...u16(flag),
      ...u16(method),
      ...u16(0),
      ...u16(33),
      ...u32(crc),
      ...u32(body.length),
      ...u32(f.data.length),
      ...u16(nameBytes.length),
      ...u16(0),
      ...nameBytes
    ]);
    chunks.push(local, body);
    central.push(new Uint8Array([
      80,
      75,
      1,
      2,
      ...u16(45),
      ...u16(20),
      ...u16(flag),
      ...u16(method),
      ...u16(0),
      ...u16(33),
      ...u32(crc),
      ...u32(body.length),
      ...u32(f.data.length),
      ...u16(nameBytes.length),
      ...u16(0),
      ...u16(0),
      ...u16(0),
      ...u16(0),
      ...u32(0),
      ...u32(offset),
      ...nameBytes
    ]));
    offset += local.length + body.length;
  }
  const centralSize = central.reduce((a, c) => a + c.length, 0);
  const end = new Uint8Array([
    80,
    75,
    5,
    6,
    ...u16(0),
    ...u16(0),
    ...u16(files.length),
    ...u16(files.length),
    ...u32(centralSize),
    ...u32(offset),
    ...u16(0)
  ]);
  const out = new Uint8Array(offset + centralSize + end.length);
  let pos = 0;
  for (const c of [...chunks, ...central, end]) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}
var xmlClean = (s) => String(s ?? "").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/g, "").replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "");
var xmlEsc = (s) => xmlClean(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
function cellRef(col, row) {
  let name = "";
  let n = col;
  do {
    name = String.fromCharCode(65 + n % 26) + name;
    n = Math.floor(n / 26) - 1;
  } while (n >= 0);
  return name + row;
}
function safeText(v) {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r|%]/.test(s)) s = "'" + s;
  return s;
}
function argb(color) {
  let c = String(color || "").replace(/^#/, "").toUpperCase();
  if (/^[0-9A-F]{6}$/.test(c)) c = "FF" + c;
  return /^[0-9A-F]{8}$/.test(c) ? c : null;
}
function makeStyleRegistry() {
  const fonts = [
    { xml: '<font><sz val="12"/><color theme="1"/><name val="\u65B0\u7D30\u660E\u9AD4"/><family val="2"/><charset val="136"/><scheme val="minor"/></font>' },
    { xml: '<font><sz val="9"/><name val="\u65B0\u7D30\u660E\u9AD4"/><family val="2"/><charset val="136"/><scheme val="minor"/></font>' },
    { xml: '<font><b/><sz val="12"/><color theme="1"/><name val="\u65B0\u7D30\u660E\u9AD4"/><family val="2"/><charset val="136"/><scheme val="minor"/></font>' }
  ];
  const fills = [
    { xml: '<fill><patternFill patternType="none"/></fill>' },
    { xml: '<fill><patternFill patternType="gray125"/></fill>' }
  ];
  const borders = [{ xml: "<border><left/><right/><top/><bottom/><diagonal/></border>" }];
  const xfs = [
    { xml: '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"><alignment vertical="center"/></xf>' },
    { xml: '<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"><alignment vertical="center"/></xf>' },
    { xml: '<xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>' },
    { xml: '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf>' },
    { xml: '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf>' }
  ];
  const seen = (list, key, xml) => {
    const i = list.findIndex((x) => x.key === key);
    if (i >= 0) return i;
    list.push({ key, xml });
    return list.length - 1;
  };
  const fontId = (st) => {
    const size = Number(st.size) || 12;
    const name = st.font || "Microsoft JhengHei";
    const color = argb(st.color);
    const key = [st.bold ? 1 : 0, size, name, color || ""].join("|");
    if (key === "0|12|\u65B0\u7D30\u660E\u9AD4|") return 0;
    if (key === "1|12|\u65B0\u7D30\u660E\u9AD4|") return 2;
    const charset = /JhengHei|MingLiU|PMingLiU|DFKai|新細明體|標楷體/i.test(name) ? '<charset val="136"/>' : "";
    return seen(fonts, key, "<font>" + (st.bold ? "<b/>" : "") + `<sz val="${size}"/>` + (color ? `<color rgb="${color}"/>` : '<color theme="1"/>') + `<name val="${xmlEsc(name)}"/><family val="2"/>` + charset + '<scheme val="minor"/></font>');
  };
  const fillId = (st) => {
    const color = argb(st.fill);
    if (!color) return 0;
    return seen(fills, color, `<fill><patternFill patternType="solid"><fgColor rgb="${color}"/><bgColor rgb="${color}"/></patternFill></fill>`);
  };
  const borderId = (st) => {
    if (!st.border) return 0;
    const spec = st.border === true ? {} : st.border;
    const side = (name) => {
      const s = spec[name] === void 0 ? spec.all : spec[name];
      if (s === false || s === null) return `<${name}/>`;
      const style = typeof s === "string" ? s : spec.style || "thin";
      const color = argb(typeof s === "object" && s ? s.color : spec.color) || "FF808080";
      return `<${name} style="${xmlEsc(style)}"><color rgb="${color}"/></${name}>`;
    };
    const key = JSON.stringify(spec);
    return seen(borders, key, "<border>" + ["left", "right", "top", "bottom"].map(side).join("") + "<diagonal/></border>");
  };
  const styleIndex = (st) => {
    if (!st || !Object.keys(st).length) return 0;
    const f = fontId(st), fl = fillId(st), b = borderId(st);
    const numFmt = st.text ? 49 : 0;
    const align = [];
    if (st.align) align.push(`horizontal="${xmlEsc(st.align)}"`);
    if (st.valign) align.push(`vertical="${xmlEsc(st.valign)}"`);
    if (st.wrap) align.push('wrapText="1"');
    const key = [f, fl, b, numFmt, align.join(" ")].join("|");
    const xml = `<xf numFmtId="${numFmt}" fontId="${f}" fillId="${fl}" borderId="${b}" xfId="0"` + (numFmt ? ' applyNumberFormat="1"' : "") + (f ? ' applyFont="1"' : "") + (fl ? ' applyFill="1"' : "") + (b ? ' applyBorder="1"' : "") + (align.length ? ' applyAlignment="1"><alignment ' + align.join(" ") + "/></xf>" : "/>");
    return seen(xfs, key, xml);
  };
  const stylesXml = () => `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:x14ac="http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac" mc:Ignorable="x14ac"><fonts count="${fonts.length}" x14ac:knownFonts="1">${fonts.map((f) => f.xml).join("")}</fonts><fills count="${fills.length}">${fills.map((f) => f.xml).join("")}</fills><borders count="${borders.length}">${borders.map((b) => b.xml).join("")}</borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"><alignment vertical="center"/></xf></cellStyleXfs><cellXfs count="${xfs.length}">${xfs.map((x) => x.xml).join("")}</cellXfs><cellStyles count="1"><cellStyle name="\u4E00\u822C" xfId="0" builtinId="0"/></cellStyles><dxfs count="0"/><tableStyles count="0" defaultTableStyle="TableStyleMedium2" defaultPivotStyle="PivotStyleLight16"/><extLst><ext xmlns:x14="http://schemas.microsoft.com/office/spreadsheetml/2009/9/main" uri="{EB79DEF2-80B8-43e5-95BD-54CBDDF9020C}"><x14:slicerStyles defaultSlicerStyle="SlicerStyleLight1"/></ext><ext xmlns:x15="http://schemas.microsoft.com/office/spreadsheetml/2010/11/main" uri="{9260A510-F301-46a8-8635-F512D64BE5F5}"><x15:timelineStyles defaultTimelineStyle="TimeSlicerStyleLight1"/></ext></extLst></styleSheet>`;
  return { styleIndex, stylesXml };
}
function parseRef(ref) {
  const m = /^([A-Z]+)(\d+)$/.exec(String(ref || "").toUpperCase());
  if (!m) return null;
  let col = 0;
  for (const ch of m[1]) col = col * 26 + (ch.charCodeAt(0) - 64);
  return { col: col - 1, row: Number(m[2]) - 1 };
}
function sanitizeMerges(merges) {
  const rects = [];
  for (const m of merges || []) {
    const parts = String(m || "").split(":");
    if (parts.length !== 2) continue;
    const a = parseRef(parts[0]), b = parseRef(parts[1]);
    if (!a || !b) continue;
    const r = {
      c1: Math.min(a.col, b.col),
      r1: Math.min(a.row, b.row),
      c2: Math.max(a.col, b.col),
      r2: Math.max(a.row, b.row)
    };
    if (r.c1 === r.c2 && r.r1 === r.r2) continue;
    if (rects.some((x) => !(r.c2 < x.c1 || x.c2 < r.c1 || r.r2 < x.r1 || x.r2 < r.r1))) continue;
    rects.push(r);
  }
  rects.sort((a, b) => a.r1 - b.r1 || a.c1 - b.c1);
  return rects.map((r) => `${cellRef(r.c1, r.r1 + 1)}:${cellRef(r.c2, r.r2 + 1)}`);
}
function autoFilterRef(sheet) {
  if (sheet.autoFilter === false || !sheet.rows?.length || !sheet.rows[0].length) return null;
  return `A1:${cellRef(sheet.rows[0].length - 1, Math.max(1, sheet.rows.length))}`;
}
function sheetXml(rows, widths, textColumns = [], opts = {}, registry, strings) {
  const textCols = new Set(textColumns);
  const wrapCols = new Set(opts.wrapColumns || []);
  const boldRows = new Set(opts.boldRows || [0]);
  const cellStyles = opts.cellStyles || {};
  const rowStyles = opts.rowStyles || {};
  const colCount = Math.max(widths?.length || 0, ...rows.map((r) => r.length), 1);
  const cols = widths && widths.length ? "<cols>" + widths.map((w, i) => {
    const width = Math.min(255, Math.max(0, Number(w) || 8.43));
    return `<col min="${i + 1}" max="${i + 1}" width="${width}" customWidth="1"/>`;
  }).join("") + "</cols>" : "";
  const body = rows.map((row, r) => {
    const height = opts.rowHeights && opts.rowHeights[r];
    const cells = [];
    for (let c = 0; c < colCount; c++) {
      const v = row[c];
      const ref = cellRef(c, r + 1);
      const custom = { ...rowStyles[r] || {}, ...cellStyles[r + "," + c] || {} };
      const hasCustom = Object.keys(custom).length > 0;
      let style = "";
      if (hasCustom) {
        if (textCols.has(c) && custom.text === void 0) custom.text = true;
        if (wrapCols.has(c) && custom.wrap === void 0) custom.wrap = true;
        const idx = registry.styleIndex(custom);
        if (idx) style = ` s="${idx}"`;
      } else {
        const bold = boldRows.has(r);
        style = wrapCols.has(c) ? bold ? ' s="4"' : ' s="3"' : bold ? ' s="1"' : textCols.has(c) ? ' s="2"' : "";
      }
      if (v === void 0 || v === null || v === "") {
        if (style && (hasCustom || c < row.length)) cells.push(`<c r="${ref}"${style}/>`);
        continue;
      }
      if (typeof v === "number" && Number.isFinite(v) && !textCols.has(c) && !custom.text) {
        cells.push(`<c r="${ref}"${style}><v>${v}</v></c>`);
        continue;
      }
      const text = safeText(v);
      if (text === "") {
        if (style) cells.push(`<c r="${ref}"${style}/>`);
        continue;
      }
      cells.push(`<c r="${ref}" t="s"${style}><v>${strings.index(text)}</v></c>`);
    }
    const ht = Number(height);
    return '<row r="' + (r + 1) + `" spans="1:${colCount}"` + (Number.isFinite(ht) && ht > 0 ? ` ht="${Math.min(409.5, ht)}" customHeight="1"` : "") + ' x14ac:dyDescent="0.3">' + cells.join("") + "</row>";
  }).join("");
  const frozen = opts.freeze !== false;
  const freeze = frozen ? '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A2" sqref="A2"/>' : '<selection activeCell="A1" sqref="A1"/>';
  const print = opts.print || null;
  const sheetPr = '<sheetPr><outlinePr summaryBelow="1" summaryRight="1"/>' + (print && print.fitToPage ? '<pageSetUpPr fitToPage="1"/>' : "") + "</sheetPr>";
  const merges = sanitizeMerges(opts.merges);
  const mergeXml = merges.length ? `<mergeCells count="${merges.length}">` + merges.map((m) => `<mergeCell ref="${xmlEsc(m)}"/>`).join("") + "</mergeCells>" : "";
  let printXml = "";
  if (print) {
    const m = print.margins || {};
    const margin = (k, d) => Number.isFinite(Number(m[k])) ? Number(m[k]) : d;
    printXml = `<printOptions horizontalCentered="1"/><pageMargins left="${margin("left", 0.25)}" right="${margin("right", 0.25)}" top="${margin("top", 0.4)}" bottom="${margin("bottom", 0.4)}" header="${margin("header", 0.2)}" footer="${margin("footer", 0.2)}"/><pageSetup paperSize="${print.paperSize || 9}" orientation="${print.orientation || "landscape"}"` + (print.fitToPage ? ` fitToWidth="${print.fitToWidth ?? 1}" fitToHeight="${print.fitToHeight ?? 0}"` : "") + "/>";
  }
  return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:x14ac="http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac" mc:Ignorable="x14ac">' + sheetPr + `<dimension ref="A1:${cellRef(colCount - 1, Math.max(1, rows.length))}"/><sheetViews><sheetView workbookViewId="0"${opts._index === 0 ? ' tabSelected="1"' : ""}>` + freeze + '</sheetView></sheetViews><sheetFormatPr defaultRowHeight="16.2" x14ac:dyDescent="0.3"/>' + cols + "<sheetData>" + body + "</sheetData>" + (opts.autoFilter !== false && rows.length && rows[0].length ? `<autoFilter ref="A1:${cellRef(rows[0].length - 1, Math.max(1, rows.length))}"/>` : "") + mergeXml + '<phoneticPr fontId="1" type="noConversion"/>' + (printXml || '<pageMargins left="0.7" right="0.7" top="0.75" bottom="0.75" header="0.3" footer="0.3"/>') + "</worksheet>";
}
var THEME_XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="Office \u4F48\u666F\u4E3B\u984C"><a:themeElements><a:clrScheme name="Office"><a:dk1><a:sysClr val="windowText" lastClr="000000"/></a:dk1><a:lt1><a:sysClr val="window" lastClr="FFFFFF"/></a:lt1><a:dk2><a:srgbClr val="44546A"/></a:dk2><a:lt2><a:srgbClr val="E7E6E6"/></a:lt2><a:accent1><a:srgbClr val="5B9BD5"/></a:accent1><a:accent2><a:srgbClr val="ED7D31"/></a:accent2><a:accent3><a:srgbClr val="A5A5A5"/></a:accent3><a:accent4><a:srgbClr val="FFC000"/></a:accent4><a:accent5><a:srgbClr val="4472C4"/></a:accent5><a:accent6><a:srgbClr val="70AD47"/></a:accent6><a:hlink><a:srgbClr val="0563C1"/></a:hlink><a:folHlink><a:srgbClr val="954F72"/></a:folHlink></a:clrScheme><a:fontScheme name="Office"><a:majorFont><a:latin typeface="Calibri Light" panose="020F0302020204030204"/><a:ea typeface=""/><a:cs typeface=""/><a:font script="Jpan" typeface="\uFF2D\uFF33 \uFF30\u30B4\u30B7\u30C3\u30AF"/><a:font script="Hang" typeface="\uB9D1\uC740 \uACE0\uB515"/><a:font script="Hans" typeface="\u5B8B\u4F53"/><a:font script="Hant" typeface="\u65B0\u7D30\u660E\u9AD4"/><a:font script="Arab" typeface="Times New Roman"/><a:font script="Hebr" typeface="Times New Roman"/><a:font script="Thai" typeface="Tahoma"/><a:font script="Ethi" typeface="Nyala"/><a:font script="Beng" typeface="Vrinda"/><a:font script="Gujr" typeface="Shruti"/><a:font script="Khmr" typeface="MoolBoran"/><a:font script="Knda" typeface="Tunga"/><a:font script="Guru" typeface="Raavi"/><a:font script="Cans" typeface="Euphemia"/><a:font script="Cher" typeface="Plantagenet Cherokee"/><a:font script="Yiii" typeface="Microsoft Yi Baiti"/><a:font script="Tibt" typeface="Microsoft Himalaya"/><a:font script="Thaa" typeface="MV Boli"/><a:font script="Deva" typeface="Mangal"/><a:font script="Telu" typeface="Gautami"/><a:font script="Taml" typeface="Latha"/><a:font script="Syrc" typeface="Estrangelo Edessa"/><a:font script="Orya" typeface="Kalinga"/><a:font script="Mlym" typeface="Kartika"/><a:font script="Laoo" typeface="DokChampa"/><a:font script="Sinh" typeface="Iskoola Pota"/><a:font script="Mong" typeface="Mongolian Baiti"/><a:font script="Viet" typeface="Times New Roman"/><a:font script="Uigh" typeface="Microsoft Uighur"/><a:font script="Geor" typeface="Sylfaen"/></a:majorFont><a:minorFont><a:latin typeface="Calibri" panose="020F0502020204030204"/><a:ea typeface=""/><a:cs typeface=""/><a:font script="Jpan" typeface="\uFF2D\uFF33 \uFF30\u30B4\u30B7\u30C3\u30AF"/><a:font script="Hang" typeface="\uB9D1\uC740 \uACE0\uB515"/><a:font script="Hans" typeface="\u5B8B\u4F53"/><a:font script="Hant" typeface="\u65B0\u7D30\u660E\u9AD4"/><a:font script="Arab" typeface="Arial"/><a:font script="Hebr" typeface="Arial"/><a:font script="Thai" typeface="Tahoma"/><a:font script="Ethi" typeface="Nyala"/><a:font script="Beng" typeface="Vrinda"/><a:font script="Gujr" typeface="Shruti"/><a:font script="Khmr" typeface="DaunPenh"/><a:font script="Knda" typeface="Tunga"/><a:font script="Guru" typeface="Raavi"/><a:font script="Cans" typeface="Euphemia"/><a:font script="Cher" typeface="Plantagenet Cherokee"/><a:font script="Yiii" typeface="Microsoft Yi Baiti"/><a:font script="Tibt" typeface="Microsoft Himalaya"/><a:font script="Thaa" typeface="MV Boli"/><a:font script="Deva" typeface="Mangal"/><a:font script="Telu" typeface="Gautami"/><a:font script="Taml" typeface="Latha"/><a:font script="Syrc" typeface="Estrangelo Edessa"/><a:font script="Orya" typeface="Kalinga"/><a:font script="Mlym" typeface="Kartika"/><a:font script="Laoo" typeface="DokChampa"/><a:font script="Sinh" typeface="Iskoola Pota"/><a:font script="Mong" typeface="Mongolian Baiti"/><a:font script="Viet" typeface="Arial"/><a:font script="Uigh" typeface="Microsoft Uighur"/><a:font script="Geor" typeface="Sylfaen"/></a:minorFont></a:fontScheme><a:fmtScheme name="Office"><a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:gradFill rotWithShape="1"><a:gsLst><a:gs pos="0"><a:schemeClr val="phClr"><a:lumMod val="110000"/><a:satMod val="105000"/><a:tint val="67000"/></a:schemeClr></a:gs><a:gs pos="50000"><a:schemeClr val="phClr"><a:lumMod val="105000"/><a:satMod val="103000"/><a:tint val="73000"/></a:schemeClr></a:gs><a:gs pos="100000"><a:schemeClr val="phClr"><a:lumMod val="105000"/><a:satMod val="109000"/><a:tint val="81000"/></a:schemeClr></a:gs></a:gsLst><a:lin ang="5400000" scaled="0"/></a:gradFill><a:gradFill rotWithShape="1"><a:gsLst><a:gs pos="0"><a:schemeClr val="phClr"><a:satMod val="103000"/><a:lumMod val="102000"/><a:tint val="94000"/></a:schemeClr></a:gs><a:gs pos="50000"><a:schemeClr val="phClr"><a:satMod val="110000"/><a:lumMod val="100000"/><a:shade val="100000"/></a:schemeClr></a:gs><a:gs pos="100000"><a:schemeClr val="phClr"><a:lumMod val="99000"/><a:satMod val="120000"/><a:shade val="78000"/></a:schemeClr></a:gs></a:gsLst><a:lin ang="5400000" scaled="0"/></a:gradFill></a:fillStyleLst><a:lnStyleLst><a:ln w="6350" cap="flat" cmpd="sng" algn="ctr"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:prstDash val="solid"/><a:miter lim="800000"/></a:ln><a:ln w="12700" cap="flat" cmpd="sng" algn="ctr"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:prstDash val="solid"/><a:miter lim="800000"/></a:ln><a:ln w="19050" cap="flat" cmpd="sng" algn="ctr"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:prstDash val="solid"/><a:miter lim="800000"/></a:ln></a:lnStyleLst><a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst><a:outerShdw blurRad="57150" dist="19050" dir="5400000" algn="ctr" rotWithShape="0"><a:srgbClr val="000000"><a:alpha val="63000"/></a:srgbClr></a:outerShdw></a:effectLst></a:effectStyle></a:effectStyleLst><a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"><a:tint val="95000"/><a:satMod val="170000"/></a:schemeClr></a:solidFill><a:gradFill rotWithShape="1"><a:gsLst><a:gs pos="0"><a:schemeClr val="phClr"><a:tint val="93000"/><a:satMod val="150000"/><a:shade val="98000"/><a:lumMod val="102000"/></a:schemeClr></a:gs><a:gs pos="50000"><a:schemeClr val="phClr"><a:tint val="98000"/><a:satMod val="130000"/><a:shade val="90000"/><a:lumMod val="103000"/></a:schemeClr></a:gs><a:gs pos="100000"><a:schemeClr val="phClr"><a:shade val="63000"/><a:satMod val="120000"/></a:schemeClr></a:gs></a:gsLst><a:lin ang="5400000" scaled="0"/></a:gradFill></a:bgFillStyleLst></a:fmtScheme></a:themeElements><a:objectDefaults/><a:extraClrSchemeLst/><a:extLst><a:ext uri="{05A4C25C-085E-4340-85A3-A5531E510DB2}"><thm15:themeFamily xmlns:thm15="http://schemas.microsoft.com/office/thememl/2012/main" name="Office Theme" id="{62F939B6-93AF-4DB8-9C6B-D6C7DFDC589F}" vid="{4A3C46E8-61CC-4603-A589-7422A47A8E4A}"/></a:ext></a:extLst></a:theme>';
async function buildXlsx(sheets) {
  const registry = makeStyleRegistry();
  const usedNames = /* @__PURE__ */ new Set();
  const cleanSheets = sheets.map((s, i) => {
    let name = xmlClean(s.name || `Sheet${i + 1}`).replace(/[\\/?*[\]:]/g, " ").trim().slice(0, 31) || `Sheet${i + 1}`;
    const base = name;
    let n = 2;
    while (usedNames.has(name.toLowerCase())) {
      name = (base.slice(0, 28) + " " + n++).slice(0, 31);
    }
    usedNames.add(name.toLowerCase());
    return { ...s, name, _index: i };
  });
  const stringList = [];
  const stringIds = /* @__PURE__ */ new Map();
  let stringRefs = 0;
  const strings = { index(text) {
    stringRefs++;
    let id = stringIds.get(text);
    if (id === void 0) {
      id = stringList.length;
      stringIds.set(text, id);
      stringList.push(text);
    }
    return id;
  } };
  const sheetXmls = cleanSheets.map((s) => sheetXml(s.rows, s.widths, s.textColumns || [], s, registry, strings));
  const sharedStrings = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="${stringRefs}" uniqueCount="${stringList.length}">` + stringList.map((t) => "<si><t" + (/^\s|\s$/.test(t) ? ' xml:space="preserve"' : "") + ">" + xmlEsc(t) + '</t><phoneticPr fontId="1" type="noConversion"/></si>').join("") + "</sst>";
  const sheetTags = cleanSheets.map((s, i) => `<sheet name="${xmlEsc(s.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join("");
  const filterNames = cleanSheets.map((s, i) => {
    const ref = autoFilterRef(s);
    if (!ref) return "";
    const quoted = "'" + s.name.replaceAll("'", "''") + "'";
    const abs = ref.replace(/([A-Z]+)(\d+)/g, "$$$1$$$2");
    return `<definedName name="_xlnm._FilterDatabase" localSheetId="${i}" hidden="1">${xmlEsc(quoted + "!" + abs)}</definedName>`;
  }).join("");
  const workbook = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:x15="http://schemas.microsoft.com/office/spreadsheetml/2010/11/main" mc:Ignorable="x15"><fileVersion appName="xl" lastEdited="6" lowestEdited="6" rupBuild="14420"/><workbookPr defaultThemeVersion="153222"/><bookViews><workbookView xWindow="0" yWindow="0" windowWidth="20544" windowHeight="9228"/></bookViews><sheets>${sheetTags}</sheets>` + (filterNames ? `<definedNames>${filterNames}</definedNames>` : "") + '<calcPr calcId="152511"/><extLst><ext xmlns:x15="http://schemas.microsoft.com/office/spreadsheetml/2010/11/main" uri="{140A7094-0E35-4892-8432-C4D2E57EDEB5}"><x15:workbookPr chartTrackingRefBase="1"/></ext></extLst></workbook>';
  const workbookRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId${cleanSheets.length + 2}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/><Relationship Id="rId${cleanSheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="theme/theme1.xml"/>` + cleanSheets.map((s, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join("") + `<Relationship Id="rId${cleanSheets.length + 3}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>`;
  const styles = registry.stylesXml();
  const contentTypes = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' + cleanSheets.map((s, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join("") + '<Override PartName="/xl/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/><Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>';
  const rootRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>';
  const now = (/* @__PURE__ */ new Date()).toISOString().replace(/\.\d{3}Z$/, "Z");
  const coreProps = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:creator>\u65FA\u65C5\u904A\u5F8C\u53F0</dc:creator><cp:lastModifiedBy>\u65FA\u65C5\u904A\u5F8C\u53F0</cp:lastModifiedBy><dcterms:created xsi:type="dcterms:W3CDTF">${now}</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">${now}</dcterms:modified></cp:coreProperties>`;
  const appProps = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><Application>Microsoft Excel</Application><DocSecurity>0</DocSecurity><ScaleCrop>false</ScaleCrop><HeadingPairs><vt:vector size="2" baseType="variant"><vt:variant><vt:lpstr>\u5DE5\u4F5C\u8868</vt:lpstr></vt:variant><vt:variant><vt:i4>${cleanSheets.length}</vt:i4></vt:variant></vt:vector></HeadingPairs><TitlesOfParts><vt:vector size="${cleanSheets.length}" baseType="lpstr">` + cleanSheets.map((s) => `<vt:lpstr>${xmlEsc(s.name)}</vt:lpstr>`).join("") + "</vt:vector></TitlesOfParts><Company/><LinksUpToDate>false</LinksUpToDate><SharedDoc>false</SharedDoc><HyperlinksChanged>false</HyperlinksChanged><AppVersion>15.0300</AppVersion></Properties>";
  return zipBuild([
    { name: "[Content_Types].xml", data: encoder.encode(contentTypes) },
    { name: "_rels/.rels", data: encoder.encode(rootRels) },
    { name: "xl/_rels/workbook.xml.rels", data: encoder.encode(workbookRels) },
    { name: "xl/workbook.xml", data: encoder.encode(workbook) },
    { name: "xl/sharedStrings.xml", data: encoder.encode(sharedStrings) },
    { name: "xl/theme/theme1.xml", data: encoder.encode(THEME_XML) },
    { name: "xl/styles.xml", data: encoder.encode(styles) },
    ...sheetXmls.map((xml, i) => ({ name: `xl/worksheets/sheet${i + 1}.xml`, data: encoder.encode(xml) })),
    { name: "docProps/core.xml", data: encoder.encode(coreProps) },
    { name: "docProps/app.xml", data: encoder.encode(appProps) }
  ]);
}

// src/app.js
var ADMIN_COOKIE = "wang_admin_session";
var CUSTOMER_COOKIE = "wang_customer_session";
async function readBody(req) {
  const type = req.headers.get("content-type") || "";
  if (Number(req.headers.get("content-length") || 0) > 1e6) throw bad("\u9001\u51FA\u7684\u8CC7\u6599\u592A\u5927");
  if (type.includes("application/json")) {
    const text = await req.text();
    if (text.length > 1e6) throw bad("\u9001\u51FA\u7684\u8CC7\u6599\u592A\u5927");
    try {
      return JSON.parse(text || "{}");
    } catch {
      return {};
    }
  }
  if (type.includes("application/x-www-form-urlencoded") || type.includes("multipart/form-data")) {
    const fd = await req.formData();
    const out = {};
    for (const [k, v] of fd.entries()) {
      if (out[k] === void 0) out[k] = v;
      else if (Array.isArray(out[k])) out[k].push(v);
      else out[k] = [out[k], v];
    }
    return out;
  }
  return {};
}
function securityHeaders(res) {
  const h = new Headers(res.headers);
  h.set("x-content-type-options", "nosniff");
  h.set("referrer-policy", "same-origin");
  h.set("x-frame-options", "DENY");
  h.set("content-security-policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://static.line-scdn.net https://cdnjs.cloudflare.com; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https://api.line.me https://cdnjs.cloudflare.com; base-uri 'self'; form-action 'self'");
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}
function slugify(title) {
  const base = String(title).trim().toLowerCase().replace(/[^a-z0-9\u4e00-\u9fff]+/g, "-").replace(/^-|-$/g, "") || "tour";
  return `${base}-${Date.now().toString(36)}`;
}
function taipeiToday() {
  return new Date(Date.now() + 8 * 36e5).toISOString().slice(0, 10);
}
function safeExportTitle(title) {
  const clean = String(title || "").replace(/[\\/:*?"<>|\u0000-\u001f\u007f]/g, "").replace(/\s+/g, " ").trim().replace(/[. ]+$/, "");
  return (clean || "\u65C5\u904A\u5718").slice(0, 80).trim().replace(/[. ]+$/, "") || "\u65C5\u904A\u5718";
}
function xlsxContentDisposition(fileName, fallbackName) {
  return `attachment; filename="${fallbackName}"; filename*=UTF-8''${encodeURIComponent(fileName)}`;
}
async function retryKeyUuid(seed) {
  const h = await sha256Hex(seed);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}
var SYSTEM_FIELD_KEYS = /* @__PURE__ */ new Set([
  "tour_ids",
  "real_name",
  "phone",
  "people",
  "passport_status",
  "passport_expiry",
  "taiwan_permit_status",
  "taiwan_permit_expiry"
]);
var OPTIONAL_DOC_FIELD_KEYS = /* @__PURE__ */ new Set([
  "passport_status",
  "passport_expiry",
  "taiwan_permit_status",
  "taiwan_permit_expiry"
]);
var LEGACY_TOUR_FIELD_LABELS = /* @__PURE__ */ new Map([
  ["\u9078\u64C7\u5718\u5225\uFF08\u53EF\u8907\u9078\uFF09", "\u9078\u64C7\u65C5\u904A\u5718\uFF08\u53EF\u8907\u9078\uFF09"],
  ["\u9078\u64C7\u5718\u5225", "\u9078\u64C7\u65C5\u904A\u5718"],
  ["\u5718\u5225", "\u65C5\u904A\u5718"]
]);
function displayFormField(f) {
  if (f.field_key !== "tour_ids") return f;
  const label = LEGACY_TOUR_FIELD_LABELS.get(f.label);
  return label ? { ...f, label } : f;
}
function assertTourPickupOpen(tour) {
  if (!tour) throw notFound("\u627E\u4E0D\u5230\u65C5\u904A\u5718");
  if (tour.status === "archived") throw bad("\u6B64\u5718\u5DF2\u5C01\u5B58\uFF0C\u4E0D\u80FD\u518D\u586B\u63A5\u9001\u6216\u6392\u8ECA\u901A\u77E5");
  if (tour.return_date && tour.return_date < taipeiToday()) throw bad("\u6B64\u5718\u5DF2\u7D50\u675F\uFF08\u56DE\u7A0B\u65E5\u5DF2\u904E\uFF09\uFF0C\u4E0D\u80FD\u518D\u586B\u63A5\u9001\u6216\u6392\u8ECA\u901A\u77E5");
}
async function upsertCustomer(db, lineUserId, displayName = null, pictureUrl = null, followStatus = null) {
  const realName = displayName && displayName !== "LINE \u5BA2\u4EBA" ? displayName : null;
  const now = nowIso();
  return await db.one(
    `INSERT INTO customers(line_user_id,display_name,picture_url,follow_status,last_seen_at,created_at,updated_at)
    VALUES(?,COALESCE(?,'LINE \u5BA2\u4EBA'),?,COALESCE(?,'unknown'),?,?,?)
    ON CONFLICT(line_user_id) DO UPDATE SET
      display_name=CASE WHEN ? IS NULL THEN customers.display_name ELSE excluded.display_name END,
      picture_url=COALESCE(excluded.picture_url,customers.picture_url),
      follow_status=CASE WHEN ? IS NULL THEN customers.follow_status ELSE excluded.follow_status END,
      last_seen_at=excluded.last_seen_at,updated_at=excluded.updated_at
    RETURNING *`,
    lineUserId,
    realName,
    pictureUrl,
    followStatus,
    now,
    now,
    now,
    realName,
    followStatus
  );
}
async function lineSentThisMonth(db) {
  const taipeiNow = new Date(Date.now() + 8 * 36e5);
  const startUtc = new Date(Date.UTC(taipeiNow.getUTCFullYear(), taipeiNow.getUTCMonth(), 1) - 8 * 36e5).toISOString();
  const row = await db.one("SELECT COUNT(*) AS n FROM deliveries WHERE status='sent' AND created_at>=?", startUtc);
  return row?.n || 0;
}
async function usageInfo(db, env) {
  const quota = toInt(env.LINE_MONTHLY_FREE_QUOTA, 200);
  const sent = await lineSentThisMonth(db);
  return { lineSentThisMonth: sent, lineMonthlyFreeQuota: quota, lineRemainingEstimate: Math.max(0, quota - sent) };
}
function pickupView(p) {
  return {
    ...p,
    pickup_time: p.leg === "back" ? null : p.pickup_time || null,
    sort_order: p.leg === "back" ? null : p.sort_order ?? null,
    special: parseJson(p.special_json, [])
  };
}
function normalizePickupTime(value) {
  const raw = String(value ?? "").trim();
  const digits = raw.replace(/\D/g, "");
  let candidate = raw;
  if (/^\d{3,4}$/.test(digits) && digits === raw.replace(/[:：]/g, ""))
    candidate = digits.length === 3 ? `0${digits[0]}:${digits.slice(1)}` : `${digits.slice(0, 2)}:${digits.slice(2)}`;
  else candidate = raw.replace("\uFF1A", ":");
  const m = candidate.match(/^(\d{1,2}):(\d{2})$/);
  if (!m) return null;
  const hh = Number(m[1]), mm = Number(m[2]);
  if (hh > 23 || mm > 59) return null;
  return `${String(hh).padStart(2, "0")}:${String(mm).padStart(2, "0")}`;
}
var TOUR_PICKUP_FIELDS = [
  ["pickup_contact_name", 80],
  ["pickup_contact_phone", 40],
  ["pickup_fax", 40],
  ["pickup_airport", 80],
  ["out_airline", 80],
  ["out_flight_no", 40],
  ["out_route", 160],
  ["out_flight_time", 40],
  ["out_flight_arrive_time", 40],
  ["airport_report_time", 40],
  ["back_airline", 80],
  ["back_flight_no", 40],
  ["back_route", 160],
  ["back_flight_time", 40],
  ["back_flight_arrive_time", 40],
  ["pickup_vehicle_type", 80],
  ["self_arrive_info", 500]
];
function cleanPickupAirport(value) {
  const raw = String(value ?? "").trim();
  if (raw.length > 80) throw bad("\u6A5F\u5834\u540D\u7A31\u592A\u9577\uFF0C\u8ACB\u63A7\u5236\u5728 80 \u5B57\u4EE5\u5167");
  return raw;
}
function flightTimeRange(depart, arrive) {
  let d = String(depart || "").trim(), a = String(arrive || "").trim();
  const range = d.match(/^(\d{1,2}:\d{2})\s*[-~－]\s*(\d{1,2}:\d{2})$/);
  if (range && !a) {
    d = range[1];
    a = range[2];
  }
  d = d.replace(/\s*出發$/, "");
  a = a.replace(/\s*抵達$/, "");
  if (d.endsWith("\u62B5\u9054") && !a) {
    a = d.replace(/\s*抵達$/, "");
    d = "";
  }
  const nd = normalizePickupTime(d) || d, na = normalizePickupTime(a) || a;
  return nd && na ? `${nd}-${na}` : nd || na || "";
}
function cleanFlightTimePair(body, existing, out, departKey, arriveKey, label) {
  if (body[departKey] === void 0 && body[arriveKey] === void 0) return;
  let depart = out[departKey], arrive = out[arriveKey];
  const range = String(depart || "").match(/^(\d{1,2}:\d{2})\s*[-~－]\s*(\d{1,2}:\d{2})$/);
  if (range && !arrive) {
    depart = range[1];
    arrive = range[2];
  }
  depart = String(depart || "").replace(/\s*出發$/, "").trim();
  arrive = String(arrive || "").replace(/\s*抵達$/, "").trim();
  if (depart.endsWith("\u62B5\u9054") && !arrive) {
    arrive = depart.replace(/\s*抵達$/, "").trim();
    depart = "";
  }
  for (const [key, value] of [[departKey, depart], [arriveKey, arrive]]) {
    if (!value) {
      out[key] = "";
      continue;
    }
    const normalized = normalizePickupTime(value);
    if (!normalized) throw bad(`${label}\u8ACB\u7528 24 \u5C0F\u6642\u5236\uFF0C\u4F8B\u5982 08:30`);
    out[key] = normalized;
  }
}
function cleanTourPickupFields(body, existing = {}) {
  const out = {};
  for (const [key, max] of TOUR_PICKUP_FIELDS)
    out[key] = body[key] === void 0 ? existing[key] || "" : cleanText(body[key], max);
  if (body.pickup_airport !== void 0)
    out.pickup_airport = cleanPickupAirport(body.pickup_airport);
  cleanFlightTimePair(body, existing, out, "out_flight_time", "out_flight_arrive_time", "\u9001\u6A5F\u822A\u73ED\u6642\u9593");
  cleanFlightTimePair(body, existing, out, "back_flight_time", "back_flight_arrive_time", "\u63A5\u6A5F\u822A\u73ED\u6642\u9593");
  return out;
}
var PICKUP_SHEET_DEFAULT_FIELDS = [
  ["pickup_contact_name", 80],
  ["pickup_contact_phone", 40]
];
var PICKUP_SHEET_DEFAULTS_KEY = "pickup_sheet_defaults";
function cleanPickupSheetDefaults(body) {
  const out = {};
  for (const [key, max] of PICKUP_SHEET_DEFAULT_FIELDS)
    out[key] = cleanText(body?.[key], max);
  return out;
}
async function pickupSheetDefaults(db) {
  try {
    const row = await db.one("SELECT value FROM settings WHERE key=?", PICKUP_SHEET_DEFAULTS_KEY);
    return cleanPickupSheetDefaults(parseJson(row?.value, {}));
  } catch {
    return cleanPickupSheetDefaults({});
  }
}
function selfArriveLine(tour) {
  const manual = (tour.self_arrive_info || "").trim();
  if (manual) return manual;
  const airport = (tour.pickup_airport || "").trim();
  if (!airport) return "";
  return `\u81EA\u884C\u524D\u5F80${airport}\u96C6\u5408\u5831\u5230`;
}
function backMeetLine(tour) {
  const airport = (tour.pickup_airport || "").trim();
  if (!airport) return "";
  return `\u822A\u73ED\u62B5\u9054\u5F8C\u8ACB\u5728${airport}\u96C6\u5408\u4E0A\u8ECA`;
}
function tourWithPickupDefaults(tour, defaults) {
  const out = { ...tour };
  for (const [key] of PICKUP_SHEET_DEFAULT_FIELDS)
    if (!(out[key] || "").trim()) out[key] = defaults?.[key] || "";
  out.self_arrive_info = selfArriveLine(out);
  return out;
}
function normalizedVehicleNo(value) {
  return String(value || "").replace(/[０-９]/g, (ch) => String(ch.charCodeAt(0) - 65296)).replace(/\s+/g, "");
}
function vehicleNoKey(value) {
  const n = normalizedVehicleNo(value);
  const m = n.match(/^(?:第)?(\d+)(?:車)?$/);
  return m ? "no:" + Number(m[1]) : "label:" + n;
}
function vehicleNoNumber(value) {
  const m = normalizedVehicleNo(value).match(/^(?:第)?(\d+)(?:車)?$/);
  return m ? Number(m[1]) : null;
}
function compareVehicleNo(aNo, bNo, aId = 0, bId = 0) {
  const an = vehicleNoNumber(aNo), bn = vehicleNoNumber(bNo);
  if (an !== null && bn !== null) return an - bn;
  if (an !== null) return -1;
  if (bn !== null) return 1;
  return normalizedVehicleNo(aNo).localeCompare(normalizedVehicleNo(bNo), "zh-Hant");
}
function compareVehicles(a, b) {
  return compareVehicleNo(a?.vehicle_no, b?.vehicle_no, a?.id || 0, b?.id || 0);
}
async function findDuplicateVehicleNo(db, tourId, vehicleNo, excludeIds = []) {
  const key = vehicleNoKey(vehicleNo);
  const rows = await db.all("SELECT * FROM vehicles WHERE tour_id=? ORDER BY id", tourId);
  return rows.find((v) => !excludeIds.includes(v.id) && vehicleNoKey(v.vehicle_no) === key) || null;
}
function isUnluckyVehicleNo(value) {
  return vehicleNoKey(value) === "no:4";
}
function assertVehicleNoAllowed(value) {
  if (isUnluckyVehicleNo(value))
    throw new HttpError(400, "\u7B2C4\u8ECA\u4E0D\u5409\u5229\uFF0C\u8ACB\u6539\u7528\u5176\u4ED6\u7DE8\u865F", "unlucky_vehicle_no");
}
function duplicateVehicleNoError(vehicleNo, existing) {
  return new HttpError(
    409,
    `\u6B64\u5718\u5DF2\u6709${existing.vehicle_no}\uFF08\u8ECA\u724C ${existing.plate}\uFF09\uFF0C\u8ECA\u6B21\u7DE8\u865F\u4E0D\u80FD\u91CD\u8907\uFF0C\u8ACB\u6539\u7528\u5176\u4ED6\u7DE8\u865F`,
    "duplicate_vehicle_no"
  );
}
function pickupGuestSort(leg) {
  return (a, b) => {
    const timeOf = (e) => leg === "back" ? e._out_pickup_time || e.pickup_time || "99:99" : e.pickup_time || "99:99";
    const t = String(timeOf(a)).localeCompare(String(timeOf(b)));
    if (t) return t;
    const ao = (leg === "back" ? a._out_sort_order : a.sort_order) ?? null;
    const bo = (leg === "back" ? b._out_sort_order : b.sort_order) ?? null;
    if (ao !== bo) {
      if (ao === null) return 1;
      if (bo === null) return -1;
      return ao - bo;
    }
    const name = String(a.real_name || "").localeCompare(String(b.real_name || ""), "zh-Hant");
    if (name) return name;
    return (a.registration_id ?? a.id ?? 0) - (b.registration_id ?? b.id ?? 0) || (a.pickup_id ?? a.id ?? 0) - (b.pickup_id ?? b.id ?? 0);
  };
}
function pickupSequences(entries, leg) {
  const byVehicle = /* @__PURE__ */ new Map();
  for (const e of entries) {
    if (e.status !== "assigned" || !e.vehicle_id) continue;
    const label = normalizedVehicleNo(e.vehicle_no);
    const key = label ? `${e.tour_id ?? ""}:${label}` : `id:${e.vehicle_id}`;
    if (!byVehicle.has(key)) byVehicle.set(key, []);
    byVehicle.get(key).push(e);
  }
  const seq = /* @__PURE__ */ new Map();
  for (const list of byVehicle.values())
    [...list].sort(pickupGuestSort(leg)).forEach((e, i) => seq.set(e, i + 1));
  return seq;
}
async function pickupSequenceSnapshot(db, tourId) {
  const rows = await db.all(`SELECT p.id,p.registration_id,p.tour_id,p.vehicle_id,p.sort_order,
      p.pickup_time,p.status,r.real_name,v.vehicle_no
    FROM pickup_requests p JOIN registrations r ON r.id=p.registration_id
    LEFT JOIN vehicles v ON v.id=p.vehicle_id
    WHERE p.tour_id=? AND p.leg='out' AND p.status='assigned' AND p.vehicle_id IS NOT NULL`, tourId);
  const seq = pickupSequences(rows, "out");
  return new Map(rows.map((r) => [r.id, seq.get(r) || null]));
}
async function normalizePickupSequences(db, tourId, previousSeq = null) {
  const rows = await db.all(`SELECT p.id,p.registration_id,p.tour_id,p.vehicle_id,p.sort_order,
      p.pickup_time,p.status,p.notified_at,r.real_name,v.vehicle_no
    FROM pickup_requests p JOIN registrations r ON r.id=p.registration_id
    LEFT JOIN vehicles v ON v.id=p.vehicle_id
    WHERE p.tour_id=? AND p.leg='out' AND p.status='assigned' AND p.vehicle_id IS NOT NULL`, tourId);
  const seq = pickupSequences(rows, "out");
  const now = nowIso();
  const statements = [];
  for (const row of rows) {
    const n = seq.get(row);
    const displayedChanged = previousSeq && previousSeq.has(row.id) && previousSeq.get(row.id) !== n;
    if (row.sort_order === n && !displayedChanged) continue;
    statements.push(displayedChanged && row.notified_at ? {
      sql: `UPDATE pickup_requests SET sort_order=?,notified_at=NULL,acknowledged_at=NULL,updated_at=? WHERE id=?`,
      params: [n, now, row.id]
    } : {
      sql: `UPDATE pickup_requests SET sort_order=?,updated_at=? WHERE id=?`,
      params: [n, now, row.id]
    });
  }
  if (statements.length) await db.batch(statements);
  return new Map(rows.map((r) => [r.id, seq.get(r) || null]));
}
var VEHICLE_IDENTITY_FIELDS = ["vehicle_no", "vehicle_type", "plate", "driver_name", "driver_phone", "seats"];
function vehicleIdentity(v) {
  if (!v) return null;
  return VEHICLE_IDENTITY_FIELDS.map((k) => k === "plate" ? String(v[k] || "").trim().toUpperCase() : k === "seats" ? v[k] === null || v[k] === void 0 || v[k] === "" ? null : Number(v[k]) : String(v[k] || "").trim());
}
function sameVehicleIdentity(a, b) {
  const x = vehicleIdentity(a), y = vehicleIdentity(b);
  return !!x && !!y && x.every((value, i) => value === y[i]);
}
function otherPickupLeg(leg) {
  return leg === "out" ? "back" : "out";
}
async function findVehicleCounterpart(db, vehicle) {
  if (!vehicle) return null;
  const candidates = await db.all(
    "SELECT * FROM vehicles WHERE tour_id=? AND leg=? ORDER BY id",
    vehicle.tour_id,
    otherPickupLeg(vehicle.leg)
  );
  return candidates.find((v) => sameVehicleIdentity(v, vehicle)) || candidates.find((v) => v.vehicle_no === vehicle.vehicle_no && String(v.plate || "").toUpperCase() === String(vehicle.plate || "").toUpperCase()) || candidates.find((v) => String(v.plate || "").toUpperCase() === String(vehicle.plate || "").toUpperCase()) || null;
}
async function ensureVehicleCounterpart(db, vehicle, now = nowIso()) {
  const existing = await findVehicleCounterpart(db, vehicle);
  if (existing) {
    if (sameVehicleIdentity(existing, vehicle)) return existing;
    await db.run(
      `UPDATE vehicles SET vehicle_no=?,vehicle_type=?,plate=?,driver_name=?,driver_phone=?,seats=?,updated_at=? WHERE id=?`,
      vehicle.vehicle_no,
      vehicle.vehicle_type,
      vehicle.plate,
      vehicle.driver_name,
      vehicle.driver_phone,
      vehicle.seats ?? null,
      now,
      existing.id
    );
    await db.run(
      "UPDATE pickup_requests SET notified_at=NULL,acknowledged_at=NULL,updated_at=? WHERE vehicle_id=? AND status='assigned'",
      now,
      existing.id
    );
    return { ...existing, ...Object.fromEntries(VEHICLE_IDENTITY_FIELDS.map((k) => [k, vehicle[k] ?? null])) };
  }
  const r = await db.run(
    `INSERT INTO vehicles(tour_id,leg,vehicle_no,vehicle_type,plate,driver_name,driver_phone,seats,template_id,created_at,updated_at)
     VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
    vehicle.tour_id,
    otherPickupLeg(vehicle.leg),
    vehicle.vehicle_no,
    vehicle.vehicle_type,
    vehicle.plate,
    vehicle.driver_name,
    vehicle.driver_phone,
    vehicle.seats ?? null,
    vehicle.template_id ?? null,
    now,
    now
  );
  return { ...vehicle, id: r.lastRowId, leg: otherPickupLeg(vehicle.leg) };
}
function pickupVehicleMismatch(rows, vehiclesById) {
  const out = rows.find((r) => r.leg === "out"), back = rows.find((r) => r.leg === "back");
  if (!out || !back) return false;
  const outAssigned = out.status === "assigned" && out.vehicle_id;
  const backAssigned = back.status === "assigned" && back.vehicle_id;
  if (outAssigned && backAssigned)
    return !sameVehicleIdentity(vehiclesById.get(out.vehicle_id), vehiclesById.get(back.vehicle_id));
  if (outAssigned && back.need_type === "need" && back.status !== "not_needed") return true;
  if (backAssigned && out.need_type === "need" && out.status !== "not_needed") return true;
  return false;
}
function normalizePickupPairEntries(entriesByLeg, vehicles) {
  const exportVehicles = vehicles.map((v) => ({ ...v }));
  const byLeg = {
    out: exportVehicles.filter((v) => v.leg === "out"),
    back: exportVehicles.filter((v) => v.leg === "back")
  };
  const outByReg = new Map(entriesByLeg.out.map((e) => [e.registration_id, e]));
  for (const back of entriesByLeg.back) {
    const out = outByReg.get(back.registration_id);
    if (!out) continue;
    const source = pickupEntryCategory(out) === "assigned" ? out : pickupEntryCategory(back) === "assigned" ? back : null;
    if (!source) continue;
    back._out_sort_order = out.sort_order ?? null;
    back._out_pickup_time = out.pickup_time || null;
    back.sort_order = null;
    for (const [leg, entry] of [["out", out], ["back", back]]) {
      if (entry.need_type !== "need" || !(entry.address || "").trim()) continue;
      let vehicle = byLeg[leg].find((v) => sameVehicleIdentity(v, source));
      if (!vehicle) {
        vehicle = {
          id: -(source.vehicle_id || entry.registration_id),
          tour_id: source.tour_id,
          leg,
          vehicle_no: source.vehicle_no,
          vehicle_type: source.vehicle_type,
          plate: source.plate,
          driver_name: source.driver_name,
          driver_phone: source.driver_phone,
          seats: source.seats ?? null
        };
        byLeg[leg].push(vehicle);
        exportVehicles.push(vehicle);
      }
      Object.assign(entry, {
        status: "assigned",
        vehicle_id: vehicle.id,
        vehicle_no: vehicle.vehicle_no,
        vehicle_type: vehicle.vehicle_type,
        plate: vehicle.plate,
        driver_name: vehicle.driver_name,
        driver_phone: vehicle.driver_phone,
        seats: vehicle.seats ?? null
      });
    }
  }
  return exportVehicles;
}
function normalizePickupPairRows(rows) {
  const byReg = /* @__PURE__ */ new Map();
  for (const row of rows) {
    if (!byReg.has(row.registration_id)) byReg.set(row.registration_id, []);
    byReg.get(row.registration_id).push(row);
  }
  for (const pair of byReg.values()) {
    const out = pair.find((r) => r.leg === "out"), back = pair.find((r) => r.leg === "back");
    if (!out || !back) continue;
    const source = out.status === "assigned" && out.vehicle_id ? out : back.status === "assigned" && back.vehicle_id ? back : null;
    if (!source) continue;
    for (const row of pair) {
      if (row.need_type !== "need" || !(row.address || "").trim()) continue;
      Object.assign(row, {
        status: "assigned",
        vehicle_id: source.vehicle_id,
        vehicle_no: source.vehicle_no,
        vehicle_type: source.vehicle_type,
        plate: source.plate,
        driver_name: source.driver_name,
        driver_phone: source.driver_phone
      });
    }
  }
  return rows;
}
function parseDateOnly(value) {
  const m = String(value || "").match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return null;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() !== Number(m[1]) || d.getUTCMonth() !== Number(m[2]) - 1 || d.getUTCDate() !== Number(m[3])) return null;
  return d;
}
function addMonths(date, months) {
  const d = new Date(date.getTime());
  const day = d.getUTCDate();
  d.setUTCDate(1);
  d.setUTCMonth(d.getUTCMonth() + months);
  const lastDay = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate();
  d.setUTCDate(Math.min(day, lastDay));
  return d;
}
function cleanDateField(value, label) {
  const v = cleanText(value, 20);
  if (v && !parseDateOnly(v)) throw bad(label + "\u65E5\u671F\u683C\u5F0F\u4E0D\u6B63\u78BA");
  return v || null;
}
function assessPassport(status, expiry, departureDate, docName = "\u8B77\u7167") {
  const selected = cleanText(status, 80);
  const expiryDate = parseDateOnly(expiry);
  if (selected === "\u5C1A\u672A\u8FA6\u8B49" && !expiryDate) return { status: selected, label: "\u5C1A\u672A\u8FA6\u8B49", level: "warn", warning: docName + "\u5C1A\u672A\u8FA6\u8B49\uFF0C\u9818\u968A\u9700\u63D0\u9192\u5BA2\u4EBA\u8FA6\u7406\u3002" };
  if (!expiryDate) {
    if (selected === "\u6548\u671F\u4E0D\u8DB3 6 \u500B\u6708") return { status: selected, label: selected, level: "warn", warning: "\u5BA2\u4EBA\u81EA\u9078" + docName + "\u6548\u671F\u4E0D\u8DB3 6 \u500B\u6708\uFF0C\u4F46\u672A\u586B\u6548\u671F\u65E5\u671F\uFF08\u9078\u586B\uFF09\uFF0C\u8ACB\u9818\u968A\u78BA\u8A8D\u3002" };
    if (selected === "\u4E0D\u78BA\u5B9A") return { status: selected, label: selected, level: "warn", warning: docName + "\u6548\u671F\u672A\u78BA\u8A8D\uFF08\u6548\u671F\u9078\u586B\uFF09\uFF0C\u8ACB\u9818\u968A\u78BA\u8A8D\u3002" };
    if (!selected) return { status: selected, label: "\u672A\u586B", level: "warn", warning: "" };
    return { status: selected, label: selected, level: "warn", warning: "\u5BA2\u4EBA\u9078" + docName + "\u300C" + selected + "\u300D\u4F46\u672A\u586B\u6548\u671F\u65E5\u671F\uFF08\u9078\u586B\uFF09\uFF0C\u5DF2\u4FDD\u7559\u81EA\u9078\u72C0\u614B\uFF0C\u8ACB\u9818\u968A\u78BA\u8A8D\u3002" };
  }
  const base = parseDateOnly(departureDate) || parseDateOnly(nowIso().slice(0, 10));
  let derived = "\u6548\u671F\u6B63\u5E38", level = "ok", warning = "";
  if (expiryDate <= base) {
    derived = "\u5DF2\u904E\u671F";
    level = "bad";
    warning = docName + "\u6548\u671F\u5DF2\u904E\u671F\u6216\u51FA\u767C\u524D\u5230\u671F\uFF0C\u9700\u63DB\u8B49\u3002";
  } else if (expiryDate < addMonths(base, 6)) {
    derived = "\u6548\u671F\u4E0D\u8DB3 6 \u500B\u6708";
    level = "warn";
    warning = docName + "\u6548\u671F\u8DDD\u51FA\u767C\u65E5\u4E0D\u8DB3 6 \u500B\u6708\uFF0C\u53EF\u80FD\u9700\u63DB\u8B49\uFF0C\u8ACB\u9818\u968A\u78BA\u8A8D\u76EE\u7684\u5730\u898F\u5B9A\u3002";
  }
  if (selected && selected !== derived) {
    warning = (warning ? warning + " " : "") + `\u5BA2\u4EBA\u81EA\u9078${docName}\u300C${selected}\u300D\u8207\u6548\u671F\u65E5\u671F\u4E0D\u4E00\u81F4\uFF0C\u7CFB\u7D71\u5DF2\u4F9D\u65E5\u671F\u5224\u65B7\u70BA\u300C${derived}\u300D\u3002`;
    if (level === "ok") level = "warn";
  }
  return { status: derived, label: derived, level, warning };
}
var DOC_STATUSES = ["", "\u6548\u671F\u6B63\u5E38", "\u6548\u671F\u4E0D\u8DB3 6 \u500B\u6708", "\u5DF2\u904E\u671F", "\u5C1A\u672A\u8FA6\u8B49", "\u4E0D\u78BA\u5B9A"];
function cleanDocNumber(value, label) {
  const v = cleanText(value, 40).toUpperCase().replace(/\s+/g, "");
  if (v && !/^[A-Z0-9-]{1,30}$/.test(v)) throw bad(label + "\u865F\u78BC\u683C\u5F0F\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u586B\u82F1\u6578\u5B57\u6216\u9023\u5B57\u865F\uFF0830 \u78BC\u5167\uFF09");
  return v;
}
function legacyCompanionNames(text) {
  return String(text || "").split(/[、,，;；\n]+/).map((x) => x.trim()).filter(Boolean);
}
function parseCompanionsJson(row) {
  const list = parseJson(row?.companions_json, null);
  if (Array.isArray(list)) return list;
  return legacyCompanionNames(row?.companions).map((name) => ({
    name,
    passport_status: "",
    passport_expiry: null,
    passport_number: "",
    taiwan_permit_status: "",
    taiwan_permit_expiry: null,
    taiwan_permit_number: ""
  }));
}
function validateCompanions(raw, people, { allowNumbers = false, existing = [] } = {}) {
  const need = Math.max(0, people - 1);
  let list = raw;
  if (list === void 0 || list === null) list = [];
  if (typeof list === "string") {
    try {
      list = JSON.parse(list);
    } catch {
      throw bad("\u540C\u884C\u8005\u8CC7\u6599\u683C\u5F0F\u4E0D\u6B63\u78BA");
    }
  }
  if (!Array.isArray(list)) throw bad("\u540C\u884C\u8005\u8CC7\u6599\u683C\u5F0F\u4E0D\u6B63\u78BA");
  if (list.length !== need)
    throw bad(need ? `\u53C3\u52A0 ${people} \u4EBA\u9700\u8981\u586B ${need} \u4F4D\u540C\u884C\u8005\u7684\u5B8C\u6574\u8CC7\u6599\uFF08\u59D3\u540D\u3001\u8B77\u7167\u3001\u53F0\u80DE\u8B49\uFF09` : "\u53C3\u52A0 1 \u4EBA\u4E0D\u9700\u8981\u586B\u540C\u884C\u8005");
  return list.map((c, i) => {
    if (!c || typeof c !== "object") throw bad(`\u7B2C ${i + 1} \u4F4D\u540C\u884C\u8005\u8CC7\u6599\u4E0D\u6B63\u78BA`);
    const name = cleanText(c.name, 80);
    if (!name) throw bad(`\u8ACB\u586B\u7B2C ${i + 1} \u4F4D\u540C\u884C\u8005\u59D3\u540D`);
    for (const [statusKey, expiryKey, label] of [["passport_status", "passport_expiry", "\u8B77\u7167"], ["taiwan_permit_status", "taiwan_permit_expiry", "\u53F0\u80DE\u8B49"]]) {
      if (!DOC_STATUSES.includes(cleanText(c[statusKey], 80))) throw bad(`${name} \u7684${label}\u72C0\u614B\u4E0D\u6B63\u78BA`);
      cleanDateField(c[expiryKey], name + " " + label + "\u6548\u671F");
    }
    const prev = existing.find((x) => x.name === name) || (existing.length === list.length ? existing[i] : null) || {};
    return {
      name,
      passport_status: cleanText(c.passport_status, 80),
      passport_expiry: cleanText(c.passport_expiry, 20) || null,
      passport_number: allowNumbers ? cleanDocNumber(c.passport_number, name + " \u8B77\u7167") : prev.passport_number || "",
      taiwan_permit_status: cleanText(c.taiwan_permit_status, 80),
      taiwan_permit_expiry: cleanText(c.taiwan_permit_expiry, 20) || null,
      taiwan_permit_number: allowNumbers ? cleanDocNumber(c.taiwan_permit_number, name + " \u53F0\u80DE\u8B49") : prev.taiwan_permit_number || ""
    };
  });
}
function assessCompanions(list, departureDate) {
  const warnings = [];
  const assessed = list.map((c) => {
    const passport = assessPassport(c.passport_status, c.passport_expiry, departureDate, "\u8B77\u7167");
    const permit = assessPassport(c.taiwan_permit_status, c.taiwan_permit_expiry, departureDate, "\u53F0\u80DE\u8B49");
    for (const w of [passport.warning, permit.warning])
      if (w && !warnings.includes(c.name + "\uFF1A" + w)) warnings.push(c.name + "\uFF1A" + w);
    return {
      ...c,
      passport_status: passport.status,
      taiwan_permit_status: permit.status,
      passport_assessment: passport,
      taiwan_permit_assessment: permit
    };
  });
  return { companions: assessed, warnings };
}
function companionsForStorage(list) {
  return list.map(({ passport_assessment, taiwan_permit_assessment, ...c }) => c);
}
function companionsSummary(list) {
  return list.map((c) => c.name).join("\u3001");
}
var ROOM_TYPES = ["single", "double", "unspecified"];
var ROOM_LABELS = { single: "\u55AE\u4EBA\u623F", double: "\u96D9\u4EBA\u623F", unspecified: "\u7531\u9818\u968A\u5B89\u6392" };
function validateRoom(body, fallback = {}) {
  const roomType = body.room_type === void 0 || body.room_type === null || body.room_type === "" ? fallback.room_type || "unspecified" : cleanText(body.room_type, 20);
  if (!ROOM_TYPES.includes(roomType)) throw bad("\u4F4F\u5BBF\u9700\u6C42\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u9078\u64C7\u55AE\u4EBA\u623F\u3001\u96D9\u4EBA\u623F\u6216\u7531\u9818\u968A\u5B89\u6392");
  const roommate = cleanText(body.roommate_name, 80);
  if (roomType === "double" && !roommate) throw bad("\u9078\u96D9\u4EBA\u623F\u8ACB\u586B\u8DDF\u54EA\u4F4D\u5BA2\u4EBA\u540C\u623F\uFF08\u5C0D\u65B9\u59D3\u540D\uFF09");
  return { room_type: roomType, roommate_name: roomType === "double" ? roommate : null };
}
var normName = (v) => String(v || "").replace(/\s+/g, "");
function regTravelerNames(r) {
  return [r.real_name, ...parseCompanionsJson(r).map((c) => c.name)].filter(Boolean);
}
function roomPairingForTour(regs) {
  const out = /* @__PURE__ */ new Map();
  for (const r of regs) {
    const type = ROOM_TYPES.includes(r.room_type) ? r.room_type : "unspecified";
    if (type === "single") {
      out.set(r.id, { status: "single", label: "\u55AE\u4EBA\u623F", partnerId: null });
      continue;
    }
    if (type === "unspecified") {
      out.set(r.id, { status: "unspecified", label: "\u7531\u9818\u968A\u5B89\u6392", partnerId: null });
      continue;
    }
    const target = normName(r.roommate_name);
    const ownCompanions = parseCompanionsJson(r).map((c) => normName(c.name));
    if (target && ownCompanions.includes(target)) {
      out.set(r.id, { status: "paired", label: "\u5DF2\u914D\u5C0D", partnerId: r.id });
      continue;
    }
    const targets = regs.filter((x) => x.id !== r.id && regTravelerNames(x).some((n) => normName(n) === target));
    if (!targets.length) {
      out.set(r.id, { status: "not_registered", label: "\u540C\u623F\u5BA2\u4EBA\u672A\u767B\u8A18", partnerId: null });
      continue;
    }
    const mine = regTravelerNames(r).map(normName);
    const mutual = targets.find((x) => x.room_type === "double" && mine.includes(normName(x.roommate_name)));
    if (mutual) out.set(r.id, { status: "paired", label: "\u5DF2\u914D\u5C0D", partnerId: mutual.id });
    else out.set(r.id, { status: "not_mutual", label: "\u5C0D\u65B9\u672A\u4E92\u76F8\u6307\u5B9A", partnerId: targets[0].id });
  }
  return out;
}
function roomPairingByReg(regs) {
  const byTour = /* @__PURE__ */ new Map();
  for (const r of regs) {
    if (!byTour.has(r.tour_id)) byTour.set(r.tour_id, []);
    byTour.get(r.tour_id).push(r);
  }
  const out = /* @__PURE__ */ new Map();
  for (const tourRegs of byTour.values())
    for (const [id, v] of roomPairingForTour(tourRegs)) out.set(id, v);
  return out;
}
function roomPairOverwriteWarnings(src, partner) {
  const warnings = [];
  const describe = (r, other) => {
    const type = ROOM_TYPES.includes(r.room_type) ? r.room_type : "unspecified";
    if (type === "single") return `\u300C${r.real_name}\u300D\u76EE\u524D\u662F\u55AE\u4EBA\u623F`;
    if (type === "double" && normName(r.roommate_name) !== normName(other.real_name))
      return `\u300C${r.real_name}\u300D\u76EE\u524D\u5DF2\u6307\u5B9A\u540C\u623F\u300C${r.roommate_name || ""}\u300D`;
    return null;
  };
  const wPartner = describe(partner, src);
  if (wPartner) warnings.push(wPartner);
  const wSrc = describe(src, partner);
  if (wSrc) warnings.push(wSrc);
  return warnings;
}
function parsePickupNeed(body) {
  const raw = body.pickup_needed !== void 0 ? body.pickup_needed : body.pickup_need_type;
  const addressProvided = body.pickup_address !== void 0 && body.pickup_address !== null;
  const address = cleanText(body.pickup_address, 300);
  if (raw === void 0 || raw === null || raw === "")
    return { specified: false, needed: null, address, addressProvided };
  if (raw === 1 || raw === true || raw === "1" || raw === "need")
    return { specified: true, needed: 1, address, addressProvided };
  if (raw === 0 || raw === false || raw === "0" || raw === "none")
    return { specified: true, needed: 0, address, addressProvided };
  throw bad("\u6A5F\u5834\u63A5\u9001\u9700\u6C42\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u9078\u64C7\u9700\u8981\u6216\u4E0D\u9700\u8981");
}
function effectivePickupNeeded(r) {
  if (r.pickup_needed === 1 || r.pickup_needed === 0) return r.pickup_needed;
  if (r.pickup_need_type === "need") return 1;
  if (r.pickup_need_type === "none") return 0;
  return null;
}
function pickupNeedLabel(r) {
  const need = effectivePickupNeeded(r);
  if (need === null) return "\u672A\u586B";
  if (need === 0) return "\u81EA\u884C\u524D\u5F80";
  return (r.pickup_address || "").trim() ? "\u9700\u8981" : "\u9700\u8981\u30FB\u5730\u5740\u5F85\u88DC";
}
function maskPhone(phone) {
  const digits = String(phone || "").replace(/\D/g, "");
  return digits.length >= 7 ? digits.slice(0, 4) + "***" + digits.slice(-3) : "***";
}
function pickupSyncStatements({ registrationId = null, tourId, customerId, people, need, existingRows = [], legDetails = null }) {
  const byLeg = Object.fromEntries(existingRows.map((r) => [r.leg, r]));
  const needType = need.needed ? "need" : "none";
  return ["out", "back"].map((leg) => {
    const existing = byLeg[leg];
    const address = need.needed ? need.addressProvided ? need.address : existing?.address || "" : existing?.address || need.address || "";
    const detail = legDetails?.[leg] || {};
    const legPeople = detail.people ?? existing?.people ?? people;
    const legLuggage = detail.luggage ?? existing?.luggage ?? 0;
    const special = detail.special ?? existing?.special_json ?? "[]";
    const note = detail.note ?? existing?.note ?? "";
    let status, vehicleId = null, pickupTime = null, notifiedAt = null, acknowledgedAt = null;
    if (!need.needed) status = "not_needed";
    else if (!address) status = "pending";
    else if (existing && existing.status === "assigned" && existing.need_type === "need" && (existing.address || "") === address) {
      status = "assigned";
      vehicleId = existing.vehicle_id;
      pickupTime = leg === "back" ? null : existing.pickup_time;
      notifiedAt = existing.notified_at;
      acknowledgedAt = existing.acknowledged_at || null;
    } else status = "pending";
    const regExpr = registrationId ? "?" : "(SELECT id FROM registrations WHERE tour_id=? AND customer_id=?)";
    const regParams = registrationId ? [registrationId] : [tourId, customerId];
    return {
      sql: `INSERT INTO pickup_requests(registration_id,tour_id,customer_id,leg,need_type,address,people,luggage,special_json,note,status,vehicle_id,pickup_time,notified_at,acknowledged_at,created_at,updated_at)
      VALUES(${regExpr},?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(registration_id,leg) DO UPDATE SET need_type=excluded.need_type,address=excluded.address,people=excluded.people,
      luggage=excluded.luggage,special_json=excluded.special_json,note=excluded.note,status=excluded.status,vehicle_id=excluded.vehicle_id,
      pickup_time=excluded.pickup_time,notified_at=excluded.notified_at,acknowledged_at=excluded.acknowledged_at,
      sort_order=CASE WHEN excluded.status='assigned' THEN pickup_requests.sort_order ELSE NULL END,
      updated_at=excluded.updated_at`,
      params: [
        ...regParams,
        tourId,
        customerId,
        leg,
        needType,
        address,
        legPeople,
        legLuggage,
        special,
        note,
        status,
        vehicleId,
        pickupTime,
        notifiedAt,
        acknowledgedAt,
        nowIso(),
        nowIso()
      ]
    };
  });
}
function pickupBothStatements({ reg, body, existingRows = [], allowBlankAddress = false }) {
  if (!["need", "none"].includes(body.need_type))
    throw bad("\u63A5\u9001\u9700\u6C42\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u9078\u64C7\u9700\u8981\u63A5\u9001\u6216\u81EA\u884C\u524D\u5F80");
  const needType = body.need_type;
  const address = cleanText(body.address, 300);
  if (needType === "need" && !address && !allowBlankAddress)
    throw bad("\u8ACB\u586B\u63A5\u9001\u5730\u5740\uFF08\u51FA\u767C\u8207\u56DE\u7A0B\u540C\u4E00\u500B\u5730\u5740\uFF09");
  const legs = [
    { leg: "out", people: toInt(body.out_people, reg.people), luggage: toInt(body.out_luggage, 0) },
    { leg: "back", people: toInt(body.back_people, reg.people), luggage: toInt(body.back_luggage, 0) }
  ];
  for (const l of legs) {
    if (l.people < 1 || l.people > 30) throw bad("\u642D\u8ECA\u4EBA\u6578\u4E0D\u6B63\u78BA");
    if (l.luggage < 0 || l.luggage > 50) throw bad("\u884C\u674E\u4EF6\u6578\u4E0D\u6B63\u78BA");
  }
  const specialList = (Array.isArray(body.special) ? body.special : String(body.special || "").split(/[、,，]/)).map((x) => cleanText(x, 80)).filter(Boolean).slice(0, 10);
  const special = JSON.stringify(specialList);
  const note = cleanText(body.note, 500);
  const byLeg = Object.fromEntries(existingRows.map((r) => [r.leg, r]));
  const addressChanged = existingRows.some((r) => r.need_type !== needType || (r.address || "") !== address);
  let detailsChanged = false;
  const statements = [];
  for (const l of legs) {
    const existing = byLeg[l.leg];
    const legDetailsChanged = !existing || existing.people !== l.people || existing.luggage !== l.luggage || existing.special_json !== special || existing.note !== note;
    if (legDetailsChanged) detailsChanged = true;
    let status, vehicleId = null, pickupTime = null, notifiedAt = null, acknowledgedAt = null;
    if (needType === "none") status = "not_needed";
    else if (!address) status = "pending";
    else if (addressChanged || !existing || existing.status !== "assigned") status = "pending";
    else {
      status = "assigned";
      vehicleId = existing.vehicle_id;
      pickupTime = l.leg === "back" ? null : existing.pickup_time;
      notifiedAt = legDetailsChanged ? null : existing.notified_at;
      acknowledgedAt = legDetailsChanged ? null : existing.acknowledged_at || null;
    }
    statements.push({
      sql: `INSERT INTO pickup_requests(registration_id,tour_id,customer_id,leg,need_type,address,people,luggage,special_json,note,status,vehicle_id,pickup_time,notified_at,acknowledged_at,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(registration_id,leg) DO UPDATE SET need_type=excluded.need_type,address=excluded.address,people=excluded.people,
      luggage=excluded.luggage,special_json=excluded.special_json,note=excluded.note,status=excluded.status,vehicle_id=excluded.vehicle_id,
      pickup_time=excluded.pickup_time,notified_at=excluded.notified_at,acknowledged_at=excluded.acknowledged_at,
      sort_order=CASE WHEN excluded.status='assigned' THEN pickup_requests.sort_order ELSE NULL END,
      updated_at=excluded.updated_at`,
      params: [reg.id, reg.tour_id, reg.customer_id, l.leg, needType, address, l.people, l.luggage, special, note, status, vehicleId, pickupTime, notifiedAt, acknowledgedAt, nowIso(), nowIso()]
    });
  }
  statements.push({
    sql: "UPDATE registrations SET pickup_needed=?,updated_at=? WHERE id=?",
    params: [needType === "need" ? 1 : 0, nowIso(), reg.id]
  });
  return { statements, needType, address, addressChanged, detailsChanged };
}
function normalizePhoneDigits(v) {
  let d = String(v || "").replace(/\D/g, "");
  if (d.startsWith("886")) d = "0" + d.slice(3).replace(/^0+/, "");
  return d;
}
function parseGoogleNeed(raw) {
  if (raw === 1 || raw === true || raw === "1" || raw === "need") return 1;
  if (raw === 0 || raw === false || raw === "0" || raw === "none") return 0;
  const t = cleanText(raw, 20);
  if (/不需|不用|否/.test(t)) return 0;
  if (/需要|是/.test(t)) return 1;
  return null;
}
function parseGoogleImport(body) {
  const need = parseGoogleNeed(body.need_pickup !== void 0 ? body.need_pickup : body.need);
  const data = {
    response_id: cleanText(body.response_id, 200),
    name: cleanText(body.name, 80),
    phone: cleanText(body.phone, 40),
    tour_hint: cleanText(body.tour_hint, 200),
    tour_code: cleanText(body.tour_code, 40),
    depart_hint: cleanText(body.depart_hint, 60),
    need_pickup: need,
    address: cleanText(body.address, 300),
    people: toInt(body.people, 1),
    luggage: toInt(body.luggage, 0),
    note: cleanText(body.note, 500)
  };
  if (!data.response_id) throw bad("\u7F3A\u5C11 response_id");
  if (!data.name) throw bad("\u8ACB\u586B\u59D3\u540D");
  if (!normalizePhoneDigits(data.phone)) throw bad("\u8ACB\u586B\u624B\u6A5F");
  if (need === null) throw bad("\u662F\u5426\u9700\u8981\u6A5F\u5834\u63A5\u9001\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u9078\u64C7\u9700\u8981\u6216\u4E0D\u9700\u8981");
  if (data.people < 1 || data.people > 30) throw bad("\u642D\u8ECA\u4EBA\u6578\u4E0D\u6B63\u78BA");
  if (data.luggage < 0 || data.luggage > 50) throw bad("\u884C\u674E\u4EF6\u6578\u4E0D\u6B63\u78BA");
  return data;
}
function normalizeHintDate(v) {
  const m = String(v || "").match(/(\d{4})[/-](\d{1,2})[/-](\d{1,2})/);
  if (!m) return "";
  return m[1] + "-" + m[2].padStart(2, "0") + "-" + m[3].padStart(2, "0");
}
function parseTourCode(v) {
  const m = String(v || "").trim().match(/^(?:WT-)?(\d+)$/i);
  return m ? Number(m[1]) : null;
}
function googleTourFormLink(formUrl, entryId, tourId) {
  if (!formUrl || !entryId) return "";
  try {
    const u = new URL(formUrl);
    u.searchParams.set("usp", "pp_url");
    u.searchParams.set("entry." + entryId, "WT-" + tourId);
    return u.toString();
  } catch {
    return "";
  }
}
async function googleFormSettings(db) {
  try {
    const rows = await db.all("SELECT key,value FROM settings WHERE key IN ('google_pickup_form_url','google_pickup_tour_entry_id')");
    const map = Object.fromEntries(rows.map((r) => [r.key, r.value]));
    return { formUrl: map.google_pickup_form_url || "", entryId: map.google_pickup_tour_entry_id || "" };
  } catch {
    return { formUrl: "", entryId: "" };
  }
}
async function matchGoogleImport(db, data) {
  const phone = normalizePhoneDigits(data.phone);
  const name = data.name.replace(/\s+/g, "");
  const codeTourId = parseTourCode(data.tour_code);
  if (codeTourId) {
    const targetTour = await db.one("SELECT id,title,status,return_date FROM tours WHERE id=?", codeTourId);
    if (!targetTour || targetTour.status === "archived" || targetTour.return_date && targetTour.return_date < taipeiToday()) {
      return { candidates: [], targetTour: targetTour || null, targetInvalid: true };
    }
    const rows2 = await db.all(`SELECT r.id,r.tour_id,r.customer_id,r.real_name,r.phone,r.people,
        t.title AS tour_title,t.departure_date,t.return_date,t.status AS tour_status
      FROM registrations r JOIN tours t ON t.id=r.tour_id WHERE r.tour_id=?`, codeTourId);
    const candidates2 = rows2.filter((r) => normalizePhoneDigits(r.phone) === phone);
    return { candidates: candidates2, targetTour, targetInvalid: false };
  }
  const rows = await db.all(`SELECT r.id,r.tour_id,r.customer_id,r.real_name,r.phone,r.people,
      t.title AS tour_title,t.departure_date,t.return_date,t.status AS tour_status
    FROM registrations r JOIN tours t ON t.id=r.tour_id
    WHERE t.status<>'archived' AND (t.return_date IS NULL OR t.return_date>=?)`, taipeiToday());
  let candidates = rows.filter((r) => normalizePhoneDigits(r.phone) === phone && String(r.real_name || "").replace(/\s+/g, "") === name);
  const hint = data.tour_hint.trim();
  const depart = normalizeHintDate(data.depart_hint) || normalizeHintDate(data.tour_hint);
  const narrowed = candidates.filter((r) => hint.length >= 2 && (hint.includes(r.tour_title) || r.tour_title.includes(hint)) || depart && r.departure_date === depart);
  if (narrowed.length) candidates = narrowed;
  return { candidates, targetTour: null, targetInvalid: false };
}
async function googleApplyStatements(db, data, reg, importId) {
  const existingRows = await db.all("SELECT * FROM pickup_requests WHERE registration_id=?", reg.id);
  const detail = { people: data.people, luggage: data.luggage, note: data.note };
  const statements = pickupSyncStatements({
    registrationId: reg.id,
    tourId: reg.tour_id,
    customerId: reg.customer_id,
    people: data.people,
    need: { needed: data.need_pickup, address: data.address, addressProvided: true },
    existingRows,
    legDetails: { out: detail, back: detail }
  });
  statements.push({
    sql: "UPDATE registrations SET pickup_needed=?,updated_at=? WHERE id=?",
    params: [data.need_pickup, nowIso(), reg.id]
  });
  statements.push({
    sql: "UPDATE google_pickup_imports SET status='matched',registration_id=?,updated_at=? WHERE id=?",
    params: [reg.id, nowIso(), importId]
  });
  return statements;
}
function taipeiDateTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return new Date(d.getTime() + 8 * 36e5).toISOString().slice(0, 16).replace("T", " ");
}
function pickupEntryCategory(e) {
  if (e.need_type === "none" || e.status === "not_needed") return "not_needed";
  if (e.need_type !== "need") return "unfilled";
  if (!(e.address || "").trim()) return "address_missing";
  if (e.status === "assigned" && e.vehicle_id) return "assigned";
  return "pending";
}
function sheetDate(v) {
  const m = String(v || "").match(/^(\d{4})-(\d{1,2})-(\d{1,2})/);
  return m ? `${m[1]}/${Number(m[2])}/${Number(m[3])}` : v ? String(v).replaceAll("-", "/") : "";
}
function flightLabel(airline, flightNo) {
  return [airline, flightNo].map((x) => String(x || "").trim()).filter(Boolean).join(" ");
}
var SHEET_BLUE = "1F4E79";
var SHEET_BLUE_LIGHT = "D9E2F3";
var SHEET_YELLOW = "FFF2CC";
function buildPickupSheet(tour, leg, vehicles, entries) {
  leg = "out";
  const cols = 12;
  const displayUnits = (text) => [...String(text || "")].reduce((n, ch) => n + (/[\u1100-\u115f\u2e80-\ua4cf\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe6f\uff00-\uff60\uffe0-\uffe6]/.test(ch) ? 2 : 1), 0);
  const airportOnly = String(tour.pickup_airport || "").trim();
  const normalizeTerminalText = (t) => {
    const map = { "\u7B2C\u4E00\u822A\u5EC8": "T1", "\u7B2C\u4E8C\u822A\u5EC8": "T2", "\u7B2C\u4E09\u822A\u5EC8": "T3", "\u822A\u5EC8\u4E00": "T1", "\u822A\u5EC8\u4E8C": "T2", "\u822A\u5EC8\u4E09": "T3", "\u822A\u5EC81": "T1", "\u822A\u5EC82": "T2", "\u822A\u5EC83": "T3" };
    const raw = String(t || "").trim();
    return map[raw] || raw.toUpperCase();
  };
  const routeEndpoint = (text) => {
    const raw = String(text || "").trim();
    if (!raw) return null;
    let m = raw.match(/^(.*?)[\s・,，]*(T[1-9]|第[一二三]航廈|航廈[一二三123])$/i);
    if (m && m[1].trim()) return { airport: m[1].trim(), terminal: normalizeTerminalText(m[2]) };
    m = raw.match(/^(T[1-9]|第[一二三]航廈|航廈[一二三123])[\s・,，]*(.+)$/i);
    if (m && m[2].trim()) return { airport: m[2].trim(), terminal: normalizeTerminalText(m[1]) };
    if (/^(T[1-9]|第[一二三]航廈|航廈[一二三123])$/i.test(raw)) return null;
    return { airport: raw, terminal: "" };
  };
  const taiwanTerminal = (rawRoute, back) => {
    const raw = String(rawRoute || "").trim();
    let airport = airportOnly, terminal = "";
    if (raw) {
      const parts = raw.split(/\s*(?:[-－—–~→>]|\/)\s*/).filter(Boolean);
      const ends = parts.length <= 2 ? parts.map(routeEndpoint) : [];
      if (ends.length && ends.every(Boolean)) {
        const tw = ends.length === 2 ? back ? ends[1] : ends[0] : ends[0];
        const isTaiwan = ends.length === 2 || /桃園|松山|台灣|台北/.test(tw.airport) || airportOnly && tw.airport.includes(airportOnly.replace(/機場$/, ""));
        if (isTaiwan) {
          airport = tw.airport || airport;
          terminal = tw.terminal || "";
        }
      }
    }
    return [airport, terminal].filter(Boolean).join(" ");
  };
  const headerLegs = [
    [
      "\u9001\u6A5F\u65E5\u671F",
      sheetDate(tour.departure_date),
      "\u822A\u7A7A\u516C\u53F8",
      String(tour.out_airline || "").trim(),
      "\u822A\u73ED",
      String(tour.out_flight_no || "").trim(),
      "\u6A5F\u5834/\u822A\u5EC8",
      taiwanTerminal(tour.out_route, false),
      "\u822A\u73ED\u6642\u9593",
      flightTimeRange(tour.out_flight_time, tour.out_flight_arrive_time),
      "\u6A5F\u5834\u5831\u5230\u6642\u9593",
      String(tour.airport_report_time || "").trim() ? `\u6A5F\u5834\u5831\u5230\u6642\u9593\uFF1A${String(tour.airport_report_time).trim()}` : ""
    ],
    [
      "\u63A5\u6A5F\u65E5\u671F",
      sheetDate(tour.return_date),
      "\u822A\u7A7A\u516C\u53F8",
      String(tour.back_airline || "").trim(),
      "\u822A\u73ED",
      String(tour.back_flight_no || "").trim(),
      "\u6A5F\u5834/\u822A\u5EC8",
      taiwanTerminal(tour.back_route, true),
      "\u822A\u73ED\u6642\u9593",
      flightTimeRange(tour.back_flight_time, tour.back_flight_arrive_time),
      "\u6A5F\u5834\u5831\u5230\u6642\u9593",
      ""
    ]
  ];
  const assignedEntries = entries.filter((e) => pickupEntryCategory(e) === "assigned");
  const longestNameUnits = Math.max(0, ...assignedEntries.map((e) => displayUnits(regTravelerNames(e).join("\u3001"))));
  const nameWidth = Math.min(56, Math.max(44, Math.ceil(longestNameUnits / 2) + 6));
  const addressWidth = Math.max(36, Math.min(46, 150 - nameWidth));
  const headerSpans = [[0, 2], [3, 3], [4, 4], [5, 7], [8, 9], [10, 11]];
  const widths = [13, 13, 8, 22, 18, 4, 9, 17, 28, 1, 20, 13];
  const spread = (idxs, target) => {
    const cur = idxs.reduce((a, i) => a + widths[i], 0);
    let diff = target - cur;
    for (let k = 0; diff !== 0; k = (k + 1) % idxs.length) {
      const step = diff > 0 ? 1 : -1;
      if (widths[idxs[k]] + step >= 6) {
        widths[idxs[k]] += step;
        diff -= step;
      }
    }
  };
  spread([2, 3, 4, 5], nameWidth);
  spread([7, 8, 9], addressWidth);
  for (let pair = 0; pair < headerSpans.length; pair++) {
    const [c1, c2] = headerSpans[pair];
    const idxs = Array.from({ length: c2 - c1 + 1 }, (_, i) => c1 + i);
    const texts = headerLegs.flatMap((h) => [h[pair * 2], h[pair * 2 + 1]]);
    const needed = Math.min(60, Math.ceil(Math.max(...texts.map(displayUnits)) * 1.2) + 4);
    const cur = idxs.reduce((a, i) => a + widths[i], 0);
    if (needed > cur) spread(idxs, needed);
  }
  const totalWidth = widths.reduce((a, b) => a + b, 0);
  const wrappedLines = (text, width) => Math.max(1, Math.ceil(displayUnits(text) / Math.max(10, (width - 2) / 1.1)));
  const guestRowHeight = (e) => Math.max(
    26,
    Math.max(
      wrappedLines(regTravelerNames(e).join("\u3001"), nameWidth),
      wrappedLines(e.address || "", addressWidth)
    ) * 19 + 7
  );
  const rows = [], merges = [], cellStyles = {}, rowStyles = {}, rowHeights = {};
  const colLetter = (c) => String.fromCharCode(65 + c);
  const merge = (r, c1, c2) => {
    if (c2 > c1) merges.push(`${colLetter(c1)}${r + 1}:${colLetter(c2)}${r + 1}`);
  };
  const fullRow = (text, style, height) => {
    const r = rows.length;
    rows.push([text, ...Array(cols - 1).fill("")]);
    merge(r, 0, cols - 1);
    rowStyles[r] = style;
    rowHeights[r] = Math.max(height, wrappedLines(text, totalWidth) * 20 + 8);
    return r;
  };
  const segRow = (segments, height = 24) => {
    const r = rows.length;
    const row = Array(cols).fill("");
    for (const [c1, c2, text, style] of segments) {
      row[c1] = text;
      merge(r, c1, c2);
      for (let c = c1; c <= c2; c++) cellStyles[r + "," + c] = style;
    }
    rows.push(row);
    rowHeights[r] = height;
    return r;
  };
  const darkLabel = { bold: true, size: 12, color: "FFFFFF", fill: SHEET_BLUE, align: "center", valign: "center", border: true, wrap: false };
  const blueData = { bold: true, size: 13, color: "1F4E79", border: true, valign: "center", wrap: true };
  const headerValue = { ...blueData, align: "center" };
  const legHeader = (fields) => {
    segRow(fields.filter((_, i) => i % 2 === 0).map((label, pair) => [...headerSpans[pair], label, darkLabel]), 26);
    const values = fields.filter((_, i) => i % 2 === 1);
    const lines = Math.max(...values.map((v, pair) => {
      const [c1, c2] = headerSpans[pair];
      return wrappedLines(v, widths.slice(c1, c2 + 1).reduce((a, b) => a + b, 0));
    }));
    segRow(values.map((value, pair) => [
      ...headerSpans[pair],
      value,
      pair === 5 && value ? { bold: true, size: 16, color: "C00000", fill: SHEET_YELLOW, border: true, valign: "center", align: "center", wrap: false } : headerValue
    ]), Math.max(32, lines * 20 + 10));
  };
  fullRow(
    `\u3010${tour.title}\u3011\u914D\u8ECA\u8868`,
    { bold: true, size: 16, color: "FFFFFF", fill: SHEET_BLUE, align: "center", valign: "center", border: true },
    30
  );
  fullRow(`\u8A02\u8ECA\u4EBA\uFF1A${tour.pickup_contact_name || ""}\u3000\u806F\u7D61\u96FB\u8A71\uFF1A${tour.pickup_contact_phone || ""}`, { ...blueData, size: 13 }, 26);
  legHeader(headerLegs[0]);
  legHeader(headerLegs[1]);
  segRow(
    [[0, 11, `\u6240\u9700\u8ECA\u7A2E\uFF1A${tour.pickup_vehicle_type || ""}`, blueData]],
    Math.max(24, wrappedLines(`\u6240\u9700\u8ECA\u7A2E\uFF1A${tour.pickup_vehicle_type || ""}`, totalWidth) * 20 + 8)
  );
  segRow(
    [[0, 11, `\u806F\u7D61\u4EBA\uFF1A${tour.pickup_contact_name || ""}\u3000${tour.pickup_contact_phone || ""}`, blueData]],
    Math.max(24, wrappedLines(`\u806F\u7D61\u4EBA\uFF1A${tour.pickup_contact_name || ""}\u3000${tour.pickup_contact_phone || ""}`, totalWidth) * 20 + 8)
  );
  const headRow = rows.length;
  rows.push(["\u63A5\u9001\u9806\u5E8F", "\u63A5\u9001\u6642\u9593", "\u4E58\u5BA2\u59D3\u540D", "", "", "", "\u4EBA\u6578", "\u63A5\u8F09\u5730\u9EDE", "", "", "\u806F\u7D61\u96FB\u8A71", "\u8ECA\u6B21"]);
  merge(headRow, 2, 5);
  merge(headRow, 7, 9);
  rowStyles[headRow] = {
    bold: true,
    size: 12,
    color: "FFFFFF",
    fill: SHEET_BLUE,
    align: "center",
    valign: "center",
    wrap: true,
    border: true
  };
  rowHeights[headRow] = 26;
  const byVehicle = new Map(vehicles.map((v) => [v.id, []]));
  for (const e of entries)
    if (pickupEntryCategory(e) === "assigned" && byVehicle.has(e.vehicle_id))
      byVehicle.get(e.vehicle_id).push(e);
  const sortedVehicles = [...vehicles].sort(compareVehicles);
  const seq = pickupSequences(entries, leg);
  const guestStyle = { bold: true, size: 11, color: "1F4E79", border: true, valign: "center", wrap: true };
  let guestRowIdx = 0;
  const vehicleInfoLines = [];
  const vehicleGroups = /* @__PURE__ */ new Map();
  for (const v of sortedVehicles) {
    const key = normalizedVehicleNo(v.vehicle_no);
    if (!vehicleGroups.has(key)) vehicleGroups.set(key, { vehicle_no: v.vehicle_no, vehicles: [], guests: [] });
    const g = vehicleGroups.get(key);
    g.vehicles.push(v);
    g.guests.push(...byVehicle.get(v.id) || []);
    const peopleCount = (byVehicle.get(v.id) || []).reduce((a, e) => a + (e.pickup_people ?? e.people ?? 0), 0);
    vehicleInfoLines.push(`\u8ECA\u8F1B\u8CC7\u8A0A\uFF1A${v.vehicle_no}${v.vehicle_type ? `\u3000\u8ECA\u578B\uFF1A${v.vehicle_type}` : ""}\u3000\u8ECA\u724C\uFF1A${v.plate}\u3000\u53F8\u6A5F\uFF1A${v.driver_name}\u3000\u53F8\u6A5F\u96FB\u8A71\uFF1A${v.driver_phone}` + (v.seats ? `\u3000\u5EA7\u4F4D ${v.seats} \u5EA7\uFF0F\u5DF2\u6392 ${peopleCount} \u4EBA` : `\u3000\u5DF2\u6392 ${peopleCount} \u4EBA`));
  }
  let groups = 0;
  for (const group of vehicleGroups.values()) {
    const v = { vehicle_no: group.vehicle_no };
    const guests = [...group.guests].sort(pickupGuestSort(leg));
    if (!guests.length) continue;
    if (groups) {
      for (let i = 0; i < 2; i++) {
        const r = rows.length;
        rows.push(Array(cols).fill(""));
        rowHeights[r] = 8;
      }
    }
    groups++;
    const startRow = rows.length;
    for (const e of guests) {
      const r = rows.length;
      const name = regTravelerNames(e).join("\u3001");
      const people = e.pickup_people ?? e.people ?? 1;
      rows.push([
        seq.get(e) || "",
        e.pickup_time || "",
        name,
        "",
        "",
        "",
        people,
        e.address || "",
        "",
        "",
        String(e.phone || ""),
        v.vehicle_no
      ]);
      merge(r, 2, 5);
      merge(r, 7, 9);
      rowHeights[r] = guestRowHeight(e);
      const altFill = guestRowIdx++ % 2 ? SHEET_BLUE_LIGHT : void 0;
      for (let c = 0; c < cols; c++) cellStyles[r + "," + c] = { ...guestStyle, ...altFill ? { fill: altFill } : {} };
      cellStyles[r + ",0"] = { ...guestStyle, size: 14, color: "C00000", align: "center", ...altFill ? { fill: altFill } : {} };
      cellStyles[r + ",1"] = { ...guestStyle, size: 14, color: "C00000", align: "center", ...altFill ? { fill: altFill } : {} };
      cellStyles[r + ",2"] = { ...guestStyle, bold: true };
      cellStyles[r + ",6"] = { ...guestStyle, align: "center" };
      cellStyles[r + ",10"] = { ...guestStyle, align: "center", text: true };
      cellStyles[r + "," + (cols - 1)] = { bold: true, size: 18, color: "000000", border: true, valign: "center", align: "center" };
    }
    const endRow = rows.length - 1;
    if (endRow > startRow) merges.push(`${colLetter(cols - 1)}${startRow + 1}:${colLetter(cols - 1)}${endRow + 1}`);
  }
  if (!groups)
    fullRow("\u5C1A\u7121\u5DF2\u6392\u8ECA\u5BA2\u4EBA", { size: 12, align: "center", valign: "center", border: true }, 28);
  if (vehicleInfoLines.length) {
    for (let i = 0; i < 5; i++) {
      const r = rows.length;
      rows.push(Array(cols).fill(""));
      rowHeights[r] = 10;
    }
    for (const line of vehicleInfoLines)
      fullRow(line, { bold: true, size: 11, fill: SHEET_BLUE_LIGHT, border: true, valign: "center", wrap: true }, 24);
  }
  for (const footer of [selfArriveLine(tour), backMeetLine(tour)])
    if (footer) fullRow(
      footer,
      { bold: true, size: 15, color: "C00000", fill: SHEET_YELLOW, align: "center", valign: "center", wrap: true, border: true },
      38
    );
  return {
    name: "\u914D\u8ECA\u8868",
    rows,
    widths,
    merges,
    cellStyles,
    rowStyles,
    rowHeights,
    autoFilter: false,
    freeze: false,
    textColumns: [10],
    print: {
      orientation: "landscape",
      paperSize: 9,
      fitToPage: true,
      fitToWidth: 1,
      fitToHeight: 0,
      margins: { left: 0.25, right: 0.25, top: 0.4, bottom: 0.4, header: 0.2, footer: 0.2 }
    }
  };
}
function buildUnassignedSheet(entriesByLeg, tour = {}) {
  const categoryZh = {
    pending: "\u5C1A\u672A\u6392\u8ECA",
    address_missing: "\u5730\u5740\u5F85\u88DC",
    unfilled: "\u672A\u586B\u63A5\u9001\u9700\u6C42",
    not_needed: "\u81EA\u884C\u524D\u5F80"
  };
  const rows = [["\u6BB5\u5225", "\u72C0\u614B", "\u5BA2\u4EBA\u59D3\u540D", "\u624B\u6A5F", "\u642D\u8ECA\u4EBA\u6578", "\u884C\u674E\u4EF6\u6578", "\u63A5\u9001\u5730\u5740", "\u7279\u6B8A\u9700\u6C42\uFF0F\u5099\u8A3B", "\u901A\u77E5\u72C0\u614B", "\u78BA\u8A8D\u72C0\u614B"]];
  const rowHeights = {};
  for (const leg of ["out", "back"]) {
    const list = entriesByLeg[leg].filter((e) => pickupEntryCategory(e) !== "assigned").sort((a, b) => pickupEntryCategory(a).localeCompare(pickupEntryCategory(b)) || a.registration_id - b.registration_id);
    for (const e of list) {
      const category = pickupEntryCategory(e);
      const special = [...parseJson(e.special_json, []), e.pickup_note || ""].filter(Boolean).join("\uFF1B");
      const notify = category === "not_needed" ? leg === "out" ? selfArriveLine(tour) || "\u81EA\u884C\u524D\u5F80\u6A5F\u5834\u96C6\u5408\u5831\u5230" : "\u56DE\u7A0B\u81EA\u884C\u524D\u5F80\uFF08\u81EA\u884C\u8FD4\u5BB6\uFF09" : category === "address_missing" ? "\u9700\u8981\u63A5\u9001\u30FB\u5730\u5740\u5F85\u88DC" : category === "unfilled" ? "\u672A\u586B\u63A5\u9001\u9700\u6C42" : "\u5C1A\u672A\u6392\u8ECA";
      rows.push([
        leg === "out" ? "\u9001\u6A5F" : "\u63A5\u6A5F",
        categoryZh[category],
        regTravelerNames(e).join("\u3001"),
        String(e.phone || ""),
        e.pickup_people ?? e.people ?? 1,
        e.luggage ?? 0,
        e.address || "",
        special,
        notify,
        e.acknowledged_at ? "\u5DF2\u78BA\u8A8D " + taipeiDateTime(e.acknowledged_at) : ""
      ]);
      rowHeights[rows.length - 1] = 30;
    }
  }
  if (rows.length === 1) rows.push(["", "", "\uFF08\u7121\u672A\u6392\u8ECA\u5BA2\u4EBA\uFF09", "", "", "", "", "", "", ""]);
  return {
    name: "\u672A\u6392\u8ECA\u6E05\u55AE",
    rows,
    widths: [8, 16, 26, 16, 10, 10, 38, 26, 20, 20],
    textColumns: [3],
    wrapColumns: [6, 7],
    rowHeights,
    print: { orientation: "landscape", paperSize: 9, fitToPage: true, fitToWidth: 1, fitToHeight: 0 }
  };
}
function telUri(v) {
  let raw = String(v ?? "").trim().replace(/[\s\-().]/g, "");
  if (raw.startsWith("00886")) raw = "+886" + raw.slice(5);
  else if (raw.startsWith("886") && raw.length >= 11) raw = "+" + raw;
  else if (!raw.startsWith("+")) raw = raw.replace(/\D/g, "");
  else raw = "+" + raw.slice(1).replace(/\D/g, "");
  return raw.replace(/\D/g, "").length >= 7 ? "tel:" + raw : "";
}
function pickupNoticeText(tour, leg, e, seq) {
  if (pickupEntryCategory(e) === "not_needed") {
    const names2 = regTravelerNames(e).join("\u3001");
    if (leg === "out") {
      const legDate3 = tour.departure_date;
      return [
        `\u3010${tour.title}\u3011\u81EA\u884C\u524D\u5F80\u96C6\u5408\u5831\u5230${legDate3 ? "\uFF08" + legDate3 + "\uFF09" : ""}`,
        `\u5BA2\u4EBA\uFF1A${names2}`,
        selfArriveLine(tour) || "\u81EA\u884C\u524D\u5F80\u6A5F\u5834\u96C6\u5408\u5831\u5230",
        "\u6709\u554F\u984C\u8ACB\u76F4\u63A5\u56DE\u8986\u9818\u968A\u3002"
      ].join("\n");
    }
    const legDate2 = tour.return_date;
    return [
      `\u3010${tour.title}\u3011\u56DE\u7A0B\u81EA\u884C\u524D\u5F80${legDate2 ? "\uFF08" + legDate2 + "\uFF09" : ""}`,
      `\u5BA2\u4EBA\uFF1A${names2}`,
      "\u822A\u73ED\u62B5\u9054\u5F8C\u81EA\u884C\u8FD4\u5BB6\uFF0C\u4E0D\u7528\u96C6\u5408\u4E0A\u8ECA\u3002\u6709\u554F\u984C\u8ACB\u76F4\u63A5\u56DE\u8986\u9818\u968A\u3002"
    ].join("\n");
  }
  if (pickupEntryCategory(e) !== "assigned") return "";
  const legDate = leg === "out" ? tour.departure_date : tour.return_date;
  const names = regTravelerNames(e).join("\u3001");
  if (leg === "out") {
    return [
      `\u3010${tour.title}\u3011\u9001\u6A5F\u5DF2\u6392\u597D${legDate ? "\uFF08" + legDate + "\uFF09" : ""}`,
      `\u5BA2\u4EBA\uFF1A${names}`,
      `${e.vehicle_no}\uFF0C\u63A5\u9001\u9806\u5E8F\u7B2C ${seq || "-"} \u4F4D\uFF0C${e.pickup_time || ""} \u63A5\u9001\uFF0824\u5C0F\u6642\u5236\uFF09`,
      ...e.vehicle_type ? [`\u8ECA\u578B\uFF1A${e.vehicle_type}`] : [],
      `\u8ECA\u724C\uFF1A${e.plate}`,
      `\u53F8\u6A5F\uFF1A${e.driver_name}\uFF08${e.driver_phone}\uFF09`,
      `\u63A5\u9001\u5730\u5740\uFF1A${e.address}`,
      "\u8ACB\u63D0\u524D 10 \u5206\u9418\u5728\u63A5\u9001\u5730\u5740\u7B49\u5019\u3002\u6709\u554F\u984C\u8ACB\u76F4\u63A5\u56DE\u8986\u9818\u968A\u3002"
    ].join("\n");
  }
  const flight = flightLabel(tour.back_airline, tour.back_flight_no);
  return [
    `\u3010${tour.title}\u3011\u63A5\u6A5F\u5DF2\u6392\u597D${legDate ? "\uFF08" + legDate + "\uFF09" : ""}`,
    `\u5BA2\u4EBA\uFF1A${names}`,
    ...flight || flightTimeRange(tour.back_flight_time, tour.back_flight_arrive_time) ? [`\u56DE\u7A0B\u822A\u73ED\uFF1A${flight}${flightTimeRange(tour.back_flight_time, tour.back_flight_arrive_time) ? "\uFF08" + flightTimeRange(tour.back_flight_time, tour.back_flight_arrive_time) + "\uFF09" : ""}`] : [],
    `\u822A\u73ED\u62B5\u9054\u5F8C\u8ACB\u5728\u6A5F\u5834\u96C6\u5408\u4E0A\u8ECA\uFF1A${e.vehicle_no}`,
    ...e.vehicle_type ? [`\u8ECA\u578B\uFF1A${e.vehicle_type}`] : [],
    `\u8ECA\u724C\uFF1A${e.plate}`,
    `\u53F8\u6A5F\uFF1A${e.driver_name}\uFF08${e.driver_phone}\uFF09`,
    `\u9001\u9054\u5730\u5740\uFF1A${e.address}`,
    "\u8ACB\u4FDD\u6301\u624B\u6A5F\u66A2\u901A\uFF0C\u4F9D\u9818\u968A\uFF0F\u53F8\u6A5F\u5F15\u5C0E\u5728\u6A5F\u5834\u96C6\u5408\u3002\u6709\u554F\u984C\u8ACB\u76F4\u63A5\u56DE\u8986\u9818\u968A\u3002"
  ].join("\n");
}
function pickupFlexMessage(tour, leg, p) {
  const legLabel = leg === "out" ? "\u51FA\u767C" : "\u56DE\u7A0B";
  const text = pickupNoticeText(tour, leg, p, p.sequence) + "\n\u8ACB\u76F4\u63A5\u9EDE\u4E0B\u65B9\u300C\u6211\u5DF2\u6536\u5230\uFF0C\u78BA\u8A8D\u63A5\u9001\u300D\uFF0C\u4E0D\u7528\u8DF3\u7DB2\u9801\uFF0C\u8B93\u9818\u968A\u77E5\u9053\u4F60\u6709\u770B\u5230\u3002";
  const line = (t, opts = {}) => ({ type: "text", text: String(t), wrap: true, ...opts });
  const flight = flightLabel(tour.back_airline, tour.back_flight_no);
  const driverTel = telUri(p.driver_phone);
  const driverLine = line(`\u53F8\u6A5F\uFF1A${p.driver_name} ${p.driver_phone}`);
  const detailLines = leg === "out" ? [
    line(`${p.vehicle_no}\uFF0C\u63A5\u9001\u9806\u5E8F\u7B2C ${p.sequence || "-"} \u4F4D\uFF0C${p.pickup_time || ""} \u63A5\u9001\uFF0824\u5C0F\u6642\u5236\uFF09`, { weight: "bold", size: "xl" }),
    ...p.vehicle_type ? [line(`\u8ECA\u578B\uFF1A${p.vehicle_type}`)] : [],
    line(`\u8ECA\u724C\uFF1A${p.plate}`),
    driverLine,
    line(`\u8ACB\u63D0\u524D 10 \u5206\u9418\u5728\u63A5\u9001\u5730\u5740\u7B49\u5019\uFF1A${p.address}`)
  ] : [
    line(`\u822A\u73ED\u62B5\u9054\u5F8C\u6A5F\u5834\u96C6\u5408\u4E0A\u8ECA\uFF1A${p.vehicle_no}`, { weight: "bold", size: "xl" }),
    ...flight || flightTimeRange(tour.back_flight_time, tour.back_flight_arrive_time) ? [line(`\u56DE\u7A0B\u822A\u73ED\uFF1A${flight}${flightTimeRange(tour.back_flight_time, tour.back_flight_arrive_time) ? "\uFF08" + flightTimeRange(tour.back_flight_time, tour.back_flight_arrive_time) + "\uFF09" : ""}`)] : [],
    ...p.vehicle_type ? [line(`\u8ECA\u578B\uFF1A${p.vehicle_type}`)] : [],
    line(`\u8ECA\u724C\uFF1A${p.plate}`),
    driverLine,
    line(`\u9001\u9054\u5730\u5740\uFF1A${p.address}`),
    line("\u8ACB\u4FDD\u6301\u624B\u6A5F\u66A2\u901A\uFF0C\u4F9D\u9818\u968A\uFF0F\u53F8\u6A5F\u5F15\u5C0E\u96C6\u5408\u3002")
  ];
  return [{ type: "flex", altText: text.slice(0, 400), contents: {
    type: "bubble",
    body: { type: "box", layout: "vertical", spacing: "sm", contents: [
      line(`${p.tour_title}\u30FB${legLabel}${leg === "out" ? "\u63A5\u9001" : "\u63A5\u6A5F"}\u5DF2\u6392\u597D`, { weight: "bold", size: "lg" }),
      ...detailLines,
      line("\u8ACB\u76F4\u63A5\u9EDE\u4E0B\u65B9\u300C\u6211\u5DF2\u6536\u5230\uFF0C\u78BA\u8A8D\u63A5\u9001\u300D\uFF0C\u4E0D\u7528\u8DF3\u7DB2\u9801\u3002", { weight: "bold", color: "#8f1d22" })
    ] },
    footer: { type: "box", layout: "vertical", spacing: "sm", contents: [
      {
        type: "button",
        style: "primary",
        color: "#8f1d22",
        height: "md",
        action: {
          type: "postback",
          label: "\u6211\u5DF2\u6536\u5230\uFF0C\u78BA\u8A8D\u63A5\u9001",
          data: `action=pickup_ack&registration_id=${p.registration_id}&tour_id=${p.tour_id}&leg=${leg}`,
          displayText: `\u6211\u5DF2\u6536\u5230\uFF0C\u78BA\u8A8D\u63A5\u9001\uFF08${String(p.tour_title || tour.title).slice(0, 80)}\u30FB${leg === "out" ? "\u9001\u6A5F" : "\u63A5\u6A5F"}\uFF09`
        }
      },
      ...driverTel ? [{
        type: "button",
        style: "primary",
        color: "#17663a",
        height: "md",
        action: { type: "uri", label: "\u260E \u64A5\u6253\u53F8\u6A5F\u96FB\u8A71", uri: driverTel }
      }] : []
    ] }
  } }];
}
function cleanItineraryUrl(value) {
  const url = cleanText(value, 2e3);
  if (!url) return "";
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw bad("\u884C\u7A0B\u4ECB\u7D39\u9023\u7D50\u683C\u5F0F\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u8CBC\u5B8C\u6574\u7684 https:// \u9023\u7D50");
  }
  if (parsed.protocol !== "https:") throw bad("\u884C\u7A0B\u4ECB\u7D39\u9023\u7D50\u9700\u4F7F\u7528 https:// \u958B\u982D");
  return parsed.toString();
}
var ITINERARY_PDF_MAX = 15 * 1024 * 1024;
var ITINERARY_PDF_CHUNK = 900 * 1024;
function cleanPdfFilename(name) {
  let base = String(name || "").split(/[\\/]/).pop().replace(/[\u0000-\u001f"<>]/g, "").trim().slice(0, 120);
  if (!/\.pdf$/i.test(base)) throw bad("\u53EA\u80FD\u4E0A\u50B3 PDF \u6A94\uFF08\u526F\u6A94\u540D\u9700\u70BA .pdf\uFF09");
  if (base.length <= 4) base = "\u884C\u7A0B\u4ECB\u7D39.pdf";
  return base;
}
async function sha256BytesHex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function itineraryPdfMeta(row) {
  if (!row || !row.itinerary_pdf_filename) return null;
  return {
    filename: row.itinerary_pdf_filename,
    size: row.itinerary_pdf_size,
    sha256: row.itinerary_pdf_sha256,
    uploaded_at: row.itinerary_pdf_uploaded_at
  };
}
async function itineraryTourVisible(db, req, cookies, id) {
  const tour = await db.one(`SELECT t.*,f.filename AS itinerary_pdf_filename,f.size AS itinerary_pdf_size,
    f.sha256 AS itinerary_pdf_sha256,f.uploaded_at AS itinerary_pdf_uploaded_at
    FROM tours t LEFT JOIN tour_itinerary_files f ON f.tour_id=t.id WHERE t.id=?`, id).catch(async () => await db.one("SELECT * FROM tours WHERE id=?", id));
  if (!tour || !tour.itinerary_pdf_filename) return null;
  if (tour.status === "published") return tour;
  const admin = await getAdminSession(db, cookies[ADMIN_COOKIE]);
  return admin ? tour : null;
}
async function handleRequest(req, env = {}) {
  const db = env.DB_ADAPTER || d1Adapter(env.DB);
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;
  const cookies = parseCookies(req);
  try {
    if (method === "GET" && path === "/manifest.webmanifest") {
      return securityHeaders(new Response(JSON.stringify({
        name: "\u65FA\u65C5\u904A\u5F8C\u53F0",
        short_name: "\u65FA\u65C5\u904A\u5F8C\u53F0",
        lang: "zh-Hant",
        start_url: "/admin",
        scope: "/",
        display: "standalone",
        background_color: "#fff8ec",
        theme_color: "#8f1d22",
        icons: [
          { src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any maskable" },
          { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any maskable" }
        ]
      }), { headers: { "content-type": "application/manifest+json; charset=utf-8", "cache-control": "public, max-age=86400" } }));
    }
    if (method === "GET" && (path === "/icon-192.png" || path === "/icon-512.png")) {
      const bytes = b64urlToBytes((path === "/icon-192.png" ? ICON_192_B64 : ICON_512_B64).replace(/\+/g, "-").replace(/\//g, "_"));
      return securityHeaders(new Response(bytes, { headers: { "content-type": "image/png", "cache-control": "public, max-age=604800" } }));
    }
    if (method === "GET" && path === "/sw.js") {
      const sw = `self.addEventListener('install',e=>{self.skipWaiting();});
self.addEventListener('activate',e=>{e.waitUntil(self.clients.claim());});
self.addEventListener('push',e=>{
  let data={title:'\u65FA\u65C5\u904A\u5F8C\u53F0',body:'\u6709\u65B0\u7684\u5F85\u8655\u7406\u4E8B\u9805',url:'/admin',tag:'wang-travel'};
  try{data={...data,...e.data.json()};}catch(_){}
  e.waitUntil(self.registration.showNotification(data.title,{
    body:data.body,icon:'/icon-192.png',badge:'/icon-192.png',tag:data.tag,
    renotify:true,data:{url:data.url||'/admin'}
  }));
});
self.addEventListener('notificationclick',e=>{
  e.notification.close();
  const target=new URL(e.notification.data?.url||'/admin',self.location.origin).href;
  e.waitUntil((async()=>{
    const wins=await self.clients.matchAll({type:'window',includeUncontrolled:true});
    for(const w of wins){if(w.url.startsWith(self.location.origin)){await w.focus();if('navigate' in w)await w.navigate(target);return;}}
    await self.clients.openWindow(target);
  })());
});`;
      return securityHeaders(new Response(sw, { headers: { "content-type": "application/javascript; charset=utf-8", "cache-control": "no-cache", "service-worker-allowed": "/" } }));
    }
    let page = url.searchParams.get("page") || "";
    const liffState = url.searchParams.get("liff.state") || "";
    const stateParams = new URLSearchParams(
      liffState.includes("?") ? liffState.slice(liffState.indexOf("?") + 1) : ""
    );
    if (!page && liffState) {
      const statePage = stateParams.get("page") || "";
      const statePath = liffState.split("?")[0].replace(/^\//, "");
      const candidate = statePage || statePath;
      if (["tours", "register", "pickup", "contact", "privacy", "terms", "itinerary"].includes(candidate)) page = candidate;
    }
    const routeParam = (name) => url.searchParams.get(name) || stateParams.get(name) || "";
    if (method === "GET" && (path === "/tours" || path === "/" && (!page || page === "tours"))) {
      const tours = await db.all(`SELECT t.*,(f.tour_id IS NOT NULL) AS has_itinerary_pdf FROM tours t
        LEFT JOIN tour_itinerary_files f ON f.tour_id=t.id
        WHERE t.status='published' AND t.departure_date IS NOT NULL AND t.return_date IS NOT NULL AND t.departure_date>=?
        ORDER BY t.departure_date,t.id DESC`, taipeiToday()).catch(async () => await db.all("SELECT * FROM tours WHERE status='published' AND departure_date IS NOT NULL AND return_date IS NOT NULL AND departure_date>=? ORDER BY departure_date,id DESC", taipeiToday()));
      return securityHeaders(html(toursPage(tours)));
    }
    if (method === "GET" && (path === "/contact" || path === "/" && page === "contact")) return securityHeaders(html(contactPage()));
    if (method === "GET" && (path === "/privacy" || path === "/" && page === "privacy")) return securityHeaders(html(privacyPage()));
    if (method === "GET" && (path === "/terms" || path === "/" && page === "terms")) return securityHeaders(html(termsPage()));
    if (method === "GET" && (path === "/register" || path === "/" && page === "register")) {
      const tours = await db.all("SELECT * FROM tours WHERE status='published' AND registration_open=1 AND departure_date IS NOT NULL AND return_date IS NOT NULL AND departure_date>=? ORDER BY departure_date,id DESC", taipeiToday());
      const fields = (await db.all("SELECT * FROM form_fields ORDER BY sort_order,id")).map(displayFormField);
      return securityHeaders(html(registerPage(env, tours, fields, routeParam("tour"))));
    }
    if (method === "GET" && (path === "/pickup" || path === "/" && page === "pickup"))
      return securityHeaders(html(pickupPage(env, {
        registrationId: toInt(routeParam("registration")),
        tourId: toInt(routeParam("tour")),
        leg: ["out", "back"].includes(routeParam("leg")) ? routeParam("leg") : null
      })));
    const itineraryViewerMatch = path.match(/^\/tours\/(\d+)\/itinerary$/);
    if (method === "GET" && (path === "/" && page === "itinerary" || itineraryViewerMatch)) {
      const id = Number(itineraryViewerMatch ? itineraryViewerMatch[1] : routeParam("tour"));
      const tour = id ? await itineraryTourVisible(db, req, cookies, id) : null;
      if (!tour) throw notFound("\u627E\u4E0D\u5230\u884C\u7A0B\u4ECB\u7D39");
      return securityHeaders(html(itineraryViewerPage(tour)));
    }
    const itineraryPdfMatch = path.match(/^\/api\/tours\/(\d+)\/itinerary\.pdf$/);
    if (method === "GET" && itineraryPdfMatch) {
      const id = Number(itineraryPdfMatch[1]);
      const tour = await itineraryTourVisible(db, req, cookies, id);
      if (!tour) throw notFound("\u627E\u4E0D\u5230\u884C\u7A0B\u4ECB\u7D39");
      const etag = '"' + tour.itinerary_pdf_sha256 + '"';
      const headers = {
        "content-type": "application/pdf",
        "etag": etag,
        "cache-control": "private, max-age=300, must-revalidate",
        "content-disposition": `inline; filename="itinerary-${id}.pdf"; filename*=UTF-8''${encodeURIComponent(tour.itinerary_pdf_filename)}`
      };
      if (req.headers.get("if-none-match") === etag)
        return securityHeaders(new Response(null, { status: 304, headers }));
      const chunks = await db.all("SELECT data FROM tour_itinerary_chunks WHERE tour_id=? ORDER BY idx", id);
      const total = chunks.reduce((n, c) => n + (c.data?.byteLength ?? c.data?.length ?? 0), 0);
      const bytes = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        const part = c.data instanceof Uint8Array ? c.data : new Uint8Array(c.data);
        bytes.set(part, offset);
        offset += part.byteLength;
      }
      headers["content-length"] = String(bytes.byteLength);
      return securityHeaders(new Response(bytes, { headers }));
    }
    if (method === "GET" && path === "/health") return securityHeaders(json({ ok: true, service: "wang-travel", version: APP_VERSION, time: nowIso() }));
    if (method === "POST" && path === "/api/customer/session") {
      rateLimit(`customer-session:${clientIp(req)}`, 30);
      const body = await readBody(req);
      let identity;
      if (body.idToken) {
        identity = await verifyLineIdToken(body.idToken, env);
      } else if (body.devUserId) {
        if (!(env.ALLOW_DEV_AUTH === "1" && env.ENVIRONMENT !== "production")) throw forbidden("\u958B\u767C mock \u767B\u5165\u672A\u555F\u7528");
        identity = { lineUserId: `dev:${cleanText(body.devUserId, 80)}`, displayName: cleanText(body.displayName, 80) || "\u6E2C\u8A66\u5BA2\u4EBA", pictureUrl: null };
      } else throw bad("\u7F3A\u5C11 LINE ID token");
      let pictureUrl = null;
      if (identity.pictureUrl) {
        try {
          const u = new URL(identity.pictureUrl);
          if (u.protocol === "https:" && u.hostname === "profile.line-scdn.net") pictureUrl = identity.pictureUrl;
        } catch {
        }
      }
      const customer = await upsertCustomer(
        db,
        identity.lineUserId,
        cleanText(identity.displayName, 80) || null,
        pictureUrl,
        null
      );
      const session = await createCustomerSession(db, customer.id);
      return securityHeaders(json(
        { id: customer.id, displayName: customer.display_name, csrfToken: session.csrf },
        200,
        { "set-cookie": cookie(CUSTOMER_COOKIE, session.token, 30 * 86400) }
      ));
    }
    const customerSession = await getCustomerSession(db, cookies[CUSTOMER_COOKIE]);
    if (method === "GET" && path === "/api/customer/me") {
      requireCustomer(customerSession);
      return securityHeaders(json({ id: customerSession.id, displayName: customerSession.display_name, csrfToken: customerSession.csrf_token }));
    }
    if (method === "GET" && path === "/api/tours") {
      const tours = await db.all(`SELECT t.id,t.title,t.destination,t.departure_date,t.return_date,t.summary,t.itinerary,t.itinerary_url,t.notes,t.registration_open,
        (f.tour_id IS NOT NULL) AS has_itinerary_pdf FROM tours t LEFT JOIN tour_itinerary_files f ON f.tour_id=t.id
        WHERE t.status='published' AND t.departure_date IS NOT NULL AND t.return_date IS NOT NULL AND t.departure_date>=? ORDER BY t.departure_date`, taipeiToday()).catch(async () => await db.all("SELECT id,title,destination,departure_date,return_date,summary,itinerary,itinerary_url,notes,registration_open FROM tours WHERE status='published' AND departure_date IS NOT NULL AND return_date IS NOT NULL AND departure_date>=? ORDER BY departure_date", taipeiToday()));
      return securityHeaders(json({ tours: tours.map((t) => ({
        ...t,
        has_itinerary_pdf: !!t.has_itinerary_pdf,
        itinerary_viewer_url: t.has_itinerary_pdf ? `/?page=itinerary&tour=${t.id}` : null
      })) }));
    }
    if (method === "POST" && path === "/api/registrations") {
      requireCustomer(customerSession);
      rateLimit(`register:${customerSession.line_user_id}`, 20);
      const body = await readBody(req);
      checkCsrf(req, customerSession, body);
      const tourIds = [...new Set((Array.isArray(body.tour_ids) ? body.tour_ids : [body.tour_ids]).map(Number).filter(Boolean))];
      if (!tourIds.length) throw bad("\u8ACB\u81F3\u5C11\u9078\u64C7\u4E00\u500B\u65C5\u904A\u5718");
      const realName = cleanText(body.real_name, 80);
      const phone = normalizePhone(body.phone);
      if (!realName) throw bad("\u8ACB\u586B\u5831\u540D\u59D3\u540D\uFF08\u672C\u540D\uFF09");
      if (!validTaiwanMobile(phone)) throw bad("\u624B\u6A5F\u865F\u78BC\u683C\u5F0F\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u586B 09 \u958B\u982D 10 \u78BC");
      const people = toInt(body.people, 1);
      if (people < 1 || people > 20) throw bad("\u53C3\u52A0\u4EBA\u6578\u9700\u4ECB\u65BC 1 \u5230 20");
      const fields = await db.all("SELECT * FROM form_fields WHERE visible=1 ORDER BY sort_order");
      const known = /* @__PURE__ */ new Set(["tour_ids", "real_name", "phone", "people", "companions", "companions_detail", "passport_status", "passport_expiry", "taiwan_permit_status", "taiwan_permit_expiry", "dietary", "note", "room_type", "roommate_name", "pickup_needed", "pickup_need_type", "pickup_address"]);
      const custom = {};
      for (const f of fields) {
        const v = body[f.field_key];
        const empty = v === void 0 || v === "" || Array.isArray(v) && !v.length;
        if (f.required && empty && f.field_key !== "companions" && !OPTIONAL_DOC_FIELD_KEYS.has(f.field_key)) throw bad(`\u8ACB\u586B\u5BEB\u300C${f.label}\u300D`);
        if (empty) continue;
        const options = parseJson(f.options_json, []);
        if ((f.type === "select" || f.type === "multiselect") && Array.isArray(options) && options.length) {
          const vals = (Array.isArray(v) ? v : [v]).map(String);
          if (vals.some((x) => !options.map(String).includes(x))) throw bad(`\u300C${f.label}\u300D\u9078\u9805\u4E0D\u6B63\u78BA`);
        }
        if (f.type === "date" && !parseDateOnly(v)) throw bad(`\u300C${f.label}\u300D\u65E5\u671F\u683C\u5F0F\u4E0D\u6B63\u78BA`);
        if (f.type === "number" && !Number.isFinite(Number(v))) throw bad(`\u300C${f.label}\u300D\u9700\u586B\u6578\u5B57`);
        if (!known.has(f.field_key)) custom[f.field_key] = Array.isArray(v) ? v.map((x) => cleanText(x, 500)) : cleanText(v, 2e3);
      }
      const docStatuses = ["", "\u6548\u671F\u6B63\u5E38", "\u6548\u671F\u4E0D\u8DB3 6 \u500B\u6708", "\u5DF2\u904E\u671F", "\u5C1A\u672A\u8FA6\u8B49", "\u4E0D\u78BA\u5B9A"];
      for (const [statusKey, expiryKey, label] of [["passport_status", "passport_expiry", "\u8B77\u7167"], ["taiwan_permit_status", "taiwan_permit_expiry", "\u53F0\u80DE\u8B49"]]) {
        if (!docStatuses.includes(cleanText(body[statusKey], 80))) throw bad(label + "\u72C0\u614B\u4E0D\u6B63\u78BA");
        cleanDateField(body[expiryKey], label + "\u6548\u671F");
      }
      const dietaryField = fields.find((f) => f.field_key === "dietary");
      const dietaryOptions = dietaryField ? parseJson(dietaryField.options_json, []) : [];
      const dietary = (Array.isArray(body.dietary) ? body.dietary : body.dietary ? [body.dietary] : []).map((x) => cleanText(x, 80)).filter(Boolean);
      if (dietaryOptions.length && dietary.some((x) => !dietaryOptions.map(String).includes(x))) throw bad("\u98F2\u98DF\u7981\u5FCC\u9078\u9805\u4E0D\u6B63\u78BA");
      const companionsInput = validateCompanions(body.companions_detail, people);
      const room = validateRoom(body);
      if (room.room_type === "double" && normName(room.roommate_name) === normName(realName)) throw bad("\u540C\u623F\u5BA2\u4EBA\u4E0D\u80FD\u586B\u81EA\u5DF1\uFF0C\u8ACB\u586B\u5C0D\u65B9\u59D3\u540D");
      const pickupNeed = parsePickupNeed(body);
      const selectedTours = [];
      for (const tourId of tourIds) {
        const tour = await db.one("SELECT * FROM tours WHERE id=? AND status='published' AND registration_open=1 AND departure_date IS NOT NULL AND return_date IS NOT NULL AND departure_date>=?", tourId, taipeiToday());
        if (!tour) throw bad("\u6240\u9078\u65C5\u904A\u5718\u76EE\u524D\u672A\u958B\u653E\u767B\u8A18\uFF08\u672A\u8A2D\u5B9A\u65E5\u671F\u6216\u5DF2\u51FA\u767C\u7684\u5718\u4E0D\u80FD\u767B\u8A18\uFF09");
        selectedTours.push(tour);
      }
      const titles = [];
      const passportWarnings = [];
      const newTitles = [];
      const depositReview = [];
      const statements = [];
      for (const tour of selectedTours) {
        const tourId = tour.id;
        titles.push(tour.title);
        const existingReg = await db.one("SELECT id,people,deposit_status,companions,companions_json,pickup_needed FROM registrations WHERE tour_id=? AND customer_id=?", tourId, customerSession.id);
        if (!existingReg) newTitles.push(tour.title);
        if (existingReg && existingReg.deposit_status === "paid" && existingReg.people !== people)
          depositReview.push({ registrationId: existingReg.id, tourId, tourTitle: tour.title, oldPeople: existingReg.people, newPeople: people });
        const passport = assessPassport(body.passport_status, body.passport_expiry, tour.departure_date, "\u8B77\u7167");
        const permit = assessPassport(body.taiwan_permit_status, body.taiwan_permit_expiry, tour.departure_date, "\u53F0\u80DE\u8B49");
        for (const w of [passport.warning, permit.warning]) if (w && !passportWarnings.includes(w)) passportWarnings.push(w);
        const withNumbers = validateCompanions(
          companionsInput,
          people,
          { existing: existingReg ? parseCompanionsJson(existingReg) : [] }
        );
        const compAssessed = assessCompanions(withNumbers, tour.departure_date);
        for (const w of compAssessed.warnings) if (!passportWarnings.includes(w)) passportWarnings.push(w);
        const companionsStored = companionsForStorage(compAssessed.companions);
        statements.push({
          sql: `INSERT INTO registrations(tour_id,customer_id,real_name,phone,people,companions,companions_json,passport_status,passport_expiry,taiwan_permit_status,taiwan_permit_expiry,dietary_json,note,custom_answers_json,room_type,roommate_name,pickup_needed,created_at,updated_at)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(tour_id,customer_id) DO UPDATE SET real_name=excluded.real_name,phone=excluded.phone,people=excluded.people,
          companions=excluded.companions,companions_json=excluded.companions_json,passport_status=excluded.passport_status,passport_expiry=excluded.passport_expiry,
          taiwan_permit_status=excluded.taiwan_permit_status,taiwan_permit_expiry=excluded.taiwan_permit_expiry,
          dietary_json=excluded.dietary_json,note=excluded.note,custom_answers_json=excluded.custom_answers_json,
          room_type=excluded.room_type,roommate_name=excluded.roommate_name,
          pickup_needed=COALESCE(excluded.pickup_needed,registrations.pickup_needed),updated_at=excluded.updated_at`,
          params: [
            tourId,
            customerSession.id,
            realName,
            phone,
            people,
            companionsSummary(companionsStored),
            JSON.stringify(companionsStored),
            passport.status,
            cleanText(body.passport_expiry, 20) || null,
            permit.status,
            cleanText(body.taiwan_permit_expiry, 20) || null,
            JSON.stringify(dietary),
            cleanText(body.note, 1e3),
            JSON.stringify(custom),
            room.room_type,
            room.roommate_name,
            pickupNeed.specified ? pickupNeed.needed : null,
            nowIso(),
            nowIso()
          ]
        });
        if (pickupNeed.specified) {
          const existingPickups = existingReg ? await db.all("SELECT * FROM pickup_requests WHERE registration_id=?", existingReg.id) : [];
          statements.push(...pickupSyncStatements({
            registrationId: existingReg?.id || null,
            tourId,
            customerId: customerSession.id,
            people,
            need: pickupNeed,
            existingRows: existingPickups
          }));
        }
      }
      await db.batch(statements);
      await auditSafe(db, "customer", customerSession.id, "register", "tour", null, { tourIds });
      for (const d of depositReview)
        await auditSafe(
          db,
          "customer",
          customerSession.id,
          "deposit_review_needed",
          "registration",
          d.registrationId,
          { tourId: d.tourId, oldPeople: d.oldPeople, newPeople: d.newPeople }
        );
      if (newTitles.length) await notifyAdmins(db, env, {
        type: "registration",
        title: "\u65FA\u65C5\u904A\u30FB\u65B0\u767B\u8A18",
        body: `${realName} \u767B\u8A18 ${newTitles.join("\u3001")}`,
        url: "/admin#regs",
        tag: "registration"
      });
      else if (depositReview.length) await notifyAdmins(db, env, {
        type: "registration",
        title: "\u65FA\u65C5\u904A\u30FB\u8A02\u91D1\u5F85\u78BA\u8A8D",
        body: `${realName} \u5DF2\u4ED8\u8A02\u91D1\u4F46\u4EBA\u6578\u8B8A\u66F4\uFF08${depositReview.map((d) => d.tourTitle).join("\u3001")}\uFF09\uFF0C\u8ACB\u78BA\u8A8D\u8A02\u91D1\u91D1\u984D`,
        url: "/admin#regs",
        tag: "registration"
      });
      return securityHeaders(json({
        ok: true,
        titles,
        passportWarnings,
        depositNeedsReview: depositReview.length > 0,
        depositReviewTours: depositReview.map((d) => d.tourTitle)
      }));
    }
    if (method === "GET" && path === "/api/my/registration-profile") {
      requireCustomer(customerSession);
      const regs = await db.all("SELECT * FROM registrations WHERE customer_id=? ORDER BY updated_at DESC,id DESC", customerSession.id);
      if (!regs.length) return securityHeaders(json({ profile: null }));
      const r = regs[0];
      const pickupRow = await db.one("SELECT need_type,address FROM pickup_requests WHERE registration_id=? AND leg='out'", r.id);
      return securityHeaders(json({ profile: {
        ...parseJson(r.custom_answers_json, {}),
        tour_ids: regs.map((x) => x.tour_id),
        real_name: r.real_name,
        phone: r.phone,
        people: r.people,
        companions: r.companions,
        // Document numbers are leader-only; never send them to guest pages.
        companions_detail: parseCompanionsJson(r).map(({ passport_number, taiwan_permit_number, ...c }) => c),
        passport_status: r.passport_status,
        passport_expiry: r.passport_expiry || "",
        taiwan_permit_status: r.taiwan_permit_status || "",
        taiwan_permit_expiry: r.taiwan_permit_expiry || "",
        dietary: parseJson(r.dietary_json, []),
        note: r.note,
        room_type: r.room_type || "unspecified",
        roommate_name: r.roommate_name || "",
        pickup_needed: effectivePickupNeeded({ ...r, pickup_need_type: pickupRow?.need_type }) === null ? "" : effectivePickupNeeded({ ...r, pickup_need_type: pickupRow?.need_type }) ? "need" : "none",
        pickup_address: pickupRow?.address || ""
      } }));
    }
    if (method === "GET" && path === "/api/my/pickups") {
      requireCustomer(customerSession);
      const registrations = await db.all(`SELECT r.id,r.tour_id,r.real_name,r.phone,r.people,r.pickup_needed,t.title AS tour_title,
        t.departure_date,t.return_date,t.pickup_airport,t.out_airline,t.out_flight_no,t.out_route,t.out_flight_time,
        t.airport_report_time,t.back_airline,t.back_flight_no,t.back_route,t.back_flight_time,t.back_flight_arrive_time,t.out_flight_arrive_time,t.self_arrive_info
        FROM registrations r JOIN tours t ON t.id=r.tour_id WHERE r.customer_id=? AND t.status!='archived' ORDER BY t.departure_date IS NULL,t.departure_date`, customerSession.id);
      const rows = await db.all(`SELECT p.*,v.vehicle_no,v.vehicle_type,v.plate,v.driver_name,v.driver_phone,v.seats
        FROM pickup_requests p LEFT JOIN vehicles v ON v.id=p.vehicle_id
        JOIN tours t ON t.id=p.tour_id WHERE p.customer_id=? AND t.status!='archived'`, customerSession.id);
      const assignedAll = await db.all(`SELECT p.id,p.registration_id,p.tour_id,p.leg,p.vehicle_id,p.sort_order,p.pickup_time,p.status,
          r.real_name,v.vehicle_no
        FROM pickup_requests p JOIN registrations r ON r.id=p.registration_id
        LEFT JOIN vehicles v ON v.id=p.vehicle_id
        WHERE p.status='assigned' AND p.vehicle_id IS NOT NULL
        AND p.tour_id IN (SELECT tour_id FROM registrations WHERE customer_id=?)`, customerSession.id);
      const seqByPickupId = /* @__PURE__ */ new Map();
      for (const [entry, n] of pickupSequences(assignedAll.filter((x) => x.leg === "out"), "out"))
        seqByPickupId.set(entry.id, n);
      const pickups = rows.map((p) => ({
        ...pickupView(p),
        sequence: seqByPickupId.get(p.id) || null,
        vehicle: p.vehicle_id ? { vehicle_no: p.vehicle_no, vehicle_type: p.vehicle_type, plate: p.plate, driver_name: p.driver_name, driver_phone: p.driver_phone, seats: p.seats } : null
      }));
      return securityHeaders(json({ registrations, pickups }));
    }
    const pickupBoth = path.match(/^\/api\/my\/pickups\/(\d+)\/both$/);
    if (method === "PUT" && pickupBoth) {
      requireCustomer(customerSession);
      rateLimit(`pickup:${customerSession.line_user_id}`, 30);
      const body = await readBody(req);
      checkCsrf(req, customerSession, body);
      const reg = await db.one("SELECT * FROM registrations WHERE id=? AND customer_id=?", Number(pickupBoth[1]), customerSession.id);
      if (!reg) throw notFound("\u5C1A\u672A\u627E\u5230\u4F60\u7684\u767B\u8A18\u8CC7\u6599\uFF0C\u8ACB\u5148\u5B8C\u6210\u610F\u9858\u767B\u8A18\u6216\u806F\u7D61\u9818\u968A");
      assertTourPickupOpen(await db.one("SELECT * FROM tours WHERE id=?", reg.tour_id));
      const existingRows = await db.all("SELECT * FROM pickup_requests WHERE registration_id=?", reg.id);
      const { statements, needType, addressChanged } = pickupBothStatements({ reg, body, existingRows });
      const previousSeq = await pickupSequenceSnapshot(db, reg.tour_id);
      await db.batch(statements);
      await normalizePickupSequences(db, reg.tour_id, previousSeq);
      const saved = (await db.all("SELECT * FROM pickup_requests WHERE registration_id=? ORDER BY leg DESC", reg.id)).map(pickupView);
      await auditSafe(db, "customer", customerSession.id, "pickup_update_both", "registration", reg.id, { tourId: reg.tour_id, needType, addressChanged });
      if (!existingRows.length || addressChanged) {
        const tour = await db.one("SELECT title FROM tours WHERE id=?", reg.tour_id);
        await notifyAdmins(db, env, {
          type: "pickup",
          title: "\u65FA\u65C5\u904A\u30FB\u63A5\u9001\u7570\u52D5",
          body: `${reg.real_name}\u30FB${tour?.title || "\u65C5\u904A\u5718"} ${needType === "none" ? "\u53D6\u6D88\u4F86\u56DE\u63A5\u9001" : existingRows.length ? "\u66F4\u6539\u63A5\u9001\u5730\u5740\uFF0C\u4F86\u56DE\u9700\u91CD\u65B0\u6392\u8ECA" : "\u5DF2\u586B\u4F86\u56DE\u63A5\u9001\u5730\u5740"}`,
          url: "/admin#pickup",
          tag: "pickup"
        });
      }
      return securityHeaders(json({ ok: true, pickups: saved }));
    }
    const pickupAck = path.match(/^\/api\/my\/pickups\/(\d+)\/ack$/);
    if (method === "POST" && pickupAck) {
      requireCustomer(customerSession);
      rateLimit(`pickup-ack:${customerSession.line_user_id}`, 30);
      const body = await readBody(req);
      checkCsrf(req, customerSession, body);
      if (!["out", "back"].includes(body.leg)) throw bad("\u6BB5\u5225\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u9078\u64C7\u51FA\u767C\u6216\u56DE\u7A0B");
      const reg = await db.one("SELECT * FROM registrations WHERE id=? AND customer_id=?", Number(pickupAck[1]), customerSession.id);
      if (!reg) throw notFound("\u5C1A\u672A\u627E\u5230\u4F60\u7684\u767B\u8A18\u8CC7\u6599\uFF0C\u8ACB\u5148\u5B8C\u6210\u610F\u9858\u767B\u8A18\u6216\u806F\u7D61\u9818\u968A");
      const tour = await db.one("SELECT * FROM tours WHERE id=?", reg.tour_id);
      if (!tour) throw notFound("\u627E\u4E0D\u5230\u65C5\u904A\u5718");
      if (tour.status === "archived") throw bad("\u6B64\u5718\u5DF2\u5C01\u5B58\uFF0C\u4E0D\u80FD\u518D\u78BA\u8A8D\u63A5\u9001");
      const p = await db.one("SELECT * FROM pickup_requests WHERE registration_id=? AND leg=?", reg.id, body.leg);
      if (!p || p.status !== "assigned" || !p.vehicle_id) throw bad("\u9818\u968A\u5C1A\u672A\u6392\u597D\u8ECA\u8F1B\uFF0C\u6392\u597D\u4E26\u901A\u77E5\u5F8C\u624D\u80FD\u78BA\u8A8D\u6536\u5230");
      if (!p.notified_at) throw bad("\u9818\u968A\u5C1A\u672A\u901A\u77E5\u914D\u8ECA\u8CC7\u8A0A\uFF0C\u6536\u5230\u79C1\u8A0A\u5F8C\u518D\u78BA\u8A8D");
      if (p.acknowledged_at)
        return securityHeaders(json({ ok: true, leg: body.leg, acknowledged_at: p.acknowledged_at, already: true }));
      const ackAt = nowIso();
      const r = await db.run("UPDATE pickup_requests SET acknowledged_at=?,updated_at=? WHERE id=? AND acknowledged_at IS NULL", ackAt, ackAt, p.id);
      const after = await db.one("SELECT acknowledged_at FROM pickup_requests WHERE id=?", p.id);
      if (r.changes) {
        await auditSafe(db, "customer", customerSession.id, "pickup_ack", "pickup_request", p.id, { tourId: reg.tour_id, leg: body.leg });
        await notifyAdmins(db, env, {
          type: "pickup",
          title: "\u65FA\u65C5\u904A\u30FB\u5BA2\u4EBA\u5DF2\u78BA\u8A8D\u914D\u8ECA",
          body: `${reg.real_name}\u30FB${tour.title} ${body.leg === "out" ? "\u9001\u6A5F" : "\u63A5\u6A5F"}\u5DF2\u78BA\u8A8D\u6536\u5230`,
          url: "/admin#pickup",
          tag: "pickup-ack"
        });
      }
      return securityHeaders(json({ ok: true, leg: body.leg, acknowledged_at: after.acknowledged_at, already: !r.changes }));
    }
    if (method === "PUT" && /^\/api\/my\/pickups\/\d+\/(out|back)$/.test(path)) {
      return securityHeaders(json({
        ok: false,
        code: "gone",
        message: "\u55AE\u6BB5\u63A5\u9001\u5DF2\u505C\u7528\uFF0C\u8ACB\u7528\u4F86\u56DE\u7D81\u5B9A\u63A5\u9001\uFF08\u51FA\u767C\u8207\u56DE\u7A0B\u540C\u4E00\u500B\u5730\u5740\uFF09"
      }, 410));
    }
    if (method === "POST" && path === "/api/import/google-pickup") {
      rateLimit(`google-import:${clientIp(req)}`, 60);
      const secret = env.GOOGLE_IMPORT_SECRET || "";
      if (!secret) throw new HttpError(503, "Google \u8868\u55AE\u4E32\u63A5\u5C1A\u672A\u8A2D\u5B9A\uFF08GOOGLE_IMPORT_SECRET \u672A\u8A2D\u5B9A\uFF09\uFF0C\u8ACB\u5148\u5B8C\u6210\u8A2D\u5B9A\u518D\u9001\u51FA", "google_import_not_configured");
      const supplied = req.headers.get("x-import-secret") || "";
      if (!timingSafeEqual(supplied, secret)) throw unauthorized("\u4E32\u63A5\u5BC6\u9470\u4E0D\u6B63\u78BA");
      const data = parseGoogleImport(await readBody(req));
      const existing = await db.one("SELECT * FROM google_pickup_imports WHERE response_id=?", data.response_id);
      const changed = !existing || ["name", "phone", "tour_hint", "tour_code", "depart_hint", "need_pickup", "address", "people", "luggage", "note"].some((k) => String(existing[k] ?? "") !== String(data[k] ?? ""));
      const upsert = await db.run(
        `INSERT INTO google_pickup_imports(response_id,name,phone,tour_hint,tour_code,depart_hint,need_pickup,address,people,luggage,note,status,registration_id,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,'pending',NULL,?,?)
        ON CONFLICT(response_id) DO UPDATE SET name=excluded.name,phone=excluded.phone,tour_hint=excluded.tour_hint,
        tour_code=excluded.tour_code,depart_hint=excluded.depart_hint,need_pickup=excluded.need_pickup,address=excluded.address,people=excluded.people,
        luggage=excluded.luggage,note=excluded.note,updated_at=excluded.updated_at`,
        data.response_id,
        data.name,
        data.phone,
        data.tour_hint,
        data.tour_code,
        data.depart_hint,
        data.need_pickup,
        data.address,
        data.people,
        data.luggage,
        data.note,
        nowIso(),
        nowIso()
      );
      const importRow = await db.one("SELECT * FROM google_pickup_imports WHERE response_id=?", data.response_id);
      const { candidates, targetTour, targetInvalid } = await matchGoogleImport(db, data);
      let status = "pending", matchedReg = null;
      if (candidates.length === 1) {
        matchedReg = candidates[0];
        await db.batch(await googleApplyStatements(db, data, matchedReg, importRow.id));
        status = "matched";
      } else if (importRow.status !== "pending" || importRow.registration_id) {
        await db.run("UPDATE google_pickup_imports SET status='pending',registration_id=NULL,updated_at=? WHERE id=?", nowIso(), importRow.id);
      }
      await auditSafe(
        db,
        "system",
        null,
        "google_pickup_import",
        "google_pickup_import",
        importRow.id,
        { status, candidates: candidates.length, registrationId: matchedReg?.id || null, tourCode: data.tour_code || null, targetTourId: targetTour?.id || null }
      );
      if (changed || status !== (existing?.status || null)) {
        await notifyAdmins(db, env, {
          type: "pickup",
          title: status === "matched" ? "\u65FA\u65C5\u904A\u30FBGoogle \u63A5\u9001\u8868\u55AE" : "\u65FA\u65C5\u904A\u30FBGoogle \u63A5\u9001\u5F85\u78BA\u8A8D",
          body: status === "matched" ? `${data.name}\u30FB${matchedReg.tour_title} \u5DF2\u81EA\u52D5\u9032\u4F86\u56DE\u63A5\u9001\u6E05\u55AE` : `${data.name} \u586B\u4E86 Google \u63A5\u9001\u8868\u55AE${targetTour ? "\uFF08" + targetTour.title + "\uFF09" : ""}\uFF0C\u5C0D\u4E0D\u4E0A\u767B\u8A18\uFF0C\u8ACB\u5230\u5F8C\u53F0\u5F85\u78BA\u8A8D\u6307\u5B9A\u5BA2\u4EBA`,
          url: "/admin#pickup",
          tag: "google-pickup"
        });
      }
      return securityHeaders(json({
        ok: true,
        status,
        registrationId: matchedReg?.id || null,
        tourTitle: matchedReg?.tour_title || null,
        candidateCount: candidates.length,
        tourCode: data.tour_code || null,
        targetTourId: targetTour?.id || null,
        targetTourTitle: targetTour?.title || null,
        targetInvalid: !!targetInvalid
      }));
    }
    const handlePickupAckPostback = async (ev, params) => {
      const reply = async (text) => {
        try {
          await replyLineMessage(env, ev.replyToken, text);
        } catch {
        }
      };
      const registrationId = toInt(params.get("registration_id"));
      const tourId = toInt(params.get("tour_id"));
      const leg = params.get("leg");
      const uid = ev.source?.userId || null;
      const invalid = async () => {
        await reply("\u9019\u5247\u914D\u8ECA\u78BA\u8A8D\u5DF2\u5931\u6548\u6216\u8CC7\u6599\u5DF2\u8B8A\u66F4\uFF0C\u8ACB\u56DE LINE \u806F\u7D61\u9818\u968A\u78BA\u8A8D\uFF0C\u8B1D\u8B1D\u3002");
      };
      if (!uid || !registrationId || !tourId || !["out", "back"].includes(leg)) return invalid();
      const row = await db.one(`SELECT p.*,r.real_name,r.customer_id AS reg_customer_id,
          c.line_user_id,t.title AS tour_title,t.status AS tour_status,t.return_date
        FROM pickup_requests p
        JOIN registrations r ON r.id=p.registration_id
        JOIN customers c ON c.id=r.customer_id
        JOIN tours t ON t.id=p.tour_id
        JOIN vehicles v ON v.id=p.vehicle_id
        WHERE p.registration_id=? AND p.tour_id=? AND p.leg=?
          AND r.tour_id=p.tour_id AND p.customer_id=r.customer_id`, registrationId, tourId, leg);
      const legLabel = leg === "out" ? "\u9001\u6A5F" : "\u63A5\u6A5F";
      if (!row || row.line_user_id !== uid || row.status !== "assigned" || !row.vehicle_id || !row.notified_at || !(row.address || "").trim() || row.tour_status === "archived" || row.return_date && row.return_date < taipeiToday()) return invalid();
      if (row.acknowledged_at) {
        await reply(`\u5DF2\u6536\u5230\u4F60\u7684\u78BA\u8A8D\uFF0C\u8B1D\u8B1D\u3002${row.tour_title}\u30FB${legLabel}\u5DF2\u65BC ${taipeiDateTime(row.acknowledged_at)} \u78BA\u8A8D\u6536\u5230\uFF0C\u4E0D\u7528\u91CD\u8907\u9EDE\u3002`);
        return;
      }
      const ackAt = nowIso();
      const r = await db.run(`UPDATE pickup_requests SET acknowledged_at=?,updated_at=?
        WHERE id=? AND acknowledged_at IS NULL AND notified_at IS NOT NULL
          AND status='assigned' AND vehicle_id IS NOT NULL`, ackAt, ackAt, row.id);
      const after = await db.one("SELECT acknowledged_at,notified_at,status,vehicle_id FROM pickup_requests WHERE id=?", row.id);
      if (!r.changes) {
        if (after?.acknowledged_at && after.notified_at && after.status === "assigned" && after.vehicle_id) {
          await reply(`\u5DF2\u6536\u5230\u4F60\u7684\u78BA\u8A8D\uFF0C\u8B1D\u8B1D\u3002${row.tour_title}\u30FB${legLabel}\u5DF2\u65BC ${taipeiDateTime(after.acknowledged_at)} \u78BA\u8A8D\u6536\u5230\uFF0C\u4E0D\u7528\u91CD\u8907\u9EDE\u3002`);
        } else await invalid();
        return;
      }
      await auditSafe(
        db,
        "customer",
        row.reg_customer_id,
        "pickup_ack",
        "pickup_request",
        row.id,
        { tourId, leg, via: "line_postback" }
      );
      await notifyAdmins(db, env, {
        type: "pickup",
        title: "\u65FA\u65C5\u904A\u30FB\u5BA2\u4EBA\u5DF2\u78BA\u8A8D\u914D\u8ECA",
        body: `${row.real_name}\u30FB${row.tour_title} ${legLabel}\u5DF2\u78BA\u8A8D\u6536\u5230`,
        url: "/admin#pickup",
        tag: "pickup-ack"
      });
      await reply(`\u5DF2\u6536\u5230\u4F60\u7684\u78BA\u8A8D\uFF0C\u8B1D\u8B1D\u3002\u9818\u968A\u5DF2\u77E5\u9053\u4F60\u6709\u770B\u5230${row.tour_title}\u30FB${legLabel}\u914D\u8ECA\u8CC7\u8A0A\u3002`);
    };
    if (method === "POST" && path === "/api/line/webhook") {
      const raw = await req.text();
      if (raw.length > 1e6) throw bad("Webhook \u8CC7\u6599\u592A\u5927");
      const ok = await verifyWebhookSignature(raw, req.headers.get("x-line-signature"), env.LINE_CHANNEL_SECRET);
      if (!ok) throw unauthorized("LINE Webhook \u7C3D\u7AE0\u9A57\u8B49\u5931\u6557");
      const payload = parseJson(raw, { events: [] });
      await db.run(
        "DELETE FROM settings WHERE key LIKE 'webhook_seen_%' AND value<?",
        new Date(Date.now() - 7 * 864e5).toISOString()
      ).catch(() => {
      });
      for (const ev of payload.events || []) {
        const seenKey = ev.webhookEventId ? "webhook_seen_" + cleanText(ev.webhookEventId, 200) : null;
        if (seenKey) {
          const seen = await db.one("SELECT value FROM settings WHERE key=?", seenKey).catch(() => null);
          if (seen) continue;
        }
        const uid = ev.source?.userId || null;
        let keyword = null;
        if (ev.type === "postback") {
          const params = new URLSearchParams(String(ev.postback?.data || ""));
          if (params.get("action") === "pickup_ack") {
            keyword = "pickup_ack";
            await handlePickupAckPostback(ev, params);
          }
        }
        if (ev.type === "follow" && uid) await upsertCustomer(db, uid, "LINE \u5BA2\u4EBA", null, "following");
        if (ev.type === "unfollow" && uid) {
          const c = await db.one("SELECT * FROM customers WHERE line_user_id=?", uid);
          if (c) await db.run("UPDATE customers SET follow_status='blocked',updated_at=? WHERE id=?", nowIso(), c.id);
        }
        if (ev.type === "message" && ev.message?.type === "text") {
          const text = String(ev.message.text || "");
          keyword = ["\u6700\u65B0\u884C\u7A0B", "\u610F\u9858\u767B\u8A18", "\u6A5F\u5834\u63A5\u9001", "\u806F\u7D61\u9818\u968A"].find((k) => text.includes(k)) || null;
          if (text.trim() === "\u806F\u7D61\u9818\u968A") keyword = "\u806F\u7D61\u9818\u968A";
          else if (keyword === "\u806F\u7D61\u9818\u968A") keyword = null;
          if (uid) await upsertCustomer(db, uid, "LINE \u5BA2\u4EBA", null, null);
        }
        await db.run("INSERT INTO webhook_events(event_type,line_user_id,keyword,created_at) VALUES(?,?,?,?)", ev.type || "unknown", uid, keyword, nowIso());
        if (keyword === "\u806F\u7D61\u9818\u968A") {
          const c = uid ? await db.one("SELECT display_name FROM customers WHERE line_user_id=?", uid) : null;
          await notifyAdmins(db, env, {
            type: "contact",
            title: "\u65FA\u65C5\u904A\u30FB\u806F\u7D61\u9818\u968A",
            body: `${c?.display_name && c.display_name !== "LINE \u5BA2\u4EBA" ? c.display_name : "\u6709\u5BA2\u4EBA"} \u9EDE\u4E86\u806F\u7D61\u9818\u968A\uFF0C\u8ACB\u5230\u5B98\u65B9\u5E33\u865F\u56DE\u8986`,
            url: "/admin",
            tag: "contact"
          });
        }
        if (seenKey) await db.run("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", seenKey, nowIso());
      }
      return securityHeaders(json({ ok: true }));
    }
    if (method === "GET" && path === "/admin/login") {
      const s = await getAdminSession(db, cookies[ADMIN_COOKIE]);
      if (s) return securityHeaders(redirect("/admin"));
      return securityHeaders(html(adminLoginPage()));
    }
    if (method === "POST" && path === "/admin/login") {
      rateLimit(`admin-login:${clientIp(req)}`, 10);
      const body = await readBody(req);
      const user = await db.one("SELECT * FROM admin_users WHERE email=? AND active=1", cleanText(body.email, 200).toLowerCase());
      if (!user || !await verifyPassword(String(body.password || ""), user.password_hash)) {
        return securityHeaders(html(adminLoginPage("Email \u6216\u5BC6\u78BC\u4E0D\u6B63\u78BA"), 401));
      }
      const session = await createAdminSession(db, user.id);
      await auditSafe(db, "admin", user.id, "login", "admin_user", user.id, {});
      return securityHeaders(redirect("/admin", { "set-cookie": cookie(ADMIN_COOKIE, session.token, 7 * 86400) }));
    }
    const admin = await getAdminSession(db, cookies[ADMIN_COOKIE]);
    if (method === "POST" && path === "/admin/logout") {
      requireAdmin(admin);
      const body = await readBody(req);
      checkCsrf(req, admin, body);
      await db.run("DELETE FROM admin_sessions WHERE token_hash=?", await sha256Hex(cookies[ADMIN_COOKIE]));
      return securityHeaders(redirect("/admin/login", { "set-cookie": clearCookie(ADMIN_COOKIE) }));
    }
    if (method === "GET" && path === "/admin") {
      if (!admin) return securityHeaders(redirect("/admin/login"));
      return securityHeaders(html(adminPage(admin, { updateConfigured: updateConfigured(env) })));
    }
    if (path.startsWith("/api/admin/")) {
      requireAdmin(admin);
      const itineraryPdfAdminMatch = path.match(/^\/api\/admin\/tours\/(\d+)\/itinerary-pdf$/);
      if (itineraryPdfAdminMatch && (method === "POST" || method === "DELETE")) {
        checkCsrf(req, admin, {});
        const id = Number(itineraryPdfAdminMatch[1]);
        const tour = await db.one("SELECT * FROM tours WHERE id=?", id);
        if (!tour) throw notFound("\u627E\u4E0D\u5230\u65C5\u904A\u5718");
        if (method === "DELETE") {
          const meta = await db.one("SELECT * FROM tour_itinerary_files WHERE tour_id=?", id).catch(() => null);
          if (!meta) throw notFound("\u6B64\u5718\u5C1A\u672A\u4E0A\u50B3\u884C\u7A0B PDF");
          await db.batch([
            { sql: "DELETE FROM tour_itinerary_chunks WHERE tour_id=?", params: [id] },
            { sql: "DELETE FROM tour_itinerary_files WHERE tour_id=?", params: [id] }
          ]);
          await auditSafe(db, "admin", admin.id, "delete_itinerary_pdf", "tour", id, { filename: meta.filename, size: meta.size });
          return securityHeaders(json({ ok: true, deleted: true }));
        }
        if (Number(req.headers.get("content-length") || 0) > ITINERARY_PDF_MAX + 1024 * 1024)
          throw bad("PDF \u592A\u5927\uFF0C\u4E0A\u9650 15MB\uFF0C\u8ACB\u58D3\u7E2E\u5F8C\u518D\u4E0A\u50B3");
        let fd;
        try {
          fd = await req.formData();
        } catch {
          throw bad("\u4E0A\u50B3\u683C\u5F0F\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u91CD\u65B0\u9078\u64C7 PDF");
        }
        const file = fd.get("file");
        if (!file || typeof file.arrayBuffer !== "function") throw bad("\u8ACB\u9078\u64C7 PDF \u6A94");
        const filename = cleanPdfFilename(file.name);
        if (file.size > ITINERARY_PDF_MAX) throw bad("PDF \u592A\u5927\uFF0C\u4E0A\u9650 15MB\uFF0C\u8ACB\u58D3\u7E2E\u5F8C\u518D\u4E0A\u50B3");
        if (!file.size) throw bad("PDF \u6A94\u662F\u7A7A\u7684\uFF0C\u8ACB\u91CD\u65B0\u9078\u64C7");
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (bytes.byteLength > ITINERARY_PDF_MAX) throw bad("PDF \u592A\u5927\uFF0C\u4E0A\u9650 15MB\uFF0C\u8ACB\u58D3\u7E2E\u5F8C\u518D\u4E0A\u50B3");
        if (String.fromCharCode(...bytes.slice(0, 5)) !== "%PDF-")
          throw bad("\u9019\u4E0D\u662F PDF \u6A94\uFF0C\u8ACB\u4E0A\u50B3\u771F\u6B63\u7684 PDF");
        const sha256 = await sha256BytesHex(bytes);
        const uploadedAt = nowIso();
        const statements = [
          { sql: "DELETE FROM tour_itinerary_chunks WHERE tour_id=?", params: [id] },
          {
            sql: `INSERT INTO tour_itinerary_files(tour_id,filename,content_type,size,sha256,uploaded_at)
            VALUES(?,?,'application/pdf',?,?,?)
            ON CONFLICT(tour_id) DO UPDATE SET filename=excluded.filename,content_type=excluded.content_type,
            size=excluded.size,sha256=excluded.sha256,uploaded_at=excluded.uploaded_at`,
            params: [id, filename, bytes.byteLength, sha256, uploadedAt]
          }
        ];
        for (let i = 0, idx = 0; i < bytes.byteLength; i += ITINERARY_PDF_CHUNK, idx++)
          statements.push({
            sql: "INSERT INTO tour_itinerary_chunks(tour_id,idx,data) VALUES(?,?,?)",
            params: [id, idx, bytes.slice(i, i + ITINERARY_PDF_CHUNK)]
          });
        await db.batch(statements);
        await auditSafe(db, "admin", admin.id, "upload_itinerary_pdf", "tour", id, { filename, size: bytes.byteLength });
        return securityHeaders(json({ ok: true, itinerary_pdf: { filename, size: bytes.byteLength, sha256, uploaded_at: uploadedAt } }));
      }
      const body = method === "GET" ? {} : await readBody(req);
      if (method !== "GET") checkCsrf(req, admin, body);
      if (method === "GET" && path === "/api/admin/bootstrap") {
        const tours = (await db.all(`SELECT t.*,(SELECT COUNT(*) FROM registrations r WHERE r.tour_id=t.id) AS registration_count,
          f.filename AS itinerary_pdf_filename,f.size AS itinerary_pdf_size,f.sha256 AS itinerary_pdf_sha256,f.uploaded_at AS itinerary_pdf_uploaded_at
          FROM tours t LEFT JOIN tour_itinerary_files f ON f.tour_id=t.id
          ORDER BY t.status='archived',t.departure_date IS NULL,t.departure_date,t.id DESC`).catch(async () => await db.all(`SELECT t.*,(SELECT COUNT(*) FROM registrations r WHERE r.tour_id=t.id) AS registration_count
            FROM tours t ORDER BY t.status='archived',t.departure_date IS NULL,t.departure_date,t.id DESC`))).map((t) => ({ ...t, itinerary_pdf: itineraryPdfMeta(t) }));
        let registrations = await db.all(`SELECT r.*,t.title AS tour_title,t.departure_date AS tour_departure_date,c.display_name AS line_display_name,c.follow_status,(c.line_user_id LIKE 'manual:%') AS is_manual,
          (SELECT p.address FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='out') AS pickup_address,
          (SELECT p.need_type FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='out') AS pickup_need_type,
          (SELECT p.status FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='out') AS pickup_out_status,
          (SELECT p.vehicle_id FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='out') AS pickup_out_vehicle_id,
          (SELECT p.notified_at FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='out') AS pickup_out_notified_at,
          (SELECT p.acknowledged_at FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='out') AS pickup_out_acknowledged_at,
          (SELECT p.status FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='back') AS pickup_back_status,
          (SELECT p.vehicle_id FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='back') AS pickup_back_vehicle_id,
          (SELECT p.notified_at FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='back') AS pickup_back_notified_at,
          (SELECT p.acknowledged_at FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='back') AS pickup_back_acknowledged_at
          FROM registrations r JOIN tours t ON t.id=r.tour_id JOIN customers c ON c.id=r.customer_id ORDER BY r.created_at DESC`);
        const depositAudits = await db.all(`SELECT entity_id,action,created_at FROM audit_logs
          WHERE entity='registration' AND action IN ('deposit_review_needed','deposit') ORDER BY id`);
        const depositFlag = /* @__PURE__ */ new Map();
        for (const a of depositAudits) depositFlag.set(a.entity_id, a.action === "deposit_review_needed");
        const roomPairing = roomPairingByReg(registrations);
        registrations = registrations.map((r) => ({
          ...r,
          // 登記名單機場接送欄的通知狀態彙總（送機/接機各自）：
          // 已排車看 notified_at/acknowledged_at，未排車 status pending。
          pickup_summary: {
            out: {
              status: r.pickup_out_status || null,
              vehicle_id: r.pickup_out_vehicle_id || null,
              notified_at: r.pickup_out_notified_at || null,
              acknowledged_at: r.pickup_out_acknowledged_at || null
            },
            back: {
              status: r.pickup_back_status || null,
              vehicle_id: r.pickup_back_vehicle_id || null,
              notified_at: r.pickup_back_notified_at || null,
              acknowledged_at: r.pickup_back_acknowledged_at || null
            }
          },
          room_pairing: roomPairing.get(r.id) || { status: "unspecified", label: "\u7531\u9818\u968A\u5B89\u6392", partnerId: null },
          deposit_needs_review: r.deposit_status === "paid" && !!depositFlag.get(r.id),
          companions_detail: assessCompanions(parseCompanionsJson(r), r.tour_departure_date).companions,
          passport_assessment: assessPassport(r.passport_status, r.passport_expiry, r.tour_departure_date, "\u8B77\u7167"),
          taiwan_permit_assessment: assessPassport(r.taiwan_permit_status, r.taiwan_permit_expiry, r.tour_departure_date, "\u53F0\u80DE\u8B49")
        }));
        const vehicles = (await db.all("SELECT * FROM vehicles ORDER BY tour_id,leg,id")).sort((a, b) => a.tour_id - b.tour_id || String(a.leg).localeCompare(String(b.leg)) || compareVehicles(a, b));
        const pickupRows = await db.all(`SELECT p.*,r.real_name,c.display_name AS line_display_name,c.follow_status,(c.line_user_id LIKE 'manual:%') AS is_manual,t.title AS tour_title,
            v.vehicle_no
          FROM pickup_requests p JOIN registrations r ON r.id=p.registration_id JOIN customers c ON c.id=p.customer_id
          JOIN tours t ON t.id=p.tour_id LEFT JOIN vehicles v ON v.id=p.vehicle_id
          ORDER BY p.tour_id,p.leg,p.id`);
        const seqByPickup = /* @__PURE__ */ new Map();
        for (const leg of ["out"]) {
          const byTour = /* @__PURE__ */ new Map();
          for (const row of pickupRows.filter((x) => x.leg === leg)) {
            if (!byTour.has(row.tour_id)) byTour.set(row.tour_id, []);
            byTour.get(row.tour_id).push(row);
          }
          for (const list of byTour.values())
            for (const [entry, n] of pickupSequences(list, leg)) seqByPickup.set(entry, n);
        }
        const vehiclesById = new Map(vehicles.map((v) => [v.id, v]));
        const pickupPairs = /* @__PURE__ */ new Map();
        for (const row of pickupRows) {
          if (!pickupPairs.has(row.registration_id)) pickupPairs.set(row.registration_id, []);
          pickupPairs.get(row.registration_id).push(row);
        }
        const mismatchRegs = new Set([...pickupPairs.entries()].filter(([, rows]) => pickupVehicleMismatch(rows, vehiclesById)).map(([registrationId]) => registrationId));
        const pickups = pickupRows.map((row) => ({
          ...pickupView(row),
          sequence: seqByPickup.get(row) || null,
          vehicle_mismatch: mismatchRegs.has(row.registration_id)
        }));
        const formFields = (await db.all("SELECT * FROM form_fields ORDER BY sort_order,id")).map((f) => displayFormField(OPTIONAL_DOC_FIELD_KEYS.has(f.field_key) ? { ...f, required: 0 } : f));
        const formVersions = await db.all("SELECT id,version_no,note,created_at FROM form_versions ORDER BY version_no DESC");
        const campaigns = await db.all(`SELECT c.*,
          (SELECT COUNT(*) FROM deliveries d WHERE d.campaign_id=c.id AND d.status='sent') AS sent_count,
          (SELECT COUNT(*) FROM deliveries d WHERE d.campaign_id=c.id AND d.status='failed') AS failed_count,
          (SELECT COUNT(*) FROM deliveries d WHERE d.campaign_id=c.id AND d.status='blocked') AS blocked_count
          FROM campaigns c ORDER BY c.id DESC LIMIT 30`);
        let googleImports = [];
        try {
          googleImports = await db.all(`SELECT g.*,r.real_name AS matched_name,t.title AS matched_tour_title,
            gt.id AS target_tour_id,gt.title AS target_tour_title
          FROM google_pickup_imports g LEFT JOIN registrations r ON r.id=g.registration_id
          LEFT JOIN tours t ON t.id=r.tour_id
          LEFT JOIN tours gt ON gt.id=CAST(REPLACE(UPPER(g.tour_code),'WT-','') AS INTEGER)
            AND (UPPER(g.tour_code) LIKE 'WT-%' OR g.tour_code NOT GLOB '*[^0-9]*')
          ORDER BY g.status='pending' DESC,g.id DESC LIMIT 100`);
        } catch {
        }
        const googleForm = await googleFormSettings(db);
        const sheetDefaults = await pickupSheetDefaults(db);
        for (const t of tours) t.google_pickup_form_link = googleTourFormLink(googleForm.formUrl, googleForm.entryId, t.id);
        return securityHeaders(json({
          user: { id: admin.id, displayName: admin.display_name, role: admin.role },
          tours,
          registrations,
          vehicles,
          pickups,
          formFields,
          formVersions,
          campaigns,
          googleImports,
          googleImportConfigured: !!env.GOOGLE_IMPORT_SECRET,
          googleFormSettings: googleForm,
          pickupSheetDefaults: sheetDefaults,
          usage: await usageInfo(db, env)
        }));
      }
      if (method === "GET" && path === "/api/admin/usage") return securityHeaders(json(await usageInfo(db, env)));
      if (method === "GET" && path === "/api/admin/update/check") {
        requireOwner(admin);
        return securityHeaders(json(await checkForUpdate(env)));
      }
      if (method === "POST" && path === "/api/admin/update/apply") {
        requireOwner(admin);
        const version = cleanText(body.version, 20);
        if (!version) throw bad("\u8ACB\u5148\u6AA2\u67E5\u66F4\u65B0\uFF0C\u518D\u6309\u7ACB\u5373\u66F4\u65B0");
        const result = await applyUpdate({ db, env, adminId: admin.id, expectedVersion: version });
        return securityHeaders(json(result));
      }
      if (method === "GET" && path === "/api/admin/push/config") {
        let count = 0;
        try {
          count = (await db.one("SELECT COUNT(*) AS n FROM push_subscriptions WHERE admin_id=?", admin.id))?.n || 0;
        } catch {
        }
        return securityHeaders(json({ vapidPublicKey: env.VAPID_PUBLIC_KEY || "", configured: !!(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY), subscriptions: count }));
      }
      if (method === "POST" && path === "/api/admin/push/subscribe") {
        const sub = body.subscription || {};
        const endpoint = cleanText(sub.endpoint, 2e3);
        const p256dh = cleanText(sub.keys?.p256dh, 300);
        const auth = cleanText(sub.keys?.auth, 300);
        let endpointUrl;
        try {
          endpointUrl = new URL(endpoint);
        } catch {
          throw bad("\u63A8\u64AD\u8A02\u95B1\u7DB2\u5740\u4E0D\u6B63\u78BA");
        }
        if (endpointUrl.protocol !== "https:" || b64urlToBytes(p256dh).length !== 65 || b64urlToBytes(auth).length < 16)
          throw bad("\u63A8\u64AD\u8A02\u95B1\u8CC7\u6599\u4E0D\u6B63\u78BA");
        const events = JSON.stringify(normalizePushEvents(body.events));
        const userAgent = cleanText(req.headers.get("user-agent") || "", 300);
        const deviceId = cleanText(body.device_id, 200) || null;
        if (deviceId) await db.run("DELETE FROM push_subscriptions WHERE admin_id=? AND device_id=? AND endpoint<>?", admin.id, deviceId, endpoint);
        await db.run(
          `INSERT INTO push_subscriptions(admin_id,endpoint,p256dh,auth,events_json,user_agent,device_id,created_at,updated_at)
          VALUES(?,?,?,?,?,?,?,?,?)
          ON CONFLICT(endpoint) DO UPDATE SET admin_id=excluded.admin_id,p256dh=excluded.p256dh,auth=excluded.auth,
          events_json=excluded.events_json,user_agent=excluded.user_agent,
          device_id=COALESCE(excluded.device_id,push_subscriptions.device_id),updated_at=excluded.updated_at`,
          admin.id,
          endpoint,
          p256dh,
          auth,
          events,
          userAgent,
          deviceId,
          nowIso(),
          nowIso()
        );
        return securityHeaders(json({ ok: true, events: JSON.parse(events) }));
      }
      if (method === "POST" && path === "/api/admin/push/unsubscribe") {
        await db.run("DELETE FROM push_subscriptions WHERE endpoint=? AND admin_id=?", cleanText(body.endpoint, 2e3), admin.id);
        return securityHeaders(json({ ok: true }));
      }
      if (method === "POST" && path === "/api/admin/push/status") {
        const row = await db.one(
          "SELECT events_json FROM push_subscriptions WHERE endpoint=? AND admin_id=?",
          cleanText(body.endpoint, 2e3),
          admin.id
        ).catch(() => null);
        return securityHeaders(json({ subscribed: !!row, events: row ? parseJson(row.events_json, []) : null }));
      }
      if (method === "POST" && path === "/api/admin/push/test") {
        if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY) throw bad("PWA \u63A8\u64AD\u91D1\u9470\u5C1A\u672A\u8A2D\u5B9A\uFF0C\u8ACB\u5148\u57F7\u884C setup-vapid \u8173\u672C");
        const rows = await db.all("SELECT * FROM push_subscriptions WHERE admin_id=?", admin.id);
        if (!rows.length) throw bad("\u9019\u53F0\u88DD\u7F6E\u5C1A\u672A\u958B\u555F\u901A\u77E5");
        const result = await notifyAdmins(db, env, {
          type: "test",
          title: "\u65FA\u65C5\u904A\u30FB\u6E2C\u8A66\u901A\u77E5",
          body: "PWA \u63A8\u64AD\u6B63\u5E38\uFF0C\u4E4B\u5F8C\u65B0\u767B\u8A18\u6703\u9019\u6A23\u901A\u77E5\u4F60",
          url: "/admin",
          tag: "push-test",
          adminId: admin.id
        });
        return securityHeaders(json({ ok: true, ...result }));
      }
      if (method === "POST" && path === "/api/admin/tours") {
        const title = cleanText(body.title, 120);
        if (!title) throw bad("\u8ACB\u586B\u5718\u540D");
        const depDate = cleanDateField(body.departure_date, "\u51FA\u767C"), retDate = cleanDateField(body.return_date, "\u56DE\u7A0B");
        if (depDate && retDate && retDate < depDate) throw bad("\u56DE\u7A0B\u65E5\u671F\u4E0D\u80FD\u65E9\u65BC\u51FA\u767C\u65E5\u671F");
        if (body.status !== void 0 && !["draft", "published", "closed", "archived"].includes(body.status)) throw bad("\u65C5\u904A\u5718\u72C0\u614B\u4E0D\u6B63\u78BA");
        const status = body.status || "draft";
        if ((status === "published" || body.registration_open) && (!depDate || !retDate)) throw bad("\u767C\u5E03\u6216\u958B\u653E\u767B\u8A18\u524D\uFF0C\u8ACB\u5148\u586B\u51FA\u767C\u8207\u56DE\u7A0B\u65E5\u671F\uFF1B\u6C92\u586B\u65E5\u671F\u53EA\u80FD\u5B58\u8349\u7A3F");
        if ((status === "published" || body.registration_open) && depDate < taipeiToday()) throw bad("\u51FA\u767C\u65E5\u671F\u5DF2\u904E\uFF0C\u4E0D\u80FD\u767C\u5E03\u6216\u958B\u653E\u767B\u8A18\uFF1B\u904E\u53BB\u7684\u5718\u53EA\u80FD\u5B58\u8349\u7A3F");
        const pickupFields = cleanTourPickupFields(body);
        const pickupCols = TOUR_PICKUP_FIELDS.map(([k]) => k);
        const r = await db.run(
          `INSERT INTO tours(slug,title,destination,departure_date,return_date,summary,itinerary,itinerary_url,notes,status,registration_open,created_by,created_at,updated_at,archived_at,${pickupCols.join(",")})
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,${pickupCols.map(() => "?").join(",")})`,
          slugify(title),
          title,
          cleanText(body.destination, 120),
          depDate,
          retDate,
          cleanText(body.summary, 2e3),
          cleanText(body.itinerary, 8e3),
          cleanItineraryUrl(body.itinerary_url),
          cleanText(body.notes, 4e3),
          status,
          body.registration_open && status === "published" ? 1 : 0,
          admin.id,
          nowIso(),
          nowIso(),
          status === "archived" ? nowIso() : null,
          ...pickupCols.map((k) => pickupFields[k])
        );
        await auditSafe(db, "admin", admin.id, "create", "tour", r.lastRowId, { title });
        return securityHeaders(json({ ok: true, id: r.lastRowId }, 201));
      }
      const tourMatch = path.match(/^\/api\/admin\/tours\/(\d+)(?:\/(copy|status|pickup-sheet-header))?$/);
      if (tourMatch) {
        const id = Number(tourMatch[1]);
        const tour = await db.one("SELECT * FROM tours WHERE id=?", id);
        if (!tour) throw notFound("\u627E\u4E0D\u5230\u65C5\u904A\u5718");
        if (method === "PUT" && !tourMatch[2]) {
          const title = cleanText(body.title, 120);
          if (!title) throw bad("\u8ACB\u586B\u5718\u540D");
          const depDate = cleanDateField(body.departure_date, "\u51FA\u767C"), retDate = cleanDateField(body.return_date, "\u56DE\u7A0B");
          if (depDate && retDate && retDate < depDate) throw bad("\u56DE\u7A0B\u65E5\u671F\u4E0D\u80FD\u65E9\u65BC\u51FA\u767C\u65E5\u671F");
          if (body.status !== void 0 && !["draft", "published", "closed", "archived"].includes(body.status)) throw bad("\u65C5\u904A\u5718\u72C0\u614B\u4E0D\u6B63\u78BA");
          const status = body.status || tour.status;
          if ((status === "published" || body.registration_open) && (!depDate || !retDate)) throw bad("\u767C\u5E03\u6216\u958B\u653E\u767B\u8A18\u524D\uFF0C\u8ACB\u5148\u586B\u51FA\u767C\u8207\u56DE\u7A0B\u65E5\u671F\uFF1B\u6C92\u586B\u65E5\u671F\u53EA\u80FD\u5B58\u8349\u7A3F");
          if ((status === "published" || body.registration_open) && depDate < taipeiToday()) throw bad("\u51FA\u767C\u65E5\u671F\u5DF2\u904E\uFF0C\u4E0D\u80FD\u767C\u5E03\u6216\u958B\u653E\u767B\u8A18\uFF1B\u904E\u53BB\u7684\u5718\u53EA\u80FD\u5B58\u8349\u7A3F");
          const pickupFields = cleanTourPickupFields(body, tour);
          const pickupCols = TOUR_PICKUP_FIELDS.map(([k]) => k);
          const statements = [{
            sql: `UPDATE tours SET title=?,destination=?,departure_date=?,return_date=?,summary=?,itinerary=?,itinerary_url=?,notes=?,status=?,
            registration_open=?,updated_at=?,archived_at=?,${pickupCols.map((k) => k + "=?").join(",")} WHERE id=?`,
            params: [
              title,
              cleanText(body.destination, 120),
              depDate,
              retDate,
              cleanText(body.summary, 2e3),
              cleanText(body.itinerary, 8e3),
              cleanItineraryUrl(body.itinerary_url),
              cleanText(body.notes, 4e3),
              status,
              body.registration_open && status === "published" ? 1 : 0,
              nowIso(),
              status === "archived" ? tour.archived_at || nowIso() : null,
              ...pickupCols.map((k) => pickupFields[k]),
              id
            ]
          }];
          if (title !== tour.title || depDate !== tour.departure_date || retDate !== tour.return_date || pickupCols.some((k) => k !== "pickup_fax" && pickupFields[k] !== (tour[k] || "")))
            statements.push({
              sql: "UPDATE pickup_requests SET notified_at=NULL,acknowledged_at=NULL,updated_at=? WHERE tour_id=? AND status='assigned' AND (notified_at IS NOT NULL OR acknowledged_at IS NOT NULL)",
              params: [nowIso(), id]
            });
          await db.batch(statements);
          await auditSafe(db, "admin", admin.id, "update", "tour", id, { title, status });
          return securityHeaders(json({ ok: true }));
        }
        if (method === "PUT" && tourMatch[2] === "pickup-sheet-header") {
          const depDate = body.departure_date === void 0 ? tour.departure_date : cleanDateField(body.departure_date, "\u51FA\u767C");
          const retDate = body.return_date === void 0 ? tour.return_date : cleanDateField(body.return_date, "\u56DE\u7A0B");
          if (depDate && retDate && retDate < depDate) throw bad("\u56DE\u7A0B\u65E5\u671F\u4E0D\u80FD\u65E9\u65BC\u51FA\u767C\u65E5\u671F");
          if ((tour.status === "published" || tour.registration_open) && (!depDate || !retDate))
            throw bad("\u9019\u4E00\u5718\u5DF2\u767C\u5E03\u6216\u958B\u653E\u767B\u8A18\uFF0C\u51FA\u767C\u8207\u56DE\u7A0B\u65E5\u671F\u4E0D\u80FD\u6E05\u7A7A\uFF1B\u8981\u6539\u65E5\u671F\u8ACB\u76F4\u63A5\u6539\u6210\u65B0\u65E5\u671F");
          if ((tour.status === "published" || tour.registration_open) && depDate < taipeiToday())
            throw bad("\u51FA\u767C\u65E5\u671F\u5DF2\u904E\uFF0C\u9019\u4E00\u5718\u5DF2\u767C\u5E03\u6216\u958B\u653E\u767B\u8A18\uFF0C\u4E0D\u80FD\u6539\u6210\u904E\u53BB\u65E5\u671F");
          const pickupFields = cleanTourPickupFields(body, tour);
          const pickupCols = TOUR_PICKUP_FIELDS.map(([k]) => k);
          const statements = [{
            sql: `UPDATE tours SET departure_date=?,return_date=?,updated_at=?,${pickupCols.map((k) => k + "=?").join(",")} WHERE id=?`,
            params: [depDate, retDate, nowIso(), ...pickupCols.map((k) => pickupFields[k]), id]
          }];
          if (depDate !== tour.departure_date || retDate !== tour.return_date || pickupCols.some((k) => k !== "pickup_fax" && pickupFields[k] !== (tour[k] || "")))
            statements.push({
              sql: "UPDATE pickup_requests SET notified_at=NULL,acknowledged_at=NULL,updated_at=? WHERE tour_id=? AND status='assigned' AND (notified_at IS NOT NULL OR acknowledged_at IS NOT NULL)",
              params: [nowIso(), id]
            });
          await db.batch(statements);
          await auditSafe(db, "admin", admin.id, "update", "tour_pickup_sheet_header", id, { title: tour.title });
          return securityHeaders(json({ ok: true }));
        }
        if (method === "POST" && tourMatch[2] === "copy") {
          const pickupCols = TOUR_PICKUP_FIELDS.map(([k]) => k);
          const r = await db.run(
            `INSERT INTO tours(slug,title,destination,departure_date,return_date,summary,itinerary,itinerary_url,notes,status,registration_open,created_by,created_at,updated_at,${pickupCols.join(",")})
            VALUES(?,?,?,?,?,?,?,?,?, 'draft',0,?,?,?,${pickupCols.map(() => "?").join(",")})`,
            slugify(tour.title + " copy"),
            tour.title + "\uFF08\u8907\u88FD\uFF09",
            tour.destination,
            tour.departure_date,
            tour.return_date,
            tour.summary,
            tour.itinerary,
            tour.itinerary_url || "",
            tour.notes,
            admin.id,
            nowIso(),
            nowIso(),
            ...pickupCols.map((k) => tour[k] || "")
          );
          await auditSafe(db, "admin", admin.id, "copy", "tour", r.lastRowId, { from: id });
          return securityHeaders(json({ ok: true, id: r.lastRowId }, 201));
        }
        if (method === "DELETE" && !tourMatch[2]) {
          const regs = await db.all("SELECT id,people,deposit_status FROM registrations WHERE tour_id=?", id);
          const registrationCount = regs.length;
          const peopleCount = regs.reduce((sum, r) => sum + (Number(r.people) || 0), 0);
          const paidDepositCount = regs.filter((r) => r.deposit_status === "paid").length;
          const pickupCount = (await db.one("SELECT COUNT(*) AS n FROM pickup_requests WHERE tour_id=?", id))?.n || 0;
          const vehicleCount = (await db.one("SELECT COUNT(*) AS n FROM vehicles WHERE tour_id=?", id))?.n || 0;
          const hasItineraryFiles = !!await db.one(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='tour_itinerary_files'"
          ).catch(() => null);
          const itineraryPdf = hasItineraryFiles ? await db.one(
            "SELECT filename,size FROM tour_itinerary_files WHERE tour_id=?",
            id
          ).catch(() => null) : null;
          const hasGoogleImports = !!await db.one(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='google_pickup_imports'"
          ).catch(() => null);
          let googleImportCount = 0;
          if (hasGoogleImports) {
            const googleCols = await db.all("PRAGMA table_info(google_pickup_imports)").catch(() => []);
            const hasTourCode = googleCols.some((c) => c.name === "tour_code");
            const codeCondition = hasTourCode ? " OR UPPER(TRIM(COALESCE(tour_code,''))) IN (?,?) OR TRIM(COALESCE(tour_code,''))=?" : "";
            const codeParams = hasTourCode ? ["WT-" + id, "WT-" + id, String(id)] : [];
            googleImportCount = (await db.one(
              `SELECT COUNT(*) AS n FROM google_pickup_imports
              WHERE registration_id IN (SELECT id FROM registrations WHERE tour_id=?)${codeCondition}`,
              id,
              ...codeParams
            ))?.n || 0;
            var googleReset = { codeCondition, codeParams, hasTourCode };
          }
          const now = nowIso();
          const statements = [];
          if (hasGoogleImports) {
            statements.push({
              // Keep import records: unlink this tour's registrations and
              // clear a tour_code pointing at the deleted tour. Matched
              // rows return to pending; ignored rows stay ignored.
              sql: `UPDATE google_pickup_imports
                SET status=CASE WHEN status='ignored' THEN 'ignored' ELSE 'pending' END,
                registration_id=NULL,
                ${googleReset.hasTourCode ? "tour_code=CASE WHEN UPPER(TRIM(COALESCE(tour_code,''))) IN (?,?) OR TRIM(COALESCE(tour_code,''))=? THEN '' ELSE tour_code END," : ""}
                updated_at=?
                WHERE registration_id IN (SELECT id FROM registrations WHERE tour_id=?)${googleReset.codeCondition}`,
              params: [...googleReset.hasTourCode ? googleReset.codeParams : [], now, id, ...googleReset.codeParams]
            });
          }
          statements.push(
            { sql: "DELETE FROM pickup_requests WHERE tour_id=?", params: [id] },
            { sql: "DELETE FROM vehicles WHERE tour_id=?", params: [id] }
          );
          if (hasItineraryFiles) statements.push(
            { sql: "DELETE FROM tour_itinerary_chunks WHERE tour_id=?", params: [id] },
            { sql: "DELETE FROM tour_itinerary_files WHERE tour_id=?", params: [id] }
          );
          statements.push(
            { sql: "DELETE FROM registrations WHERE tour_id=?", params: [id] },
            { sql: "DELETE FROM tours WHERE id=?", params: [id] }
          );
          await db.batch(statements);
          await auditSafe(
            db,
            "admin",
            admin.id,
            "delete_tour",
            "tour",
            id,
            {
              title: tour.title,
              status: tour.status,
              registrationCount,
              peopleCount,
              paidDepositCount,
              pickupCount,
              vehicleCount,
              itineraryPdfFilename: itineraryPdf?.filename || null,
              itineraryPdfSize: itineraryPdf?.size || 0,
              googleImportsReset: googleImportCount
            }
          );
          return securityHeaders(json({
            ok: true,
            deleted: true,
            id,
            title: tour.title,
            registrationCount,
            peopleCount,
            paidDepositCount,
            pickupCount,
            vehicleCount,
            itineraryPdfDeleted: !!itineraryPdf,
            googleImportsReset: googleImportCount
          }));
        }
        if (method === "POST" && tourMatch[2] === "status") {
          const status = body.status;
          if (!["draft", "published", "closed", "archived"].includes(status)) throw bad("\u72C0\u614B\u4E0D\u6B63\u78BA");
          if (status === "published" && (!tour.departure_date || !tour.return_date)) throw bad("\u6B64\u5718\u9084\u6C92\u586B\u51FA\u767C\uFF0F\u56DE\u7A0B\u65E5\u671F\uFF0C\u4E0D\u80FD\u767C\u5E03\u958B\u5718\uFF1B\u8ACB\u5148\u7DE8\u8F2F\u586B\u65E5\u671F");
          if (status === "published" && tour.departure_date < taipeiToday()) throw bad("\u6B64\u5718\u51FA\u767C\u65E5\u671F\u5DF2\u904E\uFF0C\u4E0D\u80FD\u767C\u5E03\u958B\u5718\uFF1B\u8ACB\u5148\u7DE8\u8F2F\u6539\u65E5\u671F");
          const count = await db.one("SELECT COUNT(*) AS n FROM registrations WHERE tour_id=?", id);
          await db.run(
            "UPDATE tours SET status=?,registration_open=?,archived_at=?,updated_at=? WHERE id=?",
            status,
            status === "published" ? tour.registration_open : 0,
            status === "archived" ? nowIso() : null,
            nowIso(),
            id
          );
          await auditSafe(db, "admin", admin.id, "status", "tour", id, { status, registrationCount: count.n });
          return securityHeaders(json({ ok: true, registrationCount: count.n }));
        }
      }
      const depMatch = path.match(/^\/api\/admin\/registrations\/(\d+)\/deposit$/);
      if (method === "PUT" && depMatch) {
        if (!["unpaid", "paid", "refunded"].includes(body.deposit_status)) throw bad("\u8A02\u91D1\u72C0\u614B\u4E0D\u6B63\u78BA");
        const r = await db.run("UPDATE registrations SET deposit_status=?,updated_at=? WHERE id=?", body.deposit_status, nowIso(), Number(depMatch[1]));
        if (!r.changes) throw notFound("\u627E\u4E0D\u5230\u767B\u8A18\u8CC7\u6599");
        await auditSafe(db, "admin", admin.id, "deposit", "registration", Number(depMatch[1]), { status: body.deposit_status });
        return securityHeaders(json({ ok: true }));
      }
      const roomPairMatch = path.match(/^\/api\/admin\/registrations\/(\d+)\/room-pair$/);
      if (method === "POST" && roomPairMatch) {
        const id = Number(roomPairMatch[1]);
        const partnerId = toInt(body.partner_id);
        if (!partnerId) throw bad("\u8ACB\u9078\u64C7\u8981\u914D\u5C0D\u7684\u540C\u623F\u5BA2\u4EBA");
        if (partnerId === id) throw bad("\u4E0D\u80FD\u8DDF\u81EA\u5DF1\u914D\u5C0D\uFF0C\u8ACB\u9078\u64C7\u53E6\u4E00\u4F4D\u5BA2\u4EBA");
        const src = await db.one("SELECT * FROM registrations WHERE id=?", id);
        if (!src) throw notFound("\u627E\u4E0D\u5230\u767B\u8A18\u8CC7\u6599");
        const partner = await db.one("SELECT * FROM registrations WHERE id=?", partnerId);
        if (!partner) throw notFound("\u627E\u4E0D\u5230\u8981\u914D\u5C0D\u7684\u5BA2\u4EBA\u767B\u8A18\u8CC7\u6599");
        if (src.tour_id !== partner.tour_id) throw bad("\u4E0D\u540C\u5718\u7684\u5BA2\u4EBA\u4E0D\u80FD\u914D\u5C0D\u540C\u623F\uFF0C\u8ACB\u9078\u64C7\u540C\u4E00\u5718\u7684\u5BA2\u4EBA");
        const warnings = roomPairOverwriteWarnings(src, partner);
        if (warnings.length && body.confirm_overwrite !== true)
          throw new HttpError(409, warnings.join("\uFF1B") + `\u3002\u628A\u300C${src.real_name}\u300D\u548C\u300C${partner.real_name}\u300D\u914D\u6210\u540C\u623F\uFF0C\u6703\u6539\u6389\u539F\u4F86\u7684\u4F4F\u5BBF\u5B89\u6392\uFF08\u539F\u540C\u623F\u8005\u6703\u8B8A\u56DE\u672A\u914D\u5C0D\uFF09\uFF0C\u78BA\u5B9A\u8981\u914D\u5C0D\u55CE\uFF1F`, "room_pair_overwrite_confirm");
        const now = nowIso();
        await db.batch([
          {
            sql: `UPDATE registrations SET room_type='double',roommate_name=?,updated_at=? WHERE id=?`,
            params: [partner.real_name, now, id]
          },
          {
            sql: `UPDATE registrations SET room_type='double',roommate_name=?,updated_at=? WHERE id=?`,
            params: [src.real_name, now, partnerId]
          }
        ]);
        await auditSafe(
          db,
          "admin",
          admin.id,
          "room_pair",
          "registration",
          id,
          { tourId: src.tour_id, registrationIds: [id, partnerId], overwrite: warnings.length > 0 }
        );
        return securityHeaders(json({ ok: true, paired: [id, partnerId] }));
      }
      const regEditMatch = path.match(/^\/api\/admin\/registrations\/(\d+)$/);
      if (method === "DELETE" && regEditMatch) {
        const id = Number(regEditMatch[1]);
        const reg = await db.one(`SELECT r.*,t.title AS tour_title
          FROM registrations r JOIN tours t ON t.id=r.tour_id WHERE r.id=?`, id);
        if (!reg) throw notFound("\u627E\u4E0D\u5230\u767B\u8A18\u8CC7\u6599");
        const pickupCount = (await db.one(
          "SELECT COUNT(*) AS n FROM pickup_requests WHERE registration_id=?",
          id
        ))?.n || 0;
        const hasGoogleImports = !!await db.one(
          "SELECT name FROM sqlite_master WHERE type='table' AND name='google_pickup_imports'"
        ).catch(() => null);
        const googleImportCount = hasGoogleImports ? (await db.one(
          "SELECT COUNT(*) AS n FROM google_pickup_imports WHERE registration_id=?",
          id
        ))?.n || 0 : 0;
        const now = nowIso();
        const statements = [];
        if (hasGoogleImports) statements.push({
          // Keep the import record itself: unlink it and send matched
          // rows back to pending so the leader can re-assign them.
          // Rows already ignored stay ignored, just unlinked.
          sql: `UPDATE google_pickup_imports
            SET status=CASE WHEN status='ignored' THEN 'ignored' ELSE 'pending' END,
            registration_id=NULL,updated_at=? WHERE registration_id=?`,
          params: [now, id]
        });
        statements.push(
          { sql: "DELETE FROM pickup_requests WHERE registration_id=?", params: [id] },
          { sql: "DELETE FROM registrations WHERE id=?", params: [id] }
        );
        const previousSeq = await pickupSequenceSnapshot(db, reg.tour_id);
        await db.batch(statements);
        await normalizePickupSequences(db, reg.tour_id, previousSeq);
        const phoneMasked = maskPhone(reg.phone);
        await auditSafe(
          db,
          "admin",
          admin.id,
          "delete_registration",
          "registration",
          id,
          {
            tourId: reg.tour_id,
            tourTitle: reg.tour_title,
            realName: reg.real_name,
            people: reg.people,
            depositStatus: reg.deposit_status,
            phoneMasked,
            pickupCount,
            googleImportsReset: googleImportCount
          }
        );
        return securityHeaders(json({
          ok: true,
          deleted: true,
          id,
          pickupCount,
          googleImportsReset: googleImportCount
        }));
      }
      const regPickupDeleteMatch = path.match(/^\/api\/admin\/registrations\/(\d+)\/pickup$/);
      if (method === "DELETE" && regPickupDeleteMatch) {
        const id = Number(regPickupDeleteMatch[1]);
        const reg = await db.one(`SELECT r.*,t.title AS tour_title
          FROM registrations r JOIN tours t ON t.id=r.tour_id WHERE r.id=?`, id);
        if (!reg) throw notFound("\u627E\u4E0D\u5230\u767B\u8A18\u8CC7\u6599");
        const pickupRows = await db.all(
          "SELECT * FROM pickup_requests WHERE registration_id=?",
          id
        );
        if (!pickupRows.length) throw notFound("\u627E\u4E0D\u5230\u63A5\u9001\u8CC7\u6599");
        const hasGoogleImports = !!await db.one(
          "SELECT name FROM sqlite_master WHERE type='table' AND name='google_pickup_imports'"
        ).catch(() => null);
        const googleImportCount = hasGoogleImports ? (await db.one(
          "SELECT COUNT(*) AS n FROM google_pickup_imports WHERE registration_id=?",
          id
        ))?.n || 0 : 0;
        const now = nowIso();
        const statements = [];
        if (hasGoogleImports) statements.push({
          sql: `UPDATE google_pickup_imports
            SET status=CASE WHEN status='ignored' THEN 'ignored' ELSE 'pending' END,
            registration_id=NULL,updated_at=? WHERE registration_id=?`,
          params: [now, id]
        });
        statements.push(
          // Both legs go together (round trip is bound); deleting the
          // rows releases any assigned vehicle seats automatically.
          { sql: "DELETE FROM pickup_requests WHERE registration_id=?", params: [id] },
          // Registration itself stays. pickup_needed=-1 reads as
          // not-filled, and the address lived on the deleted rows.
          {
            sql: "UPDATE registrations SET pickup_needed=-1,updated_at=? WHERE id=?",
            params: [now, id]
          }
        );
        const previousSeq = await pickupSequenceSnapshot(db, reg.tour_id);
        await db.batch(statements);
        await normalizePickupSequences(db, reg.tour_id, previousSeq);
        await auditSafe(
          db,
          "admin",
          admin.id,
          "delete_pickup",
          "registration",
          id,
          {
            tourId: reg.tour_id,
            tourTitle: reg.tour_title,
            realName: reg.real_name,
            people: reg.people,
            phoneMasked: maskPhone(reg.phone),
            pickupCount: pickupRows.length,
            assignedCount: pickupRows.filter((p) => p.status === "assigned" && p.vehicle_id).length,
            googleImportsReset: googleImportCount
          }
        );
        return securityHeaders(json({
          ok: true,
          deleted: true,
          id,
          pickupCount: pickupRows.length,
          googleImportsReset: googleImportCount
        }));
      }
      if (method === "PUT" && regPickupDeleteMatch) {
        const id = Number(regPickupDeleteMatch[1]);
        const reg = await db.one(`SELECT r.*,t.title AS tour_title
          FROM registrations r JOIN tours t ON t.id=r.tour_id WHERE r.id=?`, id);
        if (!reg) throw notFound("\u627E\u4E0D\u5230\u767B\u8A18\u8CC7\u6599");
        assertTourPickupOpen(await db.one("SELECT * FROM tours WHERE id=?", reg.tour_id));
        const existingRows = await db.all(
          "SELECT * FROM pickup_requests WHERE registration_id=?",
          id
        );
        const { statements, needType, addressChanged, detailsChanged } = pickupBothStatements({ reg, body, existingRows, allowBlankAddress: true });
        const previousSeq = await pickupSequenceSnapshot(db, reg.tour_id);
        await db.batch(statements);
        await normalizePickupSequences(db, reg.tour_id, previousSeq);
        const saved = (await db.all(
          "SELECT * FROM pickup_requests WHERE registration_id=? ORDER BY leg DESC",
          id
        )).map(pickupView);
        await auditSafe(
          db,
          "admin",
          admin.id,
          "update_pickup",
          "registration",
          id,
          {
            tourId: reg.tour_id,
            tourTitle: reg.tour_title,
            realName: reg.real_name,
            needType,
            addressChanged,
            detailsChanged,
            phoneMasked: maskPhone(reg.phone)
          }
        );
        return securityHeaders(json({ ok: true, pickups: saved, needType, addressChanged }));
      }
      if (method === "PUT" && regEditMatch) {
        const id = Number(regEditMatch[1]);
        const reg = await db.one("SELECT r.*,t.departure_date AS tour_departure_date FROM registrations r JOIN tours t ON t.id=r.tour_id WHERE r.id=?", id);
        if (!reg) throw notFound("\u627E\u4E0D\u5230\u767B\u8A18\u8CC7\u6599");
        const realName = cleanText(body.real_name, 80);
        if (!realName) throw bad("\u8ACB\u586B\u5831\u540D\u59D3\u540D\uFF08\u672C\u540D\uFF09");
        const phone = normalizePhone(body.phone);
        if (!validTaiwanMobile(phone)) throw bad("\u624B\u6A5F\u865F\u78BC\u683C\u5F0F\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u586B 09 \u958B\u982D 10 \u78BC");
        const people = toInt(body.people, reg.people);
        if (people < 1 || people > 20) throw bad("\u53C3\u52A0\u4EBA\u6578\u9700\u4ECB\u65BC 1 \u5230 20");
        for (const [statusKey, expiryKey, label] of [["passport_status", "passport_expiry", "\u8B77\u7167"], ["taiwan_permit_status", "taiwan_permit_expiry", "\u53F0\u80DE\u8B49"]]) {
          if (!DOC_STATUSES.includes(cleanText(body[statusKey], 80))) throw bad(label + "\u72C0\u614B\u4E0D\u6B63\u78BA");
          cleanDateField(body[expiryKey], label + "\u6548\u671F");
        }
        const passportNumber = cleanDocNumber(body.passport_number, "\u8B77\u7167");
        const permitNumber = cleanDocNumber(body.taiwan_permit_number, "\u53F0\u80DE\u8B49");
        const companionsInput = validateCompanions(body.companions_detail, people, { allowNumbers: true });
        const compAssessed = assessCompanions(companionsInput, reg.tour_departure_date);
        const companionsStored = companionsForStorage(compAssessed.companions);
        const passport = assessPassport(body.passport_status, body.passport_expiry, reg.tour_departure_date, "\u8B77\u7167");
        const permit = assessPassport(body.taiwan_permit_status, body.taiwan_permit_expiry, reg.tour_departure_date, "\u53F0\u80DE\u8B49");
        const dietaryField = await db.one("SELECT * FROM form_fields WHERE field_key='dietary'");
        const dietaryOptions = dietaryField ? parseJson(dietaryField.options_json, []) : [];
        const dietary = (Array.isArray(body.dietary) ? body.dietary : body.dietary ? [body.dietary] : []).map((x) => cleanText(x, 80)).filter(Boolean);
        if (dietaryOptions.length && dietary.some((x) => !dietaryOptions.map(String).includes(x))) throw bad("\u98F2\u98DF\u7981\u5FCC\u9078\u9805\u4E0D\u6B63\u78BA");
        const depositStatus = body.deposit_status === void 0 ? reg.deposit_status : body.deposit_status;
        if (!["unpaid", "paid", "refunded"].includes(depositStatus)) throw bad("\u8A02\u91D1\u72C0\u614B\u4E0D\u6B63\u78BA");
        const room = validateRoom(body, reg);
        if (room.room_type === "double" && normName(room.roommate_name) === normName(realName)) throw bad("\u540C\u623F\u5BA2\u4EBA\u4E0D\u80FD\u586B\u81EA\u5DF1\uFF0C\u8ACB\u586B\u5C0D\u65B9\u59D3\u540D");
        const pickupNeed = parsePickupNeed(body);
        const editStatements = [{
          sql: `UPDATE registrations SET real_name=?,phone=?,people=?,companions=?,companions_json=?,
          passport_status=?,passport_expiry=?,passport_number=?,taiwan_permit_status=?,taiwan_permit_expiry=?,taiwan_permit_number=?,
          dietary_json=?,note=?,deposit_status=?,room_type=?,roommate_name=?,pickup_needed=?,updated_at=? WHERE id=?`,
          params: [
            realName,
            phone,
            people,
            companionsSummary(companionsStored),
            JSON.stringify(companionsStored),
            passport.status,
            cleanText(body.passport_expiry, 20) || null,
            passportNumber || null,
            permit.status,
            cleanText(body.taiwan_permit_expiry, 20) || null,
            permitNumber || null,
            JSON.stringify(dietary),
            cleanText(body.note, 1e3),
            depositStatus,
            room.room_type,
            room.roommate_name,
            pickupNeed.specified ? pickupNeed.needed : reg.pickup_needed ?? null,
            nowIso(),
            id
          ]
        }];
        if (pickupNeed.specified) {
          const existingPickups = await db.all("SELECT * FROM pickup_requests WHERE registration_id=?", id);
          editStatements.push(...pickupSyncStatements({
            registrationId: id,
            tourId: reg.tour_id,
            customerId: reg.customer_id,
            people,
            need: pickupNeed,
            existingRows: existingPickups
          }));
        }
        await db.batch(editStatements);
        await auditSafe(
          db,
          "admin",
          admin.id,
          "update_registration",
          "registration",
          id,
          {
            tourId: reg.tour_id,
            people,
            companions: companionsStored.length,
            passportNumberSet: !!passportNumber,
            permitNumberSet: !!permitNumber
          }
        );
        if (body.deposit_status !== void 0)
          await auditSafe(db, "admin", admin.id, "deposit", "registration", id, { status: depositStatus });
        return securityHeaders(json({
          ok: true,
          passportWarnings: [passport.warning, permit.warning, ...compAssessed.warnings].filter(Boolean)
        }));
      }
      if (method === "POST" && path === "/api/admin/registrations/manual") {
        const tourId = toInt(body.tour_id);
        const tour = tourId ? await db.one("SELECT * FROM tours WHERE id=?", tourId) : null;
        if (!tour) throw bad("\u8ACB\u9078\u64C7\u65C5\u904A\u5718");
        if (tour.status === "archived") throw bad("\u6B64\u5718\u5DF2\u5C01\u5B58\uFF0C\u4E0D\u80FD\u65B0\u589E\u767B\u8A18");
        const realName = cleanText(body.real_name, 80);
        if (!realName) throw bad("\u8ACB\u586B\u5831\u540D\u59D3\u540D\uFF08\u672C\u540D\uFF09");
        const phone = normalizePhone(body.phone);
        if (!validTaiwanMobile(phone)) throw bad("\u624B\u6A5F\u865F\u78BC\u683C\u5F0F\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u586B 09 \u958B\u982D 10 \u78BC");
        const people = toInt(body.people, 1);
        if (people < 1 || people > 20) throw bad("\u53C3\u52A0\u4EBA\u6578\u9700\u4ECB\u65BC 1 \u5230 20");
        for (const [statusKey, expiryKey, label] of [["passport_status", "passport_expiry", "\u8B77\u7167"], ["taiwan_permit_status", "taiwan_permit_expiry", "\u53F0\u80DE\u8B49"]]) {
          if (!DOC_STATUSES.includes(cleanText(body[statusKey], 80))) throw bad(label + "\u72C0\u614B\u4E0D\u6B63\u78BA");
          cleanDateField(body[expiryKey], label + "\u6548\u671F");
        }
        const passportNumber = cleanDocNumber(body.passport_number, "\u8B77\u7167");
        const permitNumber = cleanDocNumber(body.taiwan_permit_number, "\u53F0\u80DE\u8B49");
        const pickupOnly = body.pickup_only === true;
        const companionsInput = pickupOnly && !body.companions_detail ? [] : validateCompanions(body.companions_detail, people, { allowNumbers: true });
        const compAssessed = assessCompanions(companionsInput, tour.departure_date);
        const companionsStored = companionsForStorage(compAssessed.companions);
        const passport = assessPassport(body.passport_status, body.passport_expiry, tour.departure_date, "\u8B77\u7167");
        const permit = assessPassport(body.taiwan_permit_status, body.taiwan_permit_expiry, tour.departure_date, "\u53F0\u80DE\u8B49");
        const dietaryField = await db.one("SELECT * FROM form_fields WHERE field_key='dietary'");
        const dietaryOptions = dietaryField ? parseJson(dietaryField.options_json, []) : [];
        const dietary = (Array.isArray(body.dietary) ? body.dietary : body.dietary ? [body.dietary] : []).map((x) => cleanText(x, 80)).filter(Boolean);
        if (dietaryOptions.length && dietary.some((x) => !dietaryOptions.map(String).includes(x))) throw bad("\u98F2\u98DF\u7981\u5FCC\u9078\u9805\u4E0D\u6B63\u78BA");
        const depositStatus = body.deposit_status === void 0 ? "unpaid" : body.deposit_status;
        if (!["unpaid", "paid", "refunded"].includes(depositStatus)) throw bad("\u8A02\u91D1\u72C0\u614B\u4E0D\u6B63\u78BA");
        const room = validateRoom(body);
        if (room.room_type === "double" && normName(room.roommate_name) === normName(realName)) throw bad("\u540C\u623F\u5BA2\u4EBA\u4E0D\u80FD\u586B\u81EA\u5DF1\uFF0C\u8ACB\u586B\u5C0D\u65B9\u59D3\u540D");
        const pickupNeed = parsePickupNeed(body);
        let pickup = null;
        if (pickupNeed.specified) {
          pickup = {
            need: pickupNeed,
            outPeople: toInt(body.pickup_out_people, people),
            outLuggage: toInt(body.pickup_out_luggage, 0),
            backPeople: toInt(body.pickup_back_people, people),
            backLuggage: toInt(body.pickup_back_luggage, 0),
            special: JSON.stringify(Array.isArray(body.pickup_special) ? body.pickup_special.map((x) => cleanText(x, 80)).filter(Boolean) : []),
            note: cleanText(body.pickup_note, 500)
          };
          for (const [pp, ll] of [[pickup.outPeople, pickup.outLuggage], [pickup.backPeople, pickup.backLuggage]]) {
            if (pp < 1 || pp > 30) throw bad("\u642D\u8ECA\u4EBA\u6578\u4E0D\u6B63\u78BA");
            if (ll < 0 || ll > 50) throw bad("\u884C\u674E\u4EF6\u6578\u4E0D\u6B63\u78BA");
          }
        }
        const dup = await db.one("SELECT r.id,r.real_name FROM registrations r WHERE r.tour_id=? AND r.phone=?", tourId, phone);
        if (dup && !body.force)
          throw new HttpError(409, `\u6B64\u5718\u5DF2\u6709\u76F8\u540C\u624B\u6A5F\u7684\u767B\u8A18\uFF08${dup.real_name}\uFF09\uFF0C\u662F\u5426\u91CD\u8907\u767B\u8A18\uFF1F\u82E5\u662F\u540C\u4E00\u4F4D\u5BA2\u4EBA\uFF0C\u8ACB\u53D6\u6D88\u5F8C\u5230\u767B\u8A18\u540D\u55AE\u7DE8\u8F2F\u65E2\u6709\u5BA2\u4EBA\uFF1B\u78BA\u5B9A\u662F\u53E6\u4E00\u7D44\u5BA2\u4EBA\u518D\u5F37\u5236\u65B0\u589E`, "duplicate_manual");
        const cust = await db.run(
          `INSERT INTO customers(line_user_id,display_name,picture_url,follow_status,last_seen_at,created_at,updated_at)
          VALUES(?,'\u624B\u52D5\u767B\u8A18',NULL,'unknown',?,?,?)`,
          "manual:" + crypto.randomUUID(),
          nowIso(),
          nowIso(),
          nowIso()
        );
        const reg = await db.run(
          `INSERT INTO registrations(tour_id,customer_id,real_name,phone,people,companions,companions_json,
          passport_status,passport_expiry,passport_number,taiwan_permit_status,taiwan_permit_expiry,taiwan_permit_number,
          dietary_json,note,custom_answers_json,deposit_status,room_type,roommate_name,pickup_needed,created_at,updated_at)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
          tourId,
          cust.lastRowId,
          realName,
          phone,
          people,
          companionsSummary(companionsStored),
          JSON.stringify(companionsStored),
          passport.status,
          cleanText(body.passport_expiry, 20) || null,
          passportNumber || null,
          permit.status,
          cleanText(body.taiwan_permit_expiry, 20) || null,
          permitNumber || null,
          JSON.stringify(dietary),
          cleanText(body.note, 1e3),
          "{}",
          depositStatus,
          room.room_type,
          room.roommate_name,
          pickup ? pickup.need.needed : null,
          nowIso(),
          nowIso()
        );
        if (pickup) {
          await db.batch(pickupSyncStatements({
            registrationId: reg.lastRowId,
            tourId,
            customerId: cust.lastRowId,
            people,
            need: pickup.need,
            existingRows: [],
            legDetails: {
              out: { people: pickup.outPeople, luggage: pickup.outLuggage, special: pickup.special, note: pickup.note },
              back: { people: pickup.backPeople, luggage: pickup.backLuggage, special: pickup.special, note: pickup.note }
            }
          }));
        }
        await auditSafe(
          db,
          "admin",
          admin.id,
          "manual_register",
          "registration",
          reg.lastRowId,
          {
            tourId,
            people,
            companions: companionsStored.length,
            pickup: !!pickup,
            pickupOnly,
            passportNumberSet: !!passportNumber,
            permitNumberSet: !!permitNumber
          }
        );
        return securityHeaders(json({
          ok: true,
          id: reg.lastRowId,
          customerId: cust.lastRowId,
          passportWarnings: [passport.warning, permit.warning, ...compAssessed.warnings].filter(Boolean)
        }, 201));
      }
      async function sendRecipients(kind, tourIds) {
        const devFilter = env.ENVIRONMENT === "production" ? " AND line_user_id NOT LIKE 'dev:%'" : "";
        if (kind === "announcement") {
          const recipients2 = await db.all(`SELECT id,line_user_id,display_name FROM customers WHERE follow_status!='blocked' AND line_user_id NOT LIKE 'manual:%'${devFilter} ORDER BY id`);
          const blocked2 = await db.one(`SELECT COUNT(*) AS n FROM customers WHERE follow_status='blocked' AND line_user_id NOT LIKE 'manual:%'${devFilter}`);
          const manual2 = await db.one("SELECT COUNT(*) AS n FROM customers WHERE line_user_id LIKE 'manual:%'");
          return { recipients: recipients2, blockedExcluded: blocked2?.n || 0, manualExcluded: manual2?.n || 0 };
        }
        if (!tourIds.length) throw bad("\u5718\u8CBB\uFF0F\u65C5\u904A\u5718\u901A\u77E5\u8ACB\u81F3\u5C11\u52FE\u9078\u4E00\u500B\u5718");
        const marks = tourIds.map(() => "?").join(",");
        const devFilterC = env.ENVIRONMENT === "production" ? " AND c.line_user_id NOT LIKE 'dev:%'" : "";
        const recipients = await db.all(`SELECT DISTINCT c.id,c.line_user_id,c.display_name FROM registrations r
          JOIN customers c ON c.id=r.customer_id WHERE r.tour_id IN (${marks}) AND c.follow_status!='blocked' AND c.line_user_id NOT LIKE 'manual:%'${devFilterC}`, ...tourIds);
        const blocked = await db.one(`SELECT COUNT(DISTINCT c.id) AS n FROM registrations r
          JOIN customers c ON c.id=r.customer_id WHERE r.tour_id IN (${marks}) AND c.follow_status='blocked' AND c.line_user_id NOT LIKE 'manual:%'${devFilterC}`, ...tourIds);
        const manual = await db.one(`SELECT COUNT(DISTINCT c.id) AS n FROM registrations r
          JOIN customers c ON c.id=r.customer_id WHERE r.tour_id IN (${marks}) AND c.line_user_id LIKE 'manual:%'`, ...tourIds);
        return { recipients, blockedExcluded: blocked?.n || 0, manualExcluded: manual?.n || 0 };
      }
      const PRICE_PATTERN = /(團費|價格|費用|售價|NT\$|新台幣|\$\s?\d|\d{1,3}(,\d{3})+|\d[\d,]*\s*(元|塊|萬)|[一二三四五六七八九十百千萬億兩]+\s*(元|塊|萬))/;
      async function campaignResult(campaignId) {
        const counts = await db.all("SELECT status,COUNT(*) AS n FROM deliveries WHERE campaign_id=? GROUP BY status", campaignId);
        const by = Object.fromEntries(counts.map((c) => [c.status, c.n]));
        return { ok: true, campaignId, sent: by.sent || 0, failed: by.failed || 0, blocked: by.blocked || 0, idempotent: true };
      }
      if (method === "POST" && (path === "/api/admin/send/preview" || path === "/api/admin/send")) {
        if (!["announcement", "tour_notice"].includes(body.kind)) throw bad("\u767C\u9001\u7A2E\u985E\u4E0D\u6B63\u78BA");
        const kind = body.kind;
        const tourIds = [...new Set((body.tour_ids || []).map(Number).filter(Boolean))];
        const title = cleanText(body.title, 120);
        const text = cleanText(body.body, 4500);
        if (!text) throw bad("\u8ACB\u586B\u8A0A\u606F\u5167\u5BB9");
        const warnings = [];
        if (kind === "announcement" && PRICE_PATTERN.test(title + text)) warnings.push("\u65B0\u5718\u9810\u544A\u7591\u4F3C\u5305\u542B\u50F9\u683C\uFF0C\u8ACB\u79FB\u9664\u5718\u8CBB\u8CC7\u8A0A\uFF1B\u5718\u8CBB\u53EA\u79C1\u8A0A\u5DF2\u767B\u8A18\u8005\u3002");
        const { recipients, blockedExcluded, manualExcluded } = await sendRecipients(kind, tourIds);
        const usage = await usageInfo(db, env);
        if (path.endsWith("/preview")) {
          return securityHeaders(json({
            recipientCount: recipients.length,
            blockedExcluded,
            manualExcluded,
            warnings,
            lineRemainingEstimate: usage.lineRemainingEstimate,
            enoughQuotaEstimate: recipients.length <= usage.lineRemainingEstimate
          }));
        }
        const idempotencyKey = cleanText(body.idempotency_key, 200) || null;
        if (idempotencyKey) {
          const existing = await db.one("SELECT id FROM campaigns WHERE idempotency_key=?", idempotencyKey);
          if (existing) return securityHeaders(json(await campaignResult(existing.id)));
        }
        if (warnings.length && !body.confirm_price_warning) throw bad(warnings[0]);
        if (recipients.length > usage.lineRemainingEstimate && !body.confirm_over_quota) {
          const err = new HttpError(
            409,
            `\u6536\u4EF6\u4EBA ${recipients.length} \u4EBA\u8D85\u904E\u672C\u6708\u514D\u8CBB\u984D\u5EA6\u9810\u4F30\u5269\u9918 ${usage.lineRemainingEstimate} \u5247\uFF0C\u9001\u51FA\u53EF\u80FD\u7522\u751F\u8CBB\u7528\uFF1B\u78BA\u8A8D\u8981\u9001\u8ACB\u52FE\u9078\u8D85\u984D\u78BA\u8A8D`,
            "over_quota"
          );
          err.data = { recipientCount: recipients.length, lineRemainingEstimate: usage.lineRemainingEstimate, blockedExcluded, manualExcluded };
          throw err;
        }
        if (!env.LINE_CHANNEL_ACCESS_TOKEN) throw new HttpError(503, "Messaging API token \u5C1A\u672A\u8A2D\u5B9A\uFF0C\u8A0A\u606F\u672A\u9001\u51FA", "line_token_missing");
        const fullText = title ? `${title}

${text}` : text;
        let camp;
        try {
          camp = await db.run(`INSERT INTO campaigns(kind,title,body,tour_ids_json,recipient_count,status,created_by,created_at,idempotency_key)
            VALUES(?,?,?,?,?,'sending',?,?,?)`, kind, title, fullText, JSON.stringify(tourIds), recipients.length, admin.id, nowIso(), idempotencyKey);
        } catch (err) {
          if (idempotencyKey && /UNIQUE|unique/i.test(String(err.message || err))) {
            const existing = await db.one("SELECT id FROM campaigns WHERE idempotency_key=?", idempotencyKey);
            if (existing) return securityHeaders(json(await campaignResult(existing.id)));
          }
          throw err;
        }
        let sent = 0, failed = 0, blocked = 0;
        for (const c of recipients) {
          try {
            await pushLineMessage(
              env,
              c.line_user_id,
              fullText,
              await retryKeyUuid(`send:${idempotencyKey || camp.lastRowId}:${c.id}`)
            );
            sent++;
            await db.run(
              `INSERT INTO deliveries(campaign_id,customer_id,line_user_id,status,created_at,sent_at) VALUES(?,?,?,'sent',?,?)`,
              camp.lastRowId,
              c.id,
              c.line_user_id,
              nowIso(),
              nowIso()
            );
          } catch (err) {
            const isBlocked = err.code === "line_blocked";
            if (isBlocked) blocked++;
            else failed++;
            await db.run(
              `INSERT INTO deliveries(campaign_id,customer_id,line_user_id,status,error,created_at) VALUES(?,?,?,?,?,?)`,
              camp.lastRowId,
              c.id,
              c.line_user_id,
              isBlocked ? "blocked" : "failed",
              String(err.message).slice(0, 500),
              nowIso()
            );
            if (isBlocked) await db.run("UPDATE customers SET follow_status='blocked',updated_at=? WHERE id=?", nowIso(), c.id);
          }
        }
        const status = failed + blocked === 0 ? "completed" : sent ? "partial" : "failed";
        await db.run("UPDATE campaigns SET status=? WHERE id=?", status, camp.lastRowId);
        await auditSafe(db, "admin", admin.id, "send", "campaign", camp.lastRowId, { kind, tourIds, sent, failed, blocked });
        return securityHeaders(json({ ok: true, campaignId: camp.lastRowId, sent, failed, blocked, blockedExcluded, manualExcluded }));
      }
      if (method === "POST" && path === "/api/admin/pickup-sheet-defaults") {
        const before = await pickupSheetDefaults(db);
        const defaults = cleanPickupSheetDefaults(body);
        const changed = PICKUP_SHEET_DEFAULT_FIELDS.map(([k]) => k).filter((k) => defaults[k] !== before[k]);
        const statements = [{
          sql: "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
          params: [PICKUP_SHEET_DEFAULTS_KEY, JSON.stringify(defaults)]
        }];
        if (changed.length) {
          const blankCond = changed.map((k) => `COALESCE(TRIM(t.${k}),'')=''`).join(" OR ");
          statements.push({
            sql: `UPDATE pickup_requests SET notified_at=NULL,acknowledged_at=NULL,updated_at=?
            WHERE status='assigned' AND (notified_at IS NOT NULL OR acknowledged_at IS NOT NULL)
            AND tour_id IN (SELECT t.id FROM tours t WHERE t.status<>'archived' AND (${blankCond}))`,
            params: [nowIso()]
          });
        }
        await db.batch(statements);
        await auditSafe(
          db,
          "admin",
          admin.id,
          "pickup_sheet_defaults",
          "settings",
          null,
          { fieldsSet: PICKUP_SHEET_DEFAULT_FIELDS.map(([k]) => k).filter((k) => defaults[k]), changed }
        );
        return securityHeaders(json({ ok: true, pickupSheetDefaults: defaults, changed }));
      }
      if (method === "POST" && path === "/api/admin/google-form-settings") {
        let formUrl = cleanText(body.form_url, 2e3);
        let entryRaw = cleanText(body.entry_id, 2e3);
        const entryInUrl = (formUrl + " " + entryRaw).match(/entry\.(\d+)=/);
        const entryDigits = entryRaw.match(/^(?:entry\.)?(\d+)$/);
        const entryId = entryDigits ? entryDigits[1] : entryInUrl ? entryInUrl[1] : "";
        if (formUrl) {
          let u;
          try {
            u = new URL(formUrl);
          } catch {
            throw bad("\u8868\u55AE\u9023\u7D50\u683C\u5F0F\u4E0D\u6B63\u78BA\uFF0C\u8ACB\u8CBC\u5B8C\u6574\u7684 Google \u8868\u55AE\u9023\u7D50");
          }
          if (u.protocol !== "https:" || !["docs.google.com", "forms.gle"].includes(u.hostname) || u.hostname === "docs.google.com" && !/^\/forms\//.test(u.pathname)) {
            throw bad("\u8ACB\u8CBC Google \u8868\u55AE\u9023\u7D50\uFF08docs.google.com/forms \u958B\u982D\uFF09\uFF0C\u4E0D\u8981\u8CBC\u8A66\u7B97\u8868\u6216\u7DE8\u8F2F\u9023\u7D50");
          }
          for (const k of [...u.searchParams.keys()]) if (k === "usp" || k.startsWith("entry.")) u.searchParams.delete(k);
          formUrl = u.toString();
        }
        if (formUrl && !entryId || !formUrl && entryId) {
          throw bad("\u8868\u55AE\u9023\u7D50\u548C\u65C5\u904A\u5718\u4EE3\u78BC\u6B04\u4F4D entry ID \u8981\u4E00\u8D77\u586B\uFF1B\u627E entry ID\uFF1A\u8868\u55AE\u53F3\u4E0A\u300C\u22EE\u300D\u2192\u300C\u53D6\u5F97\u9810\u5148\u586B\u5165\u7684\u9023\u7D50\u300D\uFF0C\u5728\u4EE3\u78BC\u6B04\u4F4D\uFF08\u5DF2\u7D93\u8A2D\u5B9A\u597D\u7684\u8868\u55AE\u4E0D\u7528\u6539\u6A19\u984C\uFF09\u96A8\u4FBF\u586B\u4E00\u500B\u5B57\u7522\u751F\u9023\u7D50\uFF0C\u9023\u7D50\u88E1 entry. \u5F8C\u9762\u7684\u6578\u5B57\u5C31\u662F");
        }
        await db.batch([
          { sql: "INSERT INTO settings(key,value) VALUES('google_pickup_form_url',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params: [formUrl] },
          { sql: "INSERT INTO settings(key,value) VALUES('google_pickup_tour_entry_id',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params: [entryId] }
        ]);
        await auditSafe(db, "admin", admin.id, "google_form_settings", "settings", null, { configured: !!formUrl });
        return securityHeaders(json({ ok: true, formUrl, entryId }));
      }
      const googleImportMatch = path.match(/^\/api\/admin\/google-imports\/(\d+)\/(assign|ignore)$/);
      if (method === "POST" && googleImportMatch) {
        const importId = Number(googleImportMatch[1]);
        const row = await db.one("SELECT * FROM google_pickup_imports WHERE id=?", importId);
        if (!row) throw notFound("\u627E\u4E0D\u5230\u9019\u7B46 Google \u8868\u55AE\u7D00\u9304");
        if (googleImportMatch[2] === "ignore") {
          if (row.status === "matched") throw bad("\u9019\u7B46\u5DF2\u914D\u5C0D\u5230\u5BA2\u4EBA\uFF0C\u4E0D\u80FD\u5FFD\u7565");
          await db.run("UPDATE google_pickup_imports SET status='ignored',registration_id=NULL,updated_at=? WHERE id=?", nowIso(), importId);
          await auditSafe(db, "admin", admin.id, "google_import_ignore", "google_pickup_import", importId, {});
          return securityHeaders(json({ ok: true, status: "ignored" }));
        }
        if (row.status === "matched") throw bad("\u9019\u7B46\u5DF2\u914D\u5C0D\u5230\u5BA2\u4EBA\uFF0C\u4E0D\u7528\u518D\u6307\u5B9A");
        const reg = await db.one(
          `SELECT r.id,r.tour_id,r.customer_id,r.real_name,t.title AS tour_title,
            t.status,t.return_date FROM registrations r JOIN tours t ON t.id=r.tour_id WHERE r.id=?`,
          toInt(body.registration_id, 0)
        );
        if (!reg) throw bad("\u8ACB\u9078\u64C7\u8981\u6307\u5B9A\u7684\u767B\u8A18\u5BA2\u4EBA");
        assertTourPickupOpen(reg);
        const data = { need_pickup: row.need_pickup, address: row.address, people: row.people, luggage: row.luggage, note: row.note };
        await db.batch(await googleApplyStatements(db, data, reg, importId));
        await auditSafe(
          db,
          "admin",
          admin.id,
          "google_import_assign",
          "google_pickup_import",
          importId,
          { registrationId: reg.id, tourId: reg.tour_id }
        );
        return securityHeaders(json({ ok: true, status: "matched", registrationId: reg.id, tourTitle: reg.tour_title }));
      }
      if (method === "POST" && path === "/api/admin/driver-templates" || method === "PUT" && /^\/api\/admin\/driver-templates\/\d+$/.test(path)) {
        const id = method === "PUT" ? Number(path.split("/").pop()) : null;
        const existing = id ? await db.one("SELECT * FROM driver_templates WHERE id=?", id) : null;
        if (id && !existing) throw notFound("\u627E\u4E0D\u5230\u53F8\u6A5F\u7BC4\u672C");
        if (body.active !== void 0 && Object.keys(body).length === 1) {
          await db.run("UPDATE driver_templates SET active=?,updated_at=? WHERE id=?", body.active ? 1 : 0, nowIso(), id);
          await auditSafe(db, "admin", admin.id, body.active ? "activate" : "deactivate", "driver_template", id, {});
          return securityHeaders(json({ ok: true }));
        }
        const name = cleanText(body.name, 80), phone = cleanText(body.phone, 40), vehicleType = cleanText(body.vehicle_type, 80), plate = cleanText(body.plate, 30).toUpperCase();
        const tplSeats = body.seats === null || body.seats === "" || body.seats === void 0 ? null : toInt(body.seats);
        if (tplSeats !== null && (tplSeats < 1 || tplSeats > 100)) throw bad("\u5EA7\u4F4D\u6578\u4E0D\u6B63\u78BA");
        if (!name || !phone || !plate) throw bad("\u53F8\u6A5F\u59D3\u540D\u3001\u96FB\u8A71\u3001\u8ECA\u724C\u90FD\u8981\u586B");
        const dup = await db.one("SELECT * FROM driver_templates WHERE (phone=? OR plate=?) AND id IS NOT ?", phone, plate, id);
        if (dup && !body.force) throw new HttpError(409, `\u96FB\u8A71\u6216\u8ECA\u724C\u8207\u300C${dup.name}\u300D\u7BC4\u672C\u91CD\u8907\uFF0C\u8ACB\u78BA\u8A8D\u662F\u5426\u540C\u4E00\u4F4D\u53F8\u6A5F`, "duplicate_template");
        if (id) {
          await db.run(
            `UPDATE driver_templates SET name=?,phone=?,vehicle_type=?,plate=?,seats=?,note=?,updated_at=? WHERE id=?`,
            name,
            phone,
            vehicleType,
            plate,
            tplSeats,
            cleanText(body.note, 500),
            nowIso(),
            id
          );
          await auditSafe(db, "admin", admin.id, "update", "driver_template", id, { name, plate });
          return securityHeaders(json({ ok: true, id }));
        }
        const r = await db.run(`INSERT INTO driver_templates(name,phone,vehicle_type,plate,seats,note,active,created_at,updated_at)
          VALUES(?,?,?,?,?,?,1,?,?)`, name, phone, vehicleType, plate, tplSeats, cleanText(body.note, 500), nowIso(), nowIso());
        await auditSafe(db, "admin", admin.id, "create", "driver_template", r.lastRowId, { name, plate });
        return securityHeaders(json({ ok: true, id: r.lastRowId }, 201));
      }
      if (method === "POST" && path === "/api/admin/vehicles") {
        const tourId = toInt(body.tour_id);
        const leg = body.leg;
        if (!tourId || !["out", "back"].includes(leg)) throw bad("\u65C5\u904A\u5718\u6216\u6BB5\u5225\u4E0D\u6B63\u78BA");
        const tour = await db.one("SELECT * FROM tours WHERE id=?", tourId);
        if (!tour) throw notFound("\u627E\u4E0D\u5230\u65C5\u904A\u5718");
        assertTourPickupOpen(tour);
        const vehicleNo = cleanText(body.vehicle_no, 40), vehicleType = cleanText(body.vehicle_type, 80), plate = cleanText(body.plate, 30).toUpperCase();
        const driverName = cleanText(body.driver_name, 80), driverPhone = cleanText(body.driver_phone, 40);
        if (!vehicleNo || !plate || !driverName || !driverPhone) throw bad("\u7B2C\u5E7E\u8ECA\u3001\u8ECA\u724C\u3001\u53F8\u6A5F\u59D3\u540D\u3001\u53F8\u6A5F\u96FB\u8A71\u90FD\u8981\u586B\uFF08\u8ECA\u578B\u9078\u586B\uFF09");
        assertVehicleNoAllowed(vehicleNo);
        const vehSeats = body.seats === null || body.seats === "" || body.seats === void 0 ? null : toInt(body.seats);
        if (vehSeats !== null && (vehSeats < 1 || vehSeats > 100)) throw bad("\u5EA7\u4F4D\u6578\u4E0D\u6B63\u78BA");
        const templateId = toInt(body.template_id);
        if (templateId && !await db.one("SELECT id FROM driver_templates WHERE id=?", templateId)) throw bad("\u5E38\u7528\u53F8\u6A5F\u7BC4\u672C\u4E0D\u5B58\u5728");
        const draft = {
          tour_id: tourId,
          leg,
          vehicle_no: vehicleNo,
          vehicle_type: vehicleType,
          plate,
          driver_name: driverName,
          driver_phone: driverPhone,
          seats: vehSeats,
          template_id: templateId
        };
        const dupPlate = await db.one("SELECT * FROM vehicles WHERE tour_id=? AND leg=? AND UPPER(plate)=?", tourId, leg, plate);
        const otherDupPlate = await db.one(
          "SELECT * FROM vehicles WHERE tour_id=? AND leg=? AND UPPER(plate)=?",
          tourId,
          otherPickupLeg(leg),
          plate
        );
        if (dupPlate && sameVehicleIdentity(dupPlate, draft)) {
          const counterpart = await ensureVehicleCounterpart(db, dupPlate);
          return securityHeaders(json({ ok: true, id: dupPlate.id, counterpart_id: counterpart.id, synced: true }, 201));
        }
        const dupNo = await findDuplicateVehicleNo(db, tourId, vehicleNo);
        if (dupNo) throw duplicateVehicleNoError(vehicleNo, dupNo);
        if ((dupPlate || otherDupPlate) && !body.force) {
          const dup = dupPlate || otherDupPlate;
          throw new HttpError(409, `\u6B64\u5718\u5DF2\u6709\u8ECA\u724C ${plate}\uFF08${dup.vehicle_no}\uFF09\uFF0C\u662F\u5426\u91CD\u8907\u5EFA\u7ACB\uFF1F\u78BA\u8A8D\u662F\u53E6\u4E00\u53F0\u8ECA\u8ACB\u52FE\u9078\u5F37\u5236\u5EFA\u7ACB`, "duplicate_plate");
        }
        const now = nowIso();
        const insertVehicle = (vehicleLeg) => ({
          sql: `INSERT INTO vehicles(tour_id,leg,vehicle_no,vehicle_type,plate,driver_name,driver_phone,seats,template_id,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
          params: [tourId, vehicleLeg, vehicleNo, vehicleType, plate, driverName, driverPhone, vehSeats, templateId, now, now]
        });
        const statements = [insertVehicle(leg)];
        const existingCounterpart = otherDupPlate && sameVehicleIdentity(otherDupPlate, draft) ? otherDupPlate : null;
        if (!existingCounterpart) statements.push(insertVehicle(otherPickupLeg(leg)));
        const results = await db.batch(statements);
        const counterpartId = existingCounterpart?.id || results[1]?.lastRowId;
        await auditSafe(
          db,
          "admin",
          admin.id,
          "create",
          "vehicle",
          results[0].lastRowId,
          { tourId, leg, vehicleNo, plate, counterpartId, synced: true }
        );
        return securityHeaders(json({ ok: true, id: results[0].lastRowId, counterpart_id: counterpartId, synced: true }, 201));
      }
      const vehicleMatch = path.match(/^\/api\/admin\/vehicles\/(\d+)$/);
      if (method === "PUT" && vehicleMatch) {
        const id = Number(vehicleMatch[1]);
        const v = await db.one("SELECT * FROM vehicles WHERE id=?", id);
        if (!v) throw notFound("\u627E\u4E0D\u5230\u8ECA\u8F1B");
        const next = {
          vehicle_no: cleanText(body.vehicle_no, 40) || v.vehicle_no,
          vehicle_type: body.vehicle_type === void 0 ? v.vehicle_type : cleanText(body.vehicle_type, 80),
          plate: cleanText(body.plate, 30).toUpperCase() || v.plate,
          driver_name: cleanText(body.driver_name, 80) || v.driver_name,
          driver_phone: cleanText(body.driver_phone, 40) || v.driver_phone,
          seats: body.seats === void 0 ? v.seats : body.seats === null || body.seats === "" ? null : toInt(body.seats)
        };
        if (next.seats !== null && (next.seats < 1 || next.seats > 100)) throw bad("\u5EA7\u4F4D\u6578\u4E0D\u6B63\u78BA");
        assertVehicleNoAllowed(next.vehicle_no);
        const counterpart = await findVehicleCounterpart(db, v);
        const pairIds = [id, ...counterpart ? [counterpart.id] : []];
        if (vehicleNoKey(next.vehicle_no) !== vehicleNoKey(v.vehicle_no)) {
          const dupNo = await findDuplicateVehicleNo(db, v.tour_id, next.vehicle_no, pairIds);
          if (dupNo) throw duplicateVehicleNoError(next.vehicle_no, dupNo);
        }
        if (!body.force && next.plate !== v.plate && (!counterpart || next.plate !== counterpart.plate)) {
          const marks = pairIds.map(() => "?").join(",");
          const dupPlate = await db.one(
            `SELECT id,vehicle_no FROM vehicles WHERE tour_id=? AND UPPER(plate)=? AND id NOT IN (${marks})`,
            v.tour_id,
            next.plate,
            ...pairIds
          );
          if (dupPlate) throw new HttpError(409, `\u6B64\u5718\u5DF2\u6709\u8ECA\u724C ${next.plate}\uFF08${dupPlate.vehicle_no}\uFF09\uFF0C\u78BA\u8A8D\u8981\u6539\u6210\u76F8\u540C\u8ECA\u724C\u8ACB\u52FE\u9078\u5F37\u5236`, "duplicate_plate");
        }
        if (next.seats !== null && !body.force) {
          for (const vehicleId of pairIds) {
            const row = await db.one(`SELECT COALESCE(SUM(people),0) AS people FROM pickup_requests
              WHERE vehicle_id=? AND status='assigned'`, vehicleId);
            if (row.people > next.seats)
              throw new HttpError(409, `\u5DF2\u6392 ${row.people} \u4EBA\uFF0C\u5EA7\u4F4D\u8ABF\u5C0F\u5230 ${next.seats} \u4F4D\u6703\u8D85\u8F09\uFF1B\u8ACB\u5148\u6539\u6392\u5BA2\u4EBA\uFF0C\u6216\u52FE\u9078\u5F37\u5236\u5132\u5B58`, "seats_below_assigned");
          }
        }
        const visibleFields = ["vehicle_no", "vehicle_type", "plate", "driver_name", "driver_phone"];
        const vehicleChanged = visibleFields.some((k) => next[k] !== v[k]) || counterpart && visibleFields.some((k) => next[k] !== counterpart[k]);
        const now = nowIso();
        const statements = [{
          sql: `UPDATE vehicles SET vehicle_no=?,vehicle_type=?,plate=?,driver_name=?,driver_phone=?,seats=?,updated_at=? WHERE id=?`,
          params: [next.vehicle_no, next.vehicle_type, next.plate, next.driver_name, next.driver_phone, next.seats, now, id]
        }];
        if (counterpart) {
          statements.push({
            sql: `UPDATE vehicles SET vehicle_no=?,vehicle_type=?,plate=?,driver_name=?,driver_phone=?,seats=?,updated_at=? WHERE id=?`,
            params: [next.vehicle_no, next.vehicle_type, next.plate, next.driver_name, next.driver_phone, next.seats, now, counterpart.id]
          });
        } else {
          statements.push({
            sql: `INSERT INTO vehicles(tour_id,leg,vehicle_no,vehicle_type,plate,driver_name,driver_phone,seats,template_id,created_at,updated_at)
              VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
            params: [
              v.tour_id,
              otherPickupLeg(v.leg),
              next.vehicle_no,
              next.vehicle_type,
              next.plate,
              next.driver_name,
              next.driver_phone,
              next.seats,
              v.template_id ?? null,
              now,
              now
            ]
          });
        }
        if (vehicleChanged) {
          const marks = pairIds.map(() => "?").join(",");
          statements.push({
            sql: `UPDATE pickup_requests SET notified_at=NULL,acknowledged_at=NULL,updated_at=?
              WHERE vehicle_id IN (${marks}) AND status='assigned'`,
            params: [now, ...pairIds]
          });
        }
        const previousSeq = await pickupSequenceSnapshot(db, v.tour_id);
        const results = await db.batch(statements);
        await normalizePickupSequences(db, v.tour_id, previousSeq);
        const counterpartId = counterpart?.id || results[1]?.lastRowId;
        await auditSafe(
          db,
          "admin",
          admin.id,
          "update",
          "vehicle",
          id,
          { counterpartId, synced: true, vehicleChanged }
        );
        return securityHeaders(json({ ok: true, counterpart_id: counterpartId, synced: true }));
      }
      if (method === "DELETE" && vehicleMatch) {
        const id = Number(vehicleMatch[1]);
        const v = await db.one("SELECT * FROM vehicles WHERE id=?", id);
        if (!v) throw notFound("\u627E\u4E0D\u5230\u8ECA\u8F1B");
        const counterpart = await findVehicleCounterpart(db, v);
        const pairIds = [id, ...counterpart ? [counterpart.id] : []];
        const marks = pairIds.map(() => "?").join(",");
        const assigned = await db.all(
          `SELECT id FROM pickup_requests WHERE vehicle_id IN (${marks})`,
          ...pairIds
        );
        const now = nowIso();
        const previousSeq = await pickupSequenceSnapshot(db, v.tour_id);
        await db.batch([
          { sql: `UPDATE pickup_requests SET status='pending',vehicle_id=NULL,pickup_time=NULL,sort_order=NULL,notified_at=NULL,acknowledged_at=NULL,updated_at=?
              WHERE vehicle_id IN (${marks})`, params: [now, ...pairIds] },
          { sql: `DELETE FROM vehicles WHERE id IN (${marks})`, params: pairIds }
        ]);
        await normalizePickupSequences(db, v.tour_id, previousSeq);
        await auditSafe(
          db,
          "admin",
          admin.id,
          "delete",
          "vehicle",
          id,
          {
            tourId: v.tour_id,
            leg: v.leg,
            vehicleNo: v.vehicle_no,
            counterpartId: counterpart?.id || null,
            unassigned: assigned.length,
            synced: true
          }
        );
        return securityHeaders(json({
          ok: true,
          unassigned: assigned.length,
          counterpart_id: counterpart?.id || null,
          synced: true
        }));
      }
      const assignMatch = path.match(/^\/api\/admin\/pickups\/(\d+)\/assign$/);
      if (method === "PUT" && assignMatch) {
        const id = Number(assignMatch[1]);
        const p = await db.one("SELECT * FROM pickup_requests WHERE id=?", id);
        if (!p) throw notFound("\u627E\u4E0D\u5230\u63A5\u9001\u8CC7\u6599");
        assertTourPickupOpen(await db.one("SELECT * FROM tours WHERE id=?", p.tour_id));
        if (p.need_type === "none") throw bad("\u5BA2\u4EBA\u5DF2\u767B\u8A18\u4E0D\u9700\u63A5\u9001");
        if (!(p.address || "").trim()) throw bad("\u5BA2\u4EBA\u9700\u8981\u63A5\u9001\u4F46\u5730\u5740\u5F85\u88DC\uFF0C\u8ACB\u5148\u88DC\u63A5\u9001\u5730\u5740\u518D\u6392\u8ECA");
        const pairRows = await db.all(
          "SELECT * FROM pickup_requests WHERE registration_id=? ORDER BY leg",
          p.registration_id
        );
        const rowByLeg = {
          out: pairRows.find((r) => r.leg === "out") || null,
          back: pairRows.find((r) => r.leg === "back") || null
        };
        const other = rowByLeg[otherPickupLeg(p.leg)];
        const vehicleId = toInt(body.vehicle_id);
        const pickupTime = p.leg === "back" ? null : normalizePickupTime(body.pickup_time);
        const sortOrder = null;
        if (!vehicleId) {
          const now2 = nowIso();
          const statements2 = [{
            sql: "UPDATE pickup_requests SET status='pending',vehicle_id=NULL,pickup_time=NULL,sort_order=NULL,notified_at=NULL,acknowledged_at=NULL,updated_at=? WHERE id=?",
            params: [now2, id]
          }];
          if (other && other.need_type !== "none") statements2.push({
            sql: "UPDATE pickup_requests SET status='pending',vehicle_id=NULL,pickup_time=NULL,sort_order=NULL,notified_at=NULL,acknowledged_at=NULL,updated_at=? WHERE id=?",
            params: [now2, other.id]
          });
          const previousSeq2 = await pickupSequenceSnapshot(db, p.tour_id);
          await db.batch(statements2);
          await normalizePickupSequences(db, p.tour_id, previousSeq2);
          await auditSafe(
            db,
            "admin",
            admin.id,
            "unassign",
            "pickup_request",
            id,
            { registrationId: p.registration_id, synced: true }
          );
          return securityHeaders(json({ ok: true, synced: true, vehicle_ids: { out: null, back: null } }));
        }
        const chosenVehicle = await db.one("SELECT * FROM vehicles WHERE id=?", vehicleId);
        if (!chosenVehicle || chosenVehicle.tour_id !== p.tour_id || chosenVehicle.leg !== p.leg)
          throw bad("\u8ECA\u8F1B\u8207\u5BA2\u4EBA\u65C5\u904A\u5718/\u6BB5\u5225\u4E0D\u7B26");
        if (p.leg === "out" && !pickupTime) throw bad("\u63A5\u9001\u6642\u9593\u8ACB\u7528 24 \u5C0F\u6642\u5236\uFF0C\u4F8B\u5982 05:30 \u6216 13:30");
        if (other && other.need_type !== "none" && !(other.address || "").trim())
          throw bad("\u5BA2\u4EBA\u53E6\u4E00\u6BB5\u63A5\u9001\u5730\u5740\u5F85\u88DC\uFF0C\u8ACB\u5148\u88DC\u63A5\u9001\u5730\u5740\u518D\u6392\u8ECA");
        let sourceVehicle = chosenVehicle;
        let corrected = false;
        if (p.leg === "back" && rowByLeg.out?.status === "assigned" && rowByLeg.out.vehicle_id && p.status === "assigned" && p.vehicle_id === vehicleId) {
          const outVehicle = await db.one("SELECT * FROM vehicles WHERE id=?", rowByLeg.out.vehicle_id);
          if (outVehicle && !sameVehicleIdentity(outVehicle, chosenVehicle)) {
            sourceVehicle = outVehicle;
            corrected = true;
          }
        }
        const sourceCounterpart = await findVehicleCounterpart(db, sourceVehicle);
        const targetVehicleByLeg = {
          [sourceVehicle.leg]: sourceVehicle,
          [otherPickupLeg(sourceVehicle.leg)]: sourceCounterpart
        };
        const warnings = [];
        if (sourceVehicle.seats) {
          for (const leg of ["out", "back"]) {
            const row = rowByLeg[leg];
            if (row && row.need_type === "none") continue;
            const target = targetVehicleByLeg[leg];
            let assignedPeople = 0;
            if (target) {
              const sum = await db.one(
                `SELECT COALESCE(SUM(people),0) AS people FROM pickup_requests
                WHERE vehicle_id=? AND status='assigned' AND registration_id<>?`,
                target.id,
                p.registration_id
              );
              assignedPeople = sum.people || 0;
            }
            const total = assignedPeople + (row?.people ?? p.people);
            if (total > sourceVehicle.seats)
              warnings.push(`${leg === "out" ? "\u9001\u6A5F" : "\u63A5\u6A5F"}\u4EBA\u6578\u8D85\u904E\u5EA7\u4F4D\uFF1A${total} \u4EBA\uFF0F${sourceVehicle.seats} \u4F4D`);
          }
        }
        const warning = warnings.length ? warnings.join("\uFF1B") : null;
        if (warning && !body.confirm_over_capacity)
          throw new HttpError(409, warning, "over_capacity");
        const now = nowIso();
        if (!sourceCounterpart || !sameVehicleIdentity(sourceCounterpart, sourceVehicle)) {
          targetVehicleByLeg[otherPickupLeg(sourceVehicle.leg)] = await ensureVehicleCounterpart(db, sourceVehicle, now);
        }
        const outRow = rowByLeg.out;
        let outSortOrder = null;
        if (outRow?.need_type !== "none") {
          if (outRow?.status === "assigned" && outRow.sort_order !== null && outRow.sort_order !== void 0) {
            outSortOrder = outRow.sort_order;
          }
          if (outSortOrder === null) {
            const mx = await db.one(
              `SELECT COALESCE(MAX(sort_order),0) AS n FROM pickup_requests
              WHERE vehicle_id=? AND status='assigned' AND registration_id<>?`,
              targetVehicleByLeg.out.id,
              p.registration_id
            );
            outSortOrder = (mx?.n || 0) + 1;
          }
        }
        const outPickupTime = p.leg === "out" ? pickupTime : outRow?.pickup_time || null;
        const vehicleChanged = ["out", "back"].some((leg) => {
          const row = rowByLeg[leg];
          return row && row.need_type !== "none" && (row.status !== "assigned" || row.vehicle_id !== targetVehicleByLeg[leg].id);
        }) || corrected;
        const statements = [];
        for (const leg of ["out", "back"]) {
          const row = rowByLeg[leg];
          if (row?.need_type === "none") continue;
          const target = targetVehicleByLeg[leg];
          const legTime = leg === "out" ? outPickupTime : null;
          const legSort = leg === "out" ? outSortOrder : null;
          if (!row) {
            statements.push({
              sql: `INSERT INTO pickup_requests(registration_id,tour_id,customer_id,leg,need_type,address,people,luggage,special_json,note,status,vehicle_id,pickup_time,sort_order,notified_at,acknowledged_at,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,'assigned',?,?,?,?,NULL,NULL,?,?)`,
              params: [
                p.registration_id,
                p.tour_id,
                p.customer_id,
                leg,
                "need",
                p.address,
                p.people,
                p.luggage,
                p.special_json,
                p.note,
                target.id,
                legTime,
                legSort,
                now,
                now
              ]
            });
            continue;
          }
          const rowChanged = row.status !== "assigned" || row.vehicle_id !== target.id || leg === "out" && (row.pickup_time || null) !== legTime || (row.sort_order ?? null) !== legSort;
          const resetNotice = vehicleChanged || rowChanged;
          statements.push({
            sql: `UPDATE pickup_requests SET status='assigned',vehicle_id=?,pickup_time=?,sort_order=?,
              notified_at=?,acknowledged_at=?,updated_at=? WHERE id=?`,
            params: [
              target.id,
              legTime,
              legSort,
              resetNotice ? null : row.notified_at,
              resetNotice ? null : row.acknowledged_at || null,
              now,
              row.id
            ]
          });
        }
        const previousSeq = await pickupSequenceSnapshot(db, p.tour_id);
        await db.batch(statements);
        const normalizedSeq = await normalizePickupSequences(db, p.tour_id, previousSeq);
        const outPickupId = rowByLeg.out?.id || (await db.one("SELECT id FROM pickup_requests WHERE registration_id=? AND leg='out'", p.registration_id))?.id;
        if (outPickupId && normalizedSeq.has(outPickupId)) outSortOrder = normalizedSeq.get(outPickupId);
        await auditSafe(db, "admin", admin.id, "assign", "pickup_request", id, {
          vehicleId: targetVehicleByLeg[p.leg].id,
          vehicleIds: { out: targetVehicleByLeg.out.id, back: targetVehicleByLeg.back.id },
          pickupTime: outPickupTime,
          sortOrder: outSortOrder,
          warning,
          corrected,
          synced: true
        });
        return securityHeaders(json({
          ok: true,
          warning,
          synced: true,
          corrected,
          vehicle_changed: vehicleChanged,
          vehicle_ids: { out: targetVehicleByLeg.out.id, back: targetVehicleByLeg.back.id },
          pickup_time: p.leg === "out" ? outPickupTime : null,
          sort_order: p.leg === "out" ? outSortOrder : null,
          sort_orders: { out: outSortOrder, back: null }
        }));
      }
      if (method === "POST" && path === "/api/admin/pickup/notify-one") {
        const pickupId = toInt(body.pickup_id);
        if (!pickupId) throw bad("\u63A5\u9001\u8CC7\u6599\u4E0D\u6B63\u78BA");
        const idempotencyKey = cleanText(body.idempotency_key, 200) || null;
        if (idempotencyKey) {
          const existing = await db.one("SELECT id,status FROM campaigns WHERE idempotency_key=?", idempotencyKey);
          if (existing) return securityHeaders(json({ ok: true, duplicate: true, sent: 0 }));
        }
        const row = await db.one(`SELECT p.*,r.real_name,r.companions_json,c.line_user_id,c.follow_status,t.title AS tour_title,
            v.vehicle_no,v.vehicle_type,v.plate,v.driver_name,v.driver_phone
          FROM pickup_requests p JOIN registrations r ON r.id=p.registration_id JOIN customers c ON c.id=p.customer_id
          JOIN tours t ON t.id=p.tour_id LEFT JOIN vehicles v ON v.id=p.vehicle_id
          WHERE p.id=?`, pickupId);
        if (!row) throw notFound("\u627E\u4E0D\u5230\u9019\u7B46\u63A5\u9001\u8CC7\u6599");
        const leg = row.leg;
        const legZh = leg === "out" ? "\u9001\u6A5F" : "\u63A5\u6A5F";
        const tour = await db.one("SELECT * FROM tours WHERE id=?", row.tour_id);
        assertTourPickupOpen(tour);
        if (row.need_type === "none" || row.status === "not_needed") throw bad("\u9019\u4F4D\u5BA2\u4EBA\u81EA\u884C\u524D\u5F80\uFF0C\u4E0D\u7528\u767C\u9001" + legZh + "\u901A\u77E5");
        if (row.status !== "assigned" || !row.vehicle_id) throw bad("\u9019\u4F4D\u5BA2\u4EBA\u5C1A\u672A\u6392\u8ECA\uFF0C\u8ACB\u5148\u5132\u5B58\u6392\u8ECA\u518D\u767C\u9001" + legZh + "\u901A\u77E5");
        if (!(row.address || "").trim()) throw bad("\u9019\u4F4D\u5BA2\u4EBA\u63A5\u9001\u5730\u5740\u5F85\u88DC\uFF0C\u8ACB\u5148\u88DC\u5730\u5740\u518D\u767C\u9001" + legZh + "\u901A\u77E5");
        if (String(row.line_user_id).startsWith("manual:")) throw bad("\u9019\u4F4D\u5BA2\u4EBA\u624B\u52D5\u767B\u8A18\u7121 LINE\uFF0C\u7121\u6CD5\u79C1\u8A0A\uFF0C\u8ACB\u6253\u767B\u8A18\u624B\u6A5F\u901A\u77E5");
        if (row.follow_status === "blocked") throw bad("\u9019\u4F4D\u5BA2\u4EBA\u5DF2\u5C01\u9396\u5B98\u65B9\u5E33\u865F\uFF0C\u7121\u6CD5\u79C1\u8A0A\uFF0C\u8ACB\u6253\u767B\u8A18\u624B\u6A5F\u901A\u77E5");
        if (env.ENVIRONMENT === "production" && String(row.line_user_id).startsWith("dev:"))
          throw bad("\u6E2C\u8A66\u8EAB\u5206\u4E0D\u80FD\u5728\u6B63\u5F0F\u74B0\u5883\u767C\u9001\u901A\u77E5");
        if (!env.LINE_CHANNEL_ACCESS_TOKEN) throw new HttpError(503, "Messaging API token \u5C1A\u672A\u8A2D\u5B9A\uFF0C\u63A5\u9001\u901A\u77E5\u672A\u9001\u51FA", "line_token_missing");
        const assignedAll = await db.all(`SELECT p.id,p.registration_id,p.tour_id,p.vehicle_id,p.sort_order,p.pickup_time,p.status,p.need_type,p.address,
            r.real_name,v.vehicle_no
          FROM pickup_requests p JOIN registrations r ON r.id=p.registration_id
          LEFT JOIN vehicles v ON v.id=p.vehicle_id
          WHERE p.tour_id=? AND p.leg=? AND p.status='assigned' AND p.vehicle_id IS NOT NULL`, row.tour_id, leg);
        row.sequence = leg === "out" ? new Map([...pickupSequences(assignedAll, leg)].map(([e, n]) => [e.id, n])).get(row.id) || null : null;
        if (leg === "back") {
          row.pickup_time = null;
          row.sort_order = null;
        }
        let camp;
        try {
          camp = await db.run(
            `INSERT INTO campaigns(kind,title,body,tour_ids_json,recipient_count,status,created_by,created_at,idempotency_key)
            VALUES('pickup_notice',?,?,?,?, 'sending',?,?,?)`,
            `\u624B\u52D5\u767C\u9001${legZh}\u901A\u77E5`,
            `\u9010\u4E00\u901A\u77E5 1 \u4F4D\u5BA2\u4EBA\uFF08${row.real_name}\uFF09`,
            JSON.stringify([row.tour_id]),
            1,
            admin.id,
            nowIso(),
            idempotencyKey
          );
        } catch (err) {
          if (idempotencyKey && /UNIQUE|unique/i.test(String(err.message || err)))
            return securityHeaders(json({ ok: true, duplicate: true, sent: 0 }));
          throw err;
        }
        const claimAt = nowIso();
        const claim = row.notified_at ? await db.run(
          "UPDATE pickup_requests SET notified_at=?,acknowledged_at=NULL,updated_at=? WHERE id=? AND notified_at=?",
          claimAt,
          claimAt,
          row.id,
          row.notified_at
        ) : await db.run(
          "UPDATE pickup_requests SET notified_at=?,acknowledged_at=NULL,updated_at=? WHERE id=? AND notified_at IS NULL",
          claimAt,
          claimAt,
          row.id
        );
        if (!claim.changes) {
          await db.run("UPDATE campaigns SET status='failed' WHERE id=?", camp.lastRowId);
          throw new HttpError(409, "\u9019\u5247\u901A\u77E5\u525B\u525B\u5DF2\u767C\u9001\uFF0C\u8ACB\u91CD\u65B0\u6574\u7406\u5F8C\u53F0\u78BA\u8A8D\uFF0C\u4E0D\u8981\u91CD\u8907\u767C\u9001", "pickup_notify_concurrent");
        }
        try {
          await pushLineMessage(
            env,
            row.line_user_id,
            pickupFlexMessage(tour, leg, row),
            await retryKeyUuid(`pickup-one:${row.id}:${claimAt}`)
          );
        } catch (err) {
          const isBlocked = err.code === "line_blocked";
          await db.run(
            "UPDATE pickup_requests SET notified_at=?,acknowledged_at=?,updated_at=? WHERE id=? AND notified_at=?",
            row.notified_at || null,
            row.acknowledged_at || null,
            nowIso(),
            row.id,
            claimAt
          );
          await db.run(
            `INSERT INTO deliveries(campaign_id,customer_id,line_user_id,status,error,created_at) VALUES(?,?,?,?,?,?)`,
            camp.lastRowId,
            row.customer_id,
            row.line_user_id,
            isBlocked ? "blocked" : "failed",
            String(err.message).slice(0, 500),
            nowIso()
          );
          await db.run("UPDATE campaigns SET status='failed' WHERE id=?", camp.lastRowId);
          if (isBlocked) await db.run("UPDATE customers SET follow_status='blocked',updated_at=? WHERE id=?", nowIso(), row.customer_id);
          await auditSafe(
            db,
            "admin",
            admin.id,
            "pickup_notify_one_failed",
            "pickup_request",
            row.id,
            { tourId: row.tour_id, leg, resend: !!row.notified_at, blocked: isBlocked }
          );
          throw new HttpError(
            502,
            (isBlocked ? "\u5BA2\u4EBA\u5DF2\u5C01\u9396\u5B98\u65B9\u5E33\u865F\uFF0C" : "") + legZh + "\u901A\u77E5\u767C\u9001\u5931\u6557\uFF1A" + String(err.message).slice(0, 200),
            "pickup_notify_failed"
          );
        }
        await db.run(
          `INSERT INTO deliveries(campaign_id,customer_id,line_user_id,status,created_at,sent_at) VALUES(?,?,?,'sent',?,?)`,
          camp.lastRowId,
          row.customer_id,
          row.line_user_id,
          nowIso(),
          nowIso()
        );
        await db.run("UPDATE campaigns SET status='completed' WHERE id=?", camp.lastRowId);
        await auditSafe(
          db,
          "admin",
          admin.id,
          "pickup_notify_one",
          "pickup_request",
          row.id,
          { tourId: row.tour_id, leg, resend: !!row.notified_at }
        );
        return securityHeaders(json({ ok: true, sent: 1, leg, resend: !!row.notified_at, notified_at: claimAt }));
      }
      if (method === "POST" && (path === "/api/admin/pickup/notify/preview" || path === "/api/admin/pickup/notify")) {
        const tourId = toInt(body.tour_id);
        const leg = body.leg;
        if (!tourId || !["out", "back"].includes(leg)) throw bad("\u65C5\u904A\u5718\u6216\u6BB5\u5225\u4E0D\u6B63\u78BA");
        const tour = await db.one("SELECT * FROM tours WHERE id=?", tourId);
        assertTourPickupOpen(tour);
        const devFilterC = env.ENVIRONMENT === "production" ? " AND c.line_user_id NOT LIKE 'dev:%'" : "";
        const rows = await db.all(`SELECT p.*,r.real_name,r.companions_json,c.line_user_id,c.follow_status,t.title AS tour_title,
          v.vehicle_no,v.vehicle_type,v.plate,v.driver_name,v.driver_phone
          FROM pickup_requests p JOIN registrations r ON r.id=p.registration_id JOIN customers c ON c.id=p.customer_id
          JOIN tours t ON t.id=p.tour_id JOIN vehicles v ON v.id=p.vehicle_id
          WHERE p.tour_id=? AND p.leg=? AND p.status='assigned' AND p.notified_at IS NULL
          AND TRIM(COALESCE(p.address,''))<>''
          AND c.follow_status!='blocked' AND c.line_user_id NOT LIKE 'manual:%'${devFilterC}`, tourId, leg);
        const assignedAll = await db.all(`SELECT p.id,p.registration_id,p.tour_id,p.vehicle_id,p.sort_order,p.pickup_time,p.status,p.need_type,p.address,
            r.real_name,v.vehicle_no
          FROM pickup_requests p JOIN registrations r ON r.id=p.registration_id
          LEFT JOIN vehicles v ON v.id=p.vehicle_id
          WHERE p.tour_id=? AND p.leg=? AND p.status='assigned' AND p.vehicle_id IS NOT NULL`, tourId, leg);
        const seqById = new Map([...pickupSequences(assignedAll, leg)].map(([e, n]) => [e.id, n]));
        for (const row of rows) {
          row.sequence = leg === "out" ? seqById.get(row.id) || null : null;
          if (leg === "back") {
            row.pickup_time = null;
            row.sort_order = null;
          }
        }
        rows.sort((a, b) => compareVehicleNo(a.vehicle_no, b.vehicle_no, a.vehicle_id, b.vehicle_id) || pickupGuestSort(leg)(a, b));
        const addressMissingRow = await db.one(`SELECT COUNT(*) AS n FROM pickup_requests p
          WHERE p.tour_id=? AND p.leg=? AND p.status='assigned' AND p.notified_at IS NULL
          AND TRIM(COALESCE(p.address,''))=''`, tourId, leg);
        const addressMissingExcluded = addressMissingRow?.n || 0;
        const blockedRow = await db.one(`SELECT COUNT(*) AS n FROM pickup_requests p
          JOIN customers c ON c.id=p.customer_id
          WHERE p.tour_id=? AND p.leg=? AND p.status='assigned' AND p.notified_at IS NULL
          AND c.follow_status='blocked'${devFilterC}`, tourId, leg);
        const blockedExcluded = blockedRow?.n || 0;
        const manualRows = await db.all(`SELECT p.*,r.real_name,r.companions_json,r.phone,
          v.vehicle_no,v.vehicle_type,v.plate,v.driver_name,v.driver_phone
          FROM pickup_requests p JOIN registrations r ON r.id=p.registration_id
          JOIN customers c ON c.id=p.customer_id
          LEFT JOIN vehicles v ON v.id=p.vehicle_id
          WHERE p.tour_id=? AND p.leg=? AND p.status='assigned' AND p.notified_at IS NULL
          AND c.line_user_id LIKE 'manual:%'`, tourId, leg);
        for (const row of manualRows) {
          row.sequence = leg === "out" ? seqById.get(row.id) || null : null;
          if (leg === "back") {
            row.pickup_time = null;
            row.sort_order = null;
          }
        }
        manualRows.sort((a, b) => compareVehicleNo(a.vehicle_no, b.vehicle_no, a.vehicle_id, b.vehicle_id) || pickupGuestSort(leg)(a, b));
        const manualExcluded = manualRows.length;
        const usage = await usageInfo(db, env);
        const legLabel = leg === "out" ? "\u51FA\u767C" : "\u56DE\u7A0B";
        const makeText = (p) => pickupNoticeText(tour, leg, p, p.sequence) + "\n\u8ACB\u76F4\u63A5\u9EDE\u4E0B\u65B9\u300C\u6211\u5DF2\u6536\u5230\uFF0C\u78BA\u8A8D\u63A5\u9001\u300D\uFF0C\u4E0D\u7528\u8DF3\u7DB2\u9801\uFF0C\u8B93\u9818\u968A\u77E5\u9053\u4F60\u6709\u770B\u5230\u3002";
        const makeMessage = (p) => pickupFlexMessage(tour, leg, p);
        if (path.endsWith("/preview")) {
          const guestOf = (p) => ({
            name: regTravelerNames(p).join("\u3001"),
            sequence: leg === "out" ? p.sequence || null : null,
            pickup_time: leg === "out" ? p.pickup_time || "" : "",
            address: p.address || ""
          });
          const groups = [];
          for (const p of rows) {
            let g = groups[groups.length - 1];
            if (!g || normalizedVehicleNo(g.vehicle_no) !== normalizedVehicleNo(p.vehicle_no)) {
              g = {
                vehicle_id: p.vehicle_id,
                vehicle_no: p.vehicle_no,
                vehicle_type: p.vehicle_type || "",
                plate: p.plate,
                driver_name: p.driver_name,
                driver_phone: p.driver_phone,
                guests: []
              };
              groups.push(g);
            }
            g.guests.push(guestOf(p));
          }
          const manualGuests = manualRows.map((p) => ({
            ...guestOf(p),
            vehicle_no: p.vehicle_no || "",
            phone: p.phone || ""
          }));
          return securityHeaders(json({
            recipientCount: rows.length,
            blockedExcluded,
            manualExcluded,
            addressMissingExcluded,
            lineRemainingEstimate: usage.lineRemainingEstimate,
            enoughQuotaEstimate: rows.length <= usage.lineRemainingEstimate,
            groups,
            manualGuests,
            sample: rows[0] ? makeText(rows[0]) : null
          }));
        }
        if (!rows.length) throw bad(addressMissingExcluded ? `\u6709 ${addressMissingExcluded} \u4EBA\u9700\u8981\u63A5\u9001\u4F46\u5730\u5740\u5F85\u88DC\uFF0C\u8ACB\u5148\u88DC\u63A5\u9001\u5730\u5740\u518D\u6392\u8ECA\u901A\u77E5` : blockedExcluded || manualExcluded ? `\u5F85\u901A\u77E5\u5BA2\u4EBA\u4E2D${blockedExcluded ? `\u6709 ${blockedExcluded} \u4EBA\u5DF2\u5C01\u9396\u5B98\u65B9\u5E33\u865F` : ""}${blockedExcluded && manualExcluded ? "\u3001" : ""}${manualExcluded ? `\u6709 ${manualExcluded} \u4EBA\u624B\u52D5\u767B\u8A18\u7121 LINE` : ""}\uFF0C\u7121\u6CD5\u79C1\u8A0A\uFF0C\u8ACB\u6539\u6253\u767B\u8A18\u624B\u6A5F\u901A\u77E5` : "\u76EE\u524D\u6C92\u6709\u5F85\u901A\u77E5\u7684\u5DF2\u6392\u8ECA\u5BA2\u4EBA");
        if (rows.length > usage.lineRemainingEstimate && !body.confirm_over_quota) {
          const err = new HttpError(
            409,
            `\u5F85\u901A\u77E5 ${rows.length} \u4EBA\u8D85\u904E\u672C\u6708\u514D\u8CBB\u984D\u5EA6\u9810\u4F30\u5269\u9918 ${usage.lineRemainingEstimate} \u5247\uFF0C\u9001\u51FA\u53EF\u80FD\u7522\u751F\u8CBB\u7528\uFF1B\u78BA\u8A8D\u8981\u9001\u8ACB\u52FE\u9078\u8D85\u984D\u78BA\u8A8D`,
            "over_quota"
          );
          err.data = { recipientCount: rows.length, lineRemainingEstimate: usage.lineRemainingEstimate, blockedExcluded, manualExcluded, addressMissingExcluded };
          throw err;
        }
        if (!env.LINE_CHANNEL_ACCESS_TOKEN) throw new HttpError(503, "Messaging API token \u5C1A\u672A\u8A2D\u5B9A\uFF0C\u63A5\u9001\u901A\u77E5\u672A\u9001\u51FA", "line_token_missing");
        const camp = await db.run(`INSERT INTO campaigns(kind,title,body,tour_ids_json,recipient_count,status,created_by,created_at)
          VALUES('pickup_notice',?,?,?,?, 'sending',?,?)`, `\u63A5\u9001\u901A\u77E5 ${leg}`, `\u9010\u4E00\u901A\u77E5 ${rows.length} \u4F4D\u5BA2\u4EBA`, JSON.stringify([tourId]), rows.length, admin.id, nowIso());
        let sent = 0, failed = 0, blocked = 0, skipped = 0;
        for (const p of rows) {
          const claimAt = nowIso();
          const claim = await db.run(
            "UPDATE pickup_requests SET notified_at=?,updated_at=? WHERE id=? AND notified_at IS NULL",
            claimAt,
            claimAt,
            p.id
          );
          if (!claim.changes) {
            skipped++;
            continue;
          }
          try {
            await pushLineMessage(
              env,
              p.line_user_id,
              makeMessage(p),
              await retryKeyUuid(`pickup:${p.id}:${p.vehicle_id}:${leg === "back" ? "back" : p.pickup_time}:${p.sequence || ""}:${p.address}`)
            );
            sent++;
            await db.run(
              `INSERT INTO deliveries(campaign_id,customer_id,line_user_id,status,created_at,sent_at) VALUES(?,?,?,'sent',?,?)`,
              camp.lastRowId,
              p.customer_id,
              p.line_user_id,
              nowIso(),
              nowIso()
            );
          } catch (err) {
            const isBlocked = err.code === "line_blocked";
            if (isBlocked) blocked++;
            else failed++;
            await db.run(
              "UPDATE pickup_requests SET notified_at=NULL,updated_at=? WHERE id=? AND notified_at=?",
              nowIso(),
              p.id,
              claimAt
            );
            await db.run(
              `INSERT INTO deliveries(campaign_id,customer_id,line_user_id,status,error,created_at) VALUES(?,?,?,?,?,?)`,
              camp.lastRowId,
              p.customer_id,
              p.line_user_id,
              isBlocked ? "blocked" : "failed",
              String(err.message).slice(0, 500),
              nowIso()
            );
            if (isBlocked) await db.run("UPDATE customers SET follow_status='blocked',updated_at=? WHERE id=?", nowIso(), p.customer_id);
          }
        }
        await db.run("UPDATE campaigns SET status=? WHERE id=?", failed + blocked === 0 ? "completed" : sent ? "partial" : "failed", camp.lastRowId);
        await auditSafe(db, "admin", admin.id, "pickup_notify", "campaign", camp.lastRowId, { tourId, leg, sent, failed, blocked, skipped });
        return securityHeaders(json({ ok: true, sent, failed, blocked, skipped, blockedExcluded, manualExcluded, addressMissingExcluded }));
      }
      if (method === "POST" && path === "/api/admin/form-fields") {
        const key = cleanText(body.field_key, 60).toLowerCase();
        if (!/^[a-z][a-z0-9_]{1,59}$/.test(key)) throw bad("\u6B04\u4F4D\u4EE3\u865F\u9700\u82F1\u6587\u5C0F\u5BEB\u958B\u982D\uFF0C\u53EF\u542B\u6578\u5B57\u8207\u5E95\u7DDA");
        if (["line_user_id", "csrf", "_csrf", "id_token", "idtoken"].includes(key)) throw bad("\u6B64\u6B04\u4F4D\u4EE3\u865F\u70BA\u7CFB\u7D71\u4FDD\u7559\uFF0C\u4E0D\u53EF\u4F7F\u7528");
        const label = cleanText(body.label, 100);
        if (!label) throw bad("\u8ACB\u586B\u6B04\u4F4D\u986F\u793A\u540D\u7A31");
        const type = ["text", "textarea", "select", "multiselect", "number", "date"].includes(body.type) ? body.type : "text";
        const fieldOptions = (Array.isArray(body.options) ? body.options : []).map((x) => cleanText(x, 100)).filter(Boolean).slice(0, 50);
        if ((type === "select" || type === "multiselect") && !fieldOptions.length) throw bad("\u55AE\u9078\uFF0F\u8907\u9078\u6B04\u4F4D\u8ACB\u586B\u9078\u9805");
        const max = await db.one("SELECT COALESCE(MAX(sort_order),0) AS n FROM form_fields");
        try {
          const r = await db.run(`INSERT INTO form_fields(field_key,label,type,required,visible,sort_order,options_json,is_core,created_at,updated_at)
            VALUES(?,?,?,?,1,?,?,0,?,?)`, key, label, type, body.required ? 1 : 0, max.n + 10, JSON.stringify(fieldOptions), nowIso(), nowIso());
          await auditSafe(db, "admin", admin.id, "create", "form_field", r.lastRowId, { key, label });
          return securityHeaders(json({ ok: true, id: r.lastRowId }, 201));
        } catch (err) {
          if (String(err.message).includes("UNIQUE")) throw bad("\u6B04\u4F4D\u4EE3\u865F\u5DF2\u5B58\u5728");
          throw err;
        }
      }
      const fieldMatch = path.match(/^\/api\/admin\/form-fields\/(\d+)$/);
      if (fieldMatch && (method === "PUT" || method === "DELETE")) {
        const id = Number(fieldMatch[1]);
        const f = await db.one("SELECT * FROM form_fields WHERE id=?", id);
        if (!f) throw notFound("\u627E\u4E0D\u5230\u6B04\u4F4D");
        const isSystem = SYSTEM_FIELD_KEYS.has(f.field_key);
        if (method === "DELETE") {
          if (f.is_core || isSystem) throw forbidden("\u6838\u5FC3\uFF0F\u7CFB\u7D71\u6B04\u4F4D\u4E0D\u53EF\u522A\u9664\u6216\u96B1\u85CF");
          await db.run("UPDATE form_fields SET visible=0,updated_at=? WHERE id=?", nowIso(), id);
          await auditSafe(db, "admin", admin.id, "hide", "form_field", id, { key: f.field_key });
          return securityHeaders(json({ ok: true, note: "\u5DF2\u96B1\u85CF\uFF0C\u820A\u8CC7\u6599\u4FDD\u7559" }));
        }
        const visible = body.visible === void 0 ? f.visible : body.visible ? 1 : 0;
        if ((f.is_core || isSystem) && !visible) throw forbidden("\u6838\u5FC3\uFF0F\u7CFB\u7D71\u6B04\u4F4D\u4E0D\u53EF\u96B1\u85CF");
        if (isSystem) {
          if (body.type !== void 0 && body.type !== f.type) throw bad("\u7CFB\u7D71\u6B04\u4F4D\u4E0D\u53EF\u6539\u985E\u578B");
          if (body.required !== void 0 && (body.required ? 1 : 0) !== f.required && !OPTIONAL_DOC_FIELD_KEYS.has(f.field_key)) throw bad("\u7CFB\u7D71\u6B04\u4F4D\u4E0D\u53EF\u6539\u5FC5\u586B\u8A2D\u5B9A");
          if (Array.isArray(body.options)) {
            const next = body.options.map((x) => cleanText(x, 100)).filter(Boolean).slice(0, 50);
            if (JSON.stringify(next) !== JSON.stringify(parseJson(f.options_json, [])))
              throw bad("\u7CFB\u7D71\u6B04\u4F4D\u9078\u9805\u4E0D\u53EF\u4FEE\u6539\uFF08\u8B49\u4EF6\u72C0\u614B\u9078\u9805\u7531\u7CFB\u7D71\u5224\u65B7\u4F7F\u7528\uFF09");
          }
        }
        let optionsJson = f.options_json;
        if (Array.isArray(body.options)) {
          const next = body.options.map((x) => cleanText(x, 100)).filter(Boolean).slice(0, 50);
          if ((f.type === "select" || f.type === "multiselect") && !next.length)
            throw bad("\u55AE\u9078\uFF0F\u8907\u9078\u6B04\u4F4D\u9078\u9805\u4E0D\u53EF\u6E05\u7A7A\uFF0C\u8ACB\u81F3\u5C11\u7559\u4E00\u500B\u9078\u9805");
          optionsJson = JSON.stringify(next);
        }
        await db.run(
          `UPDATE form_fields SET label=?,required=?,visible=?,sort_order=?,options_json=?,updated_at=? WHERE id=?`,
          cleanText(body.label, 100) || f.label,
          OPTIONAL_DOC_FIELD_KEYS.has(f.field_key) ? 0 : body.required === void 0 ? f.required : body.required ? 1 : 0,
          visible,
          toInt(body.sort_order, f.sort_order),
          optionsJson,
          nowIso(),
          id
        );
        await auditSafe(db, "admin", admin.id, "update", "form_field", id, { key: f.field_key });
        return securityHeaders(json({ ok: true }));
      }
      if (method === "POST" && path === "/api/admin/form-versions") {
        const fields = await db.all("SELECT * FROM form_fields ORDER BY sort_order,id");
        const max = await db.one("SELECT COALESCE(MAX(version_no),0) AS n FROM form_versions");
        const r = await db.run(
          "INSERT INTO form_versions(version_no,snapshot_json,note,created_by,created_at) VALUES(?,?,?,?,?)",
          max.n + 1,
          JSON.stringify(fields),
          cleanText(body.note, 200),
          admin.id,
          nowIso()
        );
        await auditSafe(db, "admin", admin.id, "snapshot", "form_version", r.lastRowId, { version: max.n + 1 });
        return securityHeaders(json({ ok: true, id: r.lastRowId, version: max.n + 1 }, 201));
      }
      const restoreMatch = path.match(/^\/api\/admin\/form-versions\/(\d+)\/restore$/);
      if (method === "POST" && restoreMatch) {
        const version = await db.one("SELECT * FROM form_versions WHERE id=?", Number(restoreMatch[1]));
        if (!version) throw notFound("\u627E\u4E0D\u5230\u8868\u55AE\u7248\u672C");
        const fields = parseJson(version.snapshot_json, []);
        const keys = new Set(fields.map((f) => f.field_key));
        const current = await db.all("SELECT * FROM form_fields");
        const currentByKey = new Map(current.map((f) => [f.field_key, f]));
        const statements = [];
        for (const f of current) if (!keys.has(f.field_key) && !f.is_core && !SYSTEM_FIELD_KEYS.has(f.field_key))
          statements.push({ sql: "UPDATE form_fields SET visible=0,updated_at=? WHERE id=?", params: [nowIso(), f.id] });
        for (const f of fields) {
          const cur = currentByKey.get(f.field_key);
          const isSystem = SYSTEM_FIELD_KEYS.has(f.field_key);
          const visible = cur?.is_core || isSystem ? 1 : f.visible;
          const type = isSystem && cur ? cur.type : f.type;
          const required = OPTIONAL_DOC_FIELD_KEYS.has(f.field_key) ? 0 : isSystem && cur ? cur.required : f.required;
          const optionsJson = isSystem && cur ? cur.options_json : f.options_json;
          const isCore = cur ? cur.is_core : f.is_core;
          statements.push({
            sql: `INSERT INTO form_fields(field_key,label,type,required,visible,sort_order,options_json,is_core,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(field_key) DO UPDATE SET label=excluded.label,type=excluded.type,required=excluded.required,
            visible=excluded.visible,sort_order=excluded.sort_order,options_json=excluded.options_json,
            is_core=excluded.is_core,updated_at=excluded.updated_at`,
            params: [f.field_key, f.label, type, required, visible, f.sort_order, optionsJson, isCore, nowIso(), nowIso()]
          });
        }
        await db.batch(statements);
        await auditSafe(db, "admin", admin.id, "restore", "form_version", version.id, { version: version.version_no });
        return securityHeaders(json({ ok: true }));
      }
      if (method === "GET" && path === "/api/admin/export.json") {
        requireOwner(admin);
        const tables = ["tours", "customers", "registrations", "driver_templates", "vehicles", "pickup_requests", "form_fields", "form_versions", "campaigns", "deliveries", "audit_logs"];
        const data = { exportedAt: nowIso(), note: "\u4E0D\u542B\u5BC6\u78BC\u96DC\u6E4A\u3001session \u6216\u4EFB\u4F55 secret" };
        for (const t of tables) data[t] = await db.all(`SELECT * FROM ${t}`);
        await auditSafe(db, "admin", admin.id, "export_json", "backup", null, {});
        return securityHeaders(new Response(JSON.stringify(data, null, 2), { headers: {
          "content-type": "application/json; charset=utf-8",
          "content-disposition": 'attachment; filename="wang-travel-export.json"'
        } }));
      }
      if (method === "GET" && path === "/api/admin/export/pickup-xlsx") {
        const tourId = toInt(url.searchParams.get("tour_id"));
        if (!tourId) throw bad("\u8ACB\u5148\u9078\u64C7\u65C5\u904A\u5718");
        const tour = await db.one("SELECT * FROM tours WHERE id=?", tourId);
        if (!tour) throw notFound("\u627E\u4E0D\u5230\u65C5\u904A\u5718");
        const legs = ["out", "back"];
        const regs = await db.all(`SELECT r.* FROM registrations r WHERE r.tour_id=? ORDER BY r.id`, tourId);
        const vehicles = await db.all("SELECT * FROM vehicles WHERE tour_id=? ORDER BY leg,id", tourId);
        const pickups = await db.all(`SELECT p.*,v.vehicle_no,v.vehicle_type,v.plate,v.driver_name,v.driver_phone,v.seats
          FROM pickup_requests p LEFT JOIN vehicles v ON v.id=p.vehicle_id
          WHERE p.tour_id=? ORDER BY p.leg,p.pickup_time,p.id`, tourId);
        const pickupByKey = new Map(pickups.map((p) => [p.registration_id + ":" + p.leg, p]));
        const entriesByLeg = {};
        for (const leg of legs) {
          entriesByLeg[leg] = regs.filter((r) => r.pickup_needed !== -1 || pickupByKey.has(r.id + ":" + leg)).map((r) => {
            const p = pickupByKey.get(r.id + ":" + leg);
            if (p) return {
              ...r,
              registration_id: r.id,
              pickup_id: p.id,
              need_type: p.need_type,
              address: p.address,
              pickup_people: p.people,
              luggage: p.luggage,
              special_json: p.special_json,
              pickup_note: p.note,
              status: p.status,
              vehicle_id: p.vehicle_id,
              sort_order: p.sort_order ?? null,
              pickup_time: leg === "back" ? null : p.pickup_time,
              notified_at: p.notified_at,
              acknowledged_at: p.acknowledged_at,
              vehicle_no: p.vehicle_no,
              vehicle_type: p.vehicle_type,
              plate: p.plate,
              driver_name: p.driver_name,
              driver_phone: p.driver_phone,
              seats: p.seats
            };
            const need = r.pickup_needed === 1 ? "need" : r.pickup_needed === 0 ? "none" : "";
            return {
              ...r,
              registration_id: r.id,
              pickup_id: null,
              need_type: need,
              address: "",
              pickup_people: r.people,
              luggage: 0,
              special_json: "[]",
              pickup_note: "",
              status: need === "none" ? "not_needed" : "pending",
              vehicle_id: null,
              pickup_time: null,
              notified_at: null,
              acknowledged_at: null
            };
          });
        }
        const exportVehicles = normalizePickupPairEntries(entriesByLeg, vehicles);
        const sheetTour = tourWithPickupDefaults(tour, await pickupSheetDefaults(db));
        const sheets = [buildPickupSheet(
          sheetTour,
          "out",
          exportVehicles.filter((v) => v.leg === "out"),
          entriesByLeg.out
        )];
        sheets.push(buildUnassignedSheet(entriesByLeg, sheetTour));
        const noticeRows = [["\u6BB5\u5225", "\u5BA2\u4EBA\u59D3\u540D", "\u624B\u6A5F", "\u7B2C\u5E7E\u8ECA", "\u63A5\u9001\u9806\u5E8F", "\u63A5\u9001\u6642\u9593", "\u72C0\u614B", "\u5B8C\u6574\u901A\u77E5\u6587\u5B57"]];
        const noticeHeights = {};
        const categoryZh = {
          assigned: "\u5DF2\u6392\u8ECA",
          pending: "\u5C1A\u672A\u6392\u8ECA",
          address_missing: "\u5730\u5740\u5F85\u88DC",
          unfilled: "\u672A\u586B\u63A5\u9001\u9700\u6C42",
          not_needed: "\u81EA\u884C\u524D\u5F80"
        };
        const vehicleOrder = /* @__PURE__ */ new Map();
        {
          const seen = /* @__PURE__ */ new Map();
          for (const v of [...exportVehicles].sort(compareVehicles)) {
            const k = vehicleNoKey(v.vehicle_no);
            if (!seen.has(k)) seen.set(k, seen.size);
            vehicleOrder.set(v.id, seen.get(k));
          }
        }
        for (const leg of legs) {
          const entries = [...entriesByLeg[leg]].sort((a, b) => {
            const ca = pickupEntryCategory(a), cb = pickupEntryCategory(b);
            const rank = (c) => ({ assigned: 0, pending: 1, address_missing: 2, unfilled: 3, not_needed: 4 })[c];
            return rank(ca) - rank(cb) || (vehicleOrder.get(a.vehicle_id) ?? 9999) - (vehicleOrder.get(b.vehicle_id) ?? 9999) || pickupGuestSort(leg)(a, b);
          });
          const seqMap = pickupSequences(entriesByLeg[leg], leg);
          for (const e of entries) {
            const category = pickupEntryCategory(e);
            const seq = seqMap.get(e) || null;
            const text = pickupNoticeText(sheetTour, leg, e, seq);
            noticeRows.push([
              leg === "out" ? "\u9001\u6A5F" : "\u63A5\u6A5F",
              regTravelerNames(e).join("\u3001"),
              String(e.phone || ""),
              category === "assigned" ? e.vehicle_no || "" : "",
              category === "assigned" && leg === "out" && seq ? seq : "",
              category === "assigned" && leg === "out" ? e.pickup_time || "" : "",
              categoryZh[category],
              text
            ]);
            if (text) noticeHeights[noticeRows.length - 1] = Math.min(150, 30 + text.split("\n").length * 15);
          }
        }
        sheets.push({
          name: "\u5BA2\u4EBA\u901A\u77E5\u6587\u5B57",
          rows: noticeRows,
          widths: [8, 28, 16, 12, 14, 12, 16, 72],
          textColumns: [2],
          wrapColumns: [7],
          rowHeights: noticeHeights
        });
        const bytes = await buildXlsx(sheets);
        const guestCount = legs.reduce((a, leg) => a + entriesByLeg[leg].length, 0);
        await auditSafe(
          db,
          "admin",
          admin.id,
          "export_pickup_xlsx",
          "tour",
          tourId,
          { tourId, leg: "both", vehicles: exportVehicles.length, guests: guestCount }
        );
        const datePart = taipeiToday().replaceAll("-", "");
        const fileName = `\u65FA\u65C5\u904A-${safeExportTitle(tour.title)} \u914D\u8ECA\u8868.xlsx`;
        return securityHeaders(new Response(bytes, { headers: {
          "content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
          "content-disposition": xlsxContentDisposition(fileName, `wang-travel-pickup-${datePart}.xlsx`)
        } }));
      }
      const docStatusStyle = (label) => {
        if (label === "\u6548\u671F\u6B63\u5E38") return { fill: "C6EFCE", color: "006100", bold: true, align: "center", valign: "center" };
        if (label === "\u6548\u671F\u4E0D\u8DB3 6 \u500B\u6708") return { fill: "FFEB9C", color: "9C5700", bold: true, align: "center", valign: "center" };
        if (label === "\u5DF2\u904E\u671F") return { fill: "FFC7CE", color: "9C0006", bold: true, align: "center", valign: "center" };
        return { fill: "D9D9D9", color: "404040", bold: true, align: "center", valign: "center" };
      };
      if (method === "GET" && path === "/api/admin/export.xlsx") {
        const idsParam = url.searchParams.get("tour_ids") || url.searchParams.get("tour_id") || "";
        const tourIds = [...new Set(idsParam.split(",").map((x) => toInt(x.trim())).filter(Boolean))];
        let selectedTours = null;
        if (tourIds.length) {
          const marks = tourIds.map(() => "?").join(",");
          selectedTours = await db.all(`SELECT * FROM tours WHERE id IN (${marks})
            ORDER BY departure_date IS NULL,departure_date,id`, ...tourIds);
          if (selectedTours.length !== tourIds.length) throw notFound("\u627E\u4E0D\u5230\u65C5\u904A\u5718");
        }
        const tour = selectedTours && selectedTours.length === 1 ? selectedTours[0] : null;
        const where = tourIds.length ? `WHERE r.tour_id IN (${tourIds.map(() => "?").join(",")})` : "";
        const params = tourIds;
        const regs = await db.all(`SELECT r.*,t.title AS tour_title,t.departure_date,t.return_date,
          c.display_name AS line_display_name,(c.line_user_id LIKE 'manual:%') AS is_manual,
          (SELECT p.address FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='out') AS pickup_address,
          (SELECT p.need_type FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='out') AS pickup_need_type
          FROM registrations r
          JOIN tours t ON t.id=r.tour_id JOIN customers c ON c.id=r.customer_id
          ${where} ORDER BY t.departure_date IS NULL,t.departure_date,t.id,r.id`, ...params);
        const depositZh = { unpaid: "\u5F85\u7E73\u8A02\u91D1", paid: "\u5DF2\u7E73\u8A02\u91D1", refunded: "\u5DF2\u9000\u6B3E" };
        const travelerHeader = [
          "\u65C5\u904A\u5718",
          "\u51FA\u767C\u65E5",
          "\u56DE\u7A0B\u65E5",
          "\u5831\u540D LINE \u540D\u7A31",
          "\u5831\u540D\u672C\u540D",
          "\u65C5\u5BA2\u59D3\u540D",
          "\u8EAB\u5206",
          "\u624B\u6A5F",
          "\u8B77\u7167\u72C0\u614B",
          "\u8B77\u7167\u6548\u671F",
          "\u8B77\u7167\u865F\u78BC",
          "\u53F0\u80DE\u8B49\u72C0\u614B",
          "\u53F0\u80DE\u8B49\u6548\u671F",
          "\u53F0\u80DE\u8B49\u865F\u78BC",
          "\u98F2\u98DF",
          "\u5099\u8A3B",
          "\u8A02\u91D1\u72C0\u614B",
          "\u4F4F\u5BBF\u9700\u6C42",
          "\u6307\u5B9A\u540C\u623F\u5BA2\u4EBA",
          "\u914D\u5C0D\u72C0\u614B",
          "\u6A5F\u5834\u63A5\u9001\u9700\u6C42",
          "\u63A5\u9001\u5730\u5740",
          "\u4F86\u6E90",
          "\u767B\u8A18\u6642\u9593"
        ];
        const travelerWidths = [18, 12, 12, 16, 14, 14, 10, 14, 14, 12, 16, 14, 12, 16, 16, 20, 12, 14, 16, 16, 16, 30, 12, 20];
        const exportPairing = roomPairingByReg(regs);
        const travelerTextCols = [7, 10, 13];
        const rowsByTour = /* @__PURE__ */ new Map();
        const docStylesByTour = /* @__PURE__ */ new Map();
        let travelerCount = 0;
        for (const r of regs) {
          if (!rowsByTour.has(r.tour_id)) rowsByTour.set(r.tour_id, []);
          const rows = rowsByTour.get(r.tour_id);
          const dietary = parseJson(r.dietary_json, []).join("\u3001");
          rows.push([
            r.tour_title,
            r.departure_date || "",
            r.return_date || "",
            r.line_display_name,
            r.real_name,
            r.real_name,
            "\u4E3B\u5831\u540D\u8005",
            String(r.phone || ""),
            assessPassport(r.passport_status, r.passport_expiry, r.departure_date, "\u8B77\u7167").label,
            r.passport_expiry || "",
            r.passport_number || "",
            assessPassport(r.taiwan_permit_status, r.taiwan_permit_expiry, r.departure_date, "\u53F0\u80DE\u8B49").label,
            r.taiwan_permit_expiry || "",
            r.taiwan_permit_number || "",
            dietary,
            r.note,
            depositZh[r.deposit_status] || r.deposit_status,
            ROOM_LABELS[r.room_type] || ROOM_LABELS.unspecified,
            r.roommate_name || "",
            (exportPairing.get(r.id) || {}).label || "",
            pickupNeedLabel(r),
            effectivePickupNeeded(r) === 1 ? r.pickup_address || "" : "",
            r.is_manual ? "\u624B\u52D5\u767B\u8A18" : "LINE \u767B\u8A18",
            r.created_at
          ]);
          {
            const st = docStylesByTour.get(r.tour_id) || {};
            const ri = rows.length;
            st[ri + ",8"] = docStatusStyle(rows[rows.length - 1][8]);
            st[ri + ",11"] = docStatusStyle(rows[rows.length - 1][11]);
            docStylesByTour.set(r.tour_id, st);
          }
          travelerCount++;
          let comps = assessCompanions(parseCompanionsJson(r), r.departure_date).companions;
          while (comps.length < Math.max(0, r.people - 1))
            comps.push({
              name: "",
              passport_status: "",
              passport_expiry: null,
              passport_number: "",
              taiwan_permit_status: "",
              taiwan_permit_expiry: null,
              taiwan_permit_number: ""
            });
          for (const c of comps) {
            rows.push([
              r.tour_title,
              r.departure_date || "",
              r.return_date || "",
              r.line_display_name,
              r.real_name,
              c.name,
              "\u540C\u884C\u8005",
              "",
              assessPassport(c.passport_status, c.passport_expiry, r.departure_date, "\u8B77\u7167").label,
              c.passport_expiry || "",
              c.passport_number || "",
              assessPassport(c.taiwan_permit_status, c.taiwan_permit_expiry, r.departure_date, "\u53F0\u80DE\u8B49").label,
              c.taiwan_permit_expiry || "",
              c.taiwan_permit_number || "",
              "",
              "",
              "",
              ROOM_LABELS[r.room_type] || ROOM_LABELS.unspecified,
              r.roommate_name || "",
              (exportPairing.get(r.id) || {}).label || "",
              pickupNeedLabel(r),
              effectivePickupNeeded(r) === 1 ? r.pickup_address || "" : "",
              r.is_manual ? "\u624B\u52D5\u767B\u8A18" : "LINE \u767B\u8A18",
              r.created_at
            ]);
            {
              const st = docStylesByTour.get(r.tour_id) || {};
              const ri = rows.length;
              st[ri + ",8"] = docStatusStyle(rows[rows.length - 1][8]);
              st[ri + ",11"] = docStatusStyle(rows[rows.length - 1][11]);
              docStylesByTour.set(r.tour_id, st);
            }
            travelerCount++;
          }
        }
        const pickWhere = tourIds.length ? `WHERE p.tour_id IN (${tourIds.map(() => "?").join(",")})` : "";
        const pickups = await db.all(`SELECT p.*,t.title AS tour_title,r.real_name,r.phone,
          v.vehicle_no,v.vehicle_type,v.plate,v.driver_name,v.driver_phone
          FROM pickup_requests p JOIN tours t ON t.id=p.tour_id
          JOIN registrations r ON r.id=p.registration_id
          LEFT JOIN vehicles v ON v.id=p.vehicle_id
          ${pickWhere} ORDER BY t.departure_date IS NULL,t.departure_date,t.id,p.leg,p.pickup_time,p.id`, ...params);
        normalizePickupPairRows(pickups);
        const pickupStatusZh = { pending: "\u5F85\u6392\u8ECA", assigned: "\u5DF2\u6392\u8ECA", not_needed: "\u81EA\u884C\u524D\u5F80" };
        const pickupRows = [[
          "\u65C5\u904A\u5718",
          "\u6BB5\u5225",
          "\u5831\u540D\u672C\u540D",
          "\u624B\u6A5F",
          "\u63A5\u9001\u5730\u5740",
          "\u4EBA\u6578",
          "\u884C\u674E",
          "\u7B2C\u5E7E\u8ECA",
          "\u63A5\u9001\u9806\u5E8F",
          "\u63A5\u9001\u6642\u9593",
          "\u8ECA\u578B",
          "\u8ECA\u724C",
          "\u53F8\u6A5F",
          "\u53F8\u6A5F\u96FB\u8A71",
          "\u901A\u77E5\u72C0\u614B",
          "\u78BA\u8A8D\u72C0\u614B"
        ]];
        const pickSeq = /* @__PURE__ */ new Map();
        for (const leg of ["out"]) {
          const byTour = /* @__PURE__ */ new Map();
          for (const p of pickups.filter((x) => x.leg === leg)) {
            if (!byTour.has(p.tour_id)) byTour.set(p.tour_id, []);
            byTour.get(p.tour_id).push(p);
          }
          for (const list of byTour.values())
            for (const [e, n] of pickupSequences(list, leg)) pickSeq.set(e, n);
        }
        pickups.sort((a, b) => String(a.tour_title).localeCompare(String(b.tour_title), "zh-Hant") || (a.leg === b.leg ? 0 : a.leg === "out" ? -1 : 1) || compareVehicleNo(a.vehicle_no, b.vehicle_no, a.vehicle_id || 9999, b.vehicle_id || 9999) || pickupGuestSort(a.leg)(a, b));
        for (const p of pickups) {
          pickupRows.push([
            p.tour_title,
            p.leg === "out" ? "\u9001\u6A5F" : "\u63A5\u6A5F",
            p.real_name,
            String(p.phone || ""),
            p.address || "",
            p.people,
            p.luggage,
            p.vehicle_no || "",
            pickSeq.get(p) || "",
            p.leg === "back" ? "" : p.pickup_time || "",
            p.vehicle_type || "",
            p.plate || "",
            p.driver_name || "",
            String(p.driver_phone || ""),
            p.status === "not_needed" ? "\u81EA\u884C\u524D\u5F80" : p.need_type === "need" && !(p.address || "").trim() ? "\u9700\u8981\u63A5\u9001\u30FB\u5730\u5740\u5F85\u88DC" : p.notified_at ? "\u5DF2\u901A\u77E5 " + p.notified_at : pickupStatusZh[p.status] || p.status,
            p.acknowledged_at ? "\u8A0A\u606F\u5BA2\u4EBA\u5DF2\u78BA\u8A8D " + p.acknowledged_at : p.notified_at ? "\u8A0A\u606F\u5BA2\u4EBA\u5C1A\u672A\u78BA\u8A8D" : ""
          ]);
        }
        const roomSheet = await (async () => {
          const rows = [], merges = [], cellStyles = {}, rowHeights = {};
          const border = { all: "thin", color: "FF000000" };
          const base = { font: "Microsoft JhengHei", size: 12, border, valign: "center" };
          const headNo = { ...base, bold: true, align: "center" };
          const headName = { ...base, bold: true, align: "center", fill: "D9EAD3" };
          const headRoom = { ...base, bold: true, align: "center", fill: "4A86E8", color: "FFFFFF" };
          const cellNo = { ...base, size: 14, align: "center" };
          const cellName = { ...base, align: "center", wrap: true };
          const cellRoom = { ...base, align: "center" };
          const cellSingleRoom = { ...base, bold: true, align: "center", fill: "FFFF00", color: "0000FF" };
          const cellRoomNo = { ...base, align: "center" };
          const colLetter = (c) => String.fromCharCode(65 + c);
          const ensureRow = (r) => {
            while (rows.length <= r) rows.push(["", "", "", "", "", "", "", "", ""]);
          };
          const setCell = (r, c, v, st) => {
            ensureRow(r);
            rows[r][c] = v;
            cellStyles[r + "," + c] = st;
          };
          const merge = (r1, c1, r2, c2) => merges.push(`${colLetter(c1)}${r1 + 1}:${colLetter(c2)}${r2 + 1}`);
          const headerRow = (r) => {
            for (const off of [0, 5]) {
              setCell(r, off, "\u7DE8\u865F", headNo);
              setCell(r, off + 1, "\u59D3\u540D", headName);
              setCell(r, off + 2, "\u5206\u623F", headRoom);
              setCell(r, off + 3, "\u623F\u865F", headNo);
            }
            rowHeights[r] = 24;
          };
          const doubleRoom = (r, seq, name1, name2, label) => {
            setCell(r, 0, seq, cellNo);
            setCell(r + 1, 0, "", cellNo);
            setCell(r, 1, name1, cellName);
            setCell(r + 1, 1, name2, cellName);
            setCell(r, 2, label, cellRoom);
            setCell(r + 1, 2, "", cellRoom);
            setCell(r, 3, "", cellRoomNo);
            setCell(r + 1, 3, "", cellRoomNo);
            merge(r, 0, r + 1, 0);
            merge(r, 2, r + 1, 2);
            merge(r, 3, r + 1, 3);
            rowHeights[r] = 26;
            rowHeights[r + 1] = 26;
          };
          const singleRoom = (r, seq, name) => {
            setCell(r, 5, seq, cellNo);
            setCell(r + 1, 5, "", cellNo);
            setCell(r, 6, name, cellName);
            setCell(r + 1, 6, "", cellName);
            setCell(r, 7, "\u55AE\u4EBA\u623F", cellSingleRoom);
            setCell(r + 1, 7, "", cellSingleRoom);
            setCell(r, 8, "", cellRoomNo);
            setCell(r + 1, 8, "", cellRoomNo);
            merge(r, 5, r + 1, 5);
            merge(r, 6, r + 1, 6);
            merge(r, 7, r + 1, 7);
            merge(r, 8, r + 1, 8);
            rowHeights[r] = 26;
            rowHeights[r + 1] = 26;
          };
          const regsByTour = /* @__PURE__ */ new Map();
          for (const r of regs) {
            if (!regsByTour.has(r.tour_id)) regsByTour.set(r.tour_id, []);
            regsByTour.get(r.tour_id).push(r);
          }
          const tourOrder = selectedTours || await db.all("SELECT * FROM tours ORDER BY departure_date IS NULL,departure_date,id");
          let cursor = 0;
          tourOrder.forEach((t, ti) => {
            if (ti > 0) cursor += 1;
            const titleRow = cursor++;
            ensureRow(titleRow);
            setCell(
              titleRow,
              0,
              `${t.title} \u5206\u623F\u8868`,
              { font: "Microsoft JhengHei", size: 15, bold: true, align: "center", valign: "center", fill: "F3E2C7", border }
            );
            for (let c = 1; c < 9; c++) setCell(
              titleRow,
              c,
              "",
              { font: "Microsoft JhengHei", size: 15, bold: true, fill: "F3E2C7", border }
            );
            merge(titleRow, 0, titleRow, 8);
            rowHeights[titleRow] = 28;
            headerRow(cursor++);
            const tourRegs = regsByTour.get(t.id) || [];
            const pairing = roomPairingForTour(tourRegs);
            const byId = new Map(tourRegs.map((r) => [r.id, r]));
            const done = /* @__PURE__ */ new Set();
            const doubles = [], singles = [], leader = [];
            const namesOf = (r) => regTravelerNames(r).join("\u3001");
            for (const r of tourRegs) {
              if (done.has(r.id)) continue;
              const p = pairing.get(r.id) || { status: "unspecified" };
              if (p.status === "single") {
                singles.push(namesOf(r));
                done.add(r.id);
              } else if (p.status === "paired" && p.partnerId && p.partnerId !== r.id && byId.has(p.partnerId)) {
                doubles.push([namesOf(r), namesOf(byId.get(p.partnerId))]);
                done.add(r.id);
                done.add(p.partnerId);
              } else if (p.status === "paired") {
                const names = regTravelerNames(r);
                doubles.push([names[0] || "", names.slice(1).join("\u3001")]);
                done.add(r.id);
              } else if (p.status === "not_registered" || p.status === "not_mutual") {
                doubles.push([namesOf(r), (r.roommate_name || "").trim() || "\u5F85\u914D\u5C0D"]);
                done.add(r.id);
              } else {
                const names = regTravelerNames(r);
                leader.push([names[0] || "", names.slice(1).join("\u3001") || "\u5F85\u5B89\u6392"]);
                done.add(r.id);
              }
            }
            const start = cursor;
            doubles.forEach((d, i) => doubleRoom(start + i * 2, i + 1, d[0], d[1], "2\u5C0F\u5E8A"));
            singles.forEach((name, i) => singleRoom(start + i * 2, i + 1, name));
            cursor = start + Math.max(doubles.length, singles.length) * 2;
            if (leader.length) {
              const labelRow = cursor++;
              ensureRow(labelRow);
              setCell(
                labelRow,
                0,
                "\u7531\u9818\u968A\u5B89\u6392\uFF08\u5F85\u5B89\u6392\uFF09",
                { ...base, bold: true, align: "center", fill: "FFF2CC" }
              );
              for (let c = 1; c < 4; c++) setCell(labelRow, c, "", { ...base, fill: "FFF2CC" });
              merge(labelRow, 0, labelRow, 3);
              rowHeights[labelRow] = 24;
              leader.forEach((d, i) => doubleRoom(cursor + i * 2, i + 1, d[0], d[1], "\u7531\u9818\u968A\u5B89\u6392"));
              cursor += leader.length * 2;
            }
            if (!doubles.length && !singles.length && !leader.length) {
              ensureRow(cursor);
              setCell(cursor, 0, "\u5C1A\u7121\u767B\u8A18\u5BA2\u4EBA", { ...base, align: "center" });
              merge(cursor, 0, cursor, 8);
              cursor += 1;
            }
          });
          if (!rows.length) {
            rows.push(["\u5C1A\u7121\u65C5\u904A\u5718"]);
          }
          return {
            name: "\u5206\u623F\u8868",
            rows,
            widths: [8, 24, 13, 14, 3, 8, 24, 13, 14],
            merges,
            cellStyles,
            rowHeights,
            boldRows: [],
            autoFilter: false,
            freeze: false,
            print: {
              orientation: "landscape",
              paperSize: 9,
              fitToPage: true,
              fitToWidth: 1,
              fitToHeight: 1,
              margins: { left: 0.3, right: 0.3, top: 0.4, bottom: 0.4, header: 0.2, footer: 0.2 }
            }
          };
        })();
        const sheetTours = selectedTours || await db.all("SELECT * FROM tours ORDER BY departure_date IS NULL,departure_date,id");
        const usedNames = /* @__PURE__ */ new Set(["\u63A5\u9001\u7E3D\u8868", "\u5206\u623F\u8868"]);
        const sheetNameFor = (title) => {
          let base = String(title || "\u65C5\u904A\u5718").replace(/[\\/?*[\]:]/g, " ").trim().slice(0, 31).trim() || "\u65C5\u904A\u5718";
          let name = base;
          for (let i = 2; usedNames.has(name); i++) {
            const suffix = " (" + i + ")";
            name = base.slice(0, 31 - suffix.length) + suffix;
          }
          usedNames.add(name);
          return name;
        };
        const sheets = sheetTours.map((t) => ({
          name: sheetNameFor(t.title),
          rows: [travelerHeader, ...rowsByTour.get(t.id) || []],
          widths: travelerWidths,
          textColumns: travelerTextCols,
          cellStyles: docStylesByTour.get(t.id) || {}
        }));
        sheets.push(roomSheet);
        sheets.push({
          name: "\u63A5\u9001\u7E3D\u8868",
          rows: pickupRows,
          widths: [18, 8, 14, 14, 30, 8, 8, 10, 14, 10, 14, 12, 12, 14, 22, 22],
          textColumns: [3, 13]
        });
        const bytes = await buildXlsx(sheets);
        await auditSafe(
          db,
          "admin",
          admin.id,
          "export_xlsx",
          "backup",
          null,
          { tourIds: tourIds.length ? tourIds : null, travelers: travelerCount, pickups: pickupRows.length - 1, sheets: sheets.length }
        );
        const datePart = taipeiToday().replaceAll("-", "");
        const fileName = tour ? `\u65FA\u65C5\u904A-${safeExportTitle(tour.title)} \u5718\u54E1\u540D\u55AE.xlsx` : `\u65FA\u65C5\u904A-\u5718\u54E1\u540D\u55AE-${sheetTours.length}\u5718-${datePart}.xlsx`;
        return securityHeaders(new Response(bytes, { headers: {
          "content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
          "content-disposition": xlsxContentDisposition(fileName, `wang-travel-${datePart}.xlsx`)
        } }));
      }
      if (method === "GET" && path === "/api/admin/export.csv") {
        const type = url.searchParams.get("type");
        let rows;
        if (type === "pickups") {
          const data = await db.all(`SELECT p.id,p.tour_id,p.registration_id,p.vehicle_id,p.sort_order,p.need_type,t.title,p.leg,r.real_name,c.display_name AS line_name,r.phone,p.address,p.people,p.luggage,p.special_json,p.status,p.pickup_time,
            v.vehicle_no,v.vehicle_type,v.plate,v.driver_name,v.driver_phone FROM pickup_requests p
            JOIN tours t ON t.id=p.tour_id JOIN registrations r ON r.id=p.registration_id JOIN customers c ON c.id=p.customer_id
            LEFT JOIN vehicles v ON v.id=p.vehicle_id ORDER BY t.id,p.leg,p.pickup_time`);
          normalizePickupPairRows(data);
          const csvSeq = /* @__PURE__ */ new Map();
          for (const leg of ["out"]) {
            const byTour = /* @__PURE__ */ new Map();
            for (const d of data.filter((x) => x.leg === leg)) {
              if (!byTour.has(d.tour_id)) byTour.set(d.tour_id, []);
              byTour.get(d.tour_id).push(d);
            }
            for (const list of byTour.values())
              for (const [e, n] of pickupSequences(list, leg)) csvSeq.set(e, n);
          }
          data.sort((a, b) => a.tour_id - b.tour_id || (a.leg === b.leg ? 0 : a.leg === "out" ? -1 : 1) || compareVehicleNo(a.vehicle_no, b.vehicle_no, a.vehicle_id || 9999, b.vehicle_id || 9999) || pickupGuestSort(a.leg)(a, b));
          rows = [
            ["\u65C5\u904A\u5718", "\u6BB5\u5225", "\u5831\u540D\u672C\u540D", "LINE\u540D\u5B57", "\u624B\u6A5F", "\u63A5\u9001\u5730\u5740", "\u4EBA\u6578", "\u884C\u674E", "\u7279\u6B8A\u9700\u6C42", "\u72C0\u614B", "\u63A5\u9001\u9806\u5E8F", "\u63A5\u9001\u6642\u9593", "\u7B2C\u5E7E\u8ECA", "\u8ECA\u578B", "\u8ECA\u724C", "\u53F8\u6A5F", "\u53F8\u6A5F\u96FB\u8A71"],
            ...data.map((d) => [
              d.title,
              d.leg === "out" ? "\u9001\u6A5F" : "\u63A5\u6A5F",
              d.real_name,
              d.line_name,
              d.phone,
              d.address,
              d.people,
              d.luggage,
              parseJson(d.special_json, []).join("\u3001"),
              d.status,
              csvSeq.get(d) || "",
              d.leg === "back" ? "" : d.pickup_time,
              d.vehicle_no,
              d.vehicle_type,
              d.plate,
              d.driver_name,
              d.driver_phone
            ])
          ];
        } else {
          const data = await db.all(`SELECT r.id,t.title,t.departure_date,r.real_name,c.display_name AS line_name,r.phone,r.people,r.companions,r.companions_json,r.passport_status,r.passport_expiry,r.passport_number,r.taiwan_permit_status,r.taiwan_permit_expiry,r.taiwan_permit_number,r.dietary_json,r.note,r.custom_answers_json,r.deposit_status,r.room_type,r.roommate_name,r.pickup_needed,r.tour_id,r.created_at,(c.line_user_id LIKE 'manual:%') AS is_manual,
            (SELECT p.address FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='out') AS pickup_address,
            (SELECT p.need_type FROM pickup_requests p WHERE p.registration_id=r.id AND p.leg='out') AS pickup_need_type
            FROM registrations r JOIN tours t ON t.id=r.tour_id JOIN customers c ON c.id=r.customer_id ORDER BY t.id,r.id`);
          const csvPairing = roomPairingByReg(data);
          rows = [
            ["\u65C5\u904A\u5718", "\u5831\u540D\u672C\u540D", "LINE\u540D\u5B57", "\u624B\u6A5F", "\u4EBA\u6578", "\u540C\u884C\u8005", "\u8B77\u7167\u72C0\u614B", "\u8B77\u7167\u6548\u671F", "\u8B77\u7167\u865F\u78BC", "\u53F0\u80DE\u8B49\u72C0\u614B", "\u53F0\u80DE\u8B49\u6548\u671F", "\u53F0\u80DE\u8B49\u865F\u78BC", "\u540C\u884C\u8005\u5B8C\u6574\u8CC7\u6599", "\u98F2\u98DF\u7981\u5FCC", "\u5099\u8A3B", "\u81EA\u8A02\u6B04\u4F4D\u7B54\u6848", "\u8A02\u91D1\u72C0\u614B", "\u4F4F\u5BBF\u9700\u6C42", "\u6307\u5B9A\u540C\u623F\u5BA2\u4EBA", "\u914D\u5C0D\u72C0\u614B", "\u6A5F\u5834\u63A5\u9001\u9700\u6C42", "\u63A5\u9001\u5730\u5740", "\u4F86\u6E90", "\u767B\u8A18\u6642\u9593"],
            ...data.map((d) => [
              d.title,
              d.real_name,
              d.line_name,
              d.phone,
              d.people,
              d.companions,
              assessPassport(d.passport_status, d.passport_expiry, d.departure_date, "\u8B77\u7167").label,
              d.passport_expiry,
              d.passport_number || "",
              assessPassport(d.taiwan_permit_status, d.taiwan_permit_expiry, d.departure_date, "\u53F0\u80DE\u8B49").label,
              d.taiwan_permit_expiry,
              d.taiwan_permit_number || "",
              assessCompanions(parseCompanionsJson(d), d.departure_date).companions.map((c) => `${c.name}\uFF08\u8B77\u7167 ${assessPassport(c.passport_status, c.passport_expiry, d.departure_date, "\u8B77\u7167").label}${c.passport_expiry ? " " + c.passport_expiry : ""}${c.passport_number ? " " + c.passport_number : ""}\uFF1B\u53F0\u80DE\u8B49 ${assessPassport(c.taiwan_permit_status, c.taiwan_permit_expiry, d.departure_date, "\u53F0\u80DE\u8B49").label}${c.taiwan_permit_expiry ? " " + c.taiwan_permit_expiry : ""}${c.taiwan_permit_number ? " " + c.taiwan_permit_number : ""}\uFF09`).join("\u3001"),
              parseJson(d.dietary_json, []).join("\u3001"),
              d.note,
              d.custom_answers_json,
              d.deposit_status,
              ROOM_LABELS[d.room_type] || ROOM_LABELS.unspecified,
              d.roommate_name || "",
              (csvPairing.get(d.id) || {}).label || "",
              pickupNeedLabel(d),
              effectivePickupNeeded(d) === 1 ? d.pickup_address || "" : "",
              d.is_manual ? "\u624B\u52D5\u767B\u8A18" : "LINE \u767B\u8A18",
              d.created_at
            ])
          ];
        }
        await auditSafe(db, "admin", admin.id, "export_csv", "backup", null, { type: type || "registrations" });
        return securityHeaders(new Response(toCsv(rows), { headers: {
          "content-type": "text/csv; charset=utf-8",
          "content-disposition": `attachment; filename="wang-travel-${type === "pickups" ? "pickups" : "registrations"}.csv"`
        } }));
      }
      throw notFound("\u627E\u4E0D\u5230\u5F8C\u53F0 API");
    }
    throw notFound("\u627E\u4E0D\u5230\u9801\u9762");
  } catch (err) {
    if (err instanceof HttpError) {
      if (path.startsWith("/api/")) return securityHeaders(json({ ok: false, code: err.code, message: err.message, ...err.data || {} }, err.status));
      return securityHeaders(html(`<!doctype html><meta charset="utf-8"><title>\u932F\u8AA4</title><p>${err.message.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c])}</p><p><a href="/tours">\u56DE\u6700\u65B0\u884C\u7A0B</a></p>`, err.status));
    }
    console.error(err);
    return securityHeaders(json({ ok: false, code: "internal_error", message: "\u7CFB\u7D71\u932F\u8AA4\uFF0C\u8ACB\u7A0D\u5F8C\u518D\u8A66" }, 500));
  }
}

// src/worker.js
var worker_default = {
  fetch(request, env, ctx) {
    return handleRequest(request, env);
  }
};
export {
  worker_default as default
};
