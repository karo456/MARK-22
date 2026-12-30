'use strict';
/*
 * طبقة الحماية: هيدرات أمان، كوكيز آمنة، جلسات، CSRF، Rate limiting،
 * والتحقق من Cloudflare Access (Zero Trust) لو المتغيرات مضبوطة.
 */
const crypto = require('crypto');
const fs = require('fs');

const IS_PROD = process.env.NODE_ENV === 'production';
const FORCE_SECURE = process.env.FORCE_SECURE_COOKIES === '1';
const SESSION_IDLE = Math.max(5, Number(process.env.SESSION_IDLE_MINUTES) || 120) * 60000;
const SESSION_ABS = Math.max(10, Number(process.env.SESSION_MAX_HOURS) || 12) * 3600000;
const MAX_SESSIONS = 25;
const CSRF_RE = /^[a-f0-9]{64}$/;
const SID_RE = /^[a-f0-9]{64}$/;

const isSecure = req => FORCE_SECURE || req.secure;
const cookieName = (req, base) => isSecure(req) ? `__Host-${base}` : base;
// عنوان الزائر الحقيقي: req.clientIp بيتحدد من بروكسي Cloudflare Pages الموثوق فقط (بسر مشترك)، وإلا req.ip العادي
const clientIp = req => req.clientIp || req.ip || 'unknown';
const logSec = (req, event, extra = '') => console.warn(`[security] ${event} ip=${clientIp(req)} path=${String(req.originalUrl || req.path || '').split('?')[0]}${extra ? ' ' + extra : ''}`);

function applyTrustProxy(app) {
  const raw = process.env.TRUST_PROXY !== undefined ? process.env.TRUST_PROXY : (IS_PROD ? '1' : '');
  if (!raw) return;
  const value = raw === 'true' ? true : /^\d+$/.test(raw) ? Number(raw) : raw;
  app.set('trust proxy', value);
}

function parseCookies(header) {
  const out = Object.create(null);
  String(header || '').split(';').forEach(part => {
    const i = part.indexOf('=');
    if (i < 1) return;
    const key = part.slice(0, i).trim();
    let val = part.slice(i + 1).trim();
    if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
    try { out[key] = decodeURIComponent(val); } catch { out[key] = val; }
  });
  return out;
}

function attachCookies(req, res, next) {
  req.cookies = parseCookies(req.headers.cookie);
  next();
}

function serializeCookie(req, name, value, opts = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', `SameSite=${opts.sameSite || 'Lax'}`];
  if (opts.httpOnly !== false) parts.push('HttpOnly');
  if (opts.maxAge !== undefined) parts.push(`Max-Age=${Math.max(0, Math.floor(opts.maxAge))}`);
  if (isSecure(req)) parts.push('Secure');
  return parts.join('; ');
}

function setCookie(res, req, base, value, opts) {
  res.append('Set-Cookie', serializeCookie(req, cookieName(req, base), value, opts));
}
function clearCookie(res, req, base) {
  res.append('Set-Cookie', serializeCookie(req, cookieName(req, base), '', { maxAge: 0 }));
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a ?? ''));
  const y = Buffer.from(String(b ?? ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/* ---------- Security headers ---------- */
function securityHeaders(req, res, next) {
  const secure = isSecure(req);
  const csp = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self' https://fonts.googleapis.com",
    "font-src https://fonts.gstatic.com",
    "img-src 'self' data: blob:",
    "connect-src 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "object-src 'none'",
    "manifest-src 'self'",
    ...(secure ? ["upgrade-insecure-requests"] : [])
  ].join('; ');
  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), fullscreen=(self), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), sync-xhr=(), usb=(), xr-spatial-tracking=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('X-XSS-Protection', '0');
  if (secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
}

/* ---------- Denied / error page ---------- */
function deniedPage(title, msg, action = '/', label = 'الصفحة الرئيسية') {
  return `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>${title}</title><link href="/style.css" rel="stylesheet"></head><body><main class="wrap denied-wrap"><div class="denied-card"><span class="brand-mark"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 4.5 6v5.5c0 4.4 3.1 8.2 7.5 9.5 4.4-1.3 7.5-5.1 7.5-9.5V6L12 3Z"/><path d="M12 8v4M12 16h.01"/></svg></span><h1>${title}</h1><p>${msg}</p><a class="pill on" href="${action}">${label}</a></div></main></body></html>`;
}

/* ---------- CSRF (double-submit cookie, HttpOnly + SameSite=Strict) ---------- */
function rotateCsrf(req, res) {
  const token = crypto.randomBytes(32).toString('hex');
  setCookie(res, req, 'csrf', token, { maxAge: Math.floor(SESSION_ABS / 1000) });
  req.cookies[cookieName(req, 'csrf')] = token;
  req._csrf = token;
  return token;
}
function ensureCsrf(req, res) {
  if (req._csrf) return req._csrf;
  const name = cookieName(req, 'csrf');
  let token = req.cookies?.[name];
  if (!CSRF_RE.test(token || '')) return rotateCsrf(req, res);
  req._csrf = token;
  return token;
}
function csrfField(req, res) {
  return `<input type="hidden" name="_csrf" value="${ensureCsrf(req, res)}">`;
}
function cleanupUploads(req) {
  if (!req) return;
  const lists = [req.file, ...(Array.isArray(req.files) ? req.files : Object.values(req.files || {}).flat())].filter(Boolean);
  for (const f of lists) { try { if (f.path) fs.rmSync(f.path, { force: true }); } catch { /* ignore */ } }
  try { req.file = undefined; req.files = undefined; } catch { /* ignore */ }
}
function csrfCheck(req, res, next) {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
  const cookieVal = req.cookies?.[cookieName(req, 'csrf')] || '';
  const bodyVal = typeof req.body?._csrf === 'string' ? req.body._csrf : '';
  const token = bodyVal || req.get('x-csrf-token') || '';
  if (!CSRF_RE.test(cookieVal) || !safeEqual(token, cookieVal)) {
    cleanupUploads(req);
    logSec(req, 'csrf_rejected');
    return res.status(403).type('html').send(deniedPage('انتهت صلاحية الصفحة', 'لأمانك، لازم ترجع تفتح الصفحة من جديد وتحاول تاني.', req.path.startsWith('/admin') ? '/admin/login' : '/', req.path.startsWith('/admin') ? 'فتح لوحة التحكم' : 'الصفحة الرئيسية'));
  }
  next();
}

/* ---------- Sessions (in-memory, hashed tokens, idle + absolute timeout) ---------- */
const sessions = new Map();
const tokenHash = t => crypto.createHash('sha256').update(String(t)).digest('hex');
const uaHash = req => crypto.createHash('sha256').update(String(req.get('user-agent') || '')).digest('hex').slice(0, 32);

function createSession(req, res) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  while (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value);
  sessions.set(tokenHash(token), { created: now, expires: now + SESSION_IDLE, ua: uaHash(req) });
  setCookie(res, req, 'sid', token, { maxAge: Math.floor(SESSION_ABS / 1000) });
  req.cookies[cookieName(req, 'sid')] = token;
  return token;
}
function currentSession(req) {
  const raw = req.cookies?.[cookieName(req, 'sid')];
  if (!SID_RE.test(raw || '')) return null;
  const key = tokenHash(raw), s = sessions.get(key);
  if (!s) return null;
  const now = Date.now();
  if (now > s.expires || now - s.created > SESSION_ABS || !safeEqual(s.ua, uaHash(req))) { sessions.delete(key); return null; }
  s.expires = Math.min(now + SESSION_IDLE, s.created + SESSION_ABS);
  return { key, ...s };
}
function isAuthed(req) { return !!currentSession(req); }
function auth(req, res, next) {
  const s = currentSession(req);
  if (!s) { clearCookie(res, req, 'sid'); return res.redirect('/admin/login'); }
  req.session = s;
  next();
}
function destroySession(req, res) {
  const raw = req.cookies?.[cookieName(req, 'sid')];
  if (raw) sessions.delete(tokenHash(raw));
  clearCookie(res, req, 'sid');
}
function destroyAllSessions(req, res) {
  sessions.clear();
  clearCookie(res, req, 'sid');
}
setInterval(() => {
  const now = Date.now();
  for (const [k, s] of sessions) if (now > s.expires || now - s.created > SESSION_ABS) sessions.delete(k);
}, 5 * 60000).unref();

/* ---------- Rate limiting ---------- */
function makeLimiter({ windowMs, max, keyFn, onLimit }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, b] of hits) if (b.reset <= now) hits.delete(k);
  }, Math.min(windowMs, 60000)).unref();
  return (req, res, next) => {
    const now = Date.now();
    const key = keyFn ? keyFn(req) : clientIp(req);
    let b = hits.get(key);
    if (!b || b.reset <= now) { b = { count: 0, reset: now + windowMs }; hits.set(key, b); }
    b.count++;
    if (b.count > max) {
      res.setHeader('Retry-After', String(Math.max(1, Math.ceil((b.reset - now) / 1000))));
      if (onLimit) return onLimit(req, res);
      return res.status(429).type('text/plain').send('طلبات كتير جدًا، جرّب تاني بعد شوية.');
    }
    next();
  };
}

/* ---------- Cloudflare Access (Zero Trust) JWT verification ---------- */
let CF_TEAM = String(process.env.CF_ACCESS_TEAM_DOMAIN || '').trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '');
if (CF_TEAM && !CF_TEAM.includes('.')) CF_TEAM += '.cloudflareaccess.com';
const CF_AUD = String(process.env.CF_ACCESS_AUD || '').split(',').map(s => s.trim()).filter(Boolean);
const CF_ACCESS_ON = !!(CF_TEAM && CF_AUD.length);
const CF_CERTS_URL = process.env.CF_ACCESS_CERTS_URL || (CF_TEAM ? `https://${CF_TEAM}/cdn-cgi/access/certs` : '');
const CF_ISSUER = `https://${CF_TEAM}`;
let cfCache = { at: 0, keys: [] };

async function getCfKeys(force = false) {
  const now = Date.now();
  if (!force && cfCache.keys.length && now - cfCache.at < 10 * 60000) return cfCache.keys;
  const r = await fetch(CF_CERTS_URL, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(6000) });
  if (!r.ok) throw new Error('JWKS HTTP ' + r.status);
  const data = await r.json();
  const keys = Array.isArray(data.keys) ? data.keys : [];
  if (!keys.length) throw new Error('JWKS empty');
  cfCache = { at: now, keys };
  return keys;
}
function jwtJson(part) {
  try { return JSON.parse(Buffer.from(part, 'base64url').toString('utf8')); } catch { return null; }
}
async function verifyCfJwt(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return { ok: false, reason: 'malformed' };
  const header = jwtJson(parts[0]), payload = jwtJson(parts[1]);
  if (!header || !payload || header.alg !== 'RS256') return { ok: false, reason: 'header' };
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp <= now) return { ok: false, reason: 'expired' };
  if (typeof payload.nbf === 'number' && payload.nbf > now + 60) return { ok: false, reason: 'not_before' };
  if (payload.iss !== CF_ISSUER) return { ok: false, reason: 'issuer' };
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.some(a => CF_AUD.includes(a))) return { ok: false, reason: 'audience' };
  const signature = Buffer.from(parts[2], 'base64url');
  const signed = Buffer.from(parts[0] + '.' + parts[1]);
  if (!signature.length) return { ok: false, reason: 'signature_missing' };
  const pick = keys => keys.filter(k => k && k.kty === 'RSA' && (!k.use || k.use === 'sig') && (!k.kid || !header.kid || k.kid === header.kid));
  let keys;
  try { keys = await getCfKeys(false); } catch { return { ok: false, reason: 'jwks_unavailable', transient: true }; }
  let candidates = pick(keys);
  if (!candidates.length) { try { candidates = pick(await getCfKeys(true)); } catch { /* ignore */ } }
  for (const jwk of candidates) {
    try {
      const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
      if (crypto.verify('RSA-SHA256', signed, key, signature)) return { ok: true, payload };
    } catch { /* try next key */ }
  }
  return { ok: false, reason: 'signature_invalid' };
}
function cfAccess(req, res, next) {
  if (!CF_ACCESS_ON) return next();
  const token = req.get('cf-access-jwt-assertion') || req.cookies?.CF_Authorization || '';
  verifyCfJwt(token).then(result => {
    if (result.ok) { req.cfAccess = { email: result.payload.email || '' }; return next(); }
    logSec(req, 'cf_access_denied', `reason=${result.reason}`);
    res.setHeader('Cache-Control', 'no-store');
    return res.status(result.transient ? 503 : 403).type('html').send(deniedPage('الدخول محمي بـ Cloudflare Access', result.transient ? 'تعذر التحقق من بوابة الأمان دلوقتي، جرّب تاني بعد شوية.' : 'لازم تعدّي من بوابة Cloudflare Access الأول قبل ما تفتح لوحة التحكم.'));
  }).catch(() => {
    logSec(req, 'cf_access_error');
    res.status(503).type('html').send(deniedPage('الدخول محمي بـ Cloudflare Access', 'تعذر التحقق من بوابة الأمان دلوقتي، جرّب تاني بعد شوية.'));
  });
}

/* ---------- Two-factor authentication: TOTP (RFC 6238) ---------- */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Decode(input) {
  const clean = String(input || '').toUpperCase().replace(/[\s=]+/g, '');
  if (!clean || /[^A-Z2-7]/.test(clean)) return null;
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    value = ((value << 5) | B32.indexOf(ch)) & 0xffff;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Buffer.from(out);
}
const TOTP_SECRET = String(process.env.ADMIN_TOTP_SECRET || '').trim();
const TOTP_KEY = TOTP_SECRET ? base32Decode(TOTP_SECRET) : null;
const TOTP_ON = !!(TOTP_KEY && TOTP_KEY.length >= 10);
if (TOTP_SECRET && !TOTP_ON) console.warn('[security] ADMIN_TOTP_SECRET مش Base32 صالح (16 حرف على الأقل من A-Z و 2-7) — المصادقة الثنائية متعطلة.');
function hotpAt(counter) {
  if (!TOTP_KEY) return '';
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', TOTP_KEY).update(buf).digest();
  const off = h[h.length - 1] & 0x0f;
  const code = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(code % 1000000).padStart(6, '0');
}
const totpStep = (t = Date.now()) => Math.floor(t / 30000);
let lastTotpStep = -1;
// يقبل الكود الحالي (±30 ثانية) وكل كود يتستخدم مرة واحدة بس (منع إعادة الاستخدام)
function verifyTotp(code) {
  if (!TOTP_ON) return true;
  const c = String(code || '').replace(/[\s-]/g, '');
  if (!/^\d{6}$/.test(c)) return false;
  const step = totpStep();
  for (const d of [0, -1, 1]) {
    const s = step + d;
    if (s <= lastTotpStep) continue;
    if (safeEqual(hotpAt(s), c)) { lastTotpStep = s; return true; }
  }
  return false;
}

module.exports = {
  IS_PROD, SESSION_IDLE, SESSION_ABS, applyTrustProxy, securityHeaders, attachCookies, isSecure, cookieName,
  serializeCookie, setCookie, clearCookie, safeEqual, deniedPage, rotateCsrf, ensureCsrf, csrfField, csrfCheck,
  cleanupUploads, createSession, isAuthed, auth, destroySession, destroyAllSessions, makeLimiter, cfAccess,
  CF_ACCESS_ON, logSec, clientIp, TOTP_ON, verifyTotp, base32Decode, hotpAt, totpStep
};
