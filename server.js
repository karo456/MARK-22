const express = require('express'), multer = require('multer');
const fs = require('fs'), path = require('path'), crypto = require('crypto'), net = require('net');
const sec = require('./security');
const { IS_PROD, applyTrustProxy, securityHeaders, attachCookies, rotateCsrf, csrfField, csrfCheck, cleanupUploads, createSession, isAuthed, auth, destroySession, makeLimiter, cfAccess, logSec, clientIp, TOTP_ON, verifyTotp, safeEqual, deniedPage } = sec;
const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const FILES = path.join(DATA, 'files'), SHOTS = path.join(DATA, 'shots'), DB = path.join(DATA, 'db.json');
[FILES, SHOTS].forEach(d => fs.mkdirSync(d, { recursive: true }));
if (IS_PROD && !process.env.ADMIN_PASSWORD) { console.error('خطأ أمني: لازم تحدد ADMIN_PASSWORD في متغيرات البيئة قبل التشغيل في الإنتاج.'); process.exit(1); }
const PASS = process.env.ADMIN_PASSWORD || crypto.randomBytes(12).toString('base64url');
// قوة الباسورد: 12 حرف على الأقل + مش كل حاجة نوع واحد + مش بادئة شائعة
function weakPassword(p) {
  const s = String(p || '');
  if (s.length < 12) return 'لازم يكون 12 حرف على الأقل';
  if (/^(.)\1+$/.test(s)) return 'حروف متكررة';
  if (/^(0123|1234|abcd|qwer|pass|admin|welcome|letmein|iloveyou)/i.test(s) && s.length < 16) return 'شائع وسهل التخمين';
  if ([/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter(r => r.test(s)).length < 2) return 'لازم يكون فيه أكتر من نوع حروف (حروف + أرقام أو رموز)';
  return '';
}
if (process.env.ADMIN_PASSWORD) {
  const weak = weakPassword(process.env.ADMIN_PASSWORD);
  if (weak) {
    if (IS_PROD) { console.error(`خطأ أمني: ADMIN_PASSWORD ضعيف (${weak}) — ده مطلوب في الإنتاج.`); process.exit(1); }
    console.warn(`تحذير أمني: ADMIN_PASSWORD ضعيف (${weak}) — استخدم باسورد أقوى.`);
  }
}
if (IS_PROD && !TOTP_ON) console.warn('[security] نصيحة: فعّل المصادقة الثنائية (2FA) بإنشاء مفتاح عبر "npm run totp" وحطّه في ADMIN_TOTP_SECRET — ده بيخلي اختراق لوحة التحكم أصعب بكتير حتى لو الباسورد اتسرّب.');
if (IS_PROD && !sec.CF_ACCESS_ON) console.warn('[security] نصيحة: فعّل Cloudflare Access على /admin* كطبقة حماية إضافية قبل صفحة الدخول.');
const PASS_SALT = crypto.randomBytes(16), PASS_KEY = crypto.scryptSync(PASS, PASS_SALT, 32);
const passwordMatches = input => {
  try { return crypto.timingSafeEqual(crypto.scryptSync(String(input || '').slice(0, 256), PASS_SALT, 32), PASS_KEY); }
  catch { return false; }
};
const VERSION = '1.6';
const MAX_IMAGE_BYTES = 12 * 1024 * 1024;
const MAX_UPLOAD_MB = Math.min(500, Math.max(1, Number(process.env.MAX_UPLOAD_MB) || 500));
const BRAND = 'MineWorks';
const SITE_URL = String(process.env.SITE_URL || '').trim().replace(/\/+$/, '');
// سر مشترك مع Cloudflare Pages Function (البروكسي): بيسمح للسيرفر يثق في IP الزائر والهوست الحقيقي الجايين من البروكسي فقط
const PROXY_SECRET = String(process.env.PROXY_SECRET || '');
// لما تتفعل: لوحة التحكم ترفض أي طلب مش جاي من البروكسي الموثوق (Cloudflare Pages) حتى لو حد عرف رابط Railway المباشر
const ADMIN_ONLY_VIA_PROXY = process.env.ADMIN_VIA_PROXY === '1' && !!PROXY_SECRET;
if (process.env.ADMIN_VIA_PROXY === '1' && !PROXY_SECRET) console.warn('[security] ADMIN_VIA_PROXY=1 محتاج PROXY_SECRET متظبط — تم تجاهل الخيار.');
const proxySecretOk = given => {
  if (!PROXY_SECRET || !given) return false;
  const h = s => crypto.createHash('sha256').update(String(s)).digest('hex');
  return safeEqual(h(given), h(PROXY_SECRET));
};
// بيتنفذ قبل أي route: لو الطلب جاي من البروكسي الموثوق بياخد IP الزائر الحقيقي والهوست الحقيقي
const proxyTrust = (req, res, next) => {
  if (proxySecretOk(req.get('x-proxy-secret'))) {
    req.viaProxy = true;
    const ip = String(req.get('x-real-ip') || '').trim();
    if (net.isIP(ip)) req.clientIp = ip;
    const ph = String(req.get('x-forwarded-host') || '').trim().toLowerCase();
    if (/^[a-z0-9.-]+(:\d{1,5})?$/.test(ph)) req.proxyHost = ph;
  }
  next();
};

const DEFAULTS = {
  name: BRAND, about: 'ملفات جاهزة للتحميل، ومعاها صور توريك كل حاجة قبل ما تنزلها.',
  tagline: 'تصاميم سطح مكتب دافية وأدوات خفيفة', supportText: '', supportLink: '',
  nameEn: BRAND, aboutEn: 'Files ready to download, with screenshots so you can see everything first.',
  taglineEn: 'Handcrafted desktop designs & lightweight utilities', supportTextEn: '', files: [], shots: []
};
let db = { ...DEFAULTS };
if (fs.existsSync(DB)) {
  try { db = { ...db, ...JSON.parse(fs.readFileSync(DB, 'utf8')) }; }
  catch (e) { console.error('تعذر قراءة ملف البيانات:', e.message); }
}
if (!Array.isArray(db.files)) db.files = [];
if (!Array.isArray(db.shots)) db.shots = [];
const save = () => fs.writeFileSync(DB, JSON.stringify(db, null, 2));
const id = () => crypto.randomBytes(8).toString('hex');

// ---- سجل التحميلات: مين حمّل، نوع جهازه، بلده، وامتى (بيتخزن في DATA_DIR جنب الداتابيز على Railway Volume) ----
const DOWNLOAD_LOG_MAX = Math.min(5000, Math.max(50, Number(process.env.DOWNLOAD_LOG_MAX) || 1000));
const DL_LOG = path.join(DATA, 'downloads.json');
let dlLog = [];
try {
  if (fs.existsSync(DL_LOG)) {
    const parsed = JSON.parse(fs.readFileSync(DL_LOG, 'utf8'));
    if (Array.isArray(parsed)) dlLog = parsed.filter(x => x && typeof x === 'object').slice(0, DOWNLOAD_LOG_MAX);
  }
} catch (e) { console.error('تعذر قراءة سجل التحميلات:', e.message); }
const saveLog = () => {
  try { const tmp = DL_LOG + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(dlLog)); fs.renameSync(tmp, DL_LOG); }
  catch (e) { console.error('تعذر حفظ سجل التحميلات:', e.message); }
};
// تحليل User-Agent: نوع الجهاز + نظام التشغيل + المتصفح
function parseUA(uaRaw) {
  const ua = String(uaRaw || '').slice(0, 500);
  const isBot = /bot\b|bot\/|crawler|spider|slurp|bingpreview|facebookexternalhit|embedly|ahrefs|semrush|yandex|duckduckbot|curl\/|wget\/|python-requests|python-urllib|go-http-client|httpclient|libwww|okhttp|headlesschrome|phantomjs|lighthouse|pagespeed/i.test(ua);
  let os = 'Other';
  if (/Windows Phone/i.test(ua)) os = 'Windows Phone';
  else if (/Windows NT|Win64|Win32|WOW64/i.test(ua)) os = 'Windows';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/iPhone|iPod/i.test(ua)) os = 'iOS';
  else if (/iPad/i.test(ua)) os = 'iPadOS';
  else if (/CrOS/i.test(ua)) os = 'ChromeOS';
  else if (/Mac OS X|Macintosh/i.test(ua)) os = 'macOS';
  else if (/Linux|X11/i.test(ua)) os = 'Linux';
  let browser = 'Other';
  if (/Edg(e|A|iOS)?\//i.test(ua)) browser = 'Edge';
  else if (/OPR\/|Opera/i.test(ua)) browser = 'Opera';
  else if (/SamsungBrowser/i.test(ua)) browser = 'Samsung Internet';
  else if (/Firefox\/|FxiOS\//i.test(ua)) browser = 'Firefox';
  else if (/CriOS\/|Chrome\//i.test(ua)) browser = 'Chrome';
  else if (/Safari\//i.test(ua) && /Version\//i.test(ua)) browser = 'Safari';
  else if (/MSIE|Trident/i.test(ua)) browser = 'Internet Explorer';
  let device = 'desktop';
  if (isBot) device = 'bot';
  else if (/iPad|Tablet|PlayBook|Silk/i.test(ua) || (/Android/i.test(ua) && !/Mobile/i.test(ua))) device = 'tablet';
  else if (/Mobi|iPhone|iPod|Windows Phone|IEMobile|Opera Mini|Opera Mobi/i.test(ua)) device = 'mobile';
  else if (!ua) device = 'unknown';
  return { device, os, browser };
}
const DEVICE_LABEL = { desktop: 'كمبيوتر', mobile: 'موبايل', tablet: 'تابلت', bot: 'بوت / أداة', unknown: 'غير معروف' };
const DEVICE_ICON = { desktop: 'monitor', mobile: 'phone', tablet: 'tablet', bot: 'bot', unknown: 'help' };
const OS_LABEL = { Windows: 'Windows', 'Windows Phone': 'Windows Phone', Android: 'Android', iOS: 'iOS', iPadOS: 'iPadOS', macOS: 'macOS', Linux: 'Linux', ChromeOS: 'ChromeOS', Other: '' };
const flagOf = cc => /^[A-Z]{2}$/.test(cc) && cc !== 'XX' && cc !== 'ZZ' && cc !== 'T1' ? String.fromCodePoint(...[...cc].map(c => 0x1F1E6 + c.charCodeAt(0) - 65)) : '';
let regionNamesAr = null;
try { regionNamesAr = new Intl.DisplayNames(['ar'], { type: 'region' }); } catch { regionNamesAr = null; }
const countryName = cc => {
  if (!/^[A-Z0-9]{2}$/.test(cc || '')) return '';
  if (cc === 'T1') return 'شبكة Tor';
  if (cc === 'XX' || cc === 'ZZ') return '';
  try { const n = regionNamesAr?.of(cc); return n && n !== cc ? n : cc; } catch { return cc; }
};
// بلد الزائر: بنثق في هيدر Cloudflare (CF-IPCountry) بس لو الطلب جاي من البروكسي الموثوق بتاعنا
const countryOf = req => {
  if (!req.viaProxy) return '';
  const cc = String(req.get('cf-ipcountry') || '').trim().toUpperCase();
  return /^[A-Z0-9]{2}$/.test(cc) ? cc : '';
};
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const xmlEsc = s => String(s ?? '').replace(/[<>&'"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&apos;', '"': '&quot;' }[c]));
// الرابط العام للموقع (للـ canonical والـ sitemap والـ Open Graph): SITE_URL لو متظبط، وإلا من الهوست الحالي
const originOf = req => {
  if (/^https?:\/\/[^\s"'<>]+$/i.test(SITE_URL)) return SITE_URL;
  const host = String(req.proxyHost || req.get('host') || '').trim();
  return /^[a-z0-9.-]+(:\d{1,5})?$/i.test(host) ? `${req.protocol}://${host}` : 'http://localhost';
};
const ldJson = obj => `<script type="application/ld+json">${JSON.stringify(obj).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026')}</script>`;
const lastMod = () => { try { return new Date(fs.statSync(DB).mtimeMs).toISOString(); } catch { return new Date().toISOString(); } };

const ICONS = {
  monitor: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3Z"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  shield: '<path d="M12 3 4.5 6v5.5c0 4.4 3.1 8.2 7.5 9.5 4.4-1.3 7.5-5.1 7.5-9.5V6L12 3Z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
  download: '<path d="M12 3v12"/><path d="m7.5 10.5 4.5 4.5 4.5-4.5"/><path d="M4 20h16"/>',
  heart: '<path fill="currentColor" stroke="none" d="M12 20.3s-7.8-4.7-7.8-10.4A4.5 4.5 0 0 1 12 7.2a4.5 4.5 0 0 1 7.8 2.7c0 5.7-7.8 10.4-7.8 10.4Z"/>',
  up: '<path d="M12 19V5m0 0-6 6m6-6 6 6"/>',
  expand: '<path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/>',
  check: '<path d="m5 12 4.5 4.5L19 7"/>',
  external: '<path d="M14 4h6v6M20 4l-9 9M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4"/>',
  widgets: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  themes: '<path d="M12 3a9 9 0 1 0 0 18c1.4 0 2.2-.9 2.2-2 0-.7-.3-1.2-.3-1.8 0-.8.6-1.2 1.4-1.2H17a4 4 0 0 0 4-4c0-5-4-9-9-9Z"/><circle cx="7.5" cy="11.5" r="1"/><circle cx="10.5" cy="7.5" r="1"/><circle cx="15" cy="8" r="1"/>',
  tools: '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>',
  image: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9.5" r="1.5"/><path d="m21 15-5-5L5 20"/>',
  upload: '<path d="M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5M4 20h16"/>',
  trash: '<path d="M4 7h16M9 7V4h6v3M6.5 7l.8 12a2 2 0 0 0 2 1.8h5.4a2 2 0 0 0 2-1.8l.8-12M10 11v5M14 11v5"/>',
  link: '<path d="M10 13a5 5 0 0 0 7.1 0l2-2a5 5 0 0 0-7.1-7.1l-1.1 1.1"/><path d="M14 11a5 5 0 0 0-7.1 0l-2 2A5 5 0 0 0 12 20.1l1.1-1.1"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3 1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z"/>',
  logout: '<path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4M15 8l4 4-4 4M19 12H9"/>',
  file: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z"/><path d="M14 3v5h5"/>',
  eye: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="m3 3 18 18M10.6 6.2A9.7 9.7 0 0 1 12 6c6.4 0 10 6 10 6a17 17 0 0 1-3.2 3.9M6.5 7.6A17 17 0 0 0 2 12s3.6 6 10 6a9.6 9.6 0 0 0 4.1-.9M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
  lock: '<rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  sparkles: '<path d="m12 3 1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3ZM19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8L19 15Z"/>',
  alert: '<circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/>',
  close: '<path d="M6 6l12 12M18 6 6 18"/>',
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
  tablet: '<rect x="4" y="2.5" width="16" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
  bot: '<path d="M12 8V4M8 4h8"/><rect x="4" y="8" width="16" height="12" rx="3"/><path d="M9 13v2M15 13v2"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 4 2c-1 .7-1.5 1.2-1.5 2.2M12 17h.01"/>',
  activity: '<path d="M3 12h4l2.5-7 4 14 2.5-7H21"/>',
  database: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 14h18M7 17h.01M11 17h.01"/>'
};
const icon = (name, cls = '') => `<svg class="ico${cls ? ' ' + cls : ''}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ''}</svg>`;

// امتداد آمن للملفات المخزنة + التحقق من محتوى الصور (Magic bytes)
const IMAGE_EXT = /\.(png|jpe?g|jfif|webp|gif|avif|bmp)$/i;
const IMAGE_GROUPS = { png: ['.png'], jpeg: ['.jpg', '.jpeg', '.jfif'], gif: ['.gif'], webp: ['.webp'], bmp: ['.bmp'], avif: ['.avif'] };
const cleanText = (v, max = 600) => String(v ?? '').trim().slice(0, max);
const cleanFileName = (name, fallback = 'file') => cleanText(String(name || '').replace(/[\u0000-\u001f\u007f]/g, '').replace(/[\\/:*?"<>|]/g, '_'), 180) || fallback;
const decodeName = raw => { try { return cleanFileName(Buffer.from(String(raw || ''), 'latin1').toString('utf8')); } catch { return 'file'; } };
const safeExt = name => { const ext = path.extname(String(name || '')).toLowerCase(); return /^\.[a-z0-9]{1,10}$/.test(ext) ? ext : ''; };
function imageKind(filePath) {
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(32), n = fs.readSync(fd, buf, 0, 32, 0), b = buf.subarray(0, n);
    if (n >= 8 && b[0] === 0x89 && b.toString('ascii', 1, 4) === 'PNG') return 'png';
    if (n >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpeg';
    if (n >= 6 && (b.toString('ascii', 0, 6) === 'GIF87a' || b.toString('ascii', 0, 6) === 'GIF89a')) return 'gif';
    if (n >= 12 && b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WEBP') return 'webp';
    if (n >= 2 && b[0] === 0x42 && b[1] === 0x4d) return 'bmp';
    if (n >= 12 && b.toString('ascii', 4, 8) === 'ftyp' && /avif|avis/i.test(b.toString('ascii', 8, Math.min(n, 32)))) return 'avif';
    return null;
  } catch { return null; } finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* ignore */ } } }
}
const matchesImageExt = (filePath, name) => { const kind = imageKind(filePath); return !!kind && IMAGE_GROUPS[kind].includes(path.extname(String(name || '')).toLowerCase()); };

// a file that is itself a real picture becomes its own card image
const autoImage = f => {
  if (f.image || !f.file || !IMAGE_EXT.test(f.file)) return;
  const src = path.join(FILES, path.basename(String(f.file)));
  if (!fs.existsSync(src) || !matchesImageExt(src, f.file)) return;
  const name = 'card-' + f.file;
  try { fs.copyFileSync(src, path.join(SHOTS, name)); f.image = name; } catch (e) { console.error(e.message); }
};
db.files.forEach(autoImage); save();

const upload = (dir, filter, limits) => multer({
  storage: multer.diskStorage({ destination: (r, f, cb) => cb(null, f.fieldname === 'image' ? SHOTS : dir), filename: (r, f, cb) => cb(null, id() + safeExt(f.originalname)) }),
  limits, fileFilter: filter
});
const images = (r, f, cb) => cb(null, f.fieldname === 'file' || IMAGE_EXT.test(f.originalname));
const MAIN_LIMITS = { fileSize: MAX_UPLOAD_MB * 1048576, files: 2, fields: 20, fieldSize: 16 * 1024, parts: 25 };
const SHOT_LIMITS = { fileSize: Math.min(MAX_IMAGE_BYTES, MAX_UPLOAD_MB * 1048576), files: 1, fields: 10, fieldSize: 8 * 1024, parts: 14 };

const page = (title, body, lang = 'ar', opts = {}) => `<!doctype html><html lang="${lang}" dir="${lang === 'ar' ? 'rtl' : 'ltr'}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">${opts.admin ? '<meta name="robots" content="noindex,nofollow">' : ''}<title>${esc(title)}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" href="/icon-192.png" type="image/png" sizes="192x192"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><link rel="manifest" href="/site.webmanifest"><meta name="theme-color" content="#14100b"><meta name="color-scheme" content="dark">${opts.head || ''}
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Arabic:wght@400;500;600;700&family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<link href="/style.css" rel="stylesheet">${opts.admin ? '<link href="/admin.css" rel="stylesheet"><script src="/admin.js" defer></script>' : '<script src="/app.js" defer></script>'}</head>
<body class="${opts.bodyClass || ''}"${opts.flash ? ` data-flash="${esc(opts.flash)}"` : ''}>${body}</body></html>`;

const app = express();
app.disable('x-powered-by');
applyTrustProxy(app);
app.use(proxyTrust);
app.use(securityHeaders);
app.use(attachCookies);
app.get('/healthz', (req, res) => { res.setHeader('Cache-Control', 'no-store'); res.type('text/plain').send('ok'); });
app.use(express.urlencoded({ extended: false, limit: '16kb', parameterLimit: 50 }));
const staticOpts = { index: false, dotfiles: 'ignore', maxAge: IS_PROD ? '1h' : 0 };
app.use(express.static(path.join(__dirname, 'public'), staticOpts));
app.use('/shots', express.static(SHOTS, {
  index: false, dotfiles: 'ignore', maxAge: IS_PROD ? '7d' : 0, immutable: IS_PROD,
  setHeaders: (res, filePath) => {
    if (/\.jfif$/i.test(filePath)) res.setHeader('Content-Type', 'image/jpeg');
    // حتى لو الصورة اتفتحت لوحدها في تاب، ممنوع تشغيل أي سكربت جواها
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  }
}));
// ---- SEO: robots + sitemap ----
app.get('/robots.txt', (req, res) => {
  res.type('text/plain').setHeader('Cache-Control', 'public, max-age=3600');
  res.send(['User-agent: *', 'Allow: /', 'Disallow: /download/', '', `Sitemap: ${originOf(req)}/sitemap.xml`, ''].join('\n'));
});
app.get('/sitemap.xml', (req, res) => {
  const o = originOf(req), mod = lastMod();
  const alternates = `<xhtml:link rel="alternate" hreflang="ar" href="${xmlEsc(o)}/?lang=ar"/><xhtml:link rel="alternate" hreflang="en" href="${xmlEsc(o)}/?lang=en"/><xhtml:link rel="alternate" hreflang="x-default" href="${xmlEsc(o)}/"/>`;
  const urls = [
    `<url><loc>${xmlEsc(o)}/</loc>${alternates}<lastmod>${mod}</lastmod><changefreq>daily</changefreq><priority>1.0</priority></url>`,
    `<url><loc>${xmlEsc(o)}/?lang=en</loc>${alternates}<lastmod>${mod}</lastmod><changefreq>daily</changefreq><priority>0.9</priority></url>`
  ].join('\n');
  res.type('application/xml').setHeader('Cache-Control', 'public, max-age=1800');
  res.send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${urls}\n</urlset>\n`);
});
app.get('/site.webmanifest', (req, res) => {
  res.type('application/manifest+json').setHeader('Cache-Control', 'public, max-age=3600');
  res.sendFile(path.join(__dirname, 'public', 'site.webmanifest'));
});
app.use('/admin', (req, res, next) => { res.setHeader('Cache-Control', 'no-store'); res.setHeader('Pragma', 'no-cache'); res.setHeader('X-Robots-Tag', 'noindex, nofollow'); next(); });
app.use('/admin', (req, res, next) => {
  if (ADMIN_ONLY_VIA_PROXY && !req.viaProxy) {
    logSec(req, 'admin_direct_blocked');
    return res.status(403).type('html').send(deniedPage('الدخول من الموقع الرئيسي فقط', 'لوحة التحكم متاحة من خلال الموقع الرئيسي على Cloudflare Pages فقط، مش من رابط السيرفر المباشر.', '/', 'الصفحة الرئيسية'));
  }
  next();
});
app.use('/admin', cfAccess);

const T = {
  ar: {
    files: 'الملفات', shots: 'سكرين شوتات', support: 'الدعم', get: 'تحميل', count: 'تحميل', all: 'الكل',
    search: 'دوّر على ملف...', preview: 'معاينة', other: 'English', mb: 'ميجا', kb: 'كيلو', copy: 'نسخ',
    emptyTitle: 'لسه مفيش ملفات هنا', emptyText: 'الملفات الجديدة هتظهر هنا أول ما تكون متاحة.',
    noResultTitle: 'مفيش نتايج مطابقة', noResultText: 'جرّب كلمة تانية أو اختار قسم مختلف.', clear: 'امسح البحث',
    ready: 'جاهز للتحميل', contact: 'تواصل معنا', categories: 'الأقسام', close: 'إغلاق', toTop: 'ارجع لفوق',
    supportDefault: 'عندك سؤال أو محتاج مساعدة في تشغيل أي ملف؟ تواصل معنا وهنساعدك في أسرع وقت.',
    supportTitle: 'محتاج مساعدة؟ إحنا معاك.', footer: 'كل الحقوق محفوظة', previewLabel: 'معاينة', filesLabel: 'ملف'
  },
  en: {
    files: 'Files', shots: 'Screenshots', support: 'Support', get: 'Download', count: 'downloads', all: 'All',
    search: 'Search files...', preview: 'Preview', other: 'عربي', mb: 'MB', kb: 'KB', copy: 'Copy',
    emptyTitle: 'No files here yet', emptyText: 'New files will show up right here as soon as they are available.',
    noResultTitle: 'No matching results', noResultText: 'Try another keyword or pick a different category.', clear: 'Clear search',
    ready: 'Ready to download', contact: 'Get in touch', categories: 'Categories', close: 'Close', toTop: 'Back to top',
    supportDefault: 'Have a question or need a hand with a build? Reach out and we will help you out.',
    supportTitle: 'Need a hand? We have got you.', footer: 'All rights reserved', previewLabel: 'Preview', filesLabel: 'file'
  }
};
// ?lang= wins, then the saved choice, then the browser language
const pickLang = (req, res) => {
  if (T.hasOwnProperty(req.query.lang)) { res.append('Set-Cookie', `lang=${req.query.lang}; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly${sec.isSecure(req) ? '; Secure' : ''}`); return req.query.lang; }
  return /(?:^|; )lang=(ar|en)/.exec(req.headers.cookie || '')?.[1] || req.acceptsLanguages('ar', 'en') || 'en';
};
const CATS = { widgets: ['ويدجت', 'Widgets'], themes: ['ثيمات', 'Themes'], tools: ['أدوات', 'Tools'] };
const ART = { widgets: 'widgets', themes: 'themes', tools: 'tools' };

const pageLimiter = makeLimiter({
  windowMs: 60000, max: Math.max(60, Number(process.env.PAGE_LIMIT_PER_MIN) || 300),
  onLimit: (req, res) => { logSec(req, 'page_rate_limited'); res.status(429).type('text/plain').send('طلبات كتير جدًا، جرّب تاني بعد شوية.'); }
});
app.get('/', pageLimiter, (req, res) => {
  const lang = pickLang(req, res), t = T[lang], ar = lang === 'ar';
  res.setHeader('Content-Language', lang);
  const L = (a, e) => ar ? a : e;
  const pick = (o, k) => (!ar && o[k + 'En']) || o[k] || '';
  const name = pick(db, 'name') || DEFAULTS.name;
  const tagline = pick(db, 'tagline') || (ar ? DEFAULTS.tagline : DEFAULTS.taglineEn);
  const about = pick(db, 'about');
  const catOf = f => CATS[f.cat] ? f.cat : 'tools';
  const extOf = f => (path.extname(f.original || f.file || '').replace('.', '').toUpperCase() || 'FILE');
  const fsize = b => b > 1048576 ? (b / 1048576).toFixed(1) + ' ' + t.mb : Math.max(1, Math.ceil(b / 1024)) + ' ' + t.kb;
  const shot = (file, title, label) => `<button class="shot" type="button" data-full="/shots/${encodeURIComponent(file)}" aria-label="${esc(label)}: ${esc(title)}"><img src="/shots/${encodeURIComponent(file)}" alt="${esc(title)}" loading="lazy"><span class="shot-chip">${icon('expand')} ${esc(label)}</span></button>`;
  res.vary('Accept-Language').vary('Cookie');
  const total = db.files.reduce((n, f) => n + (Number(f.downloads) || 0), 0);
  const n = db.files.length;
  const ready = n ? L(`${n} ${n === 1 ? 'ملف جاهز للتحميل' : n === 2 ? 'ملفّين جاهزين للتحميل' : n <= 10 ? 'ملفات جاهزة للتحميل' : 'ملف جاهز للتحميل'}`, `${n} ${n === 1 ? 'build' : 'builds'} verified & ready`) : L('أول ملف هيظهر هنا قريب', 'The first build is on its way');

  const cards = db.files.map(f => {
    const cat = catOf(f), ext = extOf(f), title = pick(f, 'title') || f.original || 'File', desc = pick(f, 'desc');
    const hasImg = f.image && fs.existsSync(path.join(SHOTS, f.image));
    const imgUrl = `/shots/${encodeURIComponent(f.image)}`;
    const visual = hasImg
      ? `<img class="preview-img" src="${imgUrl}" alt="${esc(title)}" loading="lazy" decoding="async">`
      : `<div class="preview-art" aria-hidden="true"><div class="art-window"><div class="art-bar"><i></i><i></i><i></i></div><div class="art-content"><span class="art-icon">${icon(ART[cat])}</span><span class="art-lines"><b></b><i></i><i></i></span></div></div><span class="art-ext">.${esc(ext)}</span></div>`;
    const vt = /^https:\/\/(www\.)?virustotal\.com\//i.test(f.vt || '') ? f.vt : '';
    const trust = vt
      ? `<a class="trust ok" href="${esc(vt)}" target="_blank" rel="noopener">${icon('shield')} VirusTotal</a>`
      : `<span class="trust ok">${icon('shield')} ${t.ready}</span>`;
    const searchText = [title, desc, f.titleEn, f.descEn, f.original, ext, CATS[cat][0], CATS[cat][1]].filter(Boolean).join(' ').toLowerCase();
    const dlCount = `${Number(f.downloads) || 0} ${!ar && Number(f.downloads) === 1 ? 'download' : t.count}`;
    return `<article class="card" id="file-${esc(f.id)}" data-cat="${cat}" data-search="${esc(searchText)}">
<div class="preview${hasImg ? ' has-image' : ''}">${visual}<span class="cat-badge">${CATS[cat][ar ? 0 : 1]}</span>${hasImg ? `<button class="preview-btn" type="button" data-full="${imgUrl}">${icon('expand')} ${t.preview}</button>` : ''}</div>
<div class="card-body"><h3>${esc(title)}</h3>${desc ? `<p class="card-desc">${esc(desc)}</p>` : ''}
<div class="meta-chips"><span class="chip">.${esc(ext)}</span><span class="chip">${fsize(Number(f.size) || 0)}</span><span class="chip">${esc(CATS[cat][ar ? 0 : 1])}</span></div>
<div class="verify-row">${trust}${f.sha ? `<button class="sha" type="button" data-copy="${esc(f.sha)}" title="${esc(t.copy)} SHA-256"><span>SHA-256:</span><code>${esc(f.sha.slice(0, 8))}…</code>${icon('copy')}</button>` : ''}</div>
<a class="download-btn" href="/download/${encodeURIComponent(f.id)}"><span class="dl-main">${icon('download')} ${t.get} .${esc(ext)}</span><span class="dl-count">${dlCount}</span></a></div>
</article>`;
  }).join('');

  const gallery = db.shots.map(x => `<figure class="gallery-card">${shot(x.file, pick(x, 'title') || 'Screenshot', t.preview)}<figcaption>${esc(pick(x, 'title') || 'Screenshot')}</figcaption></figure>`).join('');
  const supportText = pick(db, 'supportText') || t.supportDefault;
  const supportLink = /^https?:\/\//i.test(db.supportLink || '') ? db.supportLink : '';
  res.setHeader('Cache-Control', 'no-cache');

  // ---- SEO: عنوان، وصف، canonical، hreflang، Open Graph، Twitter، وبيانات منظمة (JSON-LD) ----
  const origin = originOf(req);
  const seoTitle = `${name} — ${tagline}`;
  const metaDesc = cleanText(`${about} ${tagline}`, 158) || seoTitle;
  const canonical = ar ? `${origin}/` : `${origin}/?lang=en`;
  const ogImage = `${origin}/og-cover.png`;
  const gsv = cleanText(process.env.GOOGLE_SITE_VERIFICATION, 120);
  const keywords = [name, BRAND, ar ? 'تحميل ملفات مجانية' : 'free file downloads', ar ? 'ويدجت سطح المكتب' : 'desktop widgets', ar ? 'ثيمات سطح المكتب' : 'desktop themes', ar ? 'أدوات خفيفة' : 'lightweight tools', ar ? 'صور معاينة وسكرين شوت' : 'screenshots and previews', 'widgets', 'themes', 'tools', 'downloads'].filter(Boolean).join(', ');
  const graph = [
    { '@type': 'WebSite', '@id': `${origin}/#website`, url: `${origin}/`, name, alternateName: BRAND, description: metaDesc, inLanguage: ['ar', 'en'], publisher: { '@id': `${origin}/#organization` } },
    { '@type': 'Organization', '@id': `${origin}/#organization`, name, alternateName: BRAND, url: `${origin}/`, logo: { '@type': 'ImageObject', url: `${origin}/icon-512.png`, width: 512, height: 512 } },
    { '@type': 'CollectionPage', '@id': `${origin}/#webpage`, url: canonical, name: seoTitle, description: metaDesc, inLanguage: lang, isPartOf: { '@id': `${origin}/#website` }, primaryImageOfPage: { '@type': 'ImageObject', url: ogImage, width: 1200, height: 630 } }
  ];
  if (n) graph.push({
    '@type': 'ItemList', '@id': `${origin}/#files`, name: ar ? 'الملفات المتاحة للتحميل' : 'Files available for download', numberOfItems: n,
    itemListElement: db.files.map((f, i) => {
      const ft = pick(f, 'title') || f.original || 'File', fd = pick(f, 'desc'), fc = catOf(f);
      return { '@type': 'ListItem', position: i + 1, item: {
        '@type': 'SoftwareApplication', name: ft, ...(fd ? { description: fd } : {}), applicationCategory: CATS[fc][ar ? 0 : 1],
        operatingSystem: 'Windows, macOS, Linux, Android, iOS', fileSize: `${Math.max(1, Number(f.size) || 0)} B`,
        ...(f.sha ? { identifier: `sha256:${f.sha}` } : {}), url: `${origin}/#file-${encodeURIComponent(f.id)}`,
        downloadUrl: `${origin}/download/${encodeURIComponent(f.id)}`, offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' }
      } };
    })
  });
  const head = `<meta name="description" content="${esc(metaDesc)}">
<meta name="keywords" content="${esc(keywords)}">
<meta name="author" content="${esc(name)}">
<meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1">
<link rel="canonical" href="${esc(canonical)}">
<link rel="alternate" hreflang="ar" href="${esc(origin)}/?lang=ar">
<link rel="alternate" hreflang="en" href="${esc(origin)}/?lang=en">
<link rel="alternate" hreflang="x-default" href="${esc(origin)}/">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${esc(name)}">
<meta property="og:title" content="${esc(seoTitle)}">
<meta property="og:description" content="${esc(metaDesc)}">
<meta property="og:url" content="${esc(canonical)}">
<meta property="og:image" content="${esc(ogImage)}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(seoTitle)}">
<meta property="og:locale" content="${ar ? 'ar_AR' : 'en_US'}">
<meta property="og:locale:alternate" content="${ar ? 'en_US' : 'ar_AR'}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${esc(seoTitle)}">
<meta name="twitter:description" content="${esc(metaDesc)}">
<meta name="twitter:image" content="${esc(ogImage)}">
<meta name="twitter:image:alt" content="${esc(seoTitle)}">${gsv ? `\n<meta name="google-site-verification" content="${esc(gsv)}">` : ''}
${ldJson({ '@context': 'https://schema.org', '@graph': graph })}`;

  res.send(page(seoTitle, `
<header class="site-head wrap">
  <div class="brand-row">
    <a class="brand" href="#top"><span class="brand-mark">${icon('monitor')}</span><span class="brand-copy"><span class="brand-name">${esc(name)} <span class="ver">v${VERSION}</span></span><span class="brand-tagline">${esc(tagline)}</span></span></a>
    <div class="top-actions"><label class="search-box">${icon('search')}<input type="search" id="q" placeholder="${esc(t.search)}" aria-label="${esc(t.search)}" autocomplete="off"></label><a class="lang-btn" href="/?lang=${L('en', 'ar')}" hreflang="${L('en', 'ar')}">${icon('globe')} ${t.other}</a></div>
  </div>
  <div class="cat-row"><div class="tabs" role="group" aria-label="${esc(t.categories)}"><button class="pill on" type="button" data-cat="all" aria-pressed="true">${t.all}</button>${Object.entries(CATS).map(([k, v]) => `<button class="pill" type="button" data-cat="${k}" aria-pressed="false">${v[ar ? 0 : 1]}</button>`).join('')}</div></div>
</header>
<main id="top" class="wrap">
  <section class="hero" aria-labelledby="hero-title"><div class="hero-copy"><h1 id="hero-title">${L('تجهيزات دافية، وشغّالة في هدوء.', 'Warm setups, built to run quietly.')}</h1><p>${esc(about)}</p></div><div class="ready"><span class="dot" aria-hidden="true"></span><span>${ready}</span></div></section>
  <section id="files" class="files-section" aria-label="${esc(t.files)}">
    <h2 class="sr-only">${esc(t.files)} — ${esc(name)}</h2>
    <div class="cards" id="cards">${cards}</div>
    <div class="empty-state" id="filesEmpty" ${n ? 'hidden' : ''} data-empty-title="${esc(t.emptyTitle)}" data-empty-text="${esc(t.emptyText)}" data-noresult-title="${esc(t.noResultTitle)}" data-noresult-text="${esc(t.noResultText)}"><span class="empty-ico">${icon('file')}</span><h3 id="emptyTitle">${esc(t.emptyTitle)}</h3><p id="emptyText">${esc(t.emptyText)}</p><button class="pill" type="button" data-clear-search hidden>${esc(t.clear)}</button></div>
  </section>
  ${db.shots.length ? `<section id="shots" class="shots-section"><div class="section-head"><h2>${t.shots}</h2><span class="section-count">${db.shots.length}</span></div><div class="gallery">${gallery}</div></section>` : ''}
  <section id="support" class="support-panel"><div class="support-copy"><span class="support-kicker">${icon('heart')} ${t.support}</span><h2>${L('محتاج مساعدة؟ إحنا معاك.', 'Need a hand? We have got you.')}</h2><p>${esc(supportText)}</p></div>${supportLink ? `<a class="support-cta" href="${esc(supportLink)}" target="_blank" rel="noopener">${t.contact} ${icon('external')}</a>` : ''}</section>
  <footer class="site-foot"><span>${icon('monitor')} ${esc(name)}</span><span>© ${new Date().getFullYear()} · ${t.footer}</span></footer>
</main>
<a class="support-fab" href="#support">${icon('heart')} ${t.support}</a>
<button class="to-top" id="toTop" type="button" aria-label="${esc(t.toTop)}" hidden>${icon('up')}</button>
<dialog id="zoom" class="zoom-dialog" aria-label="${esc(t.preview)}"><button class="zoom-close" type="button" data-close-zoom aria-label="${esc(t.close)}">${icon('close')}</button><img alt=""></dialog>
`, lang, { head }));
});

const downloadLimiter = makeLimiter({
  windowMs: 60000, max: Math.max(10, Number(process.env.DOWNLOAD_LIMIT_PER_MIN) || 90),
  onLimit: (req, res) => { logSec(req, 'download_rate_limited'); res.type('text/plain').send('طلبات تحميل كتير جدًا، استنى دقيقة وجرّب تاني.'); }
});
app.get('/download/:id', downloadLimiter, (req, res) => {
  const f = db.files.find(x => x.id === req.params.id);
  const target = f && path.join(FILES, path.basename(String(f.file || '')));
  if (!f || !fs.existsSync(target)) return res.status(404).type('text/plain').send('الملف مش موجود');
  f.downloads = (Number(f.downloads) || 0) + 1; save();
  // تسجيل عملية التحميل: IP الزائر (من البروكسي الموثوق) + نوع الجهاز + البلد + الوقت
  const ua = parseUA(req.get('user-agent'));
  dlLog.unshift({
    id: id(), fileId: f.id, file: cleanText(f.title || f.original || 'ملف', 120),
    ip: String(clientIp(req)).replace(/^::ffff:/i, '').slice(0, 64),
    device: ua.device, os: ua.os, browser: ua.browser, country: countryOf(req),
    at: new Date().toISOString()
  });
  if (dlLog.length > DOWNLOAD_LOG_MAX) dlLog.length = DOWNLOAD_LOG_MAX;
  saveLog();
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  res.download(target, cleanFileName(f.original || path.basename(target), 'download'));
});

// ---- admin ----
const loginLimiter = makeLimiter({
  windowMs: 15 * 60000, max: Math.max(5, Number(process.env.LOGIN_LIMIT_PER_15MIN) || 10),
  onLimit: (req, res) => { logSec(req, 'login_rate_limited'); res.status(429).type('html').send(loginPage(req, res, 'محاولات كتير، استنى ربع ساعة وجرّب تاني.')); }
});
const totpField = TOTP_ON ? `<label class="totp-label" for="totp">كود المصادقة الثنائية <small>6 أرقام من تطبيق Authenticator</small></label><div class="pass-wrap plain"><input id="totp" type="text" name="totp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autocomplete="one-time-code" placeholder="000000" aria-label="كود المصادقة الثنائية"></div>` : '';
const loginPage = (req, res, msg = '') => page(`${db.name || BRAND} — دخول الأدمن`, `<main class="login-wrap"><div class="login-card"><span class="brand-mark">${icon('monitor')}</span><p class="login-kicker">${icon('lock')} لوحة التحكم</p><h1>أهلًا برجوعك</h1><p class="login-sub">ادخل عشان تدير ملفات موقعك وتظبط إعداداته.</p>${msg ? `<div class="alert" role="alert">${icon('alert')}<span>${esc(msg)}</span></div>` : ''}<form method="post" action="/admin/login" class="login-form" data-busy="جاري الدخول...">${csrfField(req, res)}<label for="password">كلمة المرور</label><div class="pass-wrap"><input id="password" type="password" name="password" required autofocus autocomplete="current-password" maxlength="256" placeholder="اكتب الباسورد هنا"><button class="pass-toggle" type="button" data-toggle-pass aria-label="إظهار أو إخفاء الباسورد">${icon('eye')}</button></div>${totpField}<button class="btn btn-accent btn-block" type="submit">${icon(TOTP_ON ? 'shield' : 'logout')} ${TOTP_ON ? 'تحقق ودخول' : 'دخول لوحة التحكم'}</button></form><a class="back-link" href="/">${icon('external')} رجوع للموقع</a></div></main>`, 'ar', { admin: true, bodyClass: 'admin-body login-body' });

app.get('/admin/login', (req, res) => isAuthed(req) ? res.redirect('/admin') : res.send(loginPage(req, res)));
app.post('/admin/login', loginLimiter, csrfCheck, (req, res) => {
  if (!passwordMatches(req.body?.password)) { logSec(req, 'login_failed'); return res.status(401).send(loginPage(req, res, 'الباسورد غلط، جرّب تاني.')); }
  if (!verifyTotp(req.body?.totp)) { logSec(req, 'totp_failed'); return res.status(401).send(loginPage(req, res, 'كود المصادقة الثنائية غلط أو انتهت صلاحيته، جرّب الكود الجديد.')); }
  createSession(req, res);
  rotateCsrf(req, res);
  res.redirect('/admin');
});
app.post('/admin/logout', csrfCheck, (req, res) => {
  destroySession(req, res);
  rotateCsrf(req, res);
  res.setHeader('Clear-Site-Data', '"cache", "storage"');
  res.redirect('/admin/login');
});
app.get('/admin', auth, (req, res) => res.send(renderAdmin(req, res)));

function renderAdmin(req, res) {
  const csrf = csrfField(req, res);
  const totalDownloads = db.files.reduce((n, f) => n + (Number(f.downloads) || 0), 0);
  const shotsBytes = db.shots.reduce((n, x) => { try { return n + fs.statSync(path.join(SHOTS, x.file)).size; } catch { return n; } }, 0);
  const used = db.files.reduce((n, f) => n + (Number(f.size) || 0), 0) + shotsBytes;
  const usedText = used > 1048576 ? (used / 1048576).toFixed(1) + ' ميجا' : Math.max(1, Math.ceil(used / 1024)) + ' كيلو';
  const ok = ['file', 'shot', 'settings', 'deleted', 'cleared', 'error', 'badimg'].includes(req.query.ok) ? req.query.ok : '';
  const fileDelete = f => `<form method="post" action="/admin/delete/files/${encodeURIComponent(f.id)}" data-confirm="متأكد إنك عايز تمسح الملف ده؟">${csrf}<button class="icon-btn danger" type="submit" title="مسح الملف" aria-label="مسح الملف">${icon('trash')}</button></form>`;
  const fileRows = db.files.map(f => {
    const ext = path.extname(f.original || f.file || '').replace('.', '').toUpperCase() || 'FILE';
    const sizeTxt = (Number(f.size) || 0) > 1048576 ? ((Number(f.size) || 0) / 1048576).toFixed(1) + ' ميجا' : Math.max(1, Math.ceil((Number(f.size) || 0) / 1024)) + ' كيلو';
    const thumb = f.image && fs.existsSync(path.join(SHOTS, f.image))
      ? `<img src="/shots/${encodeURIComponent(f.image)}" alt="">`
      : icon(ART[CATS[f.cat] ? f.cat : 'tools']);
    return `<li class="file-row"><span class="file-thumb">${thumb}</span><div class="file-info"><strong title="${esc(f.title)}">${esc(f.title || f.original || 'ملف')}</strong><span><b>.${esc(ext)}</b><b>${esc(sizeTxt)}</b><b>${Number(f.downloads) || 0} تحميل</b></span></div><div class="file-actions"><a class="icon-btn" href="/download/${encodeURIComponent(f.id)}" title="تحميل الملف" aria-label="تحميل الملف">${icon('download')}</a>${fileDelete(f)}</div></li>`;
  }).join('');
  const shotRows = db.shots.map(x => `<li class="shot-admin"><img src="/shots/${encodeURIComponent(x.file)}" alt="${esc(x.title)}" loading="lazy"><div class="shot-admin-info"><strong>${esc(x.title)}</strong><form method="post" action="/admin/delete/shots/${encodeURIComponent(x.id)}" data-confirm="متأكد إنك عايز تمسح الصورة دي؟">${csrf}<button class="icon-btn danger" type="submit" title="مسح الصورة" aria-label="مسح الصورة">${icon('trash')}</button></form></div></li>`).join('');
  // سجل التحميلات: أحدث 100 عملية (الملف، IP، الجهاز، البلد، الوقت)
  const LOG_SHOWN = 100;
  const logRows = dlLog.slice(0, LOG_SHOWN).map(e => {
    const at = String(e.at || '');
    const fallbackTime = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(at) ? at.slice(0, 16).replace('T', ' ') + ' UTC' : at;
    const dev = DEVICE_LABEL[e.device] ? e.device : 'unknown';
    const sub = [OS_LABEL[e.os] || '', e.browser && e.browser !== 'Other' ? e.browser : ''].filter(Boolean).join(' · ');
    const cc = String(e.country || '').toUpperCase(), cName = countryName(cc), flag = flagOf(cc);
    const countryCell = cName
      ? `<span class="cc-cell">${flag ? `<span class="cc-flag" aria-hidden="true">${flag}</span> ` : ''}${esc(cName)}${cc !== 'T1' ? ` <small dir="ltr">${esc(cc)}</small>` : ''}</span>`
      : `<span class="muted-cell">غير معروف</span>`;
    const stillExists = db.files.some(x => x.id === e.fileId);
    return `<tr><td><span class="log-file" title="${esc(e.file || '')}">${esc(e.file || 'ملف')}</span>${stillExists ? '' : '<small class="log-gone">(محذوف)</small>'}</td><td><code class="ip-cell">${esc(e.ip || '—')}</code></td><td><span class="dev-cell">${icon(DEVICE_ICON[dev])}<span><b>${DEVICE_LABEL[dev]}</b>${sub ? `<small dir="ltr">${esc(sub)}</small>` : ''}</span></span></td><td>${countryCell}</td><td class="time-cell"><time datetime="${esc(at)}" data-local-time title="${esc(at)}">${esc(fallbackTime)}</time></td></tr>`;
  }).join('');
  const logPanel = `<section class="panel" id="downloads-log">
      <div class="panel-head"><span class="panel-ico">${icon('activity')}</span><div><h2>سجل التحميلات</h2><p>${dlLog.length ? `مين حمّل، نوع جهازه، بلده، وامتى${dlLog.length > LOG_SHOWN ? ` — بنعرض آخر ${LOG_SHOWN} من أصل ${dlLog.length}` : ''}.` : 'لسه محدش حمّل أي ملف. أول ما حد يحمّل هتلاقي التفاصيل هنا.'}</p></div><span class="count-pill">${dlLog.length}</span></div>
      ${dlLog.length
        ? `<div class="dl-log-wrap"><table class="dl-log"><thead><tr><th>الملف</th><th>مين حمّل (IP)</th><th>الجهاز</th><th>البلد</th><th>الوقت</th></tr></thead><tbody>${logRows}</tbody></table></div>
      <form method="post" action="/admin/downloads/clear" class="log-clear" data-confirm="متأكد إنك عايز تمسح كل سجل التحميلات؟">${csrf}<button class="btn btn-soft danger" type="submit">${icon('trash')} مسح السجل</button></form>`
        : `<div class="panel-empty">${icon('activity')}<strong>السجل فاضي</strong><span>كل عملية تحميل بتتسجل هنا تلقائيًا مع نوع الجهاز والبلد والوقت.</span></div>`}
    </section>`;
  const cats = [['widgets', 'ويدجت', 'widgets'], ['themes', 'ثيمات', 'themes'], ['tools', 'أدوات', 'tools']];
  const body = `<div class="admin-shell">
<aside class="sidebar">
  <a class="side-brand" href="/admin"><span class="brand-mark">${icon('monitor')}</span><span><strong>${esc(db.name || BRAND)}</strong><small>لوحة التحكم · v${VERSION}</small></span></a>
  <nav class="side-nav" aria-label="أقسام لوحة التحكم">
    <a href="#overview" class="active" aria-label="نظرة عامة">${icon('widgets')} <span>نظرة عامة</span></a>
    <a href="#add-file" aria-label="إضافة ملف">${icon('plus')} <span>إضافة ملف</span></a>
    <a href="#files-list" aria-label="الملفات">${icon('file')} <span>الملفات</span><span class="nav-count">${db.files.length}</span></a>
    <a href="#downloads-log" aria-label="سجل التحميلات">${icon('activity')} <span>سجل التحميلات</span><span class="nav-count">${dlLog.length}</span></a>
    <a href="#add-shot" aria-label="إضافة صورة">${icon('upload')} <span>إضافة صورة</span></a>
    <a href="#shots-list" aria-label="المعرض">${icon('image')} <span>المعرض</span><span class="nav-count">${db.shots.length}</span></a>
    <a href="#settings" aria-label="الإعدادات">${icon('settings')} <span>الإعدادات</span></a>
  </nav>
  <div class="side-foot"><a class="side-link" href="/" target="_blank" rel="noopener">${icon('external')} عرض الموقع</a><form method="post" action="/admin/logout">${csrf}<button class="side-link danger" type="submit">${icon('logout')} تسجيل الخروج</button></form></div>
</aside>
<div class="admin-main"><div class="admin-inner">
  <header class="admin-top"><div><p class="eyebrow">${icon('sparkles')} لوحة التحكم</p><h1>أهلًا بيك 👋</h1><p class="top-sub">ارفع ملفاتك، رتّب معرض الصور، وظبّط شكل الموقع من مكان واحد.</p></div><div class="top-actions"><a class="btn btn-soft" href="/" target="_blank" rel="noopener">${icon('external')} عرض الموقع</a><form method="post" action="/admin/logout">${csrf}<button class="btn btn-soft danger" type="submit">${icon('logout')} خروج</button></form></div></header>
  <section class="stats-grid" id="overview" aria-label="إحصائيات الموقع">
    <article class="stat-card"><div class="stat-top"><span class="stat-ico">${icon('file')}</span><span class="stat-label">إجمالي الملفات</span></div><strong class="stat-num">${db.files.length}</strong><span class="stat-note">منشورة على الموقع</span></article>
    <article class="stat-card"><div class="stat-top"><span class="stat-ico green">${icon('download')}</span><span class="stat-label">مرات التحميل</span></div><strong class="stat-num">${totalDownloads}</strong><span class="stat-note">من كل الزوار</span></article>
    <article class="stat-card"><div class="stat-top"><span class="stat-ico">${icon('image')}</span><span class="stat-label">صور المعرض</span></div><strong class="stat-num">${db.shots.length}</strong><span class="stat-note">سكرين شوت مرفوعة</span></article>
    <article class="stat-card"><div class="stat-top"><span class="stat-ico">${icon('database')}</span><span class="stat-label">المساحة المستخدمة</span></div><strong class="stat-num stat-num-sm">${usedText}</strong><span class="stat-note">حجم الملفات والصور</span></article>
  </section>
  <div class="admin-grid"><div class="admin-col">
    <section class="panel" id="add-file">
      <div class="panel-head"><span class="panel-ico">${icon('plus')}</span><div><h2>إضافة ملف جديد</h2><p>املأ البيانات وارفع الملف، وهينزل فورًا على الصفحة الرئيسية.</p></div></div>
      <form method="post" action="/admin/file" enctype="multipart/form-data" class="form-grid" data-busy="جاري رفع الملف...">
        ${csrf}
        <div class="field"><label for="f-title">اسم الملف <i>*</i></label><input id="f-title" name="title" required maxlength="120" placeholder="مثال: Cozy Amber Clock Widget"></div>
        <div class="field"><label for="f-titleEn">الاسم بالإنجليزي <small>اختياري</small></label><input id="f-titleEn" name="titleEn" dir="ltr" placeholder="Cozy Amber Clock Widget"></div>
        <div class="field span-2"><label for="f-desc">وصف قصير</label><textarea id="f-desc" name="desc" rows="2" placeholder="اكتب سطرين يوضحوا الملف بيعمل إيه ومميزاته."></textarea></div>
        <div class="field span-2"><label for="f-descEn">الوصف بالإنجليزي <small>اختياري</small></label><textarea id="f-descEn" name="descEn" rows="2" dir="ltr" placeholder="Short English description (optional)"></textarea></div>
        <div class="field span-2"><span class="field-label">القسم</span><div class="segmented">${cats.map(([v, label, ic], i) => `<label><input type="radio" name="cat" value="${v}"${i === 2 ? ' checked' : ''}><span>${icon(ic)} ${label}</span></label>`).join('')}</div></div>
        <div class="field"><span class="field-label">ملف التحميل <i>*</i></span><label class="dropzone" data-dropzone><input type="file" name="file" required><span class="dz-ico">${icon('upload')}</span><span class="dz-title">اسحب الملف هنا أو اضغط للاختيار</span><span class="dz-hint">أي نوع ملف · حتى ${MAX_UPLOAD_MB} ميجا</span><span class="dz-file" hidden></span></label></div>
        <div class="field"><span class="field-label">صورة الكارت <small>اختياري</small></span><label class="dropzone dropzone-img" data-dropzone><input type="file" name="image" accept="image/*,.jfif" data-preview="imgPreview"><span class="dz-ico">${icon('image')}</span><span class="dz-title">اضغط لاختيار صورة الغلاف</span><span class="dz-hint">PNG أو JPG أو WEBP</span><img class="dz-preview" id="imgPreview" alt="" hidden></label></div>
        <div class="field span-2"><label for="f-vt">رابط فحص VirusTotal <small>اختياري</small></label><div class="input-ico">${icon('shield')}<input id="f-vt" type="url" name="vt" dir="ltr" placeholder="https://www.virustotal.com/gui/file/..."></div><span class="hint">لو حطيته، هيظهر بادج أخضر VirusTotal على الكارت.</span></div>
        <div class="form-actions span-2"><button class="btn btn-accent" type="submit">${icon('upload')} رفع ونشر الملف</button><span class="form-note">${icon('check')} هيظهر مباشرة في الصفحة الرئيسية</span></div>
      </form>
    </section>
    <section class="panel" id="files-list">
      <div class="panel-head"><span class="panel-ico">${icon('file')}</span><div><h2>الملفات المنشورة</h2><p>${db.files.length ? 'تقدر تحمّل أي ملف أو تمسحه من هنا.' : 'لسه مفيش ملفات، ابدأ بإضافة أول ملف.'}</p></div><span class="count-pill">${db.files.length}</span></div>
      ${db.files.length ? `<ul class="file-list">${fileRows}</ul>` : `<div class="panel-empty">${icon('file')}<strong>مفيش ملفات لسه</strong><span>ارفع أول ملف من الفورم اللي فوق.</span></div>`}
    </section>
    ${logPanel}
    <section class="panel" id="settings">
      <div class="panel-head"><span class="panel-ico">${icon('settings')}</span><div><h2>إعدادات الموقع</h2><p>اسم الموقع، الوصف، وبيانات التواصل بالعربي والإنجليزي.</p></div></div>
      <form method="post" action="/admin/settings" class="form-grid" data-busy="جاري الحفظ...">
        ${csrf}
        <div class="form-divider span-2">${icon('monitor')} بيانات الموقع</div>
        <div class="field"><label for="s-name">اسم الموقع</label><input id="s-name" name="name" value="${esc(db.name)}" required></div>
        <div class="field"><label for="s-nameEn">اسم الموقع بالإنجليزي</label><input id="s-nameEn" name="nameEn" dir="ltr" value="${esc(db.nameEn)}"></div>
        <div class="field span-2"><label for="s-tagline">السطر التعريفي تحت الاسم</label><input id="s-tagline" name="tagline" value="${esc(db.tagline || '')}" placeholder="${esc(DEFAULTS.tagline)}"></div>
        <div class="field span-2"><label for="s-taglineEn">السطر التعريفي بالإنجليزي</label><input id="s-taglineEn" name="taglineEn" dir="ltr" value="${esc(db.taglineEn || '')}" placeholder="${esc(DEFAULTS.taglineEn)}"></div>
        <div class="field span-2"><label for="s-about">وصف الموقع</label><textarea id="s-about" name="about" rows="2">${esc(db.about)}</textarea></div>
        <div class="field span-2"><label for="s-aboutEn">وصف الموقع بالإنجليزي</label><textarea id="s-aboutEn" name="aboutEn" rows="2" dir="ltr">${esc(db.aboutEn)}</textarea></div>
        <div class="form-divider span-2">${icon('heart')} بيانات الدعم</div>
        <div class="field"><label for="s-supportText">نص الدعم</label><input id="s-supportText" name="supportText" value="${esc(db.supportText || '')}" placeholder="مثال: تواصل معنا على واتساب لأي استفسار"></div>
        <div class="field"><label for="s-supportTextEn">نص الدعم بالإنجليزي</label><input id="s-supportTextEn" name="supportTextEn" dir="ltr" value="${esc(db.supportTextEn || '')}" placeholder="English support text"></div>
        <div class="field span-2"><label for="s-supportLink">رابط الدعم <small>واتساب، تليجرام، ديسكورد...</small></label><div class="input-ico">${icon('link')}<input id="s-supportLink" name="supportLink" type="url" dir="ltr" value="${esc(db.supportLink || '')}" placeholder="https://wa.me/..."></div></div>
        <div class="form-actions span-2"><button class="btn btn-accent" type="submit">${icon('check')} حفظ التغييرات</button></div>
      </form>
    </section>
  </div><div class="admin-col">
    <section class="panel" id="add-shot">
      <div class="panel-head"><span class="panel-ico">${icon('image')}</span><div><h2>إضافة صورة للمعرض</h2><p>ارفع سكرين شوت يظهر في قسم الصور أسفل الموقع.</p></div></div>
      <form method="post" action="/admin/shot" enctype="multipart/form-data" class="form-grid" data-busy="جاري رفع الصورة...">
        ${csrf}
        <div class="field"><label for="sh-title">عنوان الصورة <i>*</i></label><input id="sh-title" name="title" required maxlength="120" placeholder="مثال: شكل الويدجت على الديسكتوب"></div>
        <div class="field"><label for="sh-titleEn">العنوان بالإنجليزي <small>اختياري</small></label><input id="sh-titleEn" name="titleEn" dir="ltr" placeholder="Widget on desktop"></div>
        <div class="field span-2"><span class="field-label">الصورة <i>*</i></span><label class="dropzone dropzone-img" data-dropzone><input type="file" name="image" accept="image/*,.jfif" required data-preview="shotPreview"><span class="dz-ico">${icon('image')}</span><span class="dz-title">اسحب الصورة هنا أو اضغط للاختيار</span><span class="dz-hint">PNG أو JPG أو WEBP</span><img class="dz-preview" id="shotPreview" alt="" hidden></label></div>
        <div class="form-actions span-2"><button class="btn btn-accent" type="submit">${icon('plus')} إضافة للمعرض</button></div>
      </form>
    </section>
    <section class="panel" id="shots-list">
      <div class="panel-head"><span class="panel-ico">${icon('image')}</span><div><h2>معرض الصور</h2><p>${db.shots.length ? 'الصور الظاهرة حاليًا في الموقع.' : 'مفيش صور مرفوعة لسه.'}</p></div><span class="count-pill">${db.shots.length}</span></div>
      ${db.shots.length ? `<ul class="shot-admin-grid">${shotRows}</ul>` : `<div class="panel-empty">${icon('image')}<strong>المعرض فاضي</strong><span>ارفع أول صورة من الفورم اللي فوق.</span></div>`}
    </section>
    <section class="panel tips">
      <div class="panel-head"><span class="panel-ico">${icon('sparkles')}</span><div><h2>نصايح سريعة</h2></div></div>
      <ul class="tips-list"><li>${icon('check')}<span>اختار صورة غلاف واضحة، لأنها أول حاجة الزائر بيشوفها في الكارت.</span></li><li>${icon('check')}<span>لو الملف نفسه صورة، هتظهر تلقائيًا كغلاف للكارت.</span></li><li>${icon('check')}<span>ضيف رابط VirusTotal عشان يظهر بادج الفحص الأخضر.</span></li><li>${icon('check')}<span>سجل التحميلات بيعرض اللي حمّل، نوع جهازه، بلده، ووقت التحميل — والبلد بتتحدد من Cloudflare.</span></li><li>${icon('check')}<span>كل البيانات (الملفات، الصور، الإعدادات، السجل) بتتخزن تلقائيًا على تخزين السيرفر الدائم.</span></li></ul>
    </section>
  </div></div>
</div></div></div>
<div class="toast" id="toast" role="status" aria-live="polite"></div>`;
  return page(`${db.name || BRAND} — لوحة التحكم`, body, 'ar', { admin: true, bodyClass: 'admin-body', flash: ok });
}

const VT_URL = /^https:\/\/(www\.)?virustotal\.com\/[A-Za-z0-9/_#?=&.%-]+$/;
const okLink = (v, re) => { const s = cleanText(v, 400); return re.test(s) ? s : ''; };

app.post('/admin/file', auth, upload(FILES, images, MAIN_LIMITS).fields([{ name: 'file', maxCount: 1 }, { name: 'image', maxCount: 1 }]), csrfCheck, (req, res, next) => {
  const f = req.files?.file?.[0], img = req.files?.image?.[0], b = req.body || {};
  const title = cleanText(b.title, 120);
  if (!f || !title) { cleanupUploads(req); return res.redirect('/admin?ok=error#add-file'); }
  if (img && !matchesImageExt(img.path, img.originalname)) { cleanupUploads(req); return res.redirect('/admin?ok=badimg#add-file'); }
  const hash = crypto.createHash('sha256');
  fs.createReadStream(f.path).on('error', err => { cleanupUploads(req); next(err); }).on('data', d => hash.update(d)).on('end', () => {
    const entry = {
      id: id(), title, desc: cleanText(b.desc, 600), titleEn: cleanText(b.titleEn, 120), descEn: cleanText(b.descEn, 600),
      cat: Object.prototype.hasOwnProperty.call(CATS, b.cat) ? b.cat : 'tools', vt: okLink(b.vt, VT_URL),
      image: img ? img.filename : undefined, file: f.filename, original: decodeName(f.originalname),
      size: f.size, sha: hash.digest('hex'), downloads: 0
    };
    autoImage(entry); db.files.unshift(entry); save(); res.redirect('/admin?ok=file#files-list');
  });
});
app.post('/admin/shot', auth, upload(SHOTS, images, SHOT_LIMITS).single('image'), csrfCheck, (req, res) => {
  const title = cleanText(req.body?.title, 120);
  if (!req.file || !title) { cleanupUploads(req); return res.redirect('/admin?ok=error#add-shot'); }
  if (!matchesImageExt(req.file.path, req.file.originalname)) { cleanupUploads(req); return res.redirect('/admin?ok=badimg#add-shot'); }
  db.shots.unshift({ id: id(), title, titleEn: cleanText(req.body?.titleEn, 120), file: req.file.filename });
  save(); res.redirect('/admin?ok=shot#shots-list');
});
app.post('/admin/delete/:type/:id', auth, csrfCheck, (req, res) => {
  const type = req.params.type === 'shots' ? 'shots' : 'files';
  const item = db[type].find(x => x.id === req.params.id);
  if (item) {
    fs.rmSync(path.join(type === 'shots' ? SHOTS : FILES, path.basename(String(item.file || ''))), { force: true });
    if (item.image) fs.rmSync(path.join(SHOTS, path.basename(String(item.image))), { force: true });
    db[type] = db[type].filter(x => x !== item); save();
  }
  res.redirect(`/admin?ok=deleted#${type === 'shots' ? 'shots-list' : 'files-list'}`);
});
app.post('/admin/downloads/clear', auth, csrfCheck, (req, res) => {
  dlLog = []; saveLog();
  res.redirect('/admin?ok=cleared#downloads-log');
});
app.post('/admin/settings', auth, csrfCheck, (req, res) => {
  const b = req.body || {};
  const clean = (v, max = 600) => cleanText(v, max);
  const supportLink = clean(b.supportLink, 400);
  Object.assign(db, {
    name: clean(b.name, 80) || DEFAULTS.name, about: clean(b.about, 600), tagline: clean(b.tagline, 160),
    nameEn: clean(b.nameEn, 80), aboutEn: clean(b.aboutEn, 600), taglineEn: clean(b.taglineEn, 160),
    supportText: clean(b.supportText, 300), supportTextEn: clean(b.supportTextEn, 300),
    supportLink: /^https?:\/\/[^\s"'<>]+$/i.test(supportLink) ? supportLink : ''
  });
  save(); res.redirect('/admin?ok=settings#settings');
});

app.use((req, res) => {
  if (req.path.startsWith('/admin')) return res.redirect('/admin/login');
  res.status(404).type('text/plain').send('الصفحة مش موجودة');
});

app.use((err, req, res, next) => {
  logSec(req, 'error', `type=${err.name || 'Error'}`);
  if (res.headersSent) return next(err);
  cleanupUploads(req);
  const adminPath = req.path.startsWith('/admin');
  if (adminPath) return res.redirect('/admin?ok=error');
  if (err.name === 'MulterError' || err.type === 'entity.too.large') return res.status(413).type('text/plain').send('الطلب أكبر من المسموح');
  res.status(500).type('text/plain').send('حصل خطأ غير متوقع');
});

app.listen(PORT, () => {
  console.log(`الموقع: http://localhost:${PORT}\nالأدمن: http://localhost:${PORT}/admin`);
  if (PROXY_SECRET) console.log('وضع Cloudflare Pages مفعّل: الطلبات القادمة من البروكسي الموثوق بتتعامل بعنوان الزائر الحقيقي.' + (ADMIN_ONLY_VIA_PROXY ? ' ولوحة التحكم مقفولة على البروكسي فقط.' : ''));
  if (!process.env.ADMIN_PASSWORD) console.log('باسورد الأدمن المؤقت: ' + PASS);
});
